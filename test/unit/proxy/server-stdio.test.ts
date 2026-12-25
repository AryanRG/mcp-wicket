import { PassThrough } from 'node:stream';
import { createInterface } from 'node:readline';

import { Client, ProtocolError } from '@modelcontextprotocol/client';
import type { JSONRPCMessage, Transport } from '@modelcontextprotocol/client';
import { describe, expect, it } from 'vitest';

import { WicketCatalog } from '../../../src/catalog/index.ts';
import type { ServerConfig, SurfaceConfig } from '../../../src/contracts/config.ts';
import type { ConfirmPrompt } from '../../../src/contracts/confirm.ts';
import type { ToolDefinition } from '../../../src/contracts/types.ts';
import { WICKET_META_KEY, createConfirmStateSigner, serveWicketStdio } from '../../../src/proxy/index.ts';
import type { WicketProxyDeps } from '../../../src/proxy/index.ts';
import {
  FakeAuditWriter,
  FakeCallPipeline,
  FakeDefinitionHasher,
  FakeLogger,
  FakePinStore,
  FakePolicyEngine,
  FakeSchemaValidator,
  stdioServer,
} from '../../fakes/index.ts';

/** Minimal line-delimited JSON-RPC client Transport over paired PassThrough streams. */
class StreamPairClientTransport implements Transport {
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: (message: JSONRPCMessage) => void;
  private readonly fromServer: PassThrough;
  private readonly toServer: PassThrough;
  private readonly interceptSend: ((msg: JSONRPCMessage) => JSONRPCMessage) | undefined;
  private closed = false;

  constructor(fromServer: PassThrough, toServer: PassThrough, interceptSend?: (msg: JSONRPCMessage) => JSONRPCMessage) {
    this.fromServer = fromServer;
    this.toServer = toServer;
    this.interceptSend = interceptSend;
  }

  start(): Promise<void> {
    const rl = createInterface({ input: this.fromServer });
    rl.on('line', (line) => {
      if (line.trim() === '') return;
      try {
        const msg = JSON.parse(line) as JSONRPCMessage;
        this.onmessage?.(msg);
      } catch (error) {
        this.onerror?.(error instanceof Error ? error : new Error(String(error)));
      }
    });
    this.fromServer.once('end', () => {
      if (!this.closed) {
        this.closed = true;
        this.onclose?.();
      }
    });
    return Promise.resolve();
  }

  send(message: JSONRPCMessage): Promise<void> {
    const outgoing = this.interceptSend !== undefined ? this.interceptSend(message) : message;
    this.toServer.write(`${JSON.stringify(outgoing)}\n`);
    return Promise.resolve();
  }

  close(): Promise<void> {
    if (!this.closed) {
      this.closed = true;
      this.toServer.end();
      this.onclose?.();
    }
    return Promise.resolve();
  }
}

function makeProxyFixture(options: {
  mode: SurfaceConfig['mode'];
  expose?: readonly string[];
  headless?: boolean;
  ttlSeconds?: number;
}) {
  const hasher = new FakeDefinitionHasher();
  const policy = new FakePolicyEngine();
  const schemaValidator = new FakeSchemaValidator();
  const audit = new FakeAuditWriter();
  const logger = new FakeLogger();
  const pipeline = new FakeCallPipeline();

  const ghServer = stdioServer('github', { command: 'mock-gh', summary: 'GitHub tools' });
  const servers = new Map<string, ServerConfig>([['github', ghServer]]);

  const getIssue: ToolDefinition = {
    name: 'get_issue',
    description: 'Read a GitHub issue.',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'integer' } },
      required: ['id'],
    },
    annotations: { readOnlyHint: true },
  };
  const mergePr: ToolDefinition = {
    name: 'merge_pr',
    description: 'Merge a pull request.',
    inputSchema: {
      type: 'object',
      properties: { number: { type: 'integer' } },
      required: ['number'],
    },
  };

  const pinStore = FakePinStore.from(hasher, {
    github: { launch: hasher.launch(ghServer), tools: [getIssue, mergePr] },
  });

  policy.setOutlook('github.get_issue', 'allow');
  policy.setOutlook('github.merge_pr', 'confirm');

  const surface: SurfaceConfig = {
    mode: options.mode,
    expose: options.expose ?? [],
    searchLimit: 8,
  };

  const catalog = new WicketCatalog({
    servers,
    surface,
    lock: { file: 'wicket.lock.json', required: true, onChange: 'block', refreshMs: 60_000 },
    pinStore,
    hasher,
    schemaValidator,
    policy,
  });

  catalog.verifySnapshot({
    serverId: 'github',
    generation: 1,
    era: 'modern',
    staleLegacyVerdict: false,
    tools: [getIssue, mergePr],
    capabilities: { toolsListChanged: true, resources: false, prompts: false, completions: false },
    schemaLimitViolations: [],
  });

  const signer = createConfirmStateSigner({
    timeoutMs: 300_000,
    audit,
    logger,
    ...(options.ttlSeconds !== undefined ? { ttlSeconds: options.ttlSeconds } : {}),
  });

  const deps: WicketProxyDeps = {
    surface,
    servers,
    confirm: { unavailable: 'deny', timeoutMs: 300_000 },
    catalog,
    pipeline,
    audit,
    signer,
    logger,
    headless: options.headless ?? false,
    hasConfirmPolicy: true,
    version: '0.1.0',
  };

  return { deps, catalog, pipeline, audit, logger, getIssue, mergePr };
}

function makeClient(era: 'modern' | 'legacy', withElicitation = true): Client {
  return new Client(
    { name: 'test-client', version: '1.0.0' },
    {
      versionNegotiation: era === 'legacy' ? { mode: 'legacy' } : { mode: { pin: '2026-07-28' } },
      ...(withElicitation ? { capabilities: { elicitation: { form: {} } } } : {}),
    },
  );
}

describe('stdio proxy server: handshakes, surfaces, and entry points (design 5.2, 5.4, 5.9)', () => {
  for (const era of ['modern', 'legacy'] as const) {
    it(`completes ${era} handshake in search mode and routes wicket_call and exposed calls through CallPipeline`, async () => {
      const { deps, pipeline } = makeProxyFixture({ mode: 'search', expose: ['github.get_issue'] });
      const clientToServer = new PassThrough();
      const serverToClient = new PassThrough();
      const handle = serveWicketStdio({ deps, input: clientToServer, output: serverToClient });

      pipeline.respondWith((req) => {
        if (
          (req.target.kind === 'canonical' && req.target.id === 'github.get_issue') ||
          (req.target.kind === 'exposed' && req.target.name === 'github__get_issue')
        ) {
          return {
            kind: 'result',
            result: { content: [{ type: 'text', text: JSON.stringify({ target: req.target, args: req.args }) }] },
            receipt: 'r-ok',
          };
        }
        return {
          kind: 'refused',
          code: 'UNKNOWN_TOOL',
          message: 'Blocked by mcp-wicket (UNKNOWN_TOOL): unknown tool',
          receipt: 'r-unk',
        };
      });

      const client = makeClient(era);
      await client.connect(new StreamPairClientTransport(serverToClient, clientToServer));

      try {
        if (era === 'modern') {
          const discover = client.getDiscoverResult();
          expect(discover).toBeDefined();
          expect(discover?.capabilities?.tools?.listChanged).toBe(false);
          expect(discover?.instructions).toContain('github: GitHub tools');
        } else {
          expect(client.getDiscoverResult()).toBeUndefined();
          expect(client.getServerCapabilities()?.tools?.listChanged).toBe(false);
        }

        const listed = await client.listTools();
        expect(listed.tools.map((t) => t.name)).toEqual([
          'wicket_search',
          'wicket_describe',
          'wicket_call',
          'wicket_status',
          'github__get_issue',
        ]);

        // Search and describe work directly without hitting the pipeline.
        const searchRes = await client.callTool({ name: 'wicket_search', arguments: { query: 'issue' } });
        const searchBody = JSON.parse((searchRes.content as { text: string }[])[0]?.text ?? '{}') as {
          tools: { id: string }[];
        };
        expect(searchBody.tools[0]?.id).toBe('github.get_issue');
        expect(pipeline.requests).toHaveLength(0);

        const descRes = await client.callTool({ name: 'wicket_describe', arguments: { tools: ['github.get_issue'] } });
        expect(descRes.isError).toBeUndefined();
        expect(pipeline.requests).toHaveLength(0);

        // Canonical call via wicket_call routes through pipeline with kind: 'canonical'.
        const canonicalRes = await client.callTool({
          name: 'wicket_call',
          arguments: { tool: 'github.get_issue', arguments: { id: 7 } },
        });
        expect(canonicalRes.isError).toBeUndefined();
        expect(pipeline.requests[0]?.target).toEqual({ kind: 'canonical', id: 'github.get_issue' });
        expect(pipeline.requests[0]?.args).toEqual({ id: 7 });

        // Exposed call via tools/call routes through pipeline with kind: 'exposed'.
        const exposedRes = await client.callTool({ name: 'github__get_issue', arguments: { id: 7 } });
        expect(exposedRes.isError).toBeUndefined();
        expect(pipeline.requests[1]?.target).toEqual({ kind: 'exposed', name: 'github__get_issue' });
        expect(pipeline.requests[1]?.args).toEqual({ id: 7 });

        // Nesting via wicket_call is rejected without calling the pipeline.
        const countBeforeNest = pipeline.requests.length;
        const nestedRes = await client.callTool({
          name: 'wicket_call',
          arguments: { tool: 'wicket_status', arguments: {} },
        });
        expect(nestedRes.isError).toBe(true);
        expect((nestedRes._meta as Record<string, { code: string }>)[WICKET_META_KEY]?.code).toBe('UNKNOWN_TOOL');
        expect(pipeline.requests).toHaveLength(countBeforeNest);

        // Exposed name passed to wicket_call goes through pipeline as canonical and is refused.
        const wrongEntry1 = await client.callTool({
          name: 'wicket_call',
          arguments: { tool: 'github__get_issue', arguments: { id: 1 } },
        });
        expect(wrongEntry1.isError).toBe(true);
        expect((wrongEntry1._meta as Record<string, { code: string }>)[WICKET_META_KEY]?.code).toBe('UNKNOWN_TOOL');

        // Unexposed tool name passed to tools/call goes through pipeline as exposed and is refused.
        const wrongEntry2 = await client.callTool({ name: 'github__merge_pr', arguments: { number: 1 } });
        expect(wrongEntry2.isError).toBe(true);
        expect((wrongEntry2._meta as Record<string, { code: string }>)[WICKET_META_KEY]?.code).toBe('UNKNOWN_TOOL');
      } finally {
        await client.close();
        await handle.close();
      }
    });

    it(`completes ${era} handshake in direct mode with listChanged: true and hides search meta-tools`, async () => {
      const { deps, pipeline } = makeProxyFixture({ mode: 'direct' });
      const clientToServer = new PassThrough();
      const serverToClient = new PassThrough();
      const handle = serveWicketStdio({ deps, input: clientToServer, output: serverToClient });

      pipeline.respondWith(() => ({
        kind: 'refused',
        code: 'UNKNOWN_TOOL',
        message: 'Blocked by mcp-wicket (UNKNOWN_TOOL): unknown tool',
        receipt: 'r-direct-unk',
      }));

      const client = makeClient(era);
      await client.connect(new StreamPairClientTransport(serverToClient, clientToServer));

      try {
        if (era === 'modern') {
          expect(client.getDiscoverResult()?.capabilities?.tools?.listChanged).toBe(true);
        } else {
          expect(client.getServerCapabilities()?.tools?.listChanged).toBe(true);
        }

        const listed = await client.listTools();
        expect(listed.tools.map((t) => t.name)).toEqual(['wicket_status', 'github__get_issue', 'github__merge_pr']);

        // wicket_search is not available on the direct surface.
        const searchDenied = await client.callTool({ name: 'wicket_search', arguments: { query: 'issue' } });
        expect(searchDenied.isError).toBe(true);
        expect((searchDenied._meta as Record<string, { code: string }>)[WICKET_META_KEY]?.code).toBe('UNKNOWN_TOOL');

        // wicket_status works on direct surface.
        const statusRes = await client.callTool({ name: 'wicket_status', arguments: {} });
        expect(statusRes.isError).toBeUndefined();
        const statusBody = JSON.parse((statusRes.content as { text: string }[])[0]?.text ?? '{}') as {
          surface: string;
        };
        expect(statusBody.surface).toBe('direct');
      } finally {
        await client.close();
        await handle.close();
      }
    });
  }
});

describe('stdio proxy server: confirmation, progress, cancellation, and list changes', () => {
  for (const era of ['modern', 'legacy'] as const) {
    it(`completes confirmation round-trip on ${era} stdio connection`, async () => {
      const { deps, pipeline } = makeProxyFixture({ mode: 'search' });
      const clientToServer = new PassThrough();
      const serverToClient = new PassThrough();
      const handle = serveWicketStdio({ deps, input: clientToServer, output: serverToClient });

      const prompt: ConfirmPrompt = {
        message: 'mcp-wicket: approve this call?\n\nTool:   github.merge_pr',
        choices: ['allow_once', 'allow_session', 'deny'],
        state: {
          v: 1,
          callDigest: 'sha256:digest',
          definitionHash: 'sha256:def',
          policyHash: 'sha256:pol',
          confirmRules: ['confirm-merges'],
          allowSessionPermitted: true,
          nonce: 'nonce-1234',
        },
      };

      pipeline.respondWith((req) => {
        if (req.confirmation === undefined) {
          expect(req.connection.canConfirm).toBe(true);
          return { kind: 'needs_confirmation', prompt };
        }
        expect(req.confirmation.state.nonce).toBe('nonce-1234');
        expect(req.confirmation.answer).toBe('allow_once');
        return {
          kind: 'result',
          result: { content: [{ type: 'text', text: 'merged-ok' }] },
          receipt: 'r-merged',
        };
      });

      const client = makeClient(era, true);
      let seenSchema: unknown;
      client.setRequestHandler('elicitation/create', (req) => {
        seenSchema = req.params;
        return { action: 'accept', content: { decision: 'allow_once' } };
      });

      await client.connect(new StreamPairClientTransport(serverToClient, clientToServer));
      try {
        const result = await client.callTool({
          name: 'wicket_call',
          arguments: { tool: 'github.merge_pr', arguments: { number: 42 } },
        });
        expect(result.isError).toBeUndefined();
        expect(result.content).toEqual([{ type: 'text', text: 'merged-ok' }]);
        expect(pipeline.requests).toHaveLength(2);
        expect(seenSchema).toMatchObject({
          message: prompt.message,
          requestedSchema: {
            type: 'object',
            properties: {
              decision: { type: 'string', enum: ['allow_once', 'allow_session', 'deny'] },
            },
            required: ['decision'],
          },
        });
      } finally {
        await client.close();
        await handle.close();
      }
    });
  }

  it('rejects forged requestState on modern stdio before pipeline runs and records confirm_state_rejected', async () => {
    const { deps, pipeline, audit } = makeProxyFixture({ mode: 'search' });
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const handle = serveWicketStdio({ deps, input: clientToServer, output: serverToClient });

    pipeline.respondWith(() => ({
      kind: 'needs_confirmation',
      prompt: {
        message: 'approve?',
        choices: ['allow_once', 'deny'],
        state: {
          v: 1,
          callDigest: 'sha256:d',
          definitionHash: 'sha256:def',
          policyHash: 'sha256:pol',
          confirmRules: ['default'],
          allowSessionPermitted: false,
          nonce: 'nonce-tamper',
        },
      },
    }));

    const client = makeClient('modern', true);
    client.setRequestHandler('elicitation/create', () => ({ action: 'accept', content: { decision: 'allow_once' } }));

    const transport = new StreamPairClientTransport(serverToClient, clientToServer, (msg) => {
      const params = (msg as { params?: { requestState?: unknown } }).params;
      if (params !== undefined && typeof params.requestState === 'string') {
        const s = params.requestState;
        const dot = s.lastIndexOf('.');
        const firstMacChar = s[dot + 1];
        const flipped = firstMacChar === 'A' ? 'B' : 'A';
        return {
          ...msg,
          params: { ...params, requestState: `${s.slice(0, dot + 1)}${flipped}${s.slice(dot + 2)}` },
        } as JSONRPCMessage;
      }
      return msg;
    });

    await client.connect(transport);
    let caught: unknown;
    try {
      await client.callTool({
        name: 'wicket_call',
        arguments: { tool: 'github.merge_pr', arguments: { number: 1 } },
      });
    } catch (error) {
      caught = error;
    } finally {
      await client.close();
      await handle.close();
    }

    expect(caught).toBeInstanceOf(ProtocolError);
    expect((caught as ProtocolError).code).toBe(-32602);
    expect((caught as ProtocolError).message).toContain('Invalid or expired requestState');
    // Pipeline was called ONLY once (first round); verify rejected round 2 before the handler ran.
    expect(pipeline.requests).toHaveLength(1);
    expect(audit.records).toHaveLength(1);
    expect(audit.records[0]).toMatchObject({ event: 'confirm_state_rejected', reason: 'mac' });
  });

  it('rejects expired requestState and records confirm_state_rejected with reason expired', async () => {
    const { deps, pipeline, audit } = makeProxyFixture({ mode: 'search', ttlSeconds: -5 });
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const handle = serveWicketStdio({ deps, input: clientToServer, output: serverToClient });

    pipeline.respondWith(() => ({
      kind: 'needs_confirmation',
      prompt: {
        message: 'approve?',
        choices: ['allow_once', 'deny'],
        state: {
          v: 1,
          callDigest: 'sha256:d',
          definitionHash: 'sha256:def',
          policyHash: 'sha256:pol',
          confirmRules: ['default'],
          allowSessionPermitted: false,
          nonce: 'nonce-exp',
        },
      },
    }));

    const client = makeClient('modern', true);
    client.setRequestHandler('elicitation/create', () => ({ action: 'accept', content: { decision: 'allow_once' } }));

    await client.connect(new StreamPairClientTransport(serverToClient, clientToServer));
    let caught: unknown;
    try {
      await client.callTool({
        name: 'wicket_call',
        arguments: { tool: 'github.merge_pr', arguments: { number: 1 } },
      });
    } catch (error) {
      caught = error;
    } finally {
      await client.close();
      await handle.close();
    }

    expect(caught).toBeInstanceOf(ProtocolError);
    expect((caught as ProtocolError).code).toBe(-32602);
    expect(pipeline.requests).toHaveLength(1);
    expect(audit.records[0]).toMatchObject({ event: 'confirm_state_rejected', reason: 'expired' });
  });

  it('forwards progress notifications and cancellation AbortSignal to CallPipeline', async () => {
    const { deps, pipeline } = makeProxyFixture({ mode: 'direct' });
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const handle = serveWicketStdio({ deps, input: clientToServer, output: serverToClient });

    let receivedAbort = false;
    pipeline.respondWith(async (req) => {
      if (req.target.kind === 'exposed' && req.target.name === 'github__get_issue') {
        req.onProgress?.({ progress: 1, total: 2, message: 'halfway' });
        await new Promise((r) => setTimeout(r, 15));
        return { kind: 'result', result: { content: [{ type: 'text', text: 'done' }] }, receipt: 'r-prog' };
      }
      // Hang until aborted.
      await new Promise<void>((resolve) => {
        if (req.signal.aborted) {
          receivedAbort = true;
          resolve();
          return;
        }
        req.signal.addEventListener(
          'abort',
          () => {
            receivedAbort = true;
            resolve();
          },
          { once: true },
        );
      });
      return { kind: 'refused', code: 'UPSTREAM_UNAVAILABLE', message: 'cancelled', receipt: 'r-cancel' };
    });

    const client = makeClient('modern');
    await client.connect(new StreamPairClientTransport(serverToClient, clientToServer));
    try {
      const progressEvents: { progress: number; total?: number | undefined; message?: string | undefined }[] = [];
      const res = await client.callTool(
        { name: 'github__get_issue', arguments: { id: 1 } },
        {
          onprogress: (p) => progressEvents.push(p),
        },
      );
      expect(res.content).toEqual([{ type: 'text', text: 'done' }]);
      expect(progressEvents).toEqual([{ progress: 1, total: 2, message: 'halfway' }]);

      const ac = new AbortController();
      const pending = client.callTool({ name: 'github__merge_pr', arguments: { number: 2 } }, { signal: ac.signal });
      setTimeout(() => ac.abort(), 30);
      await expect(pending).rejects.toThrow();
      await new Promise((r) => setTimeout(r, 40));
      expect(receivedAbort).toBe(true);
    } finally {
      await client.close();
      await handle.close();
    }
  });

  it('does not close singletons or trigger shutdown when a discarded probe Server closes', async () => {
    const { deps } = makeProxyFixture({ mode: 'search' });
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();

    const createdEras: string[] = [];
    const closedEras: string[] = [];
    let inputEndCalls = 0;

    const handle = serveWicketStdio({
      deps,
      input: clientToServer,
      output: serverToClient,
      onInputEnd: () => {
        inputEndCalls += 1;
      },
      hooks: {
        onServerCreated: (_server, era) => createdEras.push(era),
        onServerClosed: (_server, era) => closedEras.push(era),
      },
    });

    const waiters = new Map<string | number, (msg: Record<string, unknown>) => void>();
    createInterface({ input: serverToClient }).on('line', (line) => {
      if (line.trim() === '') return;
      const parsed = JSON.parse(line) as Record<string, unknown>;
      const id = parsed['id'];
      if (typeof id === 'string' || typeof id === 'number') {
        waiters.get(id)?.(parsed);
      }
    });

    const request = (msg: Record<string, unknown> & { id: string | number }) =>
      new Promise<Record<string, unknown>>((resolve) => {
        waiters.set(msg.id, resolve);
        clientToServer.write(`${JSON.stringify({ jsonrpc: '2.0', ...msg })}\n`);
      });

    // 1. Modern probe via server/discover.
    const discover = await request({
      id: 'probe-1',
      method: 'server/discover',
      params: {
        _meta: {
          'io.modelcontextprotocol/protocolVersion': '2026-07-28',
          'io.modelcontextprotocol/clientInfo': { name: 'raw', version: '0' },
          'io.modelcontextprotocol/clientCapabilities': {},
        },
      },
    });
    expect(discover).toHaveProperty('result');

    // 2. Fallback to legacy initialize on the same connection: discards modern probe instance.
    const init = await request({
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'raw', version: '0' } },
    });
    expect(init).toMatchObject({ result: { protocolVersion: '2025-11-25' } });
    clientToServer.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);

    const list = await request({ id: 2, method: 'tools/list', params: {} });
    expect(list).toMatchObject({
      result: { tools: expect.arrayContaining([expect.objectContaining({ name: 'wicket_search' })]) },
    });

    // Discarded modern probe closed, legacy stayed alive, shutdown did NOT trigger.
    expect(createdEras).toEqual(['modern', 'legacy']);
    expect(closedEras).toEqual(['modern']);
    expect(inputEndCalls).toBe(0);

    // 3. Ending client stdin triggers clean shutdown exactly once.
    clientToServer.end();
    await handle.closed;
    await new Promise((r) => setTimeout(r, 20));
    expect(inputEndCalls).toBe(1);
  });

  it('delivers notifications/tools/list_changed on direct stdio (both legacy and modern listen)', async () => {
    for (const era of ['legacy', 'modern'] as const) {
      const { deps, catalog, getIssue, mergePr } = makeProxyFixture({ mode: 'direct' });
      const clientToServer = new PassThrough();
      const serverToClient = new PassThrough();
      const handle = serveWicketStdio({ deps, input: clientToServer, output: serverToClient });

      const client = makeClient(era);
      await client.connect(new StreamPairClientTransport(serverToClient, clientToServer));

      try {
        const changed = new Promise<boolean>((resolve) => {
          const timer = setTimeout(() => resolve(false), 3000);
          client.setNotificationHandler('notifications/tools/list_changed', () => {
            clearTimeout(timer);
            resolve(true);
          });
        });

        let subscription: Awaited<ReturnType<Client['listen']>> | undefined;
        if (era === 'modern') {
          subscription = await client.listen({ toolsListChanged: true });
          expect(subscription.honoredFilter).toMatchObject({ toolsListChanged: true });
        }

        // Trigger a visible catalog change (quarantine merge_pr).
        catalog.verifySnapshot({
          serverId: 'github',
          generation: 2,
          era: 'modern',
          staleLegacyVerdict: false,
          tools: [getIssue, { ...mergePr, description: 'mutated' }],
          capabilities: { toolsListChanged: true, resources: false, prompts: false, completions: false },
          schemaLimitViolations: [],
        });

        expect(await changed).toBe(true);
        await subscription?.close();
      } finally {
        await client.close();
        await handle.close();
      }
    }
  });
});
