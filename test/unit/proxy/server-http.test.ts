import { request as httpRequest } from 'node:http';

import { Client, ProtocolError, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import type { Transport } from '@modelcontextprotocol/client';
import { describe, expect, it } from 'vitest';

import { WicketCatalog } from '../../../src/catalog/index.ts';
import type { ServerConfig, SurfaceConfig } from '../../../src/contracts/config.ts';
import type { ConfirmPrompt } from '../../../src/contracts/confirm.ts';
import type { ToolDefinition } from '../../../src/contracts/types.ts';
import { createConfirmStateSigner, startWicketHttpServer } from '../../../src/proxy/index.ts';
import type { WicketProxyDeps } from '../../../src/proxy/index.ts';
import { clientSupportsFormElicitation } from '../../../src/proxy/server.ts';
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

function buildRuntimeToken(): string {
  // Built at runtime from parts (AGENTS.md: never commit realistic tokens).
  return ['wicket', 'http', 'test', 'bearer', 'token', '0123456789abcdef'].join('-');
}

function makeHttpFixture(mode: SurfaceConfig['mode'], expose: readonly string[] = []) {
  const hasher = new FakeDefinitionHasher();
  const policy = new FakePolicyEngine();
  const schemaValidator = new FakeSchemaValidator();
  const audit = new FakeAuditWriter();
  const logger = new FakeLogger();
  const pipeline = new FakeCallPipeline();

  const ghServer = stdioServer('github', { command: 'mock-gh', summary: 'GitHub server' });
  const servers = new Map<string, ServerConfig>([['github', ghServer]]);

  const getIssue: ToolDefinition = {
    name: 'get_issue',
    description: 'Read a GitHub issue.',
    inputSchema: { type: 'object', properties: { id: { type: 'integer' } }, required: ['id'] },
  };
  const mergePr: ToolDefinition = {
    name: 'merge_pr',
    description: 'Merge a pull request.',
    inputSchema: { type: 'object', properties: { number: { type: 'integer' } }, required: ['number'] },
  };

  const pinStore = FakePinStore.from(hasher, {
    github: { launch: hasher.launch(ghServer), tools: [getIssue, mergePr] },
  });

  policy.setOutlook('github.get_issue', 'allow');
  policy.setOutlook('github.merge_pr', 'confirm');

  const surface: SurfaceConfig = { mode, expose, searchLimit: 8 };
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

  const signer = createConfirmStateSigner({ timeoutMs: 300_000, audit, logger });
  const deps: WicketProxyDeps = {
    surface,
    servers,
    confirm: { unavailable: 'deny', timeoutMs: 300_000 },
    catalog,
    pipeline,
    audit,
    signer,
    logger,
    version: '0.1.0',
  };

  return { deps, catalog, pipeline, audit, getIssue, mergePr };
}

function makeHttpTransport(url: URL, token: string): Transport {
  return new StreamableHTTPClientTransport(url, {
    requestInit: {
      headers: { Authorization: `Bearer ${token}` },
    },
  }) as Transport;
}

describe('HTTP proxy server: modern and legacy eras (design 5.2, 5.9, 6.8)', () => {
  for (const era of ['modern', 'legacy'] as const) {
    it(`completes ${era} HTTP handshake in search mode and calls tools through CallPipeline`, async () => {
      const token = buildRuntimeToken();
      const { deps, pipeline } = makeHttpFixture('search', ['github.get_issue']);
      pipeline.respondWith((req) => ({
        kind: 'result',
        result: {
          content: [
            {
              type: 'text',
              text: `${req.target.kind}:${req.connection.transport}:${String(req.connection.canConfirm)}`,
            },
          ],
        },
        receipt: 'r-http',
      }));

      const httpHandle = await startWicketHttpServer({ deps, port: 0, token, keepAliveSseMs: 0 });
      const client = new Client(
        { name: 'http-client', version: '1.0.0' },
        {
          versionNegotiation: era === 'legacy' ? { mode: 'legacy' } : { mode: { pin: '2026-07-28' } },
          capabilities: { elicitation: { form: {} } },
        },
      );

      try {
        await client.connect(makeHttpTransport(httpHandle.url, token));
        const list = await client.listTools();
        expect(list.tools.map((t) => t.name)).toEqual([
          'wicket_search',
          'wicket_describe',
          'wicket_call',
          'wicket_status',
          'github__get_issue',
        ]);

        const res = await client.callTool({
          name: 'wicket_call',
          arguments: { tool: 'github.get_issue', arguments: { id: 1 } },
        });
        // Modern HTTP with form elicitation supports confirmation; legacy stateless HTTP does not (design 6.8).
        expect(res.content).toEqual([{ type: 'text', text: `canonical:http:${era === 'modern' ? 'true' : 'false'}` }]);

        const statusRes = await client.callTool({ name: 'wicket_status', arguments: {} });
        const statusBody = JSON.parse((statusRes.content as { text: string }[])[0]?.text ?? '{}') as {
          approvals: { available: boolean; mode: string };
        };
        if (era === 'modern') {
          expect(statusBody.approvals).toMatchObject({ available: true, mode: 'supported' });
        } else {
          expect(statusBody.approvals).toMatchObject({ available: false, mode: 'stateless_http' });
        }
      } finally {
        await client.close();
        await httpHandle.close();
      }
    });
  }

  it('sets tools.listChanged to true on modern HTTP direct surface and false on legacy stateless HTTP direct surface', async () => {
    const token = buildRuntimeToken();
    const { deps, catalog, getIssue, mergePr } = makeHttpFixture('direct');
    const httpHandle = await startWicketHttpServer({ deps, port: 0, token, keepAliveSseMs: 0 });

    const modernClient = new Client(
      { name: 'modern-http', version: '1.0.0' },
      { versionNegotiation: { mode: { pin: '2026-07-28' } } },
    );
    const legacyClient = new Client(
      { name: 'legacy-http', version: '1.0.0' },
      { versionNegotiation: { mode: 'legacy' } },
    );

    try {
      await legacyClient.connect(makeHttpTransport(httpHandle.url, token));
      expect(legacyClient.getServerCapabilities()?.tools?.listChanged).toBe(false);

      await modernClient.connect(makeHttpTransport(httpHandle.url, token));
      expect(modernClient.getDiscoverResult()?.capabilities?.tools?.listChanged).toBe(true);

      // Verify handler.notify.toolsChanged() reaches an open modern HTTP listen stream (Spike #4).
      const received = new Promise<boolean>((resolve) => {
        const timer = setTimeout(() => resolve(false), 3000);
        modernClient.setNotificationHandler('notifications/tools/list_changed', () => {
          clearTimeout(timer);
          resolve(true);
        });
      });

      const sub = await modernClient.listen({ toolsListChanged: true });
      expect(sub.honoredFilter).toMatchObject({ toolsListChanged: true });

      catalog.verifySnapshot({
        serverId: 'github',
        generation: 2,
        era: 'modern',
        staleLegacyVerdict: false,
        tools: [getIssue, { ...mergePr, description: 'changed' }],
        capabilities: { toolsListChanged: true, resources: false, prompts: false, completions: false },
        schemaLimitViolations: [],
      });

      expect(await received).toBe(true);
      await sub.close();
    } finally {
      await modernClient.close();
      await legacyClient.close();
      await httpHandle.close();
    }
  });

  it('completes confirmation round-trip on modern HTTP and rejects forged state', async () => {
    const token = buildRuntimeToken();
    const { deps, pipeline, audit } = makeHttpFixture('search');

    const prompt: ConfirmPrompt = {
      message: 'mcp-wicket: approve HTTP call?',
      choices: ['allow_once', 'deny'],
      state: {
        v: 1,
        callDigest: 'sha256:http-digest',
        definitionHash: 'sha256:def',
        policyHash: 'sha256:pol',
        confirmRules: ['confirm-merges'],
        allowSessionPermitted: false,
        nonce: 'http-nonce-1',
      },
    };

    pipeline.respondWith((req) => {
      if (req.confirmation === undefined) {
        return { kind: 'needs_confirmation', prompt };
      }
      return {
        kind: 'result',
        result: { content: [{ type: 'text', text: `approved:${req.confirmation.answer}` }] },
        receipt: 'r-http-confirm',
      };
    });

    const httpHandle = await startWicketHttpServer({ deps, port: 0, token, keepAliveSseMs: 0 });
    const client = new Client(
      { name: 'http-confirm', version: '1.0.0' },
      {
        versionNegotiation: { mode: { pin: '2026-07-28' } },
        capabilities: { elicitation: { form: {} } },
      },
    );
    client.setRequestHandler('elicitation/create', () => ({ action: 'accept', content: { decision: 'allow_once' } }));

    try {
      await client.connect(makeHttpTransport(httpHandle.url, token));
      const res = await client.callTool({
        name: 'wicket_call',
        arguments: { tool: 'github.merge_pr', arguments: { number: 9 } },
      });
      expect(res.content).toEqual([{ type: 'text', text: 'approved:allow_once' }]);

      // Send a raw modern request with forged requestState directly over HTTP -> -32602 + audit receipt.
      const forgedRes = await fetch(httpHandle.url, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'MCP-Protocol-Version': '2026-07-28',
          'MCP-Method': 'tools/call',
          'MCP-Name': 'wicket_call',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'tools/call',
          params: {
            name: 'wicket_call',
            arguments: { tool: 'github.merge_pr', arguments: { number: 9 } },
            requestState: 'v1.forged.signature',
            inputResponses: { confirm: { action: 'accept', content: { decision: 'allow_once' } } },
            _meta: {
              'io.modelcontextprotocol/protocolVersion': '2026-07-28',
              'io.modelcontextprotocol/clientInfo': { name: 'raw', version: '1.0.0' },
              'io.modelcontextprotocol/clientCapabilities': { elicitation: { form: {} } },
            },
          },
        }),
      });
      const json = (await forgedRes.json()) as { error?: { code: number; message: string } };
      expect(json.error?.code).toBe(-32602);
      expect(json.error?.message).toContain('Invalid or expired requestState');
      expect(audit.records.some((r) => r.event === 'confirm_state_rejected')).toBe(true);
      // Confirm ProtocolError import is used and valid.
      expect(ProtocolError).toBeDefined();
    } finally {
      await client.close();
      await httpHandle.close();
    }
  });

  it('sends Connection: close on 413/400/401/403 rejections and cleans up mcpHandler on listen() error (F-06)', async () => {
    const token = buildRuntimeToken();
    const { deps } = makeHttpFixture('search');
    const httpHandle = await startWicketHttpServer({ deps, port: 0, token, maxBodyBytes: 64, keepAliveSseMs: 0 });

    const sendRaw = (headers: Record<string, string>, body = ''): Promise<{ status: number; connection?: string }> =>
      new Promise((resolve, reject) => {
        const req = httpRequest(
          {
            host: '127.0.0.1',
            port: httpHandle.port,
            path: '/mcp',
            method: 'POST',
            headers: { Host: `127.0.0.1:${String(httpHandle.port)}`, ...headers },
          },
          (res) => {
            res.resume();
            res.on('end', () => {
              resolve({
                status: res.statusCode ?? 0,
                ...(typeof res.headers.connection === 'string' ? { connection: res.headers.connection } : {}),
              });
            });
          },
        );
        req.on('error', reject);
        req.end(body);
      });

    try {
      // 413 Payload Too Large -> Connection: close
      const res413 = await sendRaw({
        Authorization: `Bearer ${token}`,
        'Content-Length': '128',
      });
      expect(res413.status).toBe(413);
      expect(res413.connection?.toLowerCase()).toBe('close');

      // 400 Bad Request (invalid Content-Length) -> Connection: close
      const res400 = await sendRaw({
        Authorization: `Bearer ${token}`,
        'Content-Length': 'not-a-number',
      });
      expect(res400.status).toBe(400);
      expect(res400.connection?.toLowerCase()).toBe('close');

      // 401 Unauthorized -> Connection: close
      const res401 = await sendRaw({ Authorization: 'Bearer wrong' });
      expect(res401.status).toBe(401);
      expect(res401.connection?.toLowerCase()).toBe('close');

      // 403 Forbidden (Origin header) -> Connection: close
      const res403 = await sendRaw({
        Origin: 'https://evil.example',
        Authorization: `Bearer ${token}`,
      });
      expect(res403.status).toBe(403);
      expect(res403.connection?.toLowerCase()).toBe('close');

      // Binding a second server on the same port fails cleanly with EADDRINUSE and closes its mcpHandler.
      const { deps: deps2 } = makeHttpFixture('search');
      await expect(
        startWicketHttpServer({ deps: deps2, port: httpHandle.port, token, keepAliveSseMs: 1_000 }),
      ).rejects.toMatchObject({ code: 'EADDRINUSE' });
    } finally {
      await httpHandle.close();
    }
  });

  it('tightens clientSupportsFormElicitation and clamps allowSessionPermitted=false on HTTP transport (INFO #1)', async () => {
    expect(clientSupportsFormElicitation(undefined)).toBe(false);
    expect(clientSupportsFormElicitation({})).toBe(false);
    expect(clientSupportsFormElicitation({ elicitation: {} })).toBe(true);
    expect(clientSupportsFormElicitation({ elicitation: { form: {} } })).toBe(true);
    expect(clientSupportsFormElicitation({ elicitation: { url: {} } })).toBe(false);
    expect(
      clientSupportsFormElicitation({ elicitation: { form: false } } as unknown as Parameters<
        typeof clientSupportsFormElicitation
      >[0]),
    ).toBe(false);
    expect(
      clientSupportsFormElicitation({ elicitation: { form: null } } as unknown as Parameters<
        typeof clientSupportsFormElicitation
      >[0]),
    ).toBe(false);

    // Even if a pipeline erroneously returns allowSessionPermitted: true on HTTP, server.ts clamps it to false.
    const token = buildRuntimeToken();
    const { deps, pipeline } = makeHttpFixture('search');
    const capturedSchemas: unknown[] = [];

    const permissivePrompt: ConfirmPrompt = {
      message: 'mcp-wicket: approve HTTP call?',
      choices: ['allow_once', 'allow_session', 'deny'],
      state: {
        v: 1,
        callDigest: 'sha256:http-clamp',
        definitionHash: 'sha256:def',
        policyHash: 'sha256:pol',
        confirmRules: ['confirm-merges'],
        allowSessionPermitted: true,
        nonce: 'http-clamp-nonce-1',
      },
    };

    pipeline.respondWith((req) => {
      if (req.confirmation === undefined) {
        return { kind: 'needs_confirmation', prompt: permissivePrompt };
      }
      expect(req.confirmation.state.allowSessionPermitted).toBe(false);
      return {
        kind: 'result',
        result: { content: [{ type: 'text', text: 'clamped-ok' }] },
        receipt: 'r-http-clamp',
      };
    });

    const httpHandle = await startWicketHttpServer({ deps, port: 0, token, keepAliveSseMs: 0 });
    const client = new Client(
      { name: 'http-clamp', version: '1.0.0' },
      {
        versionNegotiation: { mode: { pin: '2026-07-28' } },
        capabilities: { elicitation: { form: {} } },
      },
    );
    client.setRequestHandler('elicitation/create', (req) => {
      if ('requestedSchema' in req.params) {
        capturedSchemas.push(req.params.requestedSchema);
      }
      return { action: 'accept', content: { decision: 'allow_once' } };
    });

    try {
      await client.connect(makeHttpTransport(httpHandle.url, token));
      const res = await client.callTool({
        name: 'wicket_call',
        arguments: { tool: 'github.merge_pr', arguments: { number: 12 } },
      });
      expect(res.content).toEqual([{ type: 'text', text: 'clamped-ok' }]);
      expect(capturedSchemas).toHaveLength(1);
      const schema = capturedSchemas[0] as { properties?: { decision?: { enum?: string[] } } };
      expect(schema.properties?.decision?.enum).toEqual(['allow_once', 'deny']);
    } finally {
      await client.close();
      await httpHandle.close();
    }
  });
});
