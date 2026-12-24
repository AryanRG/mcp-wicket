/**
 * Spikes 1 and 2 (design 8.5), against a wicket-shaped server
 * (support/proxy-server.ts).
 *
 * 1. `serveStdio` with a custom transport and the low-level `Server` handles
 *    both eras. A discarded probe instance does not trigger shutdown.
 * 2. A confirmation completes through `inputRequired` on a modern connection
 *    and through the SDK shim on a legacy stdio connection.
 *    `requestState.verify` runs before the handler, and its payload reaches
 *    the handler, on both.
 */
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

import { Client, ProtocolError } from '@modelcontextprotocol/client';
import type { JSONRPCMessage } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { afterAll, describe, expect, it } from 'vitest';

const SERVER = join(import.meta.dirname, 'support', 'proxy-server.ts');
const work = mkdtempSync(join(tmpdir(), 'wicket-spike12-'));
let counter = 0;

afterAll(() => {
  rmSync(work, { recursive: true, force: true });
});

type SpikeEvent = Record<string, unknown> & { type: string };

function readEvents(file: string): SpikeEvent[] {
  if (!existsSync(file)) return [];
  return readFileSync(file, 'utf8')
    .trim()
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => JSON.parse(line) as SpikeEvent);
}

function newEventsFile(): string {
  counter += 1;
  return join(work, `events-${counter}.jsonl`);
}

type Era = 'legacy' | 'modern';

function makeClient(era: Era): Client {
  const client = new Client(
    { name: 'spike-host', version: '0.0.0' },
    {
      versionNegotiation: era === 'legacy' ? { mode: 'legacy' } : { mode: { pin: '2026-07-28' } },
      capabilities: { elicitation: { form: {} } },
    },
  );
  client.setRequestHandler('elicitation/create', () => ({ action: 'accept', content: { approve: true } }));
  return client;
}

function makeTransport(events: string): StdioClientTransport {
  return new StdioClientTransport({
    command: process.execPath,
    args: [SERVER],
    env: { PATH: process.env['PATH'] ?? '', SPIKE_EVENTS: events },
    stderr: 'pipe',
  });
}

describe('spike 1: serveStdio with a custom transport, both eras', () => {
  for (const era of ['legacy', 'modern'] as const) {
    it(`serves a ${era} connection with the low-level Server`, async () => {
      const events = newEventsFile();
      const client = makeClient(era);
      const transport = makeTransport(events);
      await client.connect(transport);
      try {
        if (era === 'modern') expect(client.getDiscoverResult()).toBeDefined();
        else expect(client.getDiscoverResult()).toBeUndefined();
        const list = await client.listTools();
        expect(list.tools.map((tool) => tool.name)).toEqual(['guarded', 'trigger_change']);
      } finally {
        await client.close();
      }
      const factories = readEvents(events).filter((e) => e.type === 'factory');
      // The SDK's own StdioClientTransport probes a modern era in a disposable
      // sibling process, even with a pinned version. Each process builds
      // exactly one instance, of the expected era.
      const pids = new Set(factories.map((e) => e['pid']));
      console.info(`[spike1] ${era}: processes=${pids.size} factories=${factories.length}`);
      expect(factories).toHaveLength(pids.size);
      for (const factory of factories) expect(factory['era']).toBe(era);
    });
  }

  it('keeps serving after discarding a probe instance (discover, then initialize)', async () => {
    const events = newEventsFile();
    const child = spawn(process.execPath, [SERVER], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { PATH: process.env['PATH'] ?? '', SPIKE_EVENTS: events },
    });
    const stdoutLines: string[] = [];
    const waiters = new Map<string | number, (message: JSONRPCMessage) => void>();
    createInterface({ input: child.stdout }).on('line', (line) => {
      stdoutLines.push(line);
      const message = JSON.parse(line) as JSONRPCMessage & { id?: string | number };
      if (message.id !== undefined) waiters.get(message.id)?.(message);
    });
    let stderr = '';
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    const exited = new Promise<number | null>((resolve) => child.once('exit', resolve));
    const request = (message: Record<string, unknown> & { id: string | number }): Promise<JSONRPCMessage> =>
      new Promise((resolve) => {
        waiters.set(message.id, resolve);
        child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
      });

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
    const init = await request({
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'raw', version: '0' } },
    });
    expect(init).toMatchObject({ result: { protocolVersion: '2025-11-25' } });
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    const list = await request({ id: 2, method: 'tools/list', params: {} });
    expect(list).toMatchObject({ result: { tools: [{ name: 'guarded' }, { name: 'trigger_change' }] } });

    // The process is still alive, and the shutdown hook has not run.
    expect(child.exitCode).toBeNull();
    const before = readEvents(events);
    expect(before.filter((e) => e.type === 'factory').map((e) => e['era'])).toEqual(['modern', 'legacy']);
    expect(before.filter((e) => e.type === 'instance-close').map((e) => e['era'])).toEqual(['modern']);
    expect(before.some((e) => e.type === 'shutdown')).toBe(false);

    child.stdin.end();
    expect(await exited).toBe(0);
    const after = readEvents(events);
    expect(after.filter((e) => e.type === 'shutdown')).toHaveLength(1);
    // Only protocol messages reached stdout; the banner went to stderr.
    for (const line of stdoutLines) expect(() => JSON.parse(line) as unknown).not.toThrow();
    expect(stderr).toContain('banner that must not reach the protocol stream');
  });
});

describe('spike 2: confirmation through inputRequired with a verified requestState', () => {
  for (const era of ['legacy', 'modern'] as const) {
    it(`completes on a ${era} connection, verify before handler, payload reaches handler`, async () => {
      const events = newEventsFile();
      const client = makeClient(era);
      let elicitations = 0;
      client.setRequestHandler('elicitation/create', () => {
        elicitations += 1;
        return { action: 'accept', content: { approve: true } };
      });
      await client.connect(makeTransport(events));
      try {
        const result = await client.callTool({ name: 'guarded', arguments: {} });
        expect(result.content).toEqual([{ type: 'text', text: 'confirmed tool=guarded approve=true' }]);
        expect(elicitations).toBe(1);
      } finally {
        await client.close();
      }
      const sequence = readEvents(events)
        .filter((e) => ['verify', 'handler', 'handler-confirmed'].includes(e.type))
        .map((e) => (e.type === 'verify' ? `verify:${String(e['ok'])}` : e.type));
      expect(sequence).toEqual(['handler', 'verify:true', 'handler', 'handler-confirmed']);
      const confirmed = readEvents(events).find((e) => e.type === 'handler-confirmed');
      expect(typeof confirmed?.['nonce']).toBe('string');
      expect(confirmed?.['answer']).toEqual({ approve: true });
    });
  }

  it('rejects a tampered requestState on a modern connection before the handler runs', async () => {
    const events = newEventsFile();
    const client = makeClient('modern');
    const transport = makeTransport(events);
    const send = transport.send.bind(transport);
    transport.send = (message: JSONRPCMessage) => {
      const params = (message as { params?: { requestState?: unknown } }).params;
      if (params !== undefined && typeof params.requestState === 'string') {
        const state = params.requestState;
        const last = state.at(-1) === 'A' ? 'B' : 'A';
        params.requestState = `${state.slice(0, -1)}${last}`;
      }
      return send(message);
    };
    await client.connect(transport);
    let caught: unknown;
    try {
      await client.callTool({ name: 'guarded', arguments: {} });
    } catch (error) {
      caught = error;
    } finally {
      await client.close();
    }
    expect(caught).toBeInstanceOf(ProtocolError);
    expect((caught as ProtocolError).code).toBe(-32602);
    expect((caught as ProtocolError).message).toContain('Invalid or expired requestState');
    const list = readEvents(events);
    expect(list.filter((e) => e.type === 'verify').map((e) => e['ok'])).toEqual([false]);
    expect(list.filter((e) => e.type === 'handler')).toHaveLength(1);
    expect(list.some((e) => e.type === 'handler-confirmed')).toBe(false);
  });
});
