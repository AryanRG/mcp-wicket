/**
 * Unit tests for list-change handling across legacy, modern stdio, and modern
 * HTTP upstreams (design 5.9, 8.2).
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import type { ListChangeReason } from '../../../src/upstream/list-changes.ts';
import { UpstreamManager } from '../../../src/upstream/manager.ts';
import { FakeDefinitionHasher } from '../../fakes/integrity.ts';
import { FakeLogger } from '../../fakes/runtime.ts';
import { catalogTool, httpConfig, startHttpFixture, stdioConfig, waitUntil } from './helpers.ts';

const workDir = mkdtempSync(join(tmpdir(), 'wicket-list-changes-test-'));
afterAll(() => rmSync(workDir, { recursive: true, force: true }));

describe('upstream tool-list change handling (design 5.9)', () => {
  it('modern stdio with tools.listChanged receives notifications over subscriptions/listen', async () => {
    const events: { serverId: string; reason: ListChangeReason }[] = [];
    const manager = new UpstreamManager({
      servers: new Map([['listen-stdio', stdioConfig('listen-stdio', 'modern-listen.ts')]]),
      hasher: new FakeDefinitionHasher(),
      refreshMs: 60_000,
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });
    manager.onToolsChanged((serverId, reason) => {
      events.push({ serverId, reason });
    });

    try {
      const snap = await manager.connect('listen-stdio');
      expect(snap.era).toBe('modern');
      expect(snap.capabilities.toolsListChanged).toBe(true);
      expect(snap.tools.map((t) => t.name)).not.toContain('added_tool');

      // Give the background listen() call a moment to attach.
      await new Promise((resolve) => setTimeout(resolve, 150));

      const notifyDef = snap.tools.find((t) => t.name === 'notify_tools_changed');
      expect(notifyDef).toBeDefined();
      if (notifyDef === undefined) return;
      const tool = catalogTool('listen-stdio', notifyDef);
      await manager.call(
        tool,
        {},
        {
          pin: { tool: tool.id, definitionHash: tool.definitionHash, generation: snap.generation },
          signal: new AbortController().signal,
        },
      );

      await waitUntil(() => events.some((e) => e.reason === 'notification'), 4_000);
      expect(events).toContainEqual({ serverId: 'listen-stdio', reason: 'notification' });

      const refreshed = await manager.refresh('listen-stdio');
      expect(refreshed.tools.map((t) => t.name)).toContain('added_tool');
    } finally {
      await manager.closeAll(3_000);
    }
  });

  it('modern stdio without tools.listChanged relies on polling', async () => {
    const events: { serverId: string; reason: ListChangeReason }[] = [];
    const manager = new UpstreamManager({
      servers: new Map([
        ['poll-only', stdioConfig('poll-only', 'modern-listen.ts', { env: { NO_LIST_CHANGED: '1' } })],
      ]),
      hasher: new FakeDefinitionHasher(),
      refreshMs: 120,
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });
    manager.onToolsChanged((serverId, reason) => {
      events.push({ serverId, reason });
    });

    try {
      const snap = await manager.connect('poll-only');
      expect(snap.era).toBe('modern');
      expect(snap.capabilities.toolsListChanged).toBe(false);

      await waitUntil(() => events.some((e) => e.reason === 'poll'), 2_000);
      expect(events.every((e) => e.reason === 'poll')).toBe(true);
    } finally {
      await manager.closeAll(3_000);
    }
  });

  it('modern HTTP receives listen notifications, refreshes and reopens on remote drop, and falls back to polling on graceful close', async () => {
    const fixture = await startHttpFixture('modern-listen.ts', { TRANSPORT: 'http' });
    const events: { serverId: string; reason: ListChangeReason }[] = [];
    const logger = new FakeLogger();

    const manager = new UpstreamManager({
      servers: new Map([['listen-http', httpConfig('listen-http', fixture.url)]]),
      hasher: new FakeDefinitionHasher(),
      refreshMs: 250,
      probeTimeoutMs: 2_000,
      listenBackoffMs: 60,
      listenMaxBackoffMs: 120,
      logger,
    });
    manager.onToolsChanged((serverId, reason) => {
      events.push({ serverId, reason });
    });

    try {
      const snap = await manager.connect('listen-http');
      expect(snap.era).toBe('modern');
      expect(snap.capabilities.toolsListChanged).toBe(true);

      await new Promise((resolve) => setTimeout(resolve, 150));

      // 1. Trigger a normal notification on the open listen stream.
      const notifyDef = snap.tools.find((t) => t.name === 'notify_tools_changed');
      const dropDef = snap.tools.find((t) => t.name === 'drop_stream');
      const gracefulDef = snap.tools.find((t) => t.name === 'graceful_close_stream');
      const echoDef = snap.tools.find((t) => t.name === 'echo');
      expect(notifyDef && dropDef && gracefulDef && echoDef).toBeDefined();
      if (!notifyDef || !dropDef || !gracefulDef || !echoDef) return;

      const callToolByDef = async (def: typeof notifyDef, args: Record<string, string> = {}) => {
        const t = catalogTool('listen-http', def);
        return manager.call(t, args, {
          pin: { tool: t.id, definitionHash: t.definitionHash, generation: snap.generation },
          signal: new AbortController().signal,
        });
      };

      await callToolByDef(notifyDef);
      await waitUntil(() => events.some((e) => e.reason === 'notification'), 4_000);

      // 2. Abrupt remote drop triggers stream-remote-close AND reopens with backoff.
      const beforeDropNotifCount = events.filter((e) => e.reason === 'notification').length;
      await callToolByDef(dropDef);
      await waitUntil(() => events.some((e) => e.reason === 'stream-remote-close'), 4_000);

      // Wait for reopen backoff and confirm notifications flow again on the reopened stream.
      await new Promise((resolve) => setTimeout(resolve, 250));
      await callToolByDef(notifyDef);
      await waitUntil(() => events.filter((e) => e.reason === 'notification').length > beforeDropNotifCount, 4_000);

      // 3. Graceful close falls back to polling without breaking calls.
      await callToolByDef(gracefulDef);
      await waitUntil(() => logger.lines.some((line) => line.message.includes('ended gracefully')), 4_000);
      const pollCountBefore = events.filter((e) => e.reason === 'poll').length;
      await waitUntil(() => events.filter((e) => e.reason === 'poll').length > pollCountBefore, 2_000);

      // Calls still succeed even after the listen stream ended gracefully.
      const echoRes = await callToolByDef(echoDef, { text: 'after-graceful' });
      expect(echoRes.content).toEqual([{ type: 'text', text: 'after-graceful' }]);
    } finally {
      await manager.closeAll(3_000);
      await fixture.stop();
    }
  });

  it('legacy stdio upstream receives periodic poll updates', async () => {
    const events: { serverId: string; reason: ListChangeReason }[] = [];
    const manager = new UpstreamManager({
      servers: new Map([['legacy', stdioConfig('legacy', 'exits-on-probe.ts', { env: { VARIANT: 'exit' } })]]),
      hasher: new FakeDefinitionHasher(),
      refreshMs: 120,
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });
    manager.onToolsChanged((serverId, reason) => {
      events.push({ serverId, reason });
    });

    try {
      const snap = await manager.connect('legacy');
      expect(snap.era).toBe('legacy');
      await waitUntil(() => events.some((e) => e.reason === 'poll'), 2_000);
    } finally {
      await manager.closeAll(3_000);
    }
  });

  it('legacy stdio upstream handles unsolicited notifications/tools/list_changed', async () => {
    const legacyScript = join(workDir, 'legacy-notify-server.mjs');
    writeFileSync(
      legacyScript,
      [
        `import { createInterface } from 'node:readline';`,
        `let initialized = false;`,
        `let mutated = false;`,
        `function send(msg) { process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...msg }) + '\\n'); }`,
        `function tools() {`,
        `  const list = [`,
        `    { name: 'trigger_change', description: 'Send list_changed.', inputSchema: { type: 'object', properties: {} } },`,
        `  ];`,
        `  if (mutated) list.push({ name: 'added_legacy_tool', description: 'Added.', inputSchema: { type: 'object', properties: {} } });`,
        `  return list;`,
        `}`,
        `const rl = createInterface({ input: process.stdin });`,
        `rl.on('line', (line) => {`,
        `  const msg = JSON.parse(line);`,
        `  const isReq = typeof msg.method === 'string' && msg.id !== undefined;`,
        `  if (!initialized && msg.method !== 'initialize') { if (isReq) process.exit(1); return; }`,
        `  if (!isReq) return;`,
        `  if (msg.method === 'initialize') {`,
        `    initialized = true;`,
        `    send({ id: msg.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: { listChanged: true } }, serverInfo: { name: 'legacy-notify', version: '1.0.0' } } });`,
        `    return;`,
        `  }`,
        `  if (msg.method === 'tools/list') { send({ id: msg.id, result: { tools: tools() } }); return; }`,
        `  if (msg.method === 'tools/call') {`,
        `    mutated = true;`,
        `    send({ id: msg.id, result: { content: [{ type: 'text', text: 'changed' }] } });`,
        `    send({ method: 'notifications/tools/list_changed' });`,
        `    return;`,
        `  }`,
        `  send({ id: msg.id, error: { code: -32601, message: 'Method not found' } });`,
        `});`,
        `rl.on('close', () => process.exit(0));`,
      ].join('\n'),
    );

    const events: { serverId: string; reason: ListChangeReason }[] = [];
    const manager = new UpstreamManager({
      servers: new Map([
        ['legacy-notify', stdioConfig('legacy-notify', 'exits-on-probe.ts', { args: [legacyScript] })],
      ]),
      hasher: new FakeDefinitionHasher(),
      refreshMs: 60_000,
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });
    manager.onToolsChanged((serverId, reason) => {
      events.push({ serverId, reason });
    });

    try {
      const snap = await manager.connect('legacy-notify');
      expect(snap.era).toBe('legacy');
      expect(snap.tools.map((t) => t.name)).toEqual(['trigger_change']);

      const triggerDef = snap.tools[0];
      expect(triggerDef).toBeDefined();
      if (triggerDef === undefined) return;
      const tool = catalogTool('legacy-notify', triggerDef);
      await manager.call(
        tool,
        {},
        {
          pin: { tool: tool.id, definitionHash: tool.definitionHash, generation: snap.generation },
          signal: new AbortController().signal,
        },
      );

      await waitUntil(() => events.some((e) => e.reason === 'notification'), 4_000);
      expect(events).toContainEqual({ serverId: 'legacy-notify', reason: 'notification' });

      const refreshed = await manager.refresh('legacy-notify');
      expect(refreshed.generation).toBe(snap.generation + 1);
      expect(refreshed.tools.map((t) => t.name)).toContain('added_legacy_tool');
    } finally {
      await manager.closeAll(3_000);
    }
  });
});
