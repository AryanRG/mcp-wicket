/**
 * Lifecycle, error-mapping, auth-wall, circuit-breaker, pagination-limit, and
 * shutdown tests for UpstreamManager and UpstreamConnection (design 5.2, 5.7, 8.2).
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { WicketError } from '../../../src/contracts/errors.ts';
import type { ProgressUpdate } from '../../../src/contracts/types.ts';
import { EraCache } from '../../../src/upstream/era-cache.ts';
import { UpstreamManager } from '../../../src/upstream/manager.ts';
import { groupAlive } from '../../../src/upstream/stdio-transport.ts';
import { FakeDefinitionHasher } from '../../fakes/integrity.ts';
import { FakeRedactor } from '../../fakes/redaction.ts';
import { FakeLogger } from '../../fakes/runtime.ts';
import {
  catalogTool,
  httpConfig,
  pidAlive,
  readRecordedJsonl,
  startHttpFixture,
  stdioConfig,
  waitUntil,
} from './helpers.ts';

const workDir = mkdtempSync(join(tmpdir(), 'wicket-manager-test-'));
afterAll(() => rmSync(workDir, { recursive: true, force: true }));

describe('UpstreamManager lifecycle and safety invariants', () => {
  it('starts lazily, coalesces concurrent connects, checks pin generation, and forwards progress and RPC errors', async () => {
    const recordFile = join(workDir, 'basic-calls.jsonl');
    const manager = new UpstreamManager({
      servers: new Map([['basic', stdioConfig('basic', 'basic-stdio.ts', { env: { FIXTURE_RECORD: recordFile } })]]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });

    try {
      expect(manager.status('basic')?.state).toBe('idle');

      // Concurrent first connects share one connection attempt.
      const [snapA, snapB] = await Promise.all([manager.connect('basic'), manager.connect('basic')]);
      expect(snapA.generation).toBe(1);
      expect(snapB.generation).toBe(1);
      expect(manager.status('basic')?.state).toBe('ready');

      const echoDef = snapA.tools.find((t) => t.name === 'echo');
      const slowDef = snapA.tools.find((t) => t.name === 'slow');
      const failRpcDef = snapA.tools.find((t) => t.name === 'fail_rpc');
      expect(echoDef && slowDef && failRpcDef).toBeDefined();
      if (!echoDef || !slowDef || !failRpcDef) return;

      // Stale pin generation is refused BEFORE sending (zero upstream calls).
      const echoTool = catalogTool('basic', echoDef);
      await expect(
        manager.call(
          echoTool,
          { text: 'stale' },
          {
            pin: { tool: echoTool.id, definitionHash: echoTool.definitionHash, generation: 999 },
            signal: new AbortController().signal,
          },
        ),
      ).rejects.toMatchObject({ code: 'TOOL_QUARANTINED' });
      expect(readRecordedJsonl(recordFile)).toHaveLength(0);

      // Progress updates are forwarded for matching calls.
      const slowTool = catalogTool('basic', slowDef);
      const updates: ProgressUpdate[] = [];
      const slowRes = await manager.call(
        slowTool,
        { ms: 80 },
        {
          pin: { tool: slowTool.id, definitionHash: slowTool.definitionHash, generation: snapA.generation },
          signal: new AbortController().signal,
          onProgress: (p) => updates.push(p),
        },
      );
      expect(slowRes.content).toEqual([{ type: 'text', text: 'waited 80ms' }]);
      expect(updates.length).toBeGreaterThanOrEqual(1);

      // JSON-RPC error maps to UPSTREAM_ERROR with unsafeUpstream for pipeline redaction.
      const failRpcTool = catalogTool('basic', failRpcDef);
      let caught: unknown;
      try {
        await manager.call(
          failRpcTool,
          {},
          {
            pin: { tool: failRpcTool.id, definitionHash: failRpcTool.definitionHash, generation: snapA.generation },
            signal: new AbortController().signal,
          },
        );
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(WicketError);
      const wErr = caught as WicketError;
      expect(wErr.code).toBe('UPSTREAM_ERROR');
      expect(wErr.message).toContain('may have already happened');
      expect(wErr.unsafeUpstream?.message).toContain('fixture failure');
      expect(wErr.unsafeUpstream?.data).toEqual({ detail: 'fail_rpc' });

      // Status never leaks command paths or env values.
      const serializedStatus = JSON.stringify(manager.statuses());
      expect(serializedStatus).not.toContain('basic-stdio.ts');
      expect(serializedStatus).not.toContain(recordFile);
    } finally {
      await manager.closeAll(3_000);
    }
  });

  it('passes pinned toolDefinition for Mcp-Param- mirroring without overwriting Authorization', async () => {
    const recordFile = join(workDir, 'http-param-calls.jsonl');
    const fixture = await startHttpFixture('basic-http.ts', { FIXTURE_RECORD: recordFile });
    const fakeAuth = ['Bearer', ['real', 'static', 'token', '77'].join('-')].join(' ');

    const manager = new UpstreamManager({
      servers: new Map([['http', httpConfig('http', fixture.url, { headers: { Authorization: fakeAuth } })]]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 2_000,
    });

    try {
      const snap = await manager.connect('http');
      expect(snap.era).toBe('modern');
      const regionDef = snap.tools.find((t) => t.name === 'region_echo');
      const authDef = snap.tools.find((t) => t.name === 'auth_echo');
      expect(regionDef && authDef).toBeDefined();
      if (!regionDef || !authDef) return;

      const regionTool = catalogTool('http', regionDef);
      const r1 = await manager.call(
        regionTool,
        { region: 'eu-west-1' },
        {
          pin: { tool: regionTool.id, definitionHash: regionTool.definitionHash, generation: snap.generation },
          signal: new AbortController().signal,
        },
      );
      expect(r1.content).toEqual([{ type: 'text', text: 'eu-west-1' }]);

      const authTool = catalogTool('http', authDef);
      await manager.call(
        authTool,
        { token: 'model-value' },
        {
          pin: { tool: authTool.id, definitionHash: authTool.definitionHash, generation: snap.generation },
          signal: new AbortController().signal,
        },
      );

      const recorded = readRecordedJsonl<{ tool: string; headers?: Record<string, string> }>(recordFile);
      expect(recorded.find((r) => r.tool === 'region_echo')?.headers?.['mcp-param-region']).toBe('eu-west-1');
      const authCall = recorded.find((r) => r.tool === 'auth_echo');
      expect(authCall?.headers?.['mcp-param-authorization']).toBe('model-value');
      expect(authCall?.headers?.['authorization']).toBe(fakeAuth);
    } finally {
      await manager.closeAll(3_000);
      await fixture.stop();
    }
  });

  it('never retries after a crash post-side-effect and maps to UPSTREAM_OUTCOME_UNKNOWN', async () => {
    const recordFile = join(workDir, 'crash-after-side-effect.jsonl');
    const manager = new UpstreamManager({
      servers: new Map([
        [
          'crasher',
          stdioConfig('crasher', 'crashing.ts', {
            env: { VARIANT: 'after-side-effect', FIXTURE_RECORD: recordFile },
          }),
        ],
      ]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 1_500,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });

    try {
      const snap = await manager.connect('crasher');
      const writeDef = snap.tools.find((t) => t.name === 'write_item');
      expect(writeDef).toBeDefined();
      if (writeDef === undefined) return;
      const tool = catalogTool('crasher', writeDef);

      await expect(
        manager.call(
          tool,
          { value: 'once-only' },
          {
            pin: { tool: tool.id, definitionHash: tool.definitionHash, generation: snap.generation },
            signal: new AbortController().signal,
          },
        ),
      ).rejects.toMatchObject({ code: 'UPSTREAM_OUTCOME_UNKNOWN' });

      // Side effect happened exactly once: never retried.
      const calls = readRecordedJsonl(recordFile);
      expect(calls).toHaveLength(1);
    } finally {
      await manager.closeAll(3_000);
    }
  });

  it('maps crashing during-call to UPSTREAM_OUTCOME_UNKNOWN', async () => {
    const manager = new UpstreamManager({
      servers: new Map([['crash-mid', stdioConfig('crash-mid', 'crashing.ts', { env: { VARIANT: 'during-call' } })]]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 1_500,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });

    try {
      const snap = await manager.connect('crash-mid');
      const writeDef = snap.tools.find((t) => t.name === 'write_item');
      expect(writeDef).toBeDefined();
      if (writeDef === undefined) return;
      const tool = catalogTool('crash-mid', writeDef);

      await expect(
        manager.call(
          tool,
          { value: 'x' },
          {
            pin: { tool: tool.id, definitionHash: tool.definitionHash, generation: snap.generation },
            signal: new AbortController().signal,
          },
        ),
      ).rejects.toMatchObject({ code: 'UPSTREAM_OUTCOME_UNKNOWN' });
    } finally {
      await manager.closeAll(3_000);
    }
  });

  it('applies backoff, opens circuit for 60s on 5 failures within 2 minutes, and allows retry after 60s', async () => {
    let nowMs = 1_700_000_000_000;
    const manager = new UpstreamManager({
      servers: new Map([['flaky', stdioConfig('flaky', 'crashing.ts', { env: { VARIANT: 'before-connect' } })]]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 1_000,
      stdinGraceMs: 100,
      termGraceMs: 100,
      baseBackoffMs: 1_000,
      maxBackoffMs: 10_000,
      failureWindowMs: 120_000,
      circuitThreshold: 5,
      circuitOpenMs: 60_000,
      now: () => nowMs,
      random: () => 0.5,
    });

    try {
      for (let i = 0; i < 4; i += 1) {
        await expect(manager.connect('flaky')).rejects.toMatchObject({ code: 'UPSTREAM_UNAVAILABLE' });
        expect(manager.status('flaky')?.state).toBe('backoff');
        // Calling before backoff expires fails fast without spawning.
        await expect(manager.connect('flaky')).rejects.toThrow(/restart backoff/);
        nowMs += 15_000;
      }

      // 5th failure within 60s (< 120s window) opens the circuit.
      await expect(manager.connect('flaky')).rejects.toMatchObject({ code: 'UPSTREAM_UNAVAILABLE' });
      expect(manager.status('flaky')?.state).toBe('failed');
      expect(manager.status('flaky')?.reason).toBe('circuit_open');

      // While circuit is open (< 60s), calls fail fast immediately.
      nowMs += 30_000;
      await expect(manager.connect('flaky')).rejects.toThrow(/circuit is open/);

      // After 60s elapse, half-open attempt is permitted (and fails again here).
      nowMs += 31_000;
      await expect(manager.connect('flaky')).rejects.toMatchObject({ code: 'UPSTREAM_UNAVAILABLE' });
    } finally {
      await manager.closeAll(2_000);
    }
  });

  it('handles auth-wall 401 without leaking challenge text and opens circuit immediately', async () => {
    const recordFile = join(workDir, 'auth-401.jsonl');
    const cacheDir = join(workDir, 'auth-401-cache');
    const cache = new EraCache({ stateDir: cacheDir });
    const hasher = new FakeDefinitionHasher();
    const fixture = await startHttpFixture('auth-wall.ts', { VARIANT: '401', FIXTURE_RECORD: recordFile });
    const cfg = httpConfig('example', fixture.url);

    const manager = new UpstreamManager({
      servers: new Map([['example', cfg]]),
      hasher,
      eraCache: cache,
      probeTimeoutMs: 2_000,
    });

    try {
      let caught: unknown;
      try {
        await manager.connect('example');
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(WicketError);
      const err = caught as WicketError;
      expect(err.code).toBe('UPSTREAM_AUTH_REQUIRED');
      expect(err.message).toContain('HTTP 401, WWW-Authenticate: Bearer');
      expect(err.message).toContain('Interactive OAuth login is not supported in mcp-wicket v0.1');
      expect(err.message).not.toContain('UNTRUSTED_BEARER_DETAIL');
      expect(err.message).not.toContain('realm=');

      expect(manager.status('example')?.state).toBe('failed');
      expect(manager.status('example')?.reason).toBe('auth_required');
      expect(cache.get(cfg, hasher.launch(cfg))).toBeUndefined();

      const requestsAfterFirst = readRecordedJsonl(recordFile).length;
      // Second attempt fails immediately from open auth circuit without contacting the server again.
      await expect(manager.connect('example')).rejects.toMatchObject({ code: 'UPSTREAM_AUTH_REQUIRED' });
      expect(readRecordedJsonl(recordFile).length).toBe(requestsAfterFirst);
    } finally {
      await manager.closeAll(2_000);
      await fixture.stop();
    }
  });

  it('reports rejected static Authorization header on 401 without leaking token', async () => {
    const fixture = await startHttpFixture('auth-wall.ts', { VARIANT: '401-custom-scheme' });
    const secret = ['Bearer', ['bad', 'static', 'secret', '99'].join('-')].join(' ');
    const manager = new UpstreamManager({
      servers: new Map([['vault', httpConfig('vault', fixture.url, { headers: { Authorization: secret } })]]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 2_000,
    });

    try {
      let caught: unknown;
      try {
        await manager.connect('vault');
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(WicketError);
      const err = caught as WicketError;
      expect(err.code).toBe('UPSTREAM_AUTH_REQUIRED');
      expect(err.message).toContain('rejected the configured Authorization header');
      expect(err.message).toContain('WWW-Authenticate: DPoP');
      expect(err.message).not.toContain(secret);
      expect(err.message).not.toContain('UNTRUSTED_DPOP_DETAIL');
    } finally {
      await manager.closeAll(2_000);
      await fixture.stop();
    }
  });

  it('handles auth-wall 403 insufficient_scope as UPSTREAM_AUTH_REQUIRED', async () => {
    const fixture = await startHttpFixture('auth-wall.ts', { VARIANT: '403-scope' });
    const manager = new UpstreamManager({
      servers: new Map([['scoped', httpConfig('scoped', fixture.url)]]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 2_000,
    });

    try {
      let caught: unknown;
      try {
        await manager.connect('scoped');
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(WicketError);
      const err = caught as WicketError;
      expect(err.code).toBe('UPSTREAM_AUTH_REQUIRED');
      expect(err.message).toContain('insufficient_scope');
      expect(err.message).not.toContain('UNTRUSTED_SCOPE_DETAIL');
      expect(manager.status('scoped')?.reason).toBe('auth_required');
    } finally {
      await manager.closeAll(2_000);
      await fixture.stop();
    }
  });

  it('does not follow HTTP redirects (redirect: error)', async () => {
    const recordFile = join(workDir, 'auth-redirect.jsonl');
    const fixture = await startHttpFixture('auth-wall.ts', { VARIANT: 'redirect', FIXTURE_RECORD: recordFile });
    const manager = new UpstreamManager({
      servers: new Map([['redir', httpConfig('redir', fixture.url)]]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 2_000,
    });

    try {
      await expect(manager.connect('redir')).rejects.toMatchObject({ code: 'UPSTREAM_UNAVAILABLE' });
      const requests = readRecordedJsonl<{ url: string }>(recordFile);
      expect(requests.some((r) => r.url === '/redirected-mcp')).toBe(false);
    } finally {
      await manager.closeAll(2_000);
      await fixture.stop();
    }
  });

  it('enforces pagination limits (repeated cursor, >50 pages, >2000 tools) and flags oversized/deep schemas', async () => {
    const variants: { variant: string; expectedError: RegExp }[] = [
      { variant: 'repeated-cursor', expectedError: /repeated.*cursor/i },
      { variant: 'too-many-pages', expectedError: /max tools\/list pages/i },
      { variant: 'too-many-tools', expectedError: /max tool count/i },
    ];

    for (const { variant, expectedError } of variants) {
      const manager = new UpstreamManager({
        servers: new Map([['hostile', stdioConfig('hostile', 'hostile.ts', { env: { VARIANT: variant } })]]),
        hasher: new FakeDefinitionHasher(),
        probeTimeoutMs: 1_500,
        stdinGraceMs: 150,
        termGraceMs: 150,
      });
      try {
        await expect(manager.connect('hostile')).rejects.toThrow(expectedError);
      } finally {
        await manager.closeAll(2_000);
      }
    }

    // Huge and deep schemas are flagged via schemaLimitViolations without crashing.
    const hugeManager = new UpstreamManager({
      servers: new Map([
        ['huge', stdioConfig('huge', 'hostile.ts', { env: { VARIANT: 'huge-schema' } })],
        ['deep', stdioConfig('deep', 'hostile.ts', { env: { VARIANT: 'deep-schema' } })],
      ]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 1_500,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });
    try {
      const hugeSnap = await hugeManager.connect('huge');
      expect(hugeSnap.schemaLimitViolations).toEqual([{ tool: 'huge_tool', reason: 'schema_too_large' }]);

      const deepSnap = await hugeManager.connect('deep');
      expect(deepSnap.schemaLimitViolations).toEqual([{ tool: 'deep_tool', reason: 'nesting_too_deep' }]);
    } finally {
      await hugeManager.closeAll(2_000);
    }
  });

  it('recovers from a stale cached modern verdict by re-probing once before any tool call', async () => {
    const cacheDir = join(workDir, 'stale-modern-cache');
    const cache = new EraCache({ stateDir: cacheDir });
    const hasher = new FakeDefinitionHasher();
    const cfg = stdioConfig('downgraded', 'exits-on-probe.ts', { env: { VARIANT: 'exit' } });

    // Seed cache with a bogus modern verdict for a legacy server.
    cache.set(cfg, hasher.launch(cfg), {
      kind: 'modern',
      discover: {
        supportedVersions: ['2026-07-28'],
        capabilities: { tools: {} },
      },
    });

    const manager = new UpstreamManager({
      servers: new Map([['downgraded', cfg]]),
      hasher,
      eraCache: cache,
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });

    try {
      const snap = await manager.connect('downgraded');
      expect(snap.era).toBe('legacy');
      expect(snap.tools.map((t) => t.name)).toContain('echo');
      expect(cache.get(cfg, hasher.launch(cfg))?.verdict.kind).toBe('legacy');
    } finally {
      await manager.closeAll(3_000);
    }
  });

  it.each(['idle', 'waiting'])('honors idle expiry during a slow refresh with the client %s', async (state) => {
    let checks = 0;
    const manager = new UpstreamManager({
      servers: new Map([['idle', stdioConfig('idle', 'basic-stdio.ts', { idleTimeoutMs: 100 })]]),
      hasher: new FakeDefinitionHasher(),
      refreshMs: 0,
      onVerify: async () => {
        checks += 1;
        if (checks === 2) await new Promise<void>((resolve) => setTimeout(resolve, 150));
        return false;
      },
    });
    try {
      const initial = await manager.connect('idle');
      const echo = initial.tools.find((tool) => tool.name === 'echo');
      if (echo === undefined) throw new Error('missing echo tool');
      const tool = catalogTool('idle', echo);
      const refresh = manager.refresh('idle');
      if (state === 'waiting') {
        const call = manager.call(
          tool,
          { text: 'queued' },
          {
            pin: { tool: tool.id, definitionHash: tool.definitionHash, generation: initial.generation },
            signal: new AbortController().signal,
          },
        );
        const [, result] = await Promise.all([refresh, call]);
        expect(result.content).toEqual([{ type: 'text', text: 'queued' }]);
      } else {
        await refresh;
      }
      expect(checks).toBe(2);
      await waitUntil(() => manager.status('idle')?.state === 'idle', 2_000);
    } finally {
      await manager.closeAll();
    }
  });

  it('starts eager servers in background, supports idle timeout, and stops all servers in parallel on closeAll', async () => {
    const childPidFile = join(workDir, 'mgr-stubborn-child.pid');
    const grandchildPidFile = join(workDir, 'mgr-stubborn-grandchild.pid');
    const logger = new FakeLogger();

    const manager = new UpstreamManager({
      servers: new Map([
        ['eager-basic', stdioConfig('eager-basic', 'basic-stdio.ts', { start: 'eager' })],
        ['idle-basic', stdioConfig('idle-basic', 'basic-stdio.ts', { idleTimeoutMs: 200 })],
        [
          'stubborn',
          stdioConfig('stubborn', 'stubborn.ts', {
            env: { CHILD_PID_FILE: childPidFile, GRANDCHILD_PID_FILE: grandchildPidFile },
          }),
        ],
      ]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
      logger,
    });

    try {
      manager.startEager();
      await waitUntil(() => manager.status('eager-basic')?.state === 'ready', 6_000);

      // Connect idle-basic and confirm it returns to idle after idleTimeoutMs.
      await manager.connect('idle-basic');
      expect(manager.status('idle-basic')?.state).toBe('ready');
      await waitUntil(() => manager.status('idle-basic')?.state === 'idle', 2_000);

      // Connect stubborn and confirm its grandchild is running.
      await manager.connect('stubborn');
      const stubbornPgid = manager.connection('stubborn')?.pgid ?? null;
      const eagerPgid = manager.connection('eager-basic')?.pgid ?? null;
      await waitUntil(() => {
        try {
          return readFileSync(grandchildPidFile, 'utf8').trim() !== '';
        } catch {
          return false;
        }
      });
      const grandchildPid = Number(readFileSync(grandchildPidFile, 'utf8').trim());
      expect(pidAlive(grandchildPid)).toBe(true);

      // closeAll stops all servers in parallel and leaves zero surviving processes.
      await manager.closeAll(5_000);
      expect(manager.status('eager-basic')?.state).toBe('closed');
      expect(manager.status('stubborn')?.state).toBe('closed');
      if (stubbornPgid !== null) expect(groupAlive(stubbornPgid)).toBe(false);
      if (eagerPgid !== null) expect(groupAlive(eagerPgid)).toBe(false);
      expect(pidAlive(grandchildPid)).toBe(false);
    } finally {
      await manager.closeAll(2_000);
    }
  });

  it('probeAndList always probes fresh ignoring a stale cached legacy verdict', async () => {
    const cacheDir = join(workDir, 'probe-and-list-cache');
    const cache = new EraCache({ stateDir: cacheDir });
    const hasher = new FakeDefinitionHasher();
    const cfg = stdioConfig('upgraded', 'basic-stdio.ts');

    // Seed cache with a legacy verdict even though basic-stdio speaks modern.
    cache.set(cfg, hasher.launch(cfg), { kind: 'legacy' });

    const manager = new UpstreamManager({
      servers: new Map([['upgraded', cfg]]),
      hasher,
      eraCache: cache,
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });

    try {
      const { snapshot, live } = await manager.probeAndList('upgraded');
      expect(snapshot.era).toBe('modern');
      expect(live.tools.map((t) => t.name)).toContain('echo');
      expect(cache.get(cfg, hasher.launch(cfg))?.verdict.kind).toBe('modern');
    } finally {
      await manager.closeAll(3_000);
    }
  });

  it('closeAll racing with startEager/probeStdioEra aborts probe cleanly with zero leaked processes or cache writes', async () => {
    const pidLog = join(workDir, 'eager-race-pids.jsonl');
    const slowProbeScript = join(workDir, 'slow-probe-server.mjs');
    writeFileSync(
      slowProbeScript,
      [
        `import { appendFileSync } from 'node:fs';`,
        `appendFileSync(${JSON.stringify(pidLog)}, JSON.stringify({ pid: process.pid }) + '\\n');`,
        `process.stdin.resume();`,
        `setInterval(() => {}, 1000);`,
      ].join('\n'),
    );

    const cacheDir = join(workDir, 'eager-race-cache');
    const cache = new EraCache({ stateDir: cacheDir });
    const hasher = new FakeDefinitionHasher();
    const cfg = stdioConfig('eager-race', 'exits-on-probe.ts', {
      args: [slowProbeScript],
      start: 'eager',
    });

    const manager = new UpstreamManager({
      servers: new Map([['eager-race', cfg]]),
      hasher,
      eraCache: cache,
      probeTimeoutMs: 5_000,
      stdinGraceMs: 100,
      termGraceMs: 100,
    });

    try {
      manager.startEager();
      await waitUntil(() => readRecordedJsonl<{ pid: number }>(pidLog).length >= 1, 4_000);

      await manager.closeAll(3_000);

      expect(manager.status('eager-race')?.state).toBe('closed');
      expect(manager.connection('eager-race')?.pgid).toBeNull();
      expect(cache.get(cfg, hasher.launch(cfg))).toBeUndefined();

      const spawned = readRecordedJsonl<{ pid: number }>(pidLog);
      expect(spawned.length).toBeGreaterThanOrEqual(1);
      for (const entry of spawned) {
        expect(pidAlive(entry.pid)).toBe(false);
      }
    } finally {
      await manager.closeAll(2_000);
    }
  });

  it('ensureReady({ forceProbe: true }) on a ready server cleanly reaps the prior stdio process group', async () => {
    const childPidFile = join(workDir, 'force-probe-child.pid');
    const grandchildPidFile = join(workDir, 'force-probe-grandchild.pid');
    const manager = new UpstreamManager({
      servers: new Map([
        [
          'stubborn-reprobe',
          stdioConfig('stubborn-reprobe', 'stubborn.ts', {
            env: { CHILD_PID_FILE: childPidFile, GRANDCHILD_PID_FILE: grandchildPidFile },
          }),
        ],
      ]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });

    try {
      await manager.connect('stubborn-reprobe');
      expect(manager.status('stubborn-reprobe')?.state).toBe('ready');
      const priorPgid = manager.connection('stubborn-reprobe')?.pgid ?? null;
      expect(priorPgid).not.toBeNull();
      await waitUntil(() => {
        try {
          return readFileSync(grandchildPidFile, 'utf8').trim() !== '';
        } catch {
          return false;
        }
      });
      const priorGrandchildPid = Number(readFileSync(grandchildPidFile, 'utf8').trim());
      expect(pidAlive(priorGrandchildPid)).toBe(true);

      await manager.probeAndList('stubborn-reprobe');

      expect(manager.status('stubborn-reprobe')?.state).toBe('ready');
      const nextPgid = manager.connection('stubborn-reprobe')?.pgid ?? null;
      expect(nextPgid).not.toBeNull();
      expect(nextPgid).not.toBe(priorPgid);
      if (priorPgid !== null) expect(groupAlive(priorPgid)).toBe(false);
      expect(pidAlive(priorGrandchildPid)).toBe(false);
    } finally {
      await manager.closeAll(3_000);
    }
  });

  it('does not leak raw probe error text into thrown WicketError.message and redacts logged detail', async () => {
    const probeSecret = ['probe', 'secret', 'marker', '847291'].join('_');
    const logger = new FakeLogger();
    const redactor = new FakeRedactor([probeSecret]);
    const manager = new UpstreamManager({
      servers: new Map([
        [
          'bad-probe',
          stdioConfig('bad-probe', 'basic-stdio.ts', {
            command: `/nonexistent/${probeSecret}/missing-bin`,
          }),
        ],
      ]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 1_000,
      logger,
      redactor,
    });

    try {
      let caught: unknown;
      try {
        await manager.connect('bad-probe');
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(WicketError);
      const err = caught as WicketError;
      expect(err.code).toBe('UPSTREAM_UNAVAILABLE');
      expect(err.message).toBe('Upstream "bad-probe" is unavailable.');
      expect(err.message).not.toContain(probeSecret);
      expect(err.message).not.toContain('ENOENT');

      const warnLog = logger.lines.find((line) => line.message === 'upstream connection failed');
      expect(warnLog).toBeDefined();
      const detail = String(warnLog?.fields?.['detail'] ?? '');
      expect(detail).not.toContain(probeSecret);
      expect(detail).toContain('[REDACTED:known-value]');
    } finally {
      await manager.closeAll(2_000);
    }
  });

  it('counts a crash with concurrent in-flight calls as a single failure, not N+1', async () => {
    let nowMs = 1_700_000_000_000;
    const manager = new UpstreamManager({
      servers: new Map([
        ['multi-crash', stdioConfig('multi-crash', 'crashing.ts', { env: { VARIANT: 'during-call' } })],
      ]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 1_500,
      stdinGraceMs: 150,
      termGraceMs: 150,
      baseBackoffMs: 1_000,
      maxBackoffMs: 10_000,
      failureWindowMs: 120_000,
      circuitThreshold: 2,
      circuitOpenMs: 60_000,
      now: () => nowMs,
      random: () => 0.5,
    });

    try {
      const snap1 = await manager.connect('multi-crash');
      const writeDef = snap1.tools.find((t) => t.name === 'write_item');
      expect(writeDef).toBeDefined();
      if (writeDef === undefined) return;
      const tool = catalogTool('multi-crash', writeDef);

      const results = await Promise.allSettled([
        manager.call(
          tool,
          { value: 'a' },
          {
            pin: { tool: tool.id, definitionHash: tool.definitionHash, generation: snap1.generation },
            signal: new AbortController().signal,
          },
        ),
        manager.call(
          tool,
          { value: 'b' },
          {
            pin: { tool: tool.id, definitionHash: tool.definitionHash, generation: snap1.generation },
            signal: new AbortController().signal,
          },
        ),
        manager.call(
          tool,
          { value: 'c' },
          {
            pin: { tool: tool.id, definitionHash: tool.definitionHash, generation: snap1.generation },
            signal: new AbortController().signal,
          },
        ),
      ]);
      for (const result of results) {
        expect(result.status).toBe('rejected');
        if (result.status === 'rejected') {
          expect(result.reason).toMatchObject({ code: 'UPSTREAM_OUTCOME_UNKNOWN' });
        }
      }

      // First crash with 3 concurrent calls must count as 1 failure (< threshold 2), staying in backoff.
      // With baseBackoffMs=1000 and random=0.5, 1 failure produces a 750ms backoff (2+ would open the circuit).
      await waitUntil(() => manager.status('multi-crash')?.state === 'backoff', 2_000);
      expect(manager.status('multi-crash')?.state).toBe('backoff');
      expect(manager.status('multi-crash')?.reason).toBe('error');
      expect(manager.status('multi-crash')?.retryAfterMs).toBe(750);

      // Backoff is active at 749ms, proving 1 failure was recorded.
      nowMs += 749;
      await expect(manager.connect('multi-crash')).rejects.toThrow(/restart backoff/);

      // Backoff expires at exactly 750ms, proving consecutiveFailures is 1 (not 2+).
      nowMs += 1;
      const snap2 = await manager.connect('multi-crash');
      expect(snap2.generation).toBe(2);
      // A successful reconnect resets backoff, but both crashes count toward the rolling circuit threshold.
      await expect(
        manager.call(
          tool,
          { value: 'd' },
          {
            pin: { tool: tool.id, definitionHash: tool.definitionHash, generation: snap2.generation },
            signal: new AbortController().signal,
          },
        ),
      ).rejects.toMatchObject({ code: 'UPSTREAM_OUTCOME_UNKNOWN' });
      expect(manager.status('multi-crash')).toMatchObject({
        state: 'failed',
        reason: 'circuit_open',
        retryAfterMs: 60_000,
      });
      await expect(manager.connect('multi-crash')).rejects.toThrow(/circuit is open/);
    } finally {
      await manager.closeAll(3_000);
    }
  });

  it('refresh bumps generation when tools change without onVerify and passes bumped generation to onVerify', async () => {
    const managerNoVerify = new UpstreamManager({
      servers: new Map([['mut-a', stdioConfig('mut-a', 'modern-listen.ts')]]),
      hasher: new FakeDefinitionHasher(),
      refreshMs: 60_000,
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });

    try {
      const snap1 = await managerNoVerify.connect('mut-a');
      expect(snap1.generation).toBe(1);

      // Unchanged refresh keeps generation stable.
      const unchanged = await managerNoVerify.refresh('mut-a');
      expect(unchanged.generation).toBe(1);

      // Trigger tool-list mutation on the server, then refresh without onVerify.
      const notifyDef = snap1.tools.find((t) => t.name === 'notify_tools_changed');
      expect(notifyDef).toBeDefined();
      if (notifyDef === undefined) return;
      const notifyTool = catalogTool('mut-a', notifyDef);
      await managerNoVerify.call(
        notifyTool,
        {},
        {
          pin: { tool: notifyTool.id, definitionHash: notifyTool.definitionHash, generation: snap1.generation },
          signal: new AbortController().signal,
        },
      );

      const changed = await managerNoVerify.refresh('mut-a');
      expect(changed.generation).toBe(2);
      expect(changed.tools.map((t) => t.name)).toContain('added_tool');
    } finally {
      await managerNoVerify.closeAll(3_000);
    }

    // With onVerify: callback observes the already-bumped generation and does not double-increment.
    const seenGenerations: number[] = [];
    let forceVerifyChanged = false;
    const managerWithVerify = new UpstreamManager({
      servers: new Map([['mut-b', stdioConfig('mut-b', 'modern-listen.ts')]]),
      hasher: new FakeDefinitionHasher(),
      refreshMs: 60_000,
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
      onVerify: (snapshot) => {
        seenGenerations.push(snapshot.generation);
        return forceVerifyChanged;
      },
    });

    try {
      const snap1 = await managerWithVerify.connect('mut-b');
      expect(snap1.generation).toBe(1);
      expect(seenGenerations).toEqual([1]);

      const notifyDef = snap1.tools.find((t) => t.name === 'notify_tools_changed');
      expect(notifyDef).toBeDefined();
      if (notifyDef === undefined) return;
      const notifyTool = catalogTool('mut-b', notifyDef);
      await managerWithVerify.call(
        notifyTool,
        {},
        {
          pin: { tool: notifyTool.id, definitionHash: notifyTool.definitionHash, generation: snap1.generation },
          signal: new AbortController().signal,
        },
      );

      forceVerifyChanged = true;
      const changed = await managerWithVerify.refresh('mut-b');
      expect(seenGenerations).toEqual([1, 2]);
      expect(changed.generation).toBe(2);

      // When tool hashes are unchanged but onVerify still returns true, generation increments once.
      const verifyOnlyBump = await managerWithVerify.refresh('mut-b');
      expect(seenGenerations).toEqual([1, 2, 2]);
      expect(verifyOnlyBump.generation).toBe(3);
    } finally {
      await managerWithVerify.closeAll(3_000);
    }
  });

  it('rejects calls with non-positive pin generation, mismatched definitionHash, or quarantined tool before sending', async () => {
    const recordFile = join(workDir, 'pin-reject-calls.jsonl');
    const manager = new UpstreamManager({
      servers: new Map([
        ['basic-pin', stdioConfig('basic-pin', 'basic-stdio.ts', { env: { FIXTURE_RECORD: recordFile } })],
      ]),
      hasher: new FakeDefinitionHasher(),
      probeTimeoutMs: 2_000,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });

    try {
      const snap = await manager.connect('basic-pin');
      const echoDef = snap.tools.find((t) => t.name === 'echo');
      expect(echoDef).toBeDefined();
      if (echoDef === undefined) return;
      const echoTool = catalogTool('basic-pin', echoDef, 'sha256:expected');

      await expect(
        manager.call(
          echoTool,
          { text: 'zero-gen' },
          {
            pin: { tool: echoTool.id, definitionHash: echoTool.definitionHash, generation: 0 },
            signal: new AbortController().signal,
          },
        ),
      ).rejects.toMatchObject({ code: 'TOOL_QUARANTINED' });

      await expect(
        manager.call(
          echoTool,
          { text: 'bad-hash' },
          {
            pin: { tool: echoTool.id, definitionHash: 'sha256:other', generation: snap.generation },
            signal: new AbortController().signal,
          },
        ),
      ).rejects.toMatchObject({ code: 'TOOL_QUARANTINED' });

      await expect(
        manager.call(
          { ...echoTool, state: 'quarantined', quarantineReason: 'changed' },
          { text: 'quarantined' },
          {
            pin: { tool: echoTool.id, definitionHash: echoTool.definitionHash, generation: snap.generation },
            signal: new AbortController().signal,
          },
        ),
      ).rejects.toMatchObject({ code: 'TOOL_QUARANTINED' });

      expect(readRecordedJsonl(recordFile)).toHaveLength(0);
    } finally {
      await manager.closeAll(3_000);
    }
  });
});
