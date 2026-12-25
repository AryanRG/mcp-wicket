/**
 * Lifecycle, error-mapping, auth-wall, circuit-breaker, pagination-limit, and
 * shutdown tests for UpstreamManager and UpstreamConnection (design 5.2, 5.7, 8.2).
 */
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { WicketError } from '../../../src/contracts/errors.ts';
import type { ProgressUpdate } from '../../../src/contracts/types.ts';
import { EraCache } from '../../../src/upstream/era-cache.ts';
import { UpstreamManager } from '../../../src/upstream/manager.ts';
import { groupAlive } from '../../../src/upstream/stdio-transport.ts';
import { FakeDefinitionHasher } from '../../fakes/integrity.ts';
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
});
