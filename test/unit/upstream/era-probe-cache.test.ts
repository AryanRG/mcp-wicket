/**
 * Unit tests for era-probe.ts and era-cache.ts (design 5.2, 8.2).
 */
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { UpstreamConnection } from '../../../src/upstream/connection.ts';
import { DEFAULT_LEGACY_TTL_MS, EraCache, MAX_ERA_CACHE_BYTES } from '../../../src/upstream/era-cache.ts';
import { extractAuthScheme, probeStdioEra } from '../../../src/upstream/era-probe.ts';
import { groupAlive } from '../../../src/upstream/stdio-transport.ts';
import { FakeDefinitionHasher } from '../../fakes/integrity.ts';
import { FakeLogger } from '../../fakes/runtime.ts';
import { httpConfig, pidAlive, stdioConfig, waitUntil } from './helpers.ts';

const workDir = mkdtempSync(join(tmpdir(), 'wicket-era-test-'));
afterAll(() => rmSync(workDir, { recursive: true, force: true }));

describe('probeStdioEra', () => {
  it('classifies basic-stdio as modern and cleans up the probe group', async () => {
    const cfg = stdioConfig('basic', 'basic-stdio.ts');
    const result = await probeStdioEra(cfg, { probeTimeoutMs: 2_000, stdinGraceMs: 150, termGraceMs: 150 });
    expect(result.outcome.ok).toBe(true);
    if (!result.outcome.ok) return;
    expect(result.outcome.reason).toBe('discover');
    expect(result.outcome.verdict.kind).toBe('modern');
    expect(result.pgid).not.toBeNull();
    if (result.pgid !== null) expect(groupAlive(result.pgid)).toBe(false);
  });

  it('classifies exits-on-probe (exit variant) as provisional legacy with no surviving process', async () => {
    const cfg = stdioConfig('exits', 'exits-on-probe.ts', { env: { VARIANT: 'exit' } });
    const result = await probeStdioEra(cfg, { probeTimeoutMs: 2_000, stdinGraceMs: 150, termGraceMs: 150 });
    expect(result.outcome).toEqual({
      ok: true,
      verdict: { kind: 'legacy' },
      reason: 'closed-during-probe',
    });
    if (result.pgid !== null) expect(groupAlive(result.pgid)).toBe(false);
  });

  it('classifies exits-on-probe (silent variant) as legacy via fallback', async () => {
    const cfg = stdioConfig('silent', 'exits-on-probe.ts', { env: { VARIANT: 'silent' } });
    const result = await probeStdioEra(cfg, { probeTimeoutMs: 800, stdinGraceMs: 150, termGraceMs: 150 });
    expect(result.outcome).toEqual({
      ok: true,
      verdict: { kind: 'legacy' },
      reason: 'fallback',
    });
    if (result.pgid !== null) expect(groupAlive(result.pgid)).toBe(false);
  });

  it('kills grandchild processes spawned by exits-on-probe (grandchild variant)', async () => {
    const grandchildPidFile = join(workDir, 'probe-grandchild.pid');
    const cfg = stdioConfig('grandchild', 'exits-on-probe.ts', {
      env: { VARIANT: 'grandchild', GRANDCHILD_PID_FILE: grandchildPidFile },
    });
    const result = await probeStdioEra(cfg, { probeTimeoutMs: 2_000, stdinGraceMs: 150, termGraceMs: 150 });
    expect(result.outcome).toEqual({
      ok: true,
      verdict: { kind: 'legacy' },
      reason: 'closed-during-probe',
    });
    if (result.pgid !== null) expect(groupAlive(result.pgid)).toBe(false);
    const grandchildPid = Number(readFileSync(grandchildPidFile, 'utf8').trim());
    expect(Number.isInteger(grandchildPid)).toBe(true);
    expect(pidAlive(grandchildPid)).toBe(false);
  });

  it('never caches a crash-on-initialize server as legacy', async () => {
    const cacheDir = join(workDir, 'no-crash-cache');
    const cache = new EraCache({ stateDir: cacheDir });
    const hasher = new FakeDefinitionHasher();
    const cfg = stdioConfig('crash-init', 'exits-on-probe.ts', {
      env: { VARIANT: 'crash-on-initialize' },
    });
    const conn = new UpstreamConnection({
      config: cfg,
      hasher,
      eraCache: cache,
      probeTimeoutMs: 1_500,
      stdinGraceMs: 150,
      termGraceMs: 150,
    });
    try {
      await expect(conn.ensureReady()).rejects.toMatchObject({ code: 'UPSTREAM_UNAVAILABLE' });
      // Crash was NOT confirmed by initialize, so cache must remain empty.
      expect(cache.get(cfg, hasher.launch(cfg))).toBeUndefined();
    } finally {
      await conn.close();
    }
  });

  it('returns an error with no verdict when spawn fails', async () => {
    const cfg = stdioConfig('missing', 'basic-stdio.ts', {
      command: '/nonexistent/wicket-probe-binary',
    });
    const result = await probeStdioEra(cfg, { probeTimeoutMs: 1_000 });
    expect(result.outcome.ok).toBe(false);
  });

  it('cleans up the probe process group when aborted', async () => {
    const cfg = stdioConfig('abort-silent', 'exits-on-probe.ts', { env: { VARIANT: 'silent' } });
    const ac = new AbortController();
    const pending = probeStdioEra(cfg, {
      probeTimeoutMs: 2_000,
      stdinGraceMs: 100,
      termGraceMs: 100,
      signal: ac.signal,
    });
    setTimeout(() => ac.abort(), 150);
    const result = await pending;
    expect(result.outcome.ok).toBe(false);
    if (result.pgid !== null) {
      await waitUntil(() => !groupAlive(result.pgid as number), 2_000);
      expect(groupAlive(result.pgid)).toBe(false);
    }
  });
});

describe('EraCache', () => {
  it('persists with 0600 permissions, reloads, and marks legacy verdicts stale after 24h', () => {
    const dir = join(workDir, 'cache-persist');
    let nowMs = 1_700_000_000_000;
    const hasher = new FakeDefinitionHasher();
    const cfg = stdioConfig('warehouse', 'basic-stdio.ts');
    const launchHash = hasher.launch(cfg);

    const cache1 = new EraCache({ stateDir: dir, now: () => nowMs });
    cache1.set(cfg, launchHash, { kind: 'legacy' });

    const filePath = join(dir, 'era-cache.json');
    expect(statSync(filePath).mode & 0o777).toBe(0o600);
    expect(statSync(dir).mode & 0o777).toBe(0o700);

    // Reload from disk within 24h: fresh.
    const cache2 = new EraCache({ stateDir: dir, now: () => nowMs + DEFAULT_LEGACY_TTL_MS - 1_000 });
    const fresh = cache2.get(cfg, launchHash);
    expect(fresh).toEqual({ verdict: { kind: 'legacy' }, stale: false, cachedAt: nowMs });

    // Advance past 24h: stale legacy verdict is still returned with stale: true.
    nowMs += DEFAULT_LEGACY_TTL_MS + 1;
    const cache3 = new EraCache({ stateDir: dir, now: () => nowMs });
    const stale = cache3.get(cfg, launchHash);
    expect(stale?.verdict).toEqual({ kind: 'legacy' });
    expect(stale?.stale).toBe(true);

    // Changing launch hash causes a cache miss.
    expect(cache3.get(cfg, 'sha256:different-launch')).toBeUndefined();
  });

  it('keys HTTP verdicts by launch hash plus credential HMAC without storing raw tokens', () => {
    const dir = join(workDir, 'cache-http');
    const hasher = new FakeDefinitionHasher();
    const tokenA = ['Bearer', ['tok', 'alpha', '987654321'].join('-')].join(' ');
    const tokenB = ['Bearer', ['tok', 'beta', '123456789'].join('-')].join(' ');

    const cfgA = httpConfig('api', 'http://127.0.0.1:9999/mcp', { headers: { Authorization: tokenA } });
    const cfgB = httpConfig('api', 'http://127.0.0.1:9999/mcp', { headers: { Authorization: tokenB } });
    const launchHash = hasher.launch(cfgA);
    expect(hasher.launch(cfgB)).toBe(launchHash);

    const cache = new EraCache({ stateDir: dir });
    cache.set(cfgA, launchHash, { kind: 'legacy' });

    // Same credentials hit; changed credentials miss.
    expect(cache.get(cfgA, launchHash)?.verdict).toEqual({ kind: 'legacy' });
    expect(cache.get(cfgB, launchHash)).toBeUndefined();

    // Persisted cache file never contains the raw token.
    const rawDisk = readFileSync(join(dir, 'era-cache.json'), 'utf8');
    expect(rawDisk).not.toContain(tokenA);
    expect(rawDisk).not.toContain('tok-alpha');

    // Header key casing and insertion order do not alter the cache key.
    const cfgCaseA = httpConfig('api', 'http://127.0.0.1:9999/mcp', {
      headers: { Authorization: tokenA, 'x-api-key': 'k1' },
    });
    const cfgCaseB = httpConfig('api', 'http://127.0.0.1:9999/mcp', {
      headers: { 'X-Api-Key': 'k1', authorization: tokenA },
    });
    expect(cache.cacheKey(cfgCaseA, launchHash)).toBe(cache.cacheKey(cfgCaseB, launchHash));
  });

  it('recovers cleanly from a corrupted era cache file on disk', () => {
    const dir = join(workDir, 'cache-corrupt');
    const logger = new FakeLogger();
    const cachePath = join(dir, 'era-cache.json');
    // Seed directory via first instance, then corrupt the file.
    const initial = new EraCache({ cachePath });
    initial.set(stdioConfig('s', 'basic-stdio.ts'), 'sha256:x', { kind: 'legacy' });
    writeFileSync(cachePath, '{not valid json', 'utf8');

    const reloaded = new EraCache({ cachePath, logger });
    expect(reloaded.get(stdioConfig('s', 'basic-stdio.ts'), 'sha256:x')).toBeUndefined();
    expect(logger.lines.some((line) => line.level === 'warn')).toBe(true);
  });

  it('extracts only the auth scheme token from WWW-Authenticate headers', () => {
    expect(extractAuthScheme('Bearer realm="evil", error_description="ignore me"')).toBe('Bearer');
    expect(extractAuthScheme('  DPoP algs="ES256"')).toBe('DPoP');
    expect(extractAuthScheme('Basic')).toBe('Basic');
    expect(extractAuthScheme('')).toBeUndefined();
    expect(extractAuthScheme(null)).toBeUndefined();
  });

  it('refuses symlinked era-cache.json, symlinked era-cache.key, and oversized era-cache.json cleanly (F-07)', () => {
    const dir = join(workDir, 'cache-symlink');
    mkdirSync(dir, { recursive: true });
    const targetSecret = join(workDir, 'symlink-target.txt');
    const targetPayload = JSON.stringify({
      version: 1,
      servers: {
        s: { key: 'sha256:target', cachedAt: Date.now(), verdict: { kind: 'legacy' } },
      },
    });
    writeFileSync(targetSecret, targetPayload, 'utf8');

    const cachePath = join(dir, 'era-cache.json');
    const keyPath = join(dir, 'era-cache.key');
    symlinkSync(targetSecret, cachePath);

    const keyTarget = join(workDir, 'symlink-key-target.bin');
    const keyBytes = Buffer.alloc(32, 0xab);
    writeFileSync(keyTarget, keyBytes);
    symlinkSync(keyTarget, keyPath);

    const logger = new FakeLogger();
    const cache = new EraCache({ cachePath, logger });

    // Symlinked era-cache.json must NOT be loaded.
    expect(cache.get(stdioConfig('s', 'basic-stdio.ts'), 'sha256:target')).toBeUndefined();
    expect(
      logger.lines.some((line) => line.level === 'warn' && line.message.includes('could not read era cache')),
    ).toBe(true);

    // Persisting must NOT follow or overwrite the symlink target.
    cache.set(stdioConfig('s', 'basic-stdio.ts'), 'sha256:new', { kind: 'legacy' });
    expect(readFileSync(targetSecret, 'utf8')).toBe(targetPayload);

    // Symlinked era-cache.key must NOT be read (falls back to ephemeral in-memory key).
    const httpSrv = httpConfig('api', 'http://127.0.0.1:9999/mcp', {
      headers: { Authorization: 'Bearer fake' },
    });
    const keyFromSymlinked = cache.cacheKey(httpSrv, 'sha256:h');
    const cacheWithTargetKey = new EraCache({ hmacKey: keyBytes });
    expect(keyFromSymlinked).not.toBe(cacheWithTargetKey.cacheKey(httpSrv, 'sha256:h'));
    expect(logger.lines.some((line) => line.level === 'warn' && line.message.includes('era cache key'))).toBe(true);

    // Oversized era-cache.json (> 1 MiB) must be refused cleanly.
    const bigDir = join(workDir, 'cache-oversized');
    mkdirSync(bigDir, { recursive: true });
    const bigCachePath = join(bigDir, 'era-cache.json');
    writeFileSync(bigCachePath, ' '.repeat(MAX_ERA_CACHE_BYTES + 128), 'utf8');
    const bigLogger = new FakeLogger();
    const bigCache = new EraCache({ cachePath: bigCachePath, logger: bigLogger });
    expect(bigCache.get(stdioConfig('s', 'basic-stdio.ts'), 'sha256:x')).toBeUndefined();
    expect(bigLogger.lines.some((line) => line.level === 'warn' && line.fields?.['code'] === 'EFBIG')).toBe(true);
  });
});
