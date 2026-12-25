import { afterEach, describe, expect, it } from 'vitest';

import { createNonceStore, generateNonce, MAX_NONCE_ENTRIES } from '../../../src/pipeline/nonces.ts';
import type { NonceStore } from '../../../src/pipeline/nonces.ts';

const stores: NonceStore[] = [];

function makeStore(opts: Parameters<typeof createNonceStore>[0]): NonceStore {
  const s = createNonceStore(opts);
  stores.push(s);
  return s;
}

afterEach(() => {
  while (stores.length > 0) {
    stores.pop()?.dispose();
  }
});

describe('NonceStore (step 9)', () => {
  it('generates distinct non-empty URL-safe nonces', () => {
    const a = generateNonce();
    const b = generateNonce();
    expect(a.length).toBeGreaterThanOrEqual(16);
    expect(a).not.toBe(b);
  });

  it('consumes a fresh nonce once and rejects replays synchronously', () => {
    let now = 1_000;
    const store = makeStore({ ttlMs: 5_000, pruneIntervalMs: 0, now: () => now });

    expect(store.isUsed('n1')).toBe(false);
    expect(store.consume('n1')).toEqual({ ok: true });
    expect(store.isUsed('n1')).toBe(true);
    expect(store.size).toBe(1);

    // Immediate replay is rejected.
    expect(store.consume('n1')).toEqual({ ok: false, reason: 'replayed' });

    // Still active just before expiry.
    now = 5_999;
    expect(store.consume('n1')).toEqual({ ok: false, reason: 'replayed' });
  });

  it('prunes expired entries on insert and frees capacity', () => {
    let now = 10_000;
    const store = makeStore({ maxEntries: 3, ttlMs: 1_000, pruneIntervalMs: 0, now: () => now });

    expect(store.consume('a')).toEqual({ ok: true });
    expect(store.consume('b')).toEqual({ ok: true });
    expect(store.consume('c')).toEqual({ ok: true });
    expect(store.size).toBe(3);

    // Full while all entries are live.
    expect(store.consume('d')).toEqual({ ok: false, reason: 'store_full' });

    // Advance past expiry; next insert prunes expired entries and succeeds.
    now += 1_000;
    expect(store.consume('d')).toEqual({ ok: true });
    expect(store.size).toBe(1);
    expect(store.isUsed('a')).toBe(false);
  });

  it('enforces the default 10,000-entry hard cap', () => {
    const now = 50_000;
    const store = makeStore({ ttlMs: 60_000, pruneIntervalMs: 0, now: () => now });

    for (let i = 0; i < MAX_NONCE_ENTRIES; i += 1) {
      expect(store.consume(`nonce-${String(i)}`)).toEqual({ ok: true });
    }
    expect(store.size).toBe(10_000);
    expect(store.consume('nonce-overflow')).toEqual({ ok: false, reason: 'store_full' });
  });

  it('rejects empty or overlong nonces', () => {
    const store = makeStore({ pruneIntervalMs: 0 });
    expect(store.consume('')).toEqual({ ok: false, reason: 'invalid' });
    expect(store.consume('x'.repeat(300))).toEqual({ ok: false, reason: 'invalid' });
  });

  it('supports manual prune() and background unref timer with dispose()', () => {
    let now = 1_000;
    const store = makeStore({ ttlMs: 500, pruneIntervalMs: 50, now: () => now });
    expect(store.consume('t1')).toEqual({ ok: true });
    now = 2_000;
    expect(store.prune()).toBe(1);
    expect(store.size).toBe(0);
    store.dispose();
  });
});
