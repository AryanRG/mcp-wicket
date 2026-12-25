/**
 * Single-use confirmation nonce store (design 6.8).
 *
 * Security invariants:
 * - Consumes nonces in one synchronous check-and-insert at pipeline step 9.
 * - Stores ONLY used nonces until their expiry; unanswered prompts consume zero memory.
 * - Prunes expired entries on each insert and optionally via an `.unref()`ed timer.
 * - Hard-capped at 10,000 entries by default; if full after pruning, new approvals are denied.
 */
import { randomBytes } from 'node:crypto';

/** Maximum number of active used nonces kept in memory (design 6.8). */
export const MAX_NONCE_ENTRIES = 10_000;

/** Default confirmation TTL (5 minutes, matching config defaults in design 4.9). */
export const DEFAULT_NONCE_TTL_MS = 300_000;

/** Safety margin above second-rounded SDK requestState TTL to prevent replay windows. */
export const NONCE_TTL_SAFETY_MARGIN_MS = 5_000;

/**
 * Computes a NonceStore TTL that strictly outlives the second-granularity signed
 * requestState codec (`Math.max(1, Math.ceil(timeoutMs / 1000))` seconds + 5s margin).
 */
export function computeNonceTtlMs(confirmTimeoutMs: number): number {
  const effectiveConfirmTtlMs = Math.max(1, Math.ceil(confirmTimeoutMs / 1000)) * 1000;
  return effectiveConfirmTtlMs + NONCE_TTL_SAFETY_MARGIN_MS;
}

const MAX_NONCE_CHARS = 256;

export type NonceConsumeResult =
  { readonly ok: true } | { readonly ok: false; readonly reason: 'replayed' | 'store_full' | 'invalid' };

export interface NonceStoreOptions {
  /** Maximum active entries before new approvals are denied. Defaults to 10,000. */
  readonly maxEntries?: number;
  /** Lifetime of consumed nonces in milliseconds (should match confirm.timeoutMs). */
  readonly ttlMs?: number;
  /** Optional periodic pruning interval in milliseconds. Pass 0 to disable the timer. */
  readonly pruneIntervalMs?: number;
  /** Injectable clock for deterministic testing. */
  readonly now?: () => number;
}

export interface NonceStore {
  /** Synchronous atomic check-and-insert. Rejects replayed nonces and full stores. */
  consume(nonce: string): NonceConsumeResult;
  /** Returns true if `nonce` is currently recorded as used and unexpired. */
  isUsed(nonce: string): boolean;
  /** Removes expired entries and returns how many were pruned. */
  prune(): number;
  /** Number of entries currently stored (including not-yet-pruned expired entries). */
  readonly size: number;
  /** Stops any background cleanup timer. */
  dispose(): void;
}

/** Generates a 128-bit CSPRNG URL-safe confirmation nonce. */
export function generateNonce(): string {
  return randomBytes(16).toString('base64url');
}

class InMemoryNonceStore implements NonceStore {
  readonly #used = new Map<string, number>();
  readonly #maxEntries: number;
  readonly #ttlMs: number;
  readonly #now: () => number;
  #timer: ReturnType<typeof setInterval> | undefined;

  constructor(options: NonceStoreOptions = {}) {
    this.#maxEntries = Math.max(1, options.maxEntries ?? MAX_NONCE_ENTRIES);
    this.#ttlMs = Math.max(1, options.ttlMs ?? DEFAULT_NONCE_TTL_MS);
    this.#now = options.now ?? (() => Date.now());

    const intervalMs = options.pruneIntervalMs ?? Math.min(Math.max(this.#ttlMs, 1_000), 60_000);
    if (intervalMs > 0) {
      this.#timer = setInterval(() => {
        this.prune();
      }, intervalMs);
      this.#timer.unref();
    }
  }

  get size(): number {
    return this.#used.size;
  }

  isUsed(nonce: string): boolean {
    if (nonce.length === 0 || nonce.length > MAX_NONCE_CHARS) return false;
    const exp = this.#used.get(nonce);
    if (exp === undefined) return false;
    const nowMs = this.#now();
    if (exp <= nowMs) {
      this.#used.delete(nonce);
      return false;
    }
    return true;
  }

  prune(): number {
    const nowMs = this.#now();
    let removed = 0;
    for (const [key, exp] of this.#used) {
      if (exp <= nowMs) {
        this.#used.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  #pruneLeadingExpired(nowMs: number): void {
    for (const [key, exp] of this.#used) {
      if (exp <= nowMs) {
        this.#used.delete(key);
      } else {
        break;
      }
    }
  }

  consume(nonce: string): NonceConsumeResult {
    if (typeof nonce !== 'string' || nonce.length === 0 || nonce.length > MAX_NONCE_CHARS) {
      return { ok: false, reason: 'invalid' };
    }
    const nowMs = this.#now();

    const existing = this.#used.get(nonce);
    if (existing !== undefined) {
      if (existing > nowMs) {
        return { ok: false, reason: 'replayed' };
      }
      this.#used.delete(nonce);
    }

    this.#pruneLeadingExpired(nowMs);
    if (this.#used.size >= this.#maxEntries) {
      this.prune();
    }
    if (this.#used.size >= this.#maxEntries) {
      return { ok: false, reason: 'store_full' };
    }

    this.#used.set(nonce, nowMs + this.#ttlMs);
    return { ok: true };
  }

  dispose(): void {
    if (this.#timer !== undefined) {
      clearInterval(this.#timer);
      this.#timer = undefined;
    }
  }
}

/** Creates an in-memory single-use confirmation `NonceStore`. */
export function createNonceStore(options: NonceStoreOptions = {}): NonceStore {
  return new InMemoryNonceStore(options);
}
