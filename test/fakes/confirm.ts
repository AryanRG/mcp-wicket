import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

import type {
  ConfirmStatePayload,
  ConfirmStateSigner,
  SessionApprovals,
  SessionKey,
  VerifiedConfirmState,
} from '../../src/contracts/confirm.ts';

/** A stand-in for the SDK ServerContext. */
export interface FakeContext {
  readonly method: string;
}

/**
 * HMAC signer fake with expiry and method binding, like the SDK codec.
 * `now` is injectable so tests can expire state.
 */
export class FakeConfirmStateSigner implements ConfirmStateSigner<FakeContext> {
  readonly verified: string[] = [];
  private readonly key = randomBytes(32);
  private readonly ttlMs: number;
  private readonly now: () => number;

  constructor(ttlMs = 300_000, now: () => number = () => Date.now()) {
    this.ttlMs = ttlMs;
    this.now = now;
  }

  private tag(body: string, ctx: FakeContext): Buffer {
    return createHmac('sha256', this.key).update(`${ctx.method}\0${body}`).digest();
  }

  mint(payload: ConfirmStatePayload, ctx: FakeContext): Promise<string> {
    const body = Buffer.from(JSON.stringify({ p: payload, exp: this.now() + this.ttlMs })).toString('base64url');
    return Promise.resolve(`fake.${body}.${this.tag(body, ctx).toString('base64url')}`);
  }

  verify(state: string, ctx: FakeContext): Promise<VerifiedConfirmState> {
    this.verified.push(state);
    const [prefix, body, mac] = state.split('.');
    if (prefix !== 'fake' || body === undefined || mac === undefined) return Promise.reject(new Error('malformed'));
    const expected = this.tag(body, ctx);
    const given = Buffer.from(mac, 'base64url');
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
      return Promise.reject(new Error('mac'));
    }
    const decoded = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as {
      p: ConfirmStatePayload;
      exp: number;
    };
    if (decoded.exp < this.now()) return Promise.reject(new Error('expired'));
    return Promise.resolve(decoded.p as VerifiedConfirmState);
  }
}

/** In-memory session approvals keyed per rule, like the real store (design 6.8). */
export class FakeSessionApprovals implements SessionApprovals {
  private readonly approved = new Set<string>();

  private static key(key: SessionKey, rule: string): string {
    return JSON.stringify([key.tool, key.definitionHash, key.policyHash, rule]);
  }

  coversAll(key: SessionKey, rules: readonly string[]): boolean {
    return rules.length > 0 && rules.every((rule) => this.approved.has(FakeSessionApprovals.key(key, rule)));
  }

  remember(key: SessionKey, rules: readonly string[]): void {
    for (const rule of rules) this.approved.add(FakeSessionApprovals.key(key, rule));
  }
}
