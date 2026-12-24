/**
 * Confirmation prompt, signed state and answers.
 * Frozen after M0 (docs/design.md section 7.1). Types only, no SDK imports.
 */

/** Signed by the proxy, readable by the client. Never holds argument values. */
export interface ConfirmStatePayload {
  readonly v: 1;
  readonly callDigest: string;
  readonly definitionHash: string;
  readonly policyHash: string;
  /** Sorted by UTF-16 code units. */
  readonly confirmRules: readonly string[];
  readonly allowSessionPermitted: boolean;
  readonly nonce: string;
}

/** Built only by proxy/confirm-state.ts after the signature and expiry were checked. */
export type VerifiedConfirmState = ConfirmStatePayload & { readonly __brand: 'VerifiedConfirmState' };

export interface ConfirmPrompt {
  /** Complete dialog text, already redacted, escaped and shortened. */
  readonly message: string;
  /** Exactly the values to offer in the form. */
  readonly choices: readonly ('allow_once' | 'allow_session' | 'deny')[];
  readonly state: ConfirmStatePayload;
}

/** What the client sent back. "invalid" covers every answer outside the form's schema. */
export type ConfirmAnswer = 'allow_once' | 'allow_session' | 'deny' | 'declined' | 'cancelled' | 'invalid';

export interface ConfirmReply {
  readonly state: VerifiedConfirmState;
  readonly answer: ConfirmAnswer;
}

/**
 * Wraps the SDK's createRequestStateCodec. TContext is the SDK's ServerContext,
 * kept generic so that contracts/ does not import the SDK.
 * verify is passed as ServerOptions.requestState.verify. It runs before the tool
 * handler, resolves with the payload, and throws on any failure.
 */
export interface ConfirmStateSigner<TContext> {
  mint(payload: ConfirmStatePayload, ctx: TContext): Promise<string>;
  verify(state: string, ctx: TContext): Promise<VerifiedConfirmState>;
}

export interface SessionApprovals {
  /** True only if every rule has a stored approval for this key. */
  coversAll(key: SessionKey, rules: readonly string[]): boolean;
  remember(key: SessionKey, rules: readonly string[]): void;
}

export interface SessionKey {
  readonly tool: string;
  readonly definitionHash: string;
  readonly policyHash: string;
}
