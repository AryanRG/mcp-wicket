/**
 * Error codes and the error type that crosses lane boundaries.
 * Frozen after M0 (docs/design.md section 7.1). No SDK imports.
 */

export type WicketErrorCode =
  | 'UNKNOWN_TOOL'
  | 'TOOL_QUARANTINED'
  | 'INVALID_ARGUMENTS'
  | 'POLICY_DENIED'
  | 'CONFIRM_UNAVAILABLE'
  | 'CONFIRM_DECLINED'
  | 'AUDIT_UNAVAILABLE'
  | 'UPSTREAM_UNAVAILABLE'
  | 'UPSTREAM_AUTH_REQUIRED'
  | 'UPSTREAM_ERROR'
  | 'UPSTREAM_OUTCOME_UNKNOWN'
  | 'RESULT_BLOCKED';

export class WicketError extends Error {
  readonly code: WicketErrorCode;
  /** Raw upstream data. Must pass through Redactor.error before any use. */
  readonly unsafeUpstream: { readonly message: string; readonly data?: unknown } | undefined;
  constructor(code: WicketErrorCode, message: string, unsafeUpstream?: { message: string; data?: unknown }) {
    super(message);
    this.code = code;
    this.unsafeUpstream = unsafeUpstream;
  }
}
