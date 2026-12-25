/**
 * Public exports of the call pipeline module (design 6.3, 6.8).
 */
export {
  DEFAULT_MAX_ARGUMENT_BYTES,
  DEFAULT_MAX_ARGUMENT_DEPTH,
  DEFAULT_MAX_ARRAY_ITEMS,
  DEFAULT_MAX_OBJECT_KEYS,
  JsonLimitError,
  measureJsonBytes,
  sanitizeAndFreezeArgs,
} from './json.js';
export type { ArgumentLimits, JsonLimitReason, MeasureJsonResult } from './json.js';

export {
  computeNonceTtlMs,
  createNonceStore,
  DEFAULT_NONCE_TTL_MS,
  generateNonce,
  MAX_NONCE_ENTRIES,
  NONCE_TTL_SAFETY_MARGIN_MS,
} from './nonces.js';
export type { NonceConsumeResult, NonceStore, NonceStoreOptions } from './nonces.js';

export { createSessionApprovals, isCoveredBySessionApprovals, SECRETS_INPUT_RULE_ID } from './session-approvals.js';
export type { ManagedSessionApprovals } from './session-approvals.js';

export {
  buildConfirmPrompt,
  combinePolicyWithSecrets,
  computeCallDigest,
  evaluateConfirmReply,
  formatConfirmArguments,
  isAllowSessionPermitted,
  MAX_DISPLAY_JSON_CHARS,
  MAX_DISPLAY_VALUE_CHARS,
} from './confirm.js';
export type {
  BuildConfirmPromptInput,
  ConfirmReplyEvaluation,
  EffectiveDecision,
  EvaluateConfirmReplyInput,
  FormattedConfirmArguments,
} from './confirm.js';

export { createCallPipeline } from './pipeline.js';
export type { CallPipelineOptions, ManagedCallPipeline, PipelineConfig } from './pipeline.js';
