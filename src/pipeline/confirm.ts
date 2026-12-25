/**
 * Confirmation rule aggregation, dialog formatting, state payload construction,
 * and re-entry reply verification (design 6.4, 6.8, 6.9).
 *
 * Security invariants:
 * - Every matching confirm rule (plus `default` and `secrets.input` when applicable) must be satisfied.
 * - `allowSessionPermitted` is true ONLY when every rule permits `remember: session`,
 *   no `secrets.input` entry is present, transport is `stdio`, and every argument value was
 *   shown completely (not redacted, no value > 1,000 chars, total JSON <= 4,000 chars).
 * - Server-written tool descriptions are NEVER shown in confirmation dialogs.
 * - Re-entry mismatch in `callDigest`, `definitionHash`, `policyHash`, or `confirmRules` asks again.
 * - Replayed nonce, full nonce store, declined/cancelled/invalid answer, or `allow_session`
 *   when `allowSessionPermitted === false` is DENIED with `CONFIRM_DECLINED` (never downgraded).
 */
import type { SecretsConfig } from '../contracts/config.js';
import type { ConfirmPrompt, ConfirmReply, ConfirmStatePayload } from '../contracts/confirm.js';
import type { RedactionCount, Redactor } from '../contracts/ports.js';
import type {
  CanonicalToolId,
  ConfirmRequirement,
  Decision,
  Json,
  JsonObject,
  PolicyResult,
} from '../contracts/types.js';
import { canonicalizeJson, compareUtf16, sha256Text } from '../integrity/canonical.js';
import { escapeForTerminal } from '../integrity/diff.js';
import { escapeControlAndInvisible, truncateCodeUnits } from '../redaction/redact.js';
import { generateNonce } from './nonces.js';
import type { NonceStore } from './nonces.js';
import { SECRETS_INPUT_RULE_ID } from './session-approvals.js';

/** Maximum character length of any single string value shown in full in the approval dialog (design 6.8). */
export const MAX_DISPLAY_VALUE_CHARS = 1_000;

/** Maximum total character length of the formatted arguments JSON in the approval dialog (design 6.8). */
export const MAX_DISPLAY_JSON_CHARS = 4_000;

const SECRETS_INPUT_CONFIRM_REASON = 'Arguments contain a detected secret.';
const SECRETS_INPUT_DENY_REASON = 'Arguments contain a detected secret.';

export interface EffectiveDecision {
  readonly decision: Decision;
  readonly decidingRules: readonly string[];
  readonly decidedBy: string;
  readonly matched: readonly string[];
  readonly reason?: string;
  readonly confirmRules: readonly ConfirmRequirement[];
}

function sortAndDedupeConfirmRules(rules: readonly ConfirmRequirement[]): readonly ConfirmRequirement[] {
  const byId = new Map<string, ConfirmRequirement>();
  for (const rule of rules) {
    const existing = byId.get(rule.id);
    if (existing === undefined) {
      byId.set(rule.id, rule);
    } else {
      // Stricter `remember: 'none'` always wins if an ID ever appears twice.
      const remember: 'none' | 'session' =
        existing.remember === 'none' || rule.remember === 'none' ? 'none' : 'session';
      const reason = existing.reason ?? rule.reason;
      byId.set(rule.id, { id: rule.id, remember, ...(reason === undefined ? {} : { reason }) });
    }
  }
  return [...byId.values()].sort((a, b) => compareUtf16(a.id, b.id));
}

function sortAndDedupeIds(ids: readonly string[]): readonly string[] {
  return [...new Set(ids)].sort(compareUtf16);
}

/**
 * Combines step 7 policy output with step 6 argument secret findings according to design 6.4 and 6.8.
 * The stricter decision (`deny` > `confirm` > `allow`) always wins.
 */
export function combinePolicyWithSecrets(
  policyResult: PolicyResult,
  argSecrets: readonly RedactionCount[],
  secretsInputMode: SecretsConfig['input'],
): EffectiveDecision {
  const hasSecret = argSecrets.length > 0;
  const baseMatched = sortAndDedupeIds(policyResult.matched);

  // Normalize policyResult's confirmRules defensively when decision is confirm.
  const normalizePolicyConfirmRules = (): readonly ConfirmRequirement[] => {
    if (policyResult.confirmRules.length > 0) {
      return sortAndDedupeConfirmRules(policyResult.confirmRules);
    }
    const fallbackIds = policyResult.decidingRules.length > 0 ? policyResult.decidingRules : ['default'];
    return sortAndDedupeConfirmRules(
      fallbackIds.map((id) => ({
        id,
        remember: 'none' as const,
        ...(policyResult.reason === undefined ? {} : { reason: policyResult.reason }),
      })),
    );
  };

  if (!hasSecret || secretsInputMode === 'allow') {
    const decidingRules = sortAndDedupeIds(
      policyResult.decidingRules.length > 0 ? policyResult.decidingRules : [policyResult.decidedBy],
    );
    const decidedBy = decidingRules[0] ?? 'default';
    return {
      decision: policyResult.decision,
      decidingRules,
      decidedBy,
      matched: baseMatched,
      ...(policyResult.reason === undefined ? {} : { reason: policyResult.reason }),
      confirmRules: policyResult.decision === 'confirm' ? normalizePolicyConfirmRules() : [],
    };
  }

  if (secretsInputMode === 'deny') {
    if (policyResult.decision === 'deny') {
      const decidingRules = sortAndDedupeIds(
        policyResult.decidingRules.length > 0 ? policyResult.decidingRules : [policyResult.decidedBy],
      );
      return {
        decision: 'deny',
        decidingRules,
        decidedBy: decidingRules[0] ?? 'default',
        matched: baseMatched,
        ...(policyResult.reason === undefined ? {} : { reason: policyResult.reason }),
        confirmRules: [],
      };
    }
    return {
      decision: 'deny',
      decidingRules: [SECRETS_INPUT_RULE_ID],
      decidedBy: SECRETS_INPUT_RULE_ID,
      matched: baseMatched,
      reason: SECRETS_INPUT_DENY_REASON,
      confirmRules: [],
    };
  }

  // secretsInputMode === 'confirm'
  if (policyResult.decision === 'deny') {
    const decidingRules = sortAndDedupeIds(
      policyResult.decidingRules.length > 0 ? policyResult.decidingRules : [policyResult.decidedBy],
    );
    return {
      decision: 'deny',
      decidingRules,
      decidedBy: decidingRules[0] ?? 'default',
      matched: baseMatched,
      ...(policyResult.reason === undefined ? {} : { reason: policyResult.reason }),
      confirmRules: [],
    };
  }

  const secretRequirement: ConfirmRequirement = {
    id: SECRETS_INPUT_RULE_ID,
    remember: 'none',
    reason: SECRETS_INPUT_CONFIRM_REASON,
  };

  if (policyResult.decision === 'confirm') {
    const combinedConfirmRules = sortAndDedupeConfirmRules([...normalizePolicyConfirmRules(), secretRequirement]);
    const decidingRules = sortAndDedupeIds([
      ...(policyResult.decidingRules.length > 0 ? policyResult.decidingRules : [policyResult.decidedBy]),
      SECRETS_INPUT_RULE_ID,
    ]);
    const decidedBy = decidingRules[0] ?? SECRETS_INPUT_RULE_ID;
    const primaryReason = combinedConfirmRules.find((r) => r.id === decidedBy)?.reason ?? policyResult.reason;
    return {
      decision: 'confirm',
      decidingRules,
      decidedBy,
      matched: baseMatched,
      ...(primaryReason === undefined ? {} : { reason: primaryReason }),
      confirmRules: combinedConfirmRules,
    };
  }

  // policyResult.decision === 'allow' and secrets.input === 'confirm'
  return {
    decision: 'confirm',
    decidingRules: [SECRETS_INPUT_RULE_ID],
    decidedBy: SECRETS_INPUT_RULE_ID,
    matched: baseMatched,
    reason: SECRETS_INPUT_CONFIRM_REASON,
    confirmRules: [secretRequirement],
  };
}

/**
 * Computes the deterministic SHA-256 call digest binding the canonical tool ID and
 * canonical RFC 8785 representation of the frozen arguments (design 6.8).
 */
export function computeCallDigest(toolId: CanonicalToolId, frozenArgs: JsonObject): string {
  return sha256Text(canonicalizeJson({ tool: toolId, arguments: frozenArgs }));
}

/**
 * Escapes control, invisible, bidi, filler, tag, and surrogate characters for dialog display.
 * When `preserveJsonWhitespace` is true, `\n` and `\t` are preserved so `JSON.stringify`
 * emits standard `\n` and `\t` JSON escapes instead of double-escaped code points.
 */
function escapeForDialog(text: string, preserveJsonWhitespace: boolean): string {
  if (!preserveJsonWhitespace) {
    return escapeControlAndInvisible(escapeForTerminal(text), { preserveNewlinesAndTabs: false });
  }
  let out = '';
  let chunkStart = 0;
  for (let i = 0; i < text.length; i += 1) {
    const cu = text.charCodeAt(i);
    if (cu === 0x09 || cu === 0x0a) {
      if (i > chunkStart) {
        out += escapeControlAndInvisible(escapeForTerminal(text.slice(chunkStart, i)), {
          preserveNewlinesAndTabs: false,
        });
      }
      out += text.charAt(i);
      chunkStart = i + 1;
    }
  }
  if (chunkStart < text.length) {
    out += escapeControlAndInvisible(escapeForTerminal(text.slice(chunkStart)), {
      preserveNewlinesAndTabs: false,
    });
  }
  return out;
}

function shortenDialogString(value: string, tracker: { shortened: boolean }): string {
  const escaped = escapeForDialog(value, true);
  if (escaped.length <= MAX_DISPLAY_VALUE_CHARS) {
    return escaped;
  }
  tracker.shortened = true;
  const kept = truncateCodeUnits(escaped, MAX_DISPLAY_VALUE_CHARS);
  const hidden = escaped.length - kept.length;
  return `${kept}... (${String(hidden)} characters hidden)`;
}

/**
 * Iteratively prepares a redacted JSON object for approval dialog display:
 * escapes control/invisible chars and shortens any single string value or key > 1,000 chars.
 */
function prepareDisplayJson(root: JsonObject, tracker: { shortened: boolean }): JsonObject {
  type PrepFrame =
    | {
        readonly kind: 'object';
        readonly entries: readonly (readonly [string, Json])[];
        readonly target: Record<string, Json>;
        index: number;
      }
    | {
        readonly kind: 'array';
        readonly source: readonly Json[];
        readonly target: Json[];
        index: number;
      };

  const rootTarget: Record<string, Json> = {};
  const stack: PrepFrame[] = [{ kind: 'object', entries: Object.entries(root), target: rootTarget, index: 0 }];

  const setSafeProp = (target: Record<string, Json>, key: string, val: Json): void => {
    Object.defineProperty(target, key, { value: val, enumerable: true, writable: true, configurable: true });
  };

  while (stack.length > 0) {
    const frame = stack[stack.length - 1];
    if (frame === undefined) break;

    if (frame.kind === 'object') {
      if (frame.index >= frame.entries.length) {
        stack.pop();
        continue;
      }
      const entry = frame.entries[frame.index];
      frame.index += 1;
      if (entry === undefined) continue;
      const [rawKey, rawVal] = entry;
      const displayKey = shortenDialogString(rawKey, tracker);

      if (typeof rawVal === 'string') {
        setSafeProp(frame.target, displayKey, shortenDialogString(rawVal, tracker));
      } else if (Array.isArray(rawVal)) {
        const childTarget: Json[] = new Array<Json>(rawVal.length);
        setSafeProp(frame.target, displayKey, childTarget);
        stack.push({ kind: 'array', source: rawVal, target: childTarget, index: 0 });
      } else if (rawVal !== null && typeof rawVal === 'object') {
        const childTarget: Record<string, Json> = {};
        setSafeProp(frame.target, displayKey, childTarget);
        stack.push({ kind: 'object', entries: Object.entries(rawVal), target: childTarget, index: 0 });
      } else {
        setSafeProp(frame.target, displayKey, rawVal);
      }
    } else {
      if (frame.index >= frame.source.length) {
        stack.pop();
        continue;
      }
      const idx = frame.index;
      frame.index += 1;
      const item = frame.source[idx] as Json;
      if (typeof item === 'string') {
        frame.target[idx] = shortenDialogString(item, tracker);
      } else if (Array.isArray(item)) {
        const childTarget: Json[] = new Array<Json>(item.length);
        frame.target[idx] = childTarget;
        stack.push({ kind: 'array', source: item, target: childTarget, index: 0 });
      } else if (item !== null && typeof item === 'object') {
        const childTarget: Record<string, Json> = {};
        frame.target[idx] = childTarget;
        stack.push({ kind: 'object', entries: Object.entries(item), target: childTarget, index: 0 });
      } else {
        frame.target[idx] = item;
      }
    }
  }

  return rootTarget;
}

export interface FormattedConfirmArguments {
  readonly formattedJson: string;
  readonly totalJsonChars: number;
  readonly wasRedacted: boolean;
  readonly wasShortened: boolean;
  readonly allArgumentsShownCompletely: boolean;
}

/**
 * Redacts, escapes, and formats frozen tool arguments for the approval dialog (design 6.8).
 * Tracks whether anything was redacted or shortened so `allow_session` is suppressed whenever
 * the user cannot see every argument value completely.
 */
export function formatConfirmArguments(frozenArgs: JsonObject, redactor: Redactor): FormattedConfirmArguments {
  const redacted = redactor.args(frozenArgs);
  const wasRedacted = redacted.found.length > 0 || redacted.unscanned;
  const tracker = { shortened: false };

  const prepared = prepareDisplayJson(redacted.value, tracker);
  const fullJson = JSON.stringify(prepared, null, 2);
  const totalJsonChars = fullJson.length;

  let formattedJson = fullJson;
  if (formattedJson.length > MAX_DISPLAY_JSON_CHARS) {
    tracker.shortened = true;
    const kept = truncateCodeUnits(formattedJson, MAX_DISPLAY_JSON_CHARS);
    const hidden = formattedJson.length - kept.length;
    formattedJson = `${kept}\n... (${String(hidden)} characters hidden)`;
  }

  const allArgumentsShownCompletely = !wasRedacted && !tracker.shortened;
  return {
    formattedJson,
    totalJsonChars,
    wasRedacted,
    wasShortened: tracker.shortened,
    allArgumentsShownCompletely,
  };
}

/**
 * Determines whether `allow_session` may be offered for this confirmation (design 6.8):
 * 1. every entry of `confirmRules` permits `remember: 'session'`;
 * 2. no `secrets.input` entry is present;
 * 3. the client connection transport is `'stdio'`;
 * 4. every argument value was shown completely (nothing redacted or shortened).
 */
export function isAllowSessionPermitted(
  confirmRules: readonly ConfirmRequirement[],
  transport: 'stdio' | 'http',
  allArgumentsShownCompletely: boolean,
): boolean {
  if (confirmRules.length === 0) return false;
  if (transport !== 'stdio') return false;
  if (!allArgumentsShownCompletely) return false;
  for (const rule of confirmRules) {
    if (rule.id === SECRETS_INPUT_RULE_ID || rule.remember !== 'session') {
      return false;
    }
  }
  return true;
}

export interface BuildConfirmPromptInput {
  readonly toolId: CanonicalToolId;
  readonly definitionHash: string;
  readonly policyHash: string;
  readonly confirmRules: readonly ConfirmRequirement[];
  readonly frozenArgs: JsonObject;
  readonly transport: 'stdio' | 'http';
  readonly redactor: Redactor;
  /** Optional precomputed values to avoid duplicate work on re-entry. */
  readonly callDigest?: string;
  readonly formattedArgs?: FormattedConfirmArguments;
  readonly nonce?: string;
}

/**
 * Builds the complete approval dialog text, offered choices, and unsigned `ConfirmStatePayload`.
 * Never includes untrusted server-written descriptions, titles, or annotations (design 6.8).
 */
export function buildConfirmPrompt(input: BuildConfirmPromptInput): ConfirmPrompt {
  const sortedRules = sortAndDedupeConfirmRules(input.confirmRules);
  const confirmRuleIds = sortedRules.map((r) => r.id);
  const formattedArgs = input.formattedArgs ?? formatConfirmArguments(input.frozenArgs, input.redactor);
  const allowSessionPermitted = isAllowSessionPermitted(
    sortedRules,
    input.transport,
    formattedArgs.allArgumentsShownCompletely,
  );
  const callDigest = input.callDigest ?? computeCallDigest(input.toolId, input.frozenArgs);

  const safeTool = escapeForDialog(input.toolId, false);
  const safeRuleList = confirmRuleIds.map((id) => escapeForDialog(id, false)).join(', ');

  const lines: string[] = ['mcp-wicket: approve this call?', '', `Tool:   ${safeTool}`, `Rules:  ${safeRuleList}`];

  const rulesWithReasons = sortedRules.filter((r) => r.reason !== undefined && r.reason.length > 0);
  if (rulesWithReasons.length === 1) {
    const only = rulesWithReasons[0];
    if (only !== undefined && only.reason !== undefined) {
      lines.push(`Reason: ${escapeForDialog(only.reason, false)}`);
    }
  } else if (rulesWithReasons.length > 1) {
    lines.push('Reasons:');
    for (const rule of rulesWithReasons) {
      if (rule.reason !== undefined) {
        lines.push(`  - ${escapeForDialog(rule.id, false)}: ${escapeForDialog(rule.reason, false)}`);
      }
    }
  }

  if (allowSessionPermitted) {
    lines.push('Scope:  allow_session approves all calls to this tool that match these rules for this session.');
  }

  lines.push(`Arguments (${String(formattedArgs.totalJsonChars)} characters):`);
  lines.push(formattedArgs.formattedJson);

  const choices: readonly ('allow_once' | 'allow_session' | 'deny')[] = allowSessionPermitted
    ? ['allow_once', 'allow_session', 'deny']
    : ['allow_once', 'deny'];

  const state: ConfirmStatePayload = {
    v: 1,
    callDigest,
    definitionHash: input.definitionHash,
    policyHash: input.policyHash,
    confirmRules: confirmRuleIds,
    allowSessionPermitted,
    nonce: input.nonce ?? generateNonce(),
  };

  return {
    message: lines.join('\n'),
    choices,
    state,
  };
}

function stringArraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export type ConfirmReplyEvaluation =
  | {
      readonly kind: 'approved';
      readonly rememberSession: boolean;
      readonly auditCode: 'client_accepted' | 'client_accepted_session';
    }
  | {
      readonly kind: 'ask_again';
      readonly reason:
        | 'invalid_version'
        | 'call_digest_mismatch'
        | 'definition_hash_mismatch'
        | 'policy_hash_mismatch'
        | 'confirm_rules_mismatch';
    }
  | {
      readonly kind: 'denied';
      readonly auditCode: 'client_declined' | 'client_invalid';
      readonly message: string;
    };

export interface EvaluateConfirmReplyInput {
  readonly reply: ConfirmReply;
  readonly expectedCallDigest: string;
  readonly expectedDefinitionHash: string;
  readonly expectedPolicyHash: string;
  readonly expectedConfirmRules: readonly string[];
  readonly expectedAllowSessionPermitted: boolean;
  readonly nonceStore: NonceStore;
}

/**
 * Verifies a re-entry `ConfirmReply` against the recomputed call state and atomically
 * consumes the single-use nonce (design 6.8).
 */
export function evaluateConfirmReply(input: EvaluateConfirmReplyInput): ConfirmReplyEvaluation {
  const { reply, nonceStore } = input;
  const { state, answer } = reply;

  // 1. Declined, cancelled, denied, or schema-invalid answers immediately deny.
  if (answer === 'deny' || answer === 'declined' || answer === 'cancelled') {
    return {
      kind: 'denied',
      auditCode: 'client_declined',
      message: 'Blocked by mcp-wicket (CONFIRM_DECLINED): Confirmation was declined or cancelled.',
    };
  }
  if (answer !== 'allow_once' && answer !== 'allow_session') {
    return {
      kind: 'denied',
      auditCode: 'client_invalid',
      message: 'Blocked by mcp-wicket (CONFIRM_DECLINED): Client returned an invalid confirmation answer.',
    };
  }

  // 2. Client returning `allow_session` when it was NOT offered is ALWAYS denied (never downgraded).
  if (answer === 'allow_session' && !state.allowSessionPermitted) {
    return {
      kind: 'denied',
      auditCode: 'client_invalid',
      message: 'Blocked by mcp-wicket (CONFIRM_DECLINED): Client returned allow_session when it was not offered.',
    };
  }

  // 3. Reject already-used nonces even if payload fields also changed.
  if (typeof state.nonce !== 'string' || state.nonce.length === 0) {
    return {
      kind: 'denied',
      auditCode: 'client_invalid',
      message: 'Blocked by mcp-wicket (CONFIRM_DECLINED): Confirmation state is missing a valid nonce.',
    };
  }
  if (nonceStore.isUsed(state.nonce)) {
    return {
      kind: 'denied',
      auditCode: 'client_invalid',
      message: 'Blocked by mcp-wicket (CONFIRM_DECLINED): Confirmation approval was replayed.',
    };
  }

  // 4. Any mismatch in version, callDigest, definitionHash, policyHash, or confirmRules -> ask again.
  if (state.v !== 1) {
    return { kind: 'ask_again', reason: 'invalid_version' };
  }
  if (state.callDigest !== input.expectedCallDigest) {
    return { kind: 'ask_again', reason: 'call_digest_mismatch' };
  }
  if (state.definitionHash !== input.expectedDefinitionHash) {
    return { kind: 'ask_again', reason: 'definition_hash_mismatch' };
  }
  if (state.policyHash !== input.expectedPolicyHash) {
    return { kind: 'ask_again', reason: 'policy_hash_mismatch' };
  }
  if (!stringArraysEqual(state.confirmRules, input.expectedConfirmRules)) {
    return { kind: 'ask_again', reason: 'confirm_rules_mismatch' };
  }

  // 5. Also verify `allow_session` is still permitted for the current call context.
  if (answer === 'allow_session' && !input.expectedAllowSessionPermitted) {
    return {
      kind: 'denied',
      auditCode: 'client_invalid',
      message: 'Blocked by mcp-wicket (CONFIRM_DECLINED): allow_session is not permitted for this call.',
    };
  }

  // 6. Synchronous atomic check-and-insert into the nonce store.
  const consumed = nonceStore.consume(state.nonce);
  if (!consumed.ok) {
    if (consumed.reason === 'store_full') {
      return {
        kind: 'denied',
        auditCode: 'client_invalid',
        message: 'Blocked by mcp-wicket (CONFIRM_DECLINED): Confirmation nonce store is full.',
      };
    }
    return {
      kind: 'denied',
      auditCode: 'client_invalid',
      message: 'Blocked by mcp-wicket (CONFIRM_DECLINED): Confirmation approval was replayed or invalid.',
    };
  }

  return {
    kind: 'approved',
    rememberSession: answer === 'allow_session',
    auditCode: answer === 'allow_session' ? 'client_accepted_session' : 'client_accepted',
  };
}
