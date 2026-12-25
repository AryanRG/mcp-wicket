/**
 * 13-step CallPipeline implementation (design 6.3).
 *
 * The sole path to invoke any upstream tool:
 *  1. Limits (byte size, nesting depth, string length, array items, object keys)
 *  2. Frozen plain JSON copy (rejecting `__proto__`, surrogates, non-object args)
 *  3. Resolve (exact lookup by entry point, rejecting `wicket_*` / `wicket.*`)
 *  4. Pin (quarantine check, recomputed hash verification, or `ensureVerified` if uncached)
 *  5. Schema (`schemaValidator.validateInput`)
 *  6. Secrets (`redactor.findInArgs`, never mutating frozen args)
 *  7. Policy (`policy.evaluate` combined with `secrets.input`; denied -> step 10)
 *  8. Live pin (`catalog.ensureVerified` BEFORE confirmation)
 *  9. Confirm (session approvals, capability/headless check, prompt or re-entry + atomic nonce)
 * 10. Decision receipt (`audit.write`; failure denies with `AUDIT_UNAVAILABLE` and never forwards)
 * 11. Forward (`catalog.ensureVerified` AGAIN after confirmation, verify pin hash, `upstream.call`)
 * 12. Redact (result byte limit, result/progress/error redaction, `secrets.results: deny`, outputSchema)
 * 13. Outcome receipt (`audit.write`; failure logged to stderr without erasing successful result)
 */
import { randomBytes } from 'node:crypto';

import type { WicketConfig } from '../contracts/config.js';
import type { SessionApprovals, SessionKey } from '../contracts/confirm.js';
import { WicketError } from '../contracts/errors.js';
import type { WicketErrorCode } from '../contracts/errors.js';
import type {
  AuditWriter,
  CallPipeline,
  CallTarget,
  Catalog,
  DefinitionHasher,
  Logger,
  PipelineResult,
  PolicyEngine,
  RedactionCount,
  Redactor,
  SchemaValidator,
  UpstreamCaller,
  VerifiedPin,
} from '../contracts/ports.js';
import type { CatalogTool, Json, JsonObject, ProgressUpdate, UpstreamResult } from '../contracts/types.js';
import {
  buildDecisionRecord,
  buildOutcomeRecord,
  computeArgsDigest,
  MAX_AUDIT_ARG_STRING_CHARS,
  ReceiptIdGenerator,
  truncateAuditJsonStrings,
} from '../audit/writer.js';
import type { ConfirmOutcomeCode } from '../audit/writer.js';
import { compareUtf16, createDefinitionHasher } from '../integrity/canonical.js';
import { escapeForTerminal } from '../integrity/diff.js';
import type { SchemaValidatorWithDiagnostics } from '../integrity/schema-validator.js';
import { escapeControlAndInvisible } from '../redaction/redact.js';
import {
  buildConfirmPrompt,
  combinePolicyWithSecrets,
  computeCallDigest,
  evaluateConfirmReply,
  formatConfirmArguments,
  isAllowSessionPermitted,
} from './confirm.js';
import type { EffectiveDecision } from './confirm.js';
import { JsonLimitError, measureJsonBytes, sanitizeAndFreezeArgs } from './json.js';
import { computeNonceTtlMs, createNonceStore } from './nonces.js';
import type { NonceStore } from './nonces.js';
import { createSessionApprovals, isCoveredBySessionApprovals } from './session-approvals.js';

export type PipelineConfig = Pick<WicketConfig, 'limits' | 'secrets' | 'confirm' | 'audit' | 'defaults'> & {
  readonly lock?: Pick<WicketConfig['lock'], 'onChange'>;
};

export interface CallPipelineOptions {
  readonly config: PipelineConfig;
  readonly catalog: Catalog;
  readonly upstream: UpstreamCaller;
  readonly policy: PolicyEngine;
  readonly schemaValidator: SchemaValidator;
  readonly redactor: Redactor;
  readonly audit: AuditWriter;
  readonly hasher?: DefinitionHasher;
  readonly sessionApprovals?: SessionApprovals;
  readonly nonceStore?: NonceStore;
  readonly logger?: Logger;
  /** When true (--headless), confirmation is unavailable even if the client declares elicitation. */
  readonly headless?: boolean;
  /** Optional explicit max argument nesting depth (defaults to 32). */
  readonly maxArgumentDepth?: number;
  /** Optional explicit max argument string length (defaults to limits.maxArgumentBytes). */
  readonly maxArgumentStringLength?: number;
  /** Optional HMAC key for decision receipt argsDigest when AuditWriter does not expose digestArgs. */
  readonly argsDigestKey?: Uint8Array;
}

export interface ManagedCallPipeline extends CallPipeline {
  /** Releases internal resources (such as the nonce store cleanup timer if owned by this pipeline). */
  dispose(): void;
}

type ExecuteRequest = Parameters<CallPipeline['execute']>[0];

const MAX_ERROR_DATA_SCAN_BYTES = 64 * 1024;
const MAX_ERROR_DATA_SCAN_DEPTH = 16;

function roundMs(ms: number): number {
  return Math.round(ms * 100) / 100;
}

function isReservedWicketName(name: string): boolean {
  return name.startsWith('wicket_') || name.startsWith('wicket.');
}

function rawTargetLabel(target: CallTarget): string {
  return target.kind === 'exposed' ? target.name : target.id;
}

function safeTargetLabel(target: CallTarget, redactor: Redactor): string {
  const raw = rawTargetLabel(target);
  const redacted = redactor.text(raw).value;
  const escaped = escapeForTerminal(redacted);
  return escaped.length > 160 ? `${escaped.slice(0, 160)}...` : escaped;
}

function formatPolicyDeniedMessage(effective: EffectiveDecision): string {
  const rule = escapeForTerminal(effective.decidedBy);
  if (effective.reason !== undefined && effective.reason.length > 0) {
    return `Blocked by mcp-wicket (POLICY_DENIED, rule ${rule}): ${escapeForTerminal(effective.reason)}`;
  }
  return `Blocked by mcp-wicket (POLICY_DENIED, rule ${rule}): Call denied by policy.`;
}

function mapVerifyError(error: unknown): { readonly code: WicketErrorCode; readonly message: string } {
  if (error instanceof WicketError) {
    switch (error.code) {
      case 'TOOL_QUARANTINED':
        return {
          code: 'TOOL_QUARANTINED',
          message: 'Blocked by mcp-wicket (TOOL_QUARANTINED): Tool definition is quarantined.',
        };
      case 'UPSTREAM_AUTH_REQUIRED':
        return {
          code: 'UPSTREAM_AUTH_REQUIRED',
          message: 'Blocked by mcp-wicket (UPSTREAM_AUTH_REQUIRED): Upstream server requires authentication.',
        };
      case 'UPSTREAM_UNAVAILABLE':
        return {
          code: 'UPSTREAM_UNAVAILABLE',
          message: 'Blocked by mcp-wicket (UPSTREAM_UNAVAILABLE): Upstream server is unavailable.',
        };
      case 'UNKNOWN_TOOL':
        return {
          code: 'UNKNOWN_TOOL',
          message: 'Blocked by mcp-wicket (UNKNOWN_TOOL): Unknown tool.',
        };
      default:
        break;
    }
  }
  return {
    code: 'UPSTREAM_UNAVAILABLE',
    message: 'Blocked by mcp-wicket (UPSTREAM_UNAVAILABLE): Upstream verification failed.',
  };
}

function mergeRedactionCounts(...lists: readonly (readonly RedactionCount[])[]): readonly RedactionCount[] {
  const totals = new Map<string, number>();
  for (const list of lists) {
    for (const item of list) {
      totals.set(item.type, (totals.get(item.type) ?? 0) + item.count);
    }
  }
  if (totals.size === 0) return [];
  return [...totals.entries()].sort(([a], [b]) => compareUtf16(a, b)).map(([type, count]) => ({ type, count }));
}

/**
 * Safely converts an unknown upstream error `data` field into bounded plain JSON for `Redactor.error`.
 * Returns `undefined` if `data` is missing, non-JSON, cyclic, or oversized.
 */
function coerceSafeErrorData(data: unknown): Json | undefined {
  if (data === undefined) return undefined;
  if (typeof data === 'string') {
    return Buffer.byteLength(data, 'utf8') <= MAX_ERROR_DATA_SCAN_BYTES ? data : undefined;
  }
  if (data === null || typeof data === 'boolean') return data;
  if (typeof data === 'number') return Number.isFinite(data) ? (Object.is(data, -0) ? 0 : data) : undefined;
  if (typeof data !== 'object') return undefined;

  const measured = measureJsonBytes(data, MAX_ERROR_DATA_SCAN_BYTES);
  if (!measured.ok) return undefined;

  type Frame =
    | {
        readonly kind: 'array';
        readonly source: readonly unknown[];
        readonly target: Json[];
        readonly depth: number;
        index: number;
      }
    | {
        readonly kind: 'object';
        readonly source: Record<string, unknown>;
        readonly keys: readonly string[];
        readonly target: Record<string, Json>;
        readonly depth: number;
        index: number;
      };

  const active = new Set<object>([data]);
  const stack: Frame[] = [];
  let rootOut: Json;

  if (Array.isArray(data)) {
    const target: Json[] = [];
    stack.push({ kind: 'array', source: data, target, depth: 0, index: 0 });
    rootOut = target;
  } else {
    let keys: string[];
    try {
      keys = Object.keys(data as Record<string, unknown>);
    } catch {
      return undefined;
    }
    const target: Record<string, Json> = {};
    stack.push({ kind: 'object', source: data as Record<string, unknown>, keys, target, depth: 0, index: 0 });
    rootOut = target;
  }

  while (stack.length > 0) {
    const frame = stack[stack.length - 1];
    if (frame === undefined) break;
    if (frame.kind === 'array') {
      if (frame.index >= frame.source.length) {
        active.delete(frame.source);
        stack.pop();
        continue;
      }
      const idx = frame.index;
      frame.index += 1;
      let val: unknown;
      try {
        val = frame.source[idx];
      } catch {
        return undefined;
      }
      if (val === null || typeof val === 'boolean' || typeof val === 'string') {
        frame.target.push(val);
      } else if (typeof val === 'number') {
        frame.target.push(Number.isFinite(val) ? (Object.is(val, -0) ? 0 : val) : null);
      } else if (typeof val === 'object') {
        if (frame.depth + 1 >= MAX_ERROR_DATA_SCAN_DEPTH || active.has(val)) return undefined;
        active.add(val);
        if (Array.isArray(val)) {
          const child: Json[] = [];
          frame.target.push(child);
          stack.push({ kind: 'array', source: val, target: child, depth: frame.depth + 1, index: 0 });
        } else {
          let childKeys: string[];
          try {
            childKeys = Object.keys(val as Record<string, unknown>);
          } catch {
            return undefined;
          }
          const child: Record<string, Json> = {};
          frame.target.push(child);
          stack.push({
            kind: 'object',
            source: val as Record<string, unknown>,
            keys: childKeys,
            target: child,
            depth: frame.depth + 1,
            index: 0,
          });
        }
      } else {
        frame.target.push(null);
      }
    } else {
      if (frame.index >= frame.keys.length) {
        active.delete(frame.source);
        stack.pop();
        continue;
      }
      const key = frame.keys[frame.index];
      frame.index += 1;
      if (key === undefined || key === '__proto__') continue;
      let val: unknown;
      try {
        val = frame.source[key];
      } catch {
        return undefined;
      }
      if (val === undefined || typeof val === 'function' || typeof val === 'symbol') continue;
      const setProp = (v: Json): void => {
        Object.defineProperty(frame.target, key, { value: v, enumerable: true, writable: true, configurable: true });
      };
      if (val === null || typeof val === 'boolean' || typeof val === 'string') {
        setProp(val);
      } else if (typeof val === 'number') {
        setProp(Number.isFinite(val) ? (Object.is(val, -0) ? 0 : val) : null);
      } else if (typeof val === 'object') {
        if (frame.depth + 1 >= MAX_ERROR_DATA_SCAN_DEPTH || active.has(val)) return undefined;
        active.add(val);
        if (Array.isArray(val)) {
          const child: Json[] = [];
          setProp(child);
          stack.push({ kind: 'array', source: val, target: child, depth: frame.depth + 1, index: 0 });
        } else {
          let childKeys: string[];
          try {
            childKeys = Object.keys(val as Record<string, unknown>);
          } catch {
            return undefined;
          }
          const child: Record<string, Json> = {};
          setProp(child);
          stack.push({
            kind: 'object',
            source: val as Record<string, unknown>,
            keys: childKeys,
            target: child,
            depth: frame.depth + 1,
            index: 0,
          });
        }
      }
    }
  }

  return rootOut;
}

interface DigestCapableAuditWriter extends AuditWriter {
  digestArgs(args: Json): Promise<string>;
}

function hasDigestArgs(audit: AuditWriter): audit is DigestCapableAuditWriter {
  return 'digestArgs' in audit && typeof (audit as { digestArgs?: unknown }).digestArgs === 'function';
}

class CallPipelineImpl implements ManagedCallPipeline {
  readonly #config: PipelineConfig;
  readonly #catalog: Catalog;
  readonly #upstream: UpstreamCaller;
  readonly #policy: PolicyEngine;
  readonly #schemaValidator: SchemaValidatorWithDiagnostics;
  readonly #redactor: Redactor;
  readonly #audit: AuditWriter;
  readonly #hasher: DefinitionHasher;
  readonly #sessionApprovals: SessionApprovals;
  readonly #nonceStore: NonceStore;
  readonly #ownsNonceStore: boolean;
  readonly #logger: Logger | undefined;
  readonly #headless: boolean;
  readonly #maxArgumentDepth: number | undefined;
  readonly #maxArgumentStringLength: number | undefined;
  readonly #argsDigestKey: Uint8Array;
  readonly #fallbackReceiptGen = new ReceiptIdGenerator();
  #activeCalls = 0;

  constructor(options: CallPipelineOptions) {
    this.#config = options.config;
    this.#catalog = options.catalog;
    this.#upstream = options.upstream;
    this.#policy = options.policy;
    this.#schemaValidator = options.schemaValidator;
    this.#redactor = options.redactor;
    this.#audit = options.audit;
    this.#hasher = options.hasher ?? createDefinitionHasher();
    this.#sessionApprovals = options.sessionApprovals ?? createSessionApprovals();
    if (options.nonceStore !== undefined) {
      this.#nonceStore = options.nonceStore;
      this.#ownsNonceStore = false;
    } else {
      this.#nonceStore = createNonceStore({ ttlMs: computeNonceTtlMs(options.config.confirm.timeoutMs) });
      this.#ownsNonceStore = true;
    }
    this.#logger = options.logger;
    this.#headless = options.headless === true;
    this.#maxArgumentDepth = options.maxArgumentDepth;
    this.#maxArgumentStringLength = options.maxArgumentStringLength;
    this.#argsDigestKey = options.argsDigestKey ?? randomBytes(32);
  }

  dispose(): void {
    if (this.#ownsNonceStore) {
      this.#nonceStore.dispose();
    }
  }

  #newReceiptId(): string {
    try {
      const id = this.#audit.newReceiptId();
      if (typeof id === 'string' && id.length > 0) return id;
    } catch {
      // Fall back to local ULID generator if audit writer throws.
    }
    return this.#fallbackReceiptGen.next();
  }

  async #computeAuditArgsDigest(frozenArgs: JsonObject): Promise<string> {
    if (hasDigestArgs(this.#audit)) {
      return this.#audit.digestArgs(frozenArgs);
    }
    return computeArgsDigest(frozenArgs, this.#argsDigestKey);
  }

  #prepareAuditArgs(frozenArgs: JsonObject): JsonObject | undefined {
    if (this.#config.audit.arguments === 'none') {
      return undefined;
    }
    const redacted = this.#redactor.args(frozenArgs).value;
    return truncateAuditJsonStrings(redacted, MAX_AUDIT_ARG_STRING_CHARS) as JsonObject;
  }

  async #writeDecisionBestEffort(record: ReturnType<typeof buildDecisionRecord>): Promise<void> {
    try {
      await this.#audit.write(record);
    } catch {
      this.#logger?.log('error', 'Failed to write refusal audit receipt', { receipt: record.receipt });
    }
  }

  async #writeOutcomeBestEffort(record: ReturnType<typeof buildOutcomeRecord>): Promise<void> {
    try {
      await this.#audit.write(record);
    } catch {
      this.#logger?.log('error', 'Failed to write outcome audit receipt', { receipt: record.receipt });
    }
  }

  async #refuseEarly(
    receipt: string,
    code: WicketErrorCode,
    message: string,
    toolName: string,
    decidedBy: string,
    req: ExecuteRequest,
    evalMs: number,
    frozenArgs?: JsonObject,
    definitionHash?: string,
  ): Promise<PipelineResult> {
    let argsForAudit: JsonObject | undefined;
    let argsDigest: string | undefined;
    if (frozenArgs !== undefined) {
      try {
        argsForAudit = this.#prepareAuditArgs(frozenArgs);
        argsDigest = await this.#computeAuditArgsDigest(frozenArgs);
      } catch {
        // Never leak or fail refusal due to audit argument preparation.
      }
    }
    await this.#writeDecisionBestEffort(
      buildDecisionRecord({
        receipt,
        tool: toolName,
        decision: 'deny',
        code,
        rules: [],
        decidedBy,
        decidingRules: [decidedBy],
        ...(argsForAudit === undefined ? {} : { args: argsForAudit }),
        ...(argsDigest === undefined ? {} : { argsDigest }),
        policy: this.#policy.hash,
        ...(definitionHash === undefined ? {} : { definition: definitionHash }),
        ...(req.connection.client === undefined ? {} : { client: req.connection.client }),
        evalMs,
      }),
    );
    return { kind: 'refused', code, message, receipt };
  }

  async execute(req: ExecuteRequest): Promise<PipelineResult> {
    const receipt = this.#newReceiptId();
    const startTime = performance.now();

    if (this.#activeCalls >= this.#config.limits.maxConcurrentCalls) {
      return this.#refuseEarly(
        receipt,
        'UPSTREAM_UNAVAILABLE',
        'Blocked by mcp-wicket (UPSTREAM_UNAVAILABLE): Maximum concurrent call limit reached.',
        safeTargetLabel(req.target, this.#redactor),
        'limits',
        req,
        roundMs(performance.now() - startTime),
      );
    }

    this.#activeCalls += 1;
    let forwarded = false;
    try {
      return await this.#executeInternal(req, receipt, startTime, () => {
        forwarded = true;
      });
    } catch {
      if (forwarded) {
        return {
          kind: 'refused',
          code: 'UPSTREAM_OUTCOME_UNKNOWN',
          message:
            'Upstream call failed after sending (UPSTREAM_OUTCOME_UNKNOWN). The action may have already happened; do not blindly retry.',
          receipt,
        };
      }
      this.#logger?.log('error', 'Unexpected error in call pipeline before forwarding', { receipt });
      return {
        kind: 'refused',
        code: 'POLICY_DENIED',
        message: 'Blocked by mcp-wicket (POLICY_DENIED): Call denied due to an internal pipeline error.',
        receipt,
      };
    } finally {
      this.#activeCalls -= 1;
    }
  }

  async #executeInternal(
    req: ExecuteRequest,
    receipt: string,
    startTime: number,
    markForwarded: () => void,
  ): Promise<PipelineResult> {
    // -------------------------------------------------------------------------
    // Step 1 (Limits) & Step 2 (Frozen plain JSON copy)
    // -------------------------------------------------------------------------
    let frozenArgs: JsonObject;
    try {
      frozenArgs = sanitizeAndFreezeArgs(req.args, {
        maxArgumentBytes: this.#config.limits.maxArgumentBytes,
        maxArrayItems: this.#config.limits.maxArrayItems,
        maxObjectKeys: this.#config.limits.maxObjectKeys,
        ...(this.#maxArgumentDepth === undefined ? {} : { maxDepth: this.#maxArgumentDepth }),
        ...(this.#maxArgumentStringLength === undefined ? {} : { maxStringLength: this.#maxArgumentStringLength }),
      });
    } catch (error) {
      const detail = error instanceof JsonLimitError ? error.message : 'arguments are not valid JSON';
      return this.#refuseEarly(
        receipt,
        'INVALID_ARGUMENTS',
        `Blocked by mcp-wicket (INVALID_ARGUMENTS): ${detail}.`,
        safeTargetLabel(req.target, this.#redactor),
        'limits',
        req,
        roundMs(performance.now() - startTime),
      );
    }

    // -------------------------------------------------------------------------
    // Step 3 (Resolve) - exact match by entry point, never normalizing, rejecting wicket_*
    // -------------------------------------------------------------------------
    const rawName = rawTargetLabel(req.target);
    if (rawName.length === 0 || isReservedWicketName(rawName)) {
      return this.#refuseEarly(
        receipt,
        'UNKNOWN_TOOL',
        'Blocked by mcp-wicket (UNKNOWN_TOOL): Unknown tool.',
        safeTargetLabel(req.target, this.#redactor),
        'catalog',
        req,
        roundMs(performance.now() - startTime),
        frozenArgs,
      );
    }

    let tool: CatalogTool | undefined =
      req.target.kind === 'exposed'
        ? this.#catalog.resolveExposed(req.target.name)
        : this.#catalog.resolveCanonical(req.target.id);

    if (tool === undefined || isReservedWicketName(tool.id)) {
      return this.#refuseEarly(
        receipt,
        'UNKNOWN_TOOL',
        'Blocked by mcp-wicket (UNKNOWN_TOOL): Unknown tool.',
        safeTargetLabel(req.target, this.#redactor),
        'catalog',
        req,
        roundMs(performance.now() - startTime),
        frozenArgs,
      );
    }

    // -------------------------------------------------------------------------
    // Step 4 (Pin) - stop immediately if quarantined; verify cached hash or load via ensureVerified
    // -------------------------------------------------------------------------
    if (tool.state === 'quarantined') {
      return this.#refuseEarly(
        receipt,
        'TOOL_QUARANTINED',
        'Blocked by mcp-wicket (TOOL_QUARANTINED): Tool definition is quarantined.',
        tool.id,
        'pin',
        req,
        roundMs(performance.now() - startTime),
        frozenArgs,
        tool.definitionHash,
      );
    }

    let toolDef = tool.definition;
    if (toolDef === undefined) {
      let loadedPin: VerifiedPin;
      try {
        loadedPin = await this.#catalog.ensureVerified(tool.id, req.signal);
      } catch (error) {
        const mapped = mapVerifyError(error);
        return this.#refuseEarly(
          receipt,
          mapped.code,
          mapped.message,
          tool.id,
          'pin',
          req,
          roundMs(performance.now() - startTime),
          frozenArgs,
          tool.definitionHash,
        );
      }
      const reloaded = this.#catalog.resolveCanonical(tool.id);
      if (
        reloaded === undefined ||
        reloaded.state === 'quarantined' ||
        reloaded.definition === undefined ||
        loadedPin.tool !== reloaded.id ||
        loadedPin.definitionHash !== reloaded.definitionHash
      ) {
        return this.#refuseEarly(
          receipt,
          'TOOL_QUARANTINED',
          'Blocked by mcp-wicket (TOOL_QUARANTINED): Tool definition could not be verified.',
          tool.id,
          'pin',
          req,
          roundMs(performance.now() - startTime),
          frozenArgs,
          tool.definitionHash,
        );
      }
      tool = reloaded;
      toolDef = reloaded.definition;
    }

    let recomputedHash: string;
    try {
      recomputedHash = this.#hasher.definition(toolDef);
    } catch {
      return this.#refuseEarly(
        receipt,
        'TOOL_QUARANTINED',
        'Blocked by mcp-wicket (TOOL_QUARANTINED): Tool definition could not be hashed.',
        tool.id,
        'pin',
        req,
        roundMs(performance.now() - startTime),
        frozenArgs,
        tool.definitionHash,
      );
    }
    if (recomputedHash !== tool.definitionHash) {
      return this.#refuseEarly(
        receipt,
        'TOOL_QUARANTINED',
        'Blocked by mcp-wicket (TOOL_QUARANTINED): Cached tool definition hash does not match pin.',
        tool.id,
        'pin',
        req,
        roundMs(performance.now() - startTime),
        frozenArgs,
        tool.definitionHash,
      );
    }

    // -------------------------------------------------------------------------
    // Step 5 (Schema)
    // -------------------------------------------------------------------------
    const schemaCheck = this.#schemaValidator.validateInput(tool, frozenArgs);
    if (!schemaCheck.ok) {
      return this.#refuseEarly(
        receipt,
        'INVALID_ARGUMENTS',
        `Blocked by mcp-wicket (INVALID_ARGUMENTS): ${escapeForTerminal(schemaCheck.message)}`,
        tool.id,
        'schema',
        req,
        roundMs(performance.now() - startTime),
        frozenArgs,
        tool.definitionHash,
      );
    }

    // -------------------------------------------------------------------------
    // Step 6 (Secrets) - scan arguments without mutating frozenArgs
    // -------------------------------------------------------------------------
    const argSecrets = this.#redactor.findInArgs(frozenArgs);

    // -------------------------------------------------------------------------
    // Step 7 (Policy) - evaluate rules and combine with step 6; denied -> step 10
    // -------------------------------------------------------------------------
    const policyResult = await this.#policy.evaluate(tool.id, frozenArgs);
    const effective = combinePolicyWithSecrets(policyResult, argSecrets, this.#config.secrets.input);
    const evalMs = roundMs(performance.now() - startTime);

    if (effective.decision === 'deny') {
      const deniedArgs = this.#prepareAuditArgs(frozenArgs);
      const deniedDigest = await this.#computeAuditArgsDigest(frozenArgs).catch(() => undefined);
      await this.#writeDecisionBestEffort(
        buildDecisionRecord({
          receipt,
          tool: tool.id,
          decision: 'deny',
          code: 'POLICY_DENIED',
          rules: effective.matched,
          decidedBy: effective.decidedBy,
          decidingRules: effective.decidingRules,
          ...(deniedArgs === undefined ? {} : { args: deniedArgs }),
          ...(deniedDigest === undefined ? {} : { argsDigest: deniedDigest }),
          redactions: argSecrets,
          policy: this.#policy.hash,
          definition: tool.definitionHash,
          ...(req.connection.client === undefined ? {} : { client: req.connection.client }),
          evalMs,
        }),
      );
      return {
        kind: 'refused',
        code: 'POLICY_DENIED',
        message: formatPolicyDeniedMessage(effective),
        receipt,
      };
    }

    // -------------------------------------------------------------------------
    // Step 8 (Live pin) - verify live upstream pin BEFORE confirmation
    // -------------------------------------------------------------------------
    let livePin: VerifiedPin;
    try {
      livePin = await this.#catalog.ensureVerified(tool.id, req.signal);
    } catch (error) {
      const mapped = mapVerifyError(error);
      return this.#refuseEarly(
        receipt,
        mapped.code,
        mapped.message,
        tool.id,
        'pin',
        req,
        evalMs,
        frozenArgs,
        tool.definitionHash,
      );
    }

    const postVerifyTool = this.#catalog.resolveCanonical(tool.id);
    if (
      postVerifyTool === undefined ||
      postVerifyTool.state !== 'available' ||
      postVerifyTool.id !== tool.id ||
      livePin.tool !== tool.id ||
      postVerifyTool.definitionHash !== livePin.definitionHash
    ) {
      return this.#refuseEarly(
        receipt,
        'TOOL_QUARANTINED',
        'Blocked by mcp-wicket (TOOL_QUARANTINED): Tool definition changed or was quarantined.',
        tool.id,
        'pin',
        req,
        evalMs,
        frozenArgs,
        tool.definitionHash,
      );
    }

    if (livePin.definitionHash !== tool.definitionHash) {
      const lockOnChange = this.#config.lock?.onChange ?? 'block';
      if (lockOnChange !== 'warn' || postVerifyTool.definition === undefined) {
        return this.#refuseEarly(
          receipt,
          'TOOL_QUARANTINED',
          'Blocked by mcp-wicket (TOOL_QUARANTINED): Tool definition changed or was quarantined.',
          tool.id,
          'pin',
          req,
          evalMs,
          frozenArgs,
          tool.definitionHash,
        );
      }

      let liveRecomputedHash: string;
      try {
        liveRecomputedHash = this.#hasher.definition(postVerifyTool.definition);
      } catch {
        return this.#refuseEarly(
          receipt,
          'TOOL_QUARANTINED',
          'Blocked by mcp-wicket (TOOL_QUARANTINED): Live tool definition could not be hashed.',
          tool.id,
          'pin',
          req,
          evalMs,
          frozenArgs,
          livePin.definitionHash,
        );
      }
      if (liveRecomputedHash !== livePin.definitionHash) {
        return this.#refuseEarly(
          receipt,
          'TOOL_QUARANTINED',
          'Blocked by mcp-wicket (TOOL_QUARANTINED): Live tool definition hash does not match pin.',
          tool.id,
          'pin',
          req,
          evalMs,
          frozenArgs,
          livePin.definitionHash,
        );
      }

      const liveSchemaCheck = this.#schemaValidator.validateInput(postVerifyTool, frozenArgs);
      if (!liveSchemaCheck.ok) {
        return this.#refuseEarly(
          receipt,
          'INVALID_ARGUMENTS',
          `Blocked by mcp-wicket (INVALID_ARGUMENTS): ${escapeForTerminal(liveSchemaCheck.message)}`,
          tool.id,
          'schema',
          req,
          evalMs,
          frozenArgs,
          livePin.definitionHash,
        );
      }

      this.#logger?.log('warn', 'Tool definition changed under lock.on_change=warn', {
        receipt,
        tool: tool.id,
        previousDefinition: tool.definitionHash,
        liveDefinition: livePin.definitionHash,
      });
      tool = postVerifyTool;
    }

    // -------------------------------------------------------------------------
    // Step 9 (Confirm)
    // -------------------------------------------------------------------------
    let confirmOutcome: ConfirmOutcomeCode | undefined;
    let rememberSessionAfterAudit: { readonly key: SessionKey; readonly rules: readonly string[] } | undefined;

    if (effective.decision === 'confirm') {
      const confirmRules = effective.confirmRules;
      const confirmRuleIds = confirmRules.map((r) => r.id);
      const sessionKey: SessionKey = {
        tool: tool.id,
        definitionHash: livePin.definitionHash,
        policyHash: this.#policy.hash,
      };
      const canAsk = req.connection.canConfirm && !this.#headless;

      if (req.confirmation === undefined) {
        if (this.#headless) {
          return this.#writeDeniedConfirmAndRefuse(
            receipt,
            tool.id,
            livePin.definitionHash,
            effective,
            argSecrets,
            frozenArgs,
            req,
            evalMs,
            'CONFIRM_UNAVAILABLE',
            'unavailable',
            'Blocked by mcp-wicket (CONFIRM_UNAVAILABLE): Approval is required, but mcp-wicket is running in headless mode.',
          );
        } else if (
          isCoveredBySessionApprovals(this.#sessionApprovals, sessionKey, confirmRules, req.connection.transport)
        ) {
          confirmOutcome = 'session_remembered';
        } else if (!canAsk) {
          if (this.#config.confirm.unavailable === 'allow') {
            confirmOutcome = 'unavailable';
          } else {
            return this.#writeDeniedConfirmAndRefuse(
              receipt,
              tool.id,
              livePin.definitionHash,
              effective,
              argSecrets,
              frozenArgs,
              req,
              evalMs,
              'CONFIRM_UNAVAILABLE',
              'unavailable',
              'Blocked by mcp-wicket (CONFIRM_UNAVAILABLE): Approval is required, but this client cannot show confirmation prompts.',
            );
          }
        } else if (req.signal.aborted) {
          return this.#writeDeniedConfirmAndRefuse(
            receipt,
            tool.id,
            livePin.definitionHash,
            effective,
            argSecrets,
            frozenArgs,
            req,
            evalMs,
            'CONFIRM_DECLINED',
            'client_declined',
            'Blocked by mcp-wicket (CONFIRM_DECLINED): Confirmation timed out or was cancelled.',
          );
        } else {
          const prompt = buildConfirmPrompt({
            toolId: tool.id,
            definitionHash: livePin.definitionHash,
            policyHash: this.#policy.hash,
            confirmRules,
            frozenArgs,
            transport: req.connection.transport,
            redactor: this.#redactor,
          });
          return { kind: 'needs_confirmation', prompt };
        }
      } else {
        // Re-entry with verified ConfirmReply.
        const formattedArgs = formatConfirmArguments(frozenArgs, this.#redactor);
        const expectedAllowSessionPermitted = isAllowSessionPermitted(
          confirmRules,
          req.connection.transport,
          formattedArgs.allArgumentsShownCompletely,
        );
        const expectedCallDigest = computeCallDigest(tool.id, frozenArgs);

        const evaluation = evaluateConfirmReply({
          reply: req.confirmation,
          expectedCallDigest,
          expectedDefinitionHash: livePin.definitionHash,
          expectedPolicyHash: this.#policy.hash,
          expectedConfirmRules: confirmRuleIds,
          expectedAllowSessionPermitted,
          nonceStore: this.#nonceStore,
        });

        if (evaluation.kind === 'denied') {
          return this.#writeDeniedConfirmAndRefuse(
            receipt,
            tool.id,
            livePin.definitionHash,
            effective,
            argSecrets,
            frozenArgs,
            req,
            evalMs,
            'CONFIRM_DECLINED',
            evaluation.auditCode,
            evaluation.message,
          );
        }

        if (evaluation.kind === 'ask_again') {
          if (this.#headless) {
            return this.#writeDeniedConfirmAndRefuse(
              receipt,
              tool.id,
              livePin.definitionHash,
              effective,
              argSecrets,
              frozenArgs,
              req,
              evalMs,
              'CONFIRM_UNAVAILABLE',
              'unavailable',
              'Blocked by mcp-wicket (CONFIRM_UNAVAILABLE): Approval is required, but mcp-wicket is running in headless mode.',
            );
          } else if (!canAsk) {
            if (this.#config.confirm.unavailable === 'allow') {
              confirmOutcome = 'unavailable';
            } else {
              return this.#writeDeniedConfirmAndRefuse(
                receipt,
                tool.id,
                livePin.definitionHash,
                effective,
                argSecrets,
                frozenArgs,
                req,
                evalMs,
                'CONFIRM_UNAVAILABLE',
                'unavailable',
                'Blocked by mcp-wicket (CONFIRM_UNAVAILABLE): Approval is required, but this client cannot show confirmation prompts.',
              );
            }
          } else if (req.signal.aborted) {
            return this.#writeDeniedConfirmAndRefuse(
              receipt,
              tool.id,
              livePin.definitionHash,
              effective,
              argSecrets,
              frozenArgs,
              req,
              evalMs,
              'CONFIRM_DECLINED',
              'client_declined',
              'Blocked by mcp-wicket (CONFIRM_DECLINED): Confirmation timed out or was cancelled.',
            );
          } else {
            const prompt = buildConfirmPrompt({
              toolId: tool.id,
              definitionHash: livePin.definitionHash,
              policyHash: this.#policy.hash,
              confirmRules,
              frozenArgs,
              transport: req.connection.transport,
              redactor: this.#redactor,
              callDigest: expectedCallDigest,
              formattedArgs,
            });
            return { kind: 'needs_confirmation', prompt };
          }
        } else {
          // Approved!
          if (evaluation.rememberSession) {
            rememberSessionAfterAudit = { key: sessionKey, rules: confirmRuleIds };
          }
          confirmOutcome = evaluation.auditCode;
        }
      }
    }

    // -------------------------------------------------------------------------
    // Step 10 (Decision receipt) - failure denies with AUDIT_UNAVAILABLE and NEVER forwards
    // -------------------------------------------------------------------------
    let decisionAuditWritten = false;
    try {
      const auditArgs = this.#prepareAuditArgs(frozenArgs);
      const argsDigest = await this.#computeAuditArgsDigest(frozenArgs);
      const decisionRecord = buildDecisionRecord({
        receipt,
        tool: tool.id,
        decision: effective.decision,
        rules: effective.matched,
        decidedBy: effective.decidedBy,
        decidingRules: effective.decidingRules,
        ...(auditArgs === undefined ? {} : { args: auditArgs }),
        argsDigest,
        redactions: argSecrets,
        policy: this.#policy.hash,
        definition: livePin.definitionHash,
        ...(confirmOutcome === undefined ? {} : { confirm: confirmOutcome }),
        ...(req.connection.client === undefined ? {} : { client: req.connection.client }),
        evalMs,
      });
      await this.#audit.write(decisionRecord);
      decisionAuditWritten = true;
    } catch {
      this.#logger?.log('error', 'Failed to write decision audit receipt', { receipt, tool: tool.id });
      if (this.#config.audit.onFailure === 'deny') {
        return {
          kind: 'refused',
          code: 'AUDIT_UNAVAILABLE',
          message: 'Blocked by mcp-wicket (AUDIT_UNAVAILABLE): Failed to write audit receipt.',
          receipt,
        };
      }
    }

    if (decisionAuditWritten && rememberSessionAfterAudit !== undefined) {
      this.#sessionApprovals.remember(rememberSessionAfterAudit.key, rememberSessionAfterAudit.rules);
    }

    // -------------------------------------------------------------------------
    // Step 11 (Forward) - re-verify live pin AGAIN before calling upstream; never retry
    // -------------------------------------------------------------------------
    if (req.signal.aborted) {
      await this.#writeOutcomeBestEffort(
        buildOutcomeRecord({
          receipt,
          status: 'error',
          code: 'UPSTREAM_UNAVAILABLE',
          durationMs: 0,
        }),
      );
      return {
        kind: 'refused',
        code: 'UPSTREAM_UNAVAILABLE',
        message: 'Blocked by mcp-wicket (UPSTREAM_UNAVAILABLE): Call was aborted before sending.',
        receipt,
      };
    }

    let forwardPin: VerifiedPin;
    try {
      forwardPin = await this.#catalog.ensureVerified(tool.id, req.signal);
    } catch (error) {
      const mapped = mapVerifyError(error);
      await this.#writeOutcomeBestEffort(
        buildOutcomeRecord({
          receipt,
          status: mapped.code === 'TOOL_QUARANTINED' ? 'blocked' : 'error',
          code: mapped.code,
          durationMs: 0,
        }),
      );
      return { kind: 'refused', code: mapped.code, message: mapped.message, receipt };
    }

    const latestTool = this.#catalog.resolveCanonical(tool.id);
    if (
      latestTool === undefined ||
      latestTool.state === 'quarantined' ||
      forwardPin.tool !== tool.id ||
      forwardPin.definitionHash !== livePin.definitionHash ||
      forwardPin.definitionHash !== tool.definitionHash ||
      latestTool.definitionHash !== forwardPin.definitionHash
    ) {
      await this.#writeOutcomeBestEffort(
        buildOutcomeRecord({
          receipt,
          status: 'blocked',
          code: 'TOOL_QUARANTINED',
          durationMs: 0,
        }),
      );
      return {
        kind: 'refused',
        code: 'TOOL_QUARANTINED',
        message: 'Blocked by mcp-wicket (TOOL_QUARANTINED): Tool definition changed before forwarding.',
        receipt,
      };
    }

    const progressRedactions: RedactionCount[] = [];
    const onProgress = req.onProgress;
    const wrappedOnProgress =
      onProgress === undefined
        ? undefined
        : (update: ProgressUpdate): void => {
            try {
              const customRulesOnly = this.#config.secrets.results === 'allow';
              const redacted = this.#redactor.progress(
                tool.id,
                update,
                customRulesOnly ? { customRulesOnly: true } : undefined,
              );
              if (redacted.found.length > 0) {
                progressRedactions.push(...redacted.found);
                if (this.#config.secrets.results === 'deny') {
                  // Drop progress updates that contain secrets under secrets.results: deny (design 6.9).
                  return;
                }
              }
              onProgress(redacted.value);
            } catch {
              // Never fail or crash on a bad progress notification.
            }
          };

    const callStart = performance.now();
    markForwarded();
    let rawResult: UpstreamResult;
    try {
      rawResult = await this.#upstream.call(tool, frozenArgs, {
        pin: forwardPin,
        signal: req.signal,
        ...(wrappedOnProgress === undefined ? {} : { onProgress: wrappedOnProgress }),
      });
    } catch (error) {
      const durationMs = roundMs(performance.now() - callStart);
      return this.#handleUpstreamError(tool.id, error, receipt, durationMs, progressRedactions);
    }

    const durationMs = roundMs(performance.now() - callStart);

    // -------------------------------------------------------------------------
    // Step 12 (Redact) - size check, result redaction, secrets.results: deny, outputSchema
    // -------------------------------------------------------------------------
    const rawSize = measureJsonBytes(rawResult, this.#config.limits.maxResultBytes);
    if (!rawSize.ok) {
      await this.#writeOutcomeBestEffort(
        buildOutcomeRecord({
          receipt,
          status: 'blocked',
          code: 'RESULT_BLOCKED',
          durationMs,
          redactions: mergeRedactionCounts(progressRedactions),
        }),
      );
      return {
        kind: 'refused',
        code: 'RESULT_BLOCKED',
        message:
          'Blocked by mcp-wicket (RESULT_BLOCKED): Upstream result exceeded maximum size limit. The upstream tool has already executed.',
        receipt,
      };
    }

    const customRulesOnly = this.#config.secrets.results === 'allow';
    const redacted = this.#redactor.result(tool.id, rawResult, customRulesOnly ? { customRulesOnly: true } : undefined);
    const resultRedactions = redacted.found;
    const unscanned = redacted.unscanned;
    if (this.#config.secrets.results === 'deny' && redacted.found.length > 0) {
      await this.#writeOutcomeBestEffort(
        buildOutcomeRecord({
          receipt,
          status: 'blocked',
          code: 'RESULT_BLOCKED',
          durationMs,
          resultBytes: rawSize.bytes,
          redactions: mergeRedactionCounts(progressRedactions, redacted.found),
          unscanned,
        }),
      );
      return {
        kind: 'refused',
        code: 'RESULT_BLOCKED',
        message:
          'Blocked by mcp-wicket (RESULT_BLOCKED): Upstream result contained a secret. The upstream tool has already executed.',
        receipt,
      };
    }
    const finalResult = redacted.value;

    const mergedRedactions = mergeRedactionCounts(progressRedactions, resultRedactions);
    const finalSize = measureJsonBytes(finalResult, this.#config.limits.maxResultBytes);
    if (!finalSize.ok) {
      await this.#writeOutcomeBestEffort(
        buildOutcomeRecord({
          receipt,
          status: 'blocked',
          code: 'RESULT_BLOCKED',
          durationMs,
          redactions: mergedRedactions,
          unscanned,
        }),
      );
      return {
        kind: 'refused',
        code: 'RESULT_BLOCKED',
        message:
          'Blocked by mcp-wicket (RESULT_BLOCKED): Redacted upstream result exceeded maximum size limit. The upstream tool has already executed.',
        receipt,
      };
    }

    if (finalResult.structuredContent !== undefined) {
      const value = finalResult.structuredContent;
      const validation =
        this.#schemaValidator.validateOutputDetailed?.(tool, value) ??
        (this.#schemaValidator.validateOutput(tool, value) ? 'ok' : 'invalid');
      if (validation !== 'ok') {
        await this.#writeOutcomeBestEffort(
          buildOutcomeRecord({
            receipt,
            status: 'blocked',
            code: 'RESULT_BLOCKED',
            durationMs,
            resultBytes: finalSize.bytes,
            redactions: mergedRedactions,
            unscanned,
          }),
        );
        return {
          kind: 'refused',
          code: 'RESULT_BLOCKED',
          message:
            validation === 'limit'
              ? 'Blocked by mcp-wicket (RESULT_BLOCKED): Upstream structuredContent exceeded a structural limit. The upstream tool has already executed.'
              : 'Blocked by mcp-wicket (RESULT_BLOCKED): Upstream structuredContent failed output schema validation after redaction. The upstream tool has already executed.',
          receipt,
        };
      }
    }

    // -------------------------------------------------------------------------
    // Step 13 (Outcome receipt) - failure logged to stderr without erasing result
    // -------------------------------------------------------------------------
    await this.#writeOutcomeBestEffort(
      buildOutcomeRecord({
        receipt,
        status: finalResult.isError === true ? 'error' : 'ok',
        durationMs,
        resultBytes: finalSize.bytes,
        redactions: mergedRedactions,
        ...(unscanned ? { unscanned: true } : {}),
      }),
    );

    return {
      kind: 'result',
      result: finalResult,
      receipt,
    };
  }

  async #writeDeniedConfirmAndRefuse(
    receipt: string,
    toolId: string,
    definitionHash: string,
    effective: EffectiveDecision,
    argSecrets: readonly RedactionCount[],
    frozenArgs: JsonObject,
    req: ExecuteRequest,
    evalMs: number,
    code: 'CONFIRM_UNAVAILABLE' | 'CONFIRM_DECLINED',
    confirmCode: ConfirmOutcomeCode,
    message: string,
  ): Promise<PipelineResult> {
    const auditArgs = this.#prepareAuditArgs(frozenArgs);
    const argsDigest = await this.#computeAuditArgsDigest(frozenArgs).catch(() => undefined);
    await this.#writeDecisionBestEffort(
      buildDecisionRecord({
        receipt,
        tool: toolId,
        decision: 'deny',
        code,
        rules: effective.matched,
        decidedBy: effective.decidedBy,
        decidingRules: effective.decidingRules,
        ...(auditArgs === undefined ? {} : { args: auditArgs }),
        ...(argsDigest === undefined ? {} : { argsDigest }),
        redactions: argSecrets,
        policy: this.#policy.hash,
        definition: definitionHash,
        confirm: confirmCode,
        ...(req.connection.client === undefined ? {} : { client: req.connection.client }),
        evalMs,
      }),
    );
    return { kind: 'refused', code, message, receipt };
  }

  async #handleUpstreamError(
    toolId: CatalogTool['id'],
    error: unknown,
    receipt: string,
    durationMs: number,
    progressRedactions: readonly RedactionCount[],
  ): Promise<PipelineResult> {
    if (error instanceof WicketError) {
      if (error.code === 'UPSTREAM_ERROR') {
        const rawMessage = error.unsafeUpstream?.message ?? 'Upstream tool returned an error.';
        const safeData = coerceSafeErrorData(error.unsafeUpstream?.data);
        const redactedErr = this.#redactor.error(toolId, {
          message: rawMessage,
          ...(safeData === undefined ? {} : { data: safeData }),
        });
        const merged = mergeRedactionCounts(progressRedactions, redactedErr.found);

        if (this.#config.secrets.results === 'deny' && redactedErr.found.length > 0) {
          await this.#writeOutcomeBestEffort(
            buildOutcomeRecord({
              receipt,
              status: 'blocked',
              code: 'RESULT_BLOCKED',
              durationMs,
              redactions: merged,
            }),
          );
          return {
            kind: 'refused',
            code: 'RESULT_BLOCKED',
            message:
              'Blocked by mcp-wicket (RESULT_BLOCKED): Upstream error contained a secret. The upstream tool may have already executed.',
            receipt,
          };
        }

        const safeText = escapeControlAndInvisible(redactedErr.value.message, { preserveNewlinesAndTabs: false });
        const dataSuffix =
          redactedErr.value.data === undefined
            ? ''
            : ` Data: ${escapeControlAndInvisible(JSON.stringify(redactedErr.value.data), { preserveNewlinesAndTabs: false })}`;
        const message = `Upstream tool error (UPSTREAM_ERROR; the action may have already happened): ${safeText}${dataSuffix}`;

        await this.#writeOutcomeBestEffort(
          buildOutcomeRecord({
            receipt,
            status: 'error',
            code: 'UPSTREAM_ERROR',
            durationMs,
            redactions: merged,
          }),
        );
        return { kind: 'refused', code: 'UPSTREAM_ERROR', message, receipt };
      }

      if (
        error.code === 'TOOL_QUARANTINED' ||
        error.code === 'UPSTREAM_UNAVAILABLE' ||
        error.code === 'UPSTREAM_AUTH_REQUIRED'
      ) {
        const mapped = mapVerifyError(error);
        await this.#writeOutcomeBestEffort(
          buildOutcomeRecord({
            receipt,
            status: mapped.code === 'TOOL_QUARANTINED' ? 'blocked' : 'error',
            code: mapped.code,
            durationMs,
            redactions: mergeRedactionCounts(progressRedactions),
          }),
        );
        return { kind: 'refused', code: mapped.code, message: mapped.message, receipt };
      }

      if (error.code === 'UPSTREAM_OUTCOME_UNKNOWN') {
        await this.#writeOutcomeBestEffort(
          buildOutcomeRecord({
            receipt,
            status: 'unknown',
            code: 'UPSTREAM_OUTCOME_UNKNOWN',
            durationMs,
            redactions: mergeRedactionCounts(progressRedactions),
          }),
        );
        return {
          kind: 'refused',
          code: 'UPSTREAM_OUTCOME_UNKNOWN',
          message:
            'Upstream call timed out or disconnected after sending (UPSTREAM_OUTCOME_UNKNOWN). The action may have already happened; do not blindly retry.',
          receipt,
        };
      }
    }

    await this.#writeOutcomeBestEffort(
      buildOutcomeRecord({
        receipt,
        status: 'unknown',
        code: 'UPSTREAM_OUTCOME_UNKNOWN',
        durationMs,
        redactions: mergeRedactionCounts(progressRedactions),
      }),
    );
    return {
      kind: 'refused',
      code: 'UPSTREAM_OUTCOME_UNKNOWN',
      message:
        'Upstream call failed after sending (UPSTREAM_OUTCOME_UNKNOWN). The action may have already happened; do not blindly retry.',
      receipt,
    };
  }
}

/** Creates the 13-step `CallPipeline` implementing `src/contracts/ports.ts`. */
export function createCallPipeline(options: CallPipelineOptions): ManagedCallPipeline {
  return new CallPipelineImpl(options);
}
