/**
 * JSON, tool, policy and pipeline result types.
 * Frozen after M0 (docs/design.md section 7.1). Types only, no SDK imports.
 */

export type Json = null | boolean | number | string | readonly Json[] | { readonly [k: string]: Json };
export type JsonObject = { readonly [k: string]: Json };

/** Built only by catalog/names.ts. */
export type CanonicalToolId = string & { readonly __brand: 'CanonicalToolId' };

export interface ToolDefinition {
  readonly name: string;
  readonly title?: string;
  readonly description?: string;
  readonly inputSchema: JsonObject;
  readonly outputSchema?: JsonObject;
  readonly annotations?: JsonObject;
}

export type QuarantineReason = 'new' | 'changed' | 'invalid_name' | 'invalid_schema' | 'launch_changed';

export interface CatalogTool {
  readonly id: CanonicalToolId;
  readonly server: string;
  /** The pinned definition. Undefined until it is loaded from the cache or the server. */
  readonly definition?: ToolDefinition;
  readonly definitionHash: string;
  readonly state: 'available' | 'quarantined';
  readonly quarantineReason?: QuarantineReason;
  /** Copied from the server's config, so the schema check needs no config lookup. */
  readonly allowUnknownArguments: boolean;
}

export type Decision = 'allow' | 'confirm' | 'deny';

export interface RuleTrace {
  readonly rule: string;
  readonly effect: 'allow' | 'confirm' | 'deny' | 'require';
  readonly outcome: 'matched' | 'not_matched' | 'satisfied' | 'failed' | 'unclear';
  /** Must not contain raw argument values. */
  readonly detail?: string;
}

/** A rule ID, or the reserved entries "default" and "secrets.input". */
export interface ConfirmRequirement {
  readonly id: string;
  readonly remember: 'none' | 'session';
  readonly reason?: string;
}

export interface PolicyResult {
  readonly decision: Decision;
  /** All rules of the winning step, sorted by UTF-16 code units. Never empty. */
  readonly decidingRules: readonly string[];
  /** Always decidingRules[0]. For display only. */
  readonly decidedBy: string;
  /** All matching rules of any effect, sorted the same way. */
  readonly matched: readonly string[];
  readonly reason?: string;
  /** Every requirement that must be satisfied, sorted by id. Empty unless decision is "confirm". */
  readonly confirmRules: readonly ConfirmRequirement[];
  readonly trace: readonly RuleTrace[];
}

export interface UpstreamResult {
  readonly content: readonly JsonObject[];
  readonly structuredContent?: Json;
  readonly isError?: boolean;
  readonly _meta?: JsonObject;
}

export interface ProgressUpdate {
  readonly progress: number;
  readonly total?: number;
  readonly message?: string;
}
