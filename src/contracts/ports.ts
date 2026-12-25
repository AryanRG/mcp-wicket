/**
 * Interfaces between lanes.
 * Frozen after M0 (docs/design.md section 7.1). Types only, no SDK imports.
 */
import type { ConfiguredValue, ServerConfig } from './config.js';
import type { ConfirmPrompt, ConfirmReply } from './confirm.js';
import type { WicketErrorCode } from './errors.js';
import type {
  CanonicalToolId,
  CatalogTool,
  Decision,
  Json,
  JsonObject,
  PolicyResult,
  ProgressUpdate,
  ToolDefinition,
  UpstreamResult,
} from './types.js';

/** Proof that a live definition matched the lockfile on one connection generation. */
export interface VerifiedPin {
  readonly tool: CanonicalToolId;
  readonly definitionHash: string;
  readonly generation: number;
}

export interface Catalog {
  /** Names on the current surface only: direct mode, or "expose" entries. Never normalizes. */
  resolveExposed(name: string): CatalogTool | undefined;
  /** Canonical IDs only. Used by wicket_call. Never normalizes. */
  resolveCanonical(id: string): CatalogTool | undefined;
  /**
   * Connects if needed, lists live tools and compares them with the lockfile.
   * Shares one attempt between concurrent callers. Throws WicketError with
   * TOOL_QUARANTINED, UPSTREAM_UNAVAILABLE or UPSTREAM_AUTH_REQUIRED.
   */
  ensureVerified(tool: CanonicalToolId, signal: AbortSignal): Promise<VerifiedPin>;
  list(): readonly CatalogTool[];
  onVisibleChange(listener: () => void): () => void;
}

export interface UpstreamCaller {
  /**
   * Refuses before sending if pin.generation is no longer current.
   * Throws WicketError; for UPSTREAM_ERROR it carries the raw message and data,
   * which only the pipeline may read, in order to redact them.
   */
  call(
    tool: CatalogTool,
    args: JsonObject,
    opts: {
      readonly pin: VerifiedPin;
      readonly signal: AbortSignal;
      readonly onProgress?: (p: ProgressUpdate) => void;
    },
  ): Promise<UpstreamResult>;
}

export interface PolicyEngine {
  readonly hash: string;
  evaluate(tool: CanonicalToolId, args: JsonObject): Promise<PolicyResult>;
  /** Argument-free hint, used to hide tools and label search results. */
  outlook(tool: CanonicalToolId): Decision | 'conditional';
}

export interface DefinitionHasher {
  /** SHA-256 of the RFC 8785 form, as "sha256:<hex>". */
  definition(def: ToolDefinition): string;
  launch(server: ServerConfig): string;
  text(value: string): string;
}

export interface PinnedServer {
  readonly launch: string;
  readonly instructions?: string;
  readonly tools: ReadonlyMap<string, PinnedTool>;
}

export interface PinnedTool {
  readonly definition: string;
  readonly description?: string;
  readonly inputSchema: string;
}

export interface PinStore {
  server(id: string): PinnedServer | undefined;
}

export interface Lockfile extends PinStore {
  diff(live: ReadonlyMap<string, LiveServer>): readonly LockChange[];
  /** Writes only accepted changes, atomically. */
  write(accepted: readonly LockChange[]): Promise<void>;
}

export interface LiveServer {
  readonly config: ServerConfig;
  readonly instructions?: string;
  readonly tools: readonly ToolDefinition[];
}

export interface LockChange {
  readonly server: string;
  readonly tool?: string;
  readonly kind: 'added' | 'changed' | 'removed' | 'launch' | 'instructions';
  /** Escaped for terminals. */
  readonly display: string;
  readonly warnings: readonly string[];
}

export interface SchemaValidator {
  /** Used by the catalog to quarantine tools whose schema cannot be compiled. */
  check(schema: JsonObject): { readonly ok: true } | { readonly ok: false; readonly reason: string };
  validateInput(
    tool: CatalogTool,
    args: JsonObject,
  ): { readonly ok: true } | { readonly ok: false; readonly message: string };
  validateOutput(tool: CatalogTool, value: Json): boolean;
}

export interface RedactionCount {
  readonly type: string;
  readonly count: number;
}

export interface Redacted<T> {
  readonly value: T;
  readonly found: readonly RedactionCount[];
  readonly unscanned: boolean;
}

export interface RedactOptions {
  /**
   * When true, disable built-in secret detectors (known values, known formats, entropy)
   * while still running explicit `effect: redact` policy rules and tracking binary unscanned items.
   */
  readonly customRulesOnly?: boolean;
}

export interface Redactor {
  /** For logs, dialogs and receipts. Always active. */
  text(value: string): Redacted<string>;
  args(value: JsonObject): Redacted<JsonObject>;
  /** For data on its way to the model. Applies redact rules for the tool. */
  result(tool: CanonicalToolId, value: UpstreamResult, options?: RedactOptions): Redacted<UpstreamResult>;
  progress(tool: CanonicalToolId, value: ProgressUpdate, options?: RedactOptions): Redacted<ProgressUpdate>;
  error(tool: CanonicalToolId, value: { message: string; data?: Json }): Redacted<{ message: string; data?: Json }>;
  /** Step 6 of the pipeline. */
  findInArgs(value: JsonObject): readonly RedactionCount[];
}

export type RedactorFactory = (values: readonly ConfiguredValue[]) => Redactor;

export interface AuditWriter {
  /** Resolves after the record is written. Rejects if it could not be written. */
  write(record: AuditRecord): Promise<void>;
  newReceiptId(): string;
}

export type AuditRecord = {
  readonly v: 1;
  readonly event: 'decision' | 'outcome' | 'confirm_state_rejected';
  readonly receipt: string;
  readonly ts: string;
} & { readonly [k: string]: Json };

export type CallTarget =
  { readonly kind: 'exposed'; readonly name: string } | { readonly kind: 'canonical'; readonly id: string };

export type PipelineResult =
  | { readonly kind: 'result'; readonly result: UpstreamResult; readonly receipt: string }
  | {
      readonly kind: 'refused';
      readonly code: WicketErrorCode;
      readonly message: string;
      readonly receipt: string;
    }
  | { readonly kind: 'needs_confirmation'; readonly prompt: ConfirmPrompt };

export interface CallPipeline {
  execute(req: {
    readonly target: CallTarget;
    readonly args: unknown;
    readonly connection: {
      readonly transport: 'stdio' | 'http';
      readonly canConfirm: boolean;
      readonly client?: { readonly name: string; readonly version?: string };
    };
    readonly confirmation?: ConfirmReply;
    readonly signal: AbortSignal;
    /** Receives only redacted updates. */
    readonly onProgress?: (p: ProgressUpdate) => void;
  }): Promise<PipelineResult>;
}

/** Runs outside policy/, so that policy/ stays free of processes and WebAssembly. */
export interface SqlParser {
  /** "unclear" covers exceptions, traps, timeouts and worker exits. */
  parse(
    sql: string,
  ): Promise<{ readonly ok: true; readonly ast: Json } | { readonly ok: false; readonly reason: 'syntax' | 'unclear' }>;
}

/** The only filesystem access that policy/ has. */
export interface PathInspector {
  inspect(
    path: string,
  ): Promise<
    | { readonly kind: 'missing' }
    | { readonly kind: 'entry' }
    | { readonly kind: 'symlink'; readonly target: string }
    | { readonly kind: 'error' }
  >;
}

export interface Logger {
  /** Fields are redacted before output. Writes to stderr only. */
  log(level: 'error' | 'warn' | 'info' | 'debug', message: string, fields?: JsonObject): void;
}
