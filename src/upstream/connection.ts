/**
 * Single upstream MCP server connection (design 5.2, 5.7, 5.8, 5.9).
 *
 * State machine:
 *   idle -> connecting -> verifying -> ready -> closing -> closed
 *                |             |          |
 *                v             v          v
 *             backoff <--------+----------+
 *                |
 *                v
 *              failed (circuit open)
 *
 * Invariants:
 * - Stdio sessions never use SDK `mode: 'auto'`. They use `probeStdioEra` on a
 *   disposable child, then connect a fresh session child with `prior`.
 * - Era verdicts are cached only after the session connection succeeds.
 * - Tool calls are never retried once sent.
 * - Calls verify `pin.generation === currentGeneration` before sending.
 * - HTTP redirects are never followed (`redirect: 'error'`).
 * - HTTP 401 and 403 insufficient_scope map to UPSTREAM_AUTH_REQUIRED and open
 *   the circuit immediately.
 */
import {
  Client,
  ProtocolError,
  SdkError,
  SdkErrorCode,
  SdkHttpError,
  StreamableHTTPClientTransport,
  UnsupportedProtocolVersionError,
} from '@modelcontextprotocol/client';
import type { DiscoverResult, Tool, Transport, jsonSchemaValidator } from '@modelcontextprotocol/client';

import type { ServerConfig } from '../contracts/config.js';
import { WicketError } from '../contracts/errors.js';
import type { DefinitionHasher, Logger, Redactor, VerifiedPin } from '../contracts/ports.js';
import type {
  CatalogTool,
  Json,
  JsonObject,
  ProgressUpdate,
  ToolDefinition,
  UpstreamResult,
} from '../contracts/types.js';
import { VERSION } from '../version.js';
import type { EraCache } from './era-cache.js';
import {
  DEFAULT_PROBE_TIMEOUT_MS,
  classifyAuthError,
  createAuthObservingFetch,
  createSdkLogger,
  formatAuthRequiredMessage,
  probeStdioEra,
} from './era-probe.js';
import type { AuthChallengeInfo, EraVerdict } from './era-probe.js';
import { ListChangeWatcher } from './list-changes.js';
import type { ListChangeReason } from './list-changes.js';
import { DEFAULT_MAX_MESSAGE_BYTES, WicketStdioTransport, escapeControlChars } from './stdio-transport.js';

export type UpstreamState = 'idle' | 'connecting' | 'verifying' | 'ready' | 'backoff' | 'failed' | 'closing' | 'closed';

export type UpstreamFailureReason = 'auth_required' | 'circuit_open' | 'error';

export interface OfferedCapabilities {
  readonly toolsListChanged: boolean;
  readonly resources: boolean;
  readonly prompts: boolean;
  readonly completions: boolean;
}

export interface SchemaLimitViolation {
  readonly tool: string;
  readonly reason: 'schema_too_large' | 'nesting_too_deep';
}

export interface UpstreamSnapshot {
  readonly serverId: string;
  readonly generation: number;
  readonly era: 'modern' | 'legacy';
  readonly staleLegacyVerdict: boolean;
  readonly instructions?: string;
  readonly tools: readonly ToolDefinition[];
  readonly capabilities: OfferedCapabilities;
  readonly schemaLimitViolations: readonly SchemaLimitViolation[];
}

export interface UpstreamStatus {
  readonly serverId: string;
  readonly state: UpstreamState;
  readonly generation: number;
  readonly era?: 'modern' | 'legacy';
  readonly staleLegacyVerdict: boolean;
  readonly reason?: UpstreamFailureReason;
  /** Remaining backoff or circuit cooldown. Absent for permanent authentication failures. */
  readonly retryAfterMs?: number;
  /** A background refresh must not postpone the expired idle deadline. */
  readonly idleShutdownPending?: boolean;
  readonly capabilities?: OfferedCapabilities;
  readonly droppedNonJsonLines: number;
}

export interface UpstreamConnectionOptions {
  readonly config: ServerConfig;
  readonly hasher: DefinitionHasher;
  readonly eraCache?: EraCache;
  readonly refreshMs?: number;
  readonly maxMessageBytes?: number;
  readonly probeTimeoutMs?: number;
  readonly stdinGraceMs?: number;
  readonly termGraceMs?: number;
  readonly killWaitMs?: number;
  readonly baseEnv?: Readonly<Record<string, string | undefined>>;
  readonly cwd?: string;
  readonly baseBackoffMs?: number;
  readonly maxBackoffMs?: number;
  readonly failureWindowMs?: number;
  readonly circuitThreshold?: number;
  readonly circuitOpenMs?: number;
  readonly listenBackoffMs?: number;
  readonly listenMaxBackoffMs?: number;
  readonly jsonSchemaValidator?: jsonSchemaValidator;
  readonly now?: () => number;
  readonly random?: () => number;
  readonly logger?: Logger;
  readonly redactor?: Redactor;
  readonly onToolsChanged?: (serverId: string, reason: ListChangeReason) => void | Promise<void>;
  /** Optional verification callback invoked during the verifying state before becoming ready. */
  readonly onVerify?: (snapshot: UpstreamSnapshot) => boolean | undefined | Promise<boolean | undefined>;
}

export const MAX_LIST_PAGES = 50;
export const MAX_TOOLS_PER_SERVER = 2_000;
export const MAX_INPUT_SCHEMA_BYTES = 64 * 1024;
export const MAX_JSON_NESTING_DEPTH = 32;

const DEFAULT_REFRESH_MS = 10 * 60 * 1000;
const DEFAULT_BASE_BACKOFF_MS = 1_000;
const DEFAULT_MAX_BACKOFF_MS = 30_000;
const DEFAULT_FAILURE_WINDOW_MS = 120_000;
const DEFAULT_CIRCUIT_THRESHOLD = 5;
const DEFAULT_CIRCUIT_OPEN_MS = 60_000;
const UNSUPPORTED_PROTOCOL_VERSION_CODE = -32022;
const MAX_REDACTION_INPUT_CHARS = 4_096;
const MAX_DEBUG_PREVIEW_CHARS = 256;
const MAX_FAILURE_DETAIL_CHARS = 512;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Iterative JSON nesting depth check; returns true if depth exceeds maxDepth. */
export function exceedsJsonDepth(value: unknown, maxDepth: number): boolean {
  const stack: { node: unknown; depth: number }[] = [{ node: value, depth: 0 }];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === undefined) break;
    const { node, depth } = current;
    if (typeof node !== 'object' || node === null) continue;
    if (depth >= maxDepth) return true;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        stack.push({ node: node[i], depth: depth + 1 });
      }
    } else {
      for (const child of Object.values(node as Record<string, unknown>)) {
        stack.push({ node: child, depth: depth + 1 });
      }
    }
  }
  return false;
}

/** Projects a raw SDK tool into the six pinned fields (design 5.6). */
function projectTool(raw: Tool): ToolDefinition {
  const inputSchema = isPlainObject(raw.inputSchema)
    ? (raw.inputSchema as JsonObject)
    : ({ type: 'object' } as JsonObject);
  return {
    name: raw.name,
    ...(typeof raw.title === 'string' ? { title: raw.title } : {}),
    ...(typeof raw.description === 'string' ? { description: raw.description } : {}),
    inputSchema,
    ...(isPlainObject(raw.outputSchema) ? { outputSchema: raw.outputSchema as JsonObject } : {}),
    ...(isPlainObject(raw.annotations) ? { annotations: raw.annotations as JsonObject } : {}),
  };
}

function hasStaticAuthorizationHeader(config: ServerConfig): boolean {
  if (config.transport !== 'http') return false;
  return Object.keys(config.headers).some((name) => name.toLowerCase() === 'authorization');
}

function isStaleModernPriorFailure(error: unknown): boolean {
  if (error instanceof UnsupportedProtocolVersionError) return true;
  if (error instanceof SdkHttpError && error.status === 400) return true;
  if (error instanceof SdkError) {
    return error.code === SdkErrorCode.EraNegotiationFailed || error.code === SdkErrorCode.ConnectionClosed;
  }
  if (error instanceof ProtocolError) {
    // -32022 unsupported protocol version, -32600 invalid request (e.g. before initialize), -32601 method not found.
    return error.code === UNSUPPORTED_PROTOCOL_VERSION_CODE || error.code === -32600 || error.code === -32601;
  }
  return false;
}

function extractCapabilities(client: Client, discover?: DiscoverResult): OfferedCapabilities {
  const caps = client.getServerCapabilities() ?? discover?.capabilities;
  return {
    toolsListChanged: caps?.tools?.listChanged === true,
    resources: caps?.resources !== undefined,
    prompts: caps?.prompts !== undefined,
    completions: caps?.completions !== undefined,
  };
}

function toUpstreamResult(raw: Record<string, unknown>): UpstreamResult {
  const contentRaw = raw['content'];
  const content: JsonObject[] = Array.isArray(contentRaw)
    ? contentRaw.filter((item): item is JsonObject => isPlainObject(item))
    : [];
  const structuredContent = raw['structuredContent'];
  const isError = raw['isError'];
  const meta = raw['_meta'];
  return {
    content,
    ...(structuredContent !== undefined ? { structuredContent: structuredContent as Json } : {}),
    ...(typeof isError === 'boolean' ? { isError } : {}),
    ...(isPlainObject(meta) ? { _meta: meta as JsonObject } : {}),
  };
}

const REJECTING_SDK_JSON_SCHEMA_VALIDATOR: jsonSchemaValidator = {
  getValidator() {
    throw new Error('SDK outputSchema validation is disabled; CallPipeline validates outputSchema after redaction.');
  },
};

function toSdkToolDefinition(tool: ToolDefinition): Tool {
  return {
    name: tool.name,
    ...(tool.title !== undefined ? { title: tool.title } : {}),
    ...(tool.description !== undefined ? { description: tool.description } : {}),
    inputSchema: tool.inputSchema as Tool['inputSchema'],
    ...(tool.annotations !== undefined ? { annotations: tool.annotations as NonNullable<Tool['annotations']> } : {}),
  };
}

export class UpstreamConnection {
  private readonly options: UpstreamConnectionOptions;
  private readonly now: () => number;
  private readonly random: () => number;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly failureWindowMs: number;
  private readonly circuitThreshold: number;
  private readonly circuitOpenMs: number;
  private readonly refreshMs: number;
  private readonly closeController = new AbortController();

  private _state: UpstreamState = 'idle';
  private _generation = 0;
  private _era: 'modern' | 'legacy' | undefined;
  private _staleLegacyVerdict = false;
  private _reason: UpstreamFailureReason | undefined;
  private _authMessage: string | undefined;
  private _capabilities: OfferedCapabilities | undefined;
  private _lastSnapshot: UpstreamSnapshot | undefined;
  private _lastDroppedLines = 0;

  private client: Client | undefined;
  private transport: WicketStdioTransport | StreamableHTTPClientTransport | undefined;
  private watcher: ListChangeWatcher | undefined;
  private observedAuthChallenge: AuthChallengeInfo | undefined;

  private connectPromise: Promise<UpstreamSnapshot> | undefined;
  private refreshPromise: Promise<UpstreamSnapshot> | undefined;
  private closePromise: Promise<void> | undefined;
  private idleTimer: ReturnType<typeof setTimeout> | undefined;
  private idleExpiredDuringRefresh = false;
  private callsWaitingForRefresh = 0;
  private inFlightCalls = 0;

  private failureTimestamps: number[] = [];
  private consecutiveFailures = 0;
  private backoffUntil = 0;
  private circuitOpenUntil = 0;

  constructor(options: UpstreamConnectionOptions) {
    this.options = options;
    this.now = options.now ?? (() => Date.now());
    this.random = options.random ?? (() => Math.random());
    this.baseBackoffMs = options.baseBackoffMs ?? DEFAULT_BASE_BACKOFF_MS;
    this.maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
    this.failureWindowMs = options.failureWindowMs ?? DEFAULT_FAILURE_WINDOW_MS;
    this.circuitThreshold = options.circuitThreshold ?? DEFAULT_CIRCUIT_THRESHOLD;
    this.circuitOpenMs = options.circuitOpenMs ?? DEFAULT_CIRCUIT_OPEN_MS;
    this.refreshMs = options.refreshMs ?? DEFAULT_REFRESH_MS;
  }

  get serverId(): string {
    return this.options.config.id;
  }

  get config(): ServerConfig {
    return this.options.config;
  }

  get state(): UpstreamState {
    return this._state;
  }

  get generation(): number {
    return this._generation;
  }

  get lastSnapshot(): UpstreamSnapshot | undefined {
    return this._lastSnapshot;
  }

  /** Direct child process group ID for stdio upstreams, or null. */
  get pgid(): number | null {
    if (this.transport instanceof WicketStdioTransport) return this.transport.pid;
    return null;
  }

  status(): UpstreamStatus {
    const retryAt =
      this._state === 'backoff'
        ? this.backoffUntil
        : this._state === 'failed' && this._reason === 'circuit_open'
          ? this.circuitOpenUntil
          : undefined;
    const dropped =
      this.transport instanceof WicketStdioTransport ? this.transport.droppedNonJsonLines : this._lastDroppedLines;
    return {
      serverId: this.serverId,
      state: this._state,
      generation: this._generation,
      ...(this._era !== undefined ? { era: this._era } : {}),
      staleLegacyVerdict: this._staleLegacyVerdict,
      ...(this._reason !== undefined ? { reason: this._reason } : {}),
      ...(retryAt !== undefined ? { retryAfterMs: Math.max(0, retryAt - this.now()) } : {}),
      ...(this.idleShutdownPending ? { idleShutdownPending: true } : {}),
      ...(this._capabilities !== undefined ? { capabilities: this._capabilities } : {}),
      droppedNonJsonLines: dropped,
    };
  }

  /**
   * Connects if needed, lists tools, and runs verification.
   * Concurrent calls coalesce onto one in-flight connection attempt.
   */
  async ensureReady(
    opts: { readonly signal?: AbortSignal; readonly forceProbe?: boolean } = {},
  ): Promise<UpstreamSnapshot> {
    if (this._state === 'closing' || this._state === 'closed') {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is closed.`);
    }
    if (this._state === 'ready' && this._lastSnapshot !== undefined && opts.forceProbe !== true) {
      if (this.refreshPromise !== undefined) return this.refreshPromise;
      return this._lastSnapshot;
    }
    if (this.connectPromise !== undefined) {
      return this.connectPromise;
    }

    this.checkCircuitAndBackoff();

    const attempt = this.connectAndVerify(opts);
    this.connectPromise = attempt;
    try {
      return await attempt;
    } finally {
      if (this.connectPromise === attempt) {
        this.connectPromise = undefined;
      }
    }
  }

  /**
   * Re-lists tools on a connected server and runs verification.
   * Bumps generation before onVerify when tool definitions changed, or after
   * onVerify if it reports changes when definitions were otherwise unchanged.
   */
  async refresh(signal?: AbortSignal): Promise<UpstreamSnapshot> {
    if (this.isClosingOrClosed()) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is closed.`);
    }
    if (this.refreshPromise !== undefined) return this.refreshPromise;
    if (this.client === undefined || this._state !== 'ready') {
      return this.ensureReady(signal !== undefined ? { signal } : {});
    }

    const client = this.client;
    const era = this._era ?? 'legacy';
    const staleLegacyVerdict = this._staleLegacyVerdict;
    const capabilities = this._capabilities ?? extractCapabilities(client);
    const combinedSignal = this.combineWithCloseSignal(signal);

    const run = (async (): Promise<UpstreamSnapshot> => {
      if (this.isClosingOrClosed()) {
        throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is closed.`);
      }
      this._state = 'verifying';
      try {
        const listed = await this.fetchAllToolPages(client, combinedSignal);
        if (this.isClosingOrClosed()) {
          throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is closed.`);
        }
        const instructions = client.getInstructions();
        const definitionsChanged = this.toolDefinitionsChanged(this._lastSnapshot?.tools, listed.tools);
        if (definitionsChanged) {
          this._generation += 1;
        }
        let snapshot: UpstreamSnapshot = {
          serverId: this.serverId,
          generation: this._generation,
          era,
          staleLegacyVerdict,
          ...(instructions !== undefined ? { instructions } : {}),
          tools: listed.tools,
          capabilities,
          schemaLimitViolations: listed.schemaLimitViolations,
        };
        const changed = await this.options.onVerify?.(snapshot);
        if (this.isClosingOrClosed()) {
          throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is closed.`);
        }
        if (changed === true && !definitionsChanged) {
          this._generation += 1;
          snapshot = { ...snapshot, generation: this._generation };
        }
        this._lastSnapshot = snapshot;
        if (this._state === 'verifying') {
          this._state = 'ready';
          this.resumeIdleShutdown();
        }
        return snapshot;
      } catch (error) {
        const mapped = this.handleFailure(error);
        throw mapped;
      }
    })();

    this.refreshPromise = run;
    try {
      return await run;
    } finally {
      if (this.refreshPromise === run) {
        this.refreshPromise = undefined;
      }
    }
  }

  /** Increments the connection generation (invalidating prior VerifiedPins). */
  bumpGeneration(): number {
    this._generation += 1;
    return this._generation;
  }

  /**
   * Invokes an upstream tool.
   * - Refuses before sending if pin.generation does not match or signal aborted.
   * - Never retries once sent.
   * - Maps JSON-RPC errors to UPSTREAM_ERROR (with unsafeUpstream for redaction),
   *   auth errors to UPSTREAM_AUTH_REQUIRED, and post-send disconnects/timeouts
   *   to UPSTREAM_OUTCOME_UNKNOWN.
   */
  async call(
    tool: CatalogTool,
    args: JsonObject,
    opts: {
      readonly pin: VerifiedPin;
      readonly signal: AbortSignal;
      readonly onProgress?: (p: ProgressUpdate) => void;
    },
  ): Promise<UpstreamResult> {
    // A queued call must get a chance to check its pin before idle shutdown.
    if (this.refreshPromise !== undefined) {
      this.callsWaitingForRefresh += 1;
      try {
        await this.refreshPromise;
      } finally {
        this.callsWaitingForRefresh -= 1;
        this.resumeIdleShutdown();
      }
    }

    if (
      opts.pin.tool !== tool.id ||
      opts.pin.generation <= 0 ||
      opts.pin.generation !== this._generation ||
      opts.pin.definitionHash !== tool.definitionHash ||
      tool.state === 'quarantined'
    ) {
      throw new WicketError('TOOL_QUARANTINED', `Verified pin for "${tool.id}" is no longer current.`);
    }
    if (opts.signal.aborted) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Call to "${tool.id}" was cancelled before sending.`);
    }
    if (this._state === 'failed' && this._reason === 'auth_required') {
      throw new WicketError(
        'UPSTREAM_AUTH_REQUIRED',
        this._authMessage ?? `Server "${this.serverId}" requires authentication.`,
      );
    }
    if (this._state !== 'ready' || this.client === undefined) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is not ready.`);
    }

    const client = this.client;
    const upstreamName = tool.definition?.name ?? tool.id.slice(this.serverId.length + 1);
    const toolDefinition: Tool =
      tool.definition !== undefined
        ? toSdkToolDefinition(tool.definition)
        : { name: upstreamName, inputSchema: { type: 'object' } };

    this.clearIdleTimer();
    this.inFlightCalls += 1;
    try {
      const raw = await client.callTool(
        { name: upstreamName, arguments: args as Record<string, unknown> },
        {
          timeout: this.options.config.callTimeoutMs,
          signal: opts.signal,
          toolDefinition,
          ...(opts.onProgress !== undefined
            ? {
                onprogress: (p) => {
                  const update: ProgressUpdate = {
                    progress: p.progress,
                    ...(p.total !== undefined ? { total: p.total } : {}),
                    ...(p.message !== undefined ? { message: p.message } : {}),
                  };
                  opts.onProgress?.(update);
                },
              }
            : {}),
        },
      );
      return toUpstreamResult(raw as unknown as Record<string, unknown>);
    } catch (error) {
      const authChallenge = classifyAuthError(error, this.observedAuthChallenge);
      if (authChallenge !== undefined) {
        const message = this.openAuthCircuit(authChallenge);
        throw new WicketError('UPSTREAM_AUTH_REQUIRED', message);
      }

      if (error instanceof ProtocolError) {
        const unsafeUpstream: { message: string; data?: unknown } = {
          message: error.message,
          ...(error.data !== undefined ? { data: error.data } : {}),
        };
        throw new WicketError(
          'UPSTREAM_ERROR',
          `Upstream "${this.serverId}" returned an error. The action may have already happened.`,
          unsafeUpstream,
        );
      }

      // Disconnect, crash, timeout, or cancellation after sending: never retry.
      const isTransportDead =
        (this.transport instanceof WicketStdioTransport && this.transport.isClosed) ||
        (error instanceof SdkError && error.code === SdkErrorCode.ConnectionClosed);
      if (isTransportDead) {
        void this.handlePostSendDisconnect(client);
      }
      throw new WicketError(
        'UPSTREAM_OUTCOME_UNKNOWN',
        `Upstream "${this.serverId}" timed out, was cancelled, or disconnected after sending. The action may have already happened.`,
      );
    } finally {
      this.inFlightCalls -= 1;
      if (this.inFlightCalls === 0) {
        this.scheduleIdleTimer();
      }
    }
  }

  /** Permanently closes this connection and stops any child process group. */
  close(): Promise<void> {
    this.closePromise ??= this.doClose();
    return this.closePromise;
  }

  private async doClose(): Promise<void> {
    this._state = 'closing';
    this.closeController.abort();
    this.clearIdleTimer();
    await this.teardownActiveTransport();
    await this.connectPromise?.catch(() => undefined);
    await this.refreshPromise?.catch(() => undefined);
    await this.teardownActiveTransport();
    this._state = 'closed';
  }

  private checkCircuitAndBackoff(): void {
    const now = this.now();
    if (this._state === 'failed') {
      if (this._reason === 'auth_required') {
        throw new WicketError(
          'UPSTREAM_AUTH_REQUIRED',
          this._authMessage ?? `Server "${this.serverId}" requires authentication.`,
        );
      }
      if (now < this.circuitOpenUntil) {
        throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" circuit is open.`);
      }
      // Circuit open window has elapsed; allow a half-open probe.
    }
    if (this._state === 'backoff' && now < this.backoffUntil) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is in restart backoff.`);
    }
  }

  private async connectAndVerify(opts: {
    readonly signal?: AbortSignal;
    readonly forceProbe?: boolean;
  }): Promise<UpstreamSnapshot> {
    if (this.isClosingOrClosed()) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is closed.`);
    }
    this._state = 'connecting';
    this._reason = undefined;
    this.observedAuthChallenge = undefined;

    if (this.transport !== undefined || this.client !== undefined || this.watcher !== undefined) {
      await this.teardownActiveTransport();
      if (this.isClosingOrClosed()) {
        throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is closed.`);
      }
    }

    const combinedSignal = this.combineWithCloseSignal(opts.signal);
    const launchHash = this.options.hasher.launch(this.options.config);
    const cached = opts.forceProbe === true ? undefined : this.options.eraCache?.get(this.options.config, launchHash);

    if (cached?.stale === true) {
      this.options.logger?.log('info', 'using stale cached legacy protocol verdict; run lock to re-probe', {
        server: this.serverId,
      });
    }

    try {
      return await this.establishWithVerdict(
        launchHash,
        cached?.verdict,
        cached?.stale === true,
        combinedSignal,
        false,
      );
    } catch (error) {
      // Stale modern verdict rejected before any tool call was sent: probe once more (design 5.2).
      if (
        !this.isClosingOrClosed() &&
        cached?.verdict.kind === 'modern' &&
        isStaleModernPriorFailure(error) &&
        combinedSignal.aborted !== true
      ) {
        this.options.logger?.log('info', 'cached modern verdict rejected; re-probing upstream once', {
          server: this.serverId,
        });
        this.options.eraCache?.delete(this.serverId);
        await this.teardownActiveTransport();
        if (this.isClosingOrClosed()) {
          throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is closed.`);
        }
        try {
          return await this.establishWithVerdict(launchHash, undefined, false, combinedSignal, true);
        } catch (retryError) {
          throw this.handleFailure(retryError);
        }
      }
      throw this.handleFailure(error);
    }
  }

  private async establishWithVerdict(
    launchHash: string,
    cachedVerdict: EraVerdict | undefined,
    staleLegacy: boolean,
    signal: AbortSignal,
    isRetryAfterStaleModern: boolean,
  ): Promise<UpstreamSnapshot> {
    await this.abortIfClosing();
    const config = this.options.config;
    let verdict = cachedVerdict;
    let fromCache = cachedVerdict !== undefined;

    if (config.transport === 'stdio') {
      if (verdict === undefined) {
        const probe = await probeStdioEra(config, {
          probeTimeoutMs: this.options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS,
          connectTimeoutMs: config.connectTimeoutMs,
          ...(this.options.maxMessageBytes !== undefined ? { maxMessageBytes: this.options.maxMessageBytes } : {}),
          ...(this.options.stdinGraceMs !== undefined ? { stdinGraceMs: this.options.stdinGraceMs } : {}),
          ...(this.options.termGraceMs !== undefined ? { termGraceMs: this.options.termGraceMs } : {}),
          ...(this.options.killWaitMs !== undefined ? { killWaitMs: this.options.killWaitMs } : {}),
          ...(this.options.baseEnv !== undefined ? { baseEnv: this.options.baseEnv } : {}),
          ...(this.options.cwd !== undefined ? { cwd: this.options.cwd } : {}),
          signal,
          ...(this.options.logger !== undefined ? { logger: this.options.logger } : {}),
          ...(this.options.redactor !== undefined ? { redactor: this.options.redactor } : {}),
        });
        await this.abortIfClosing();
        if (!probe.outcome.ok) {
          throw new Error(probe.outcome.error);
        }
        verdict = probe.outcome.verdict;
        fromCache = false;
      }

      const transport = new WicketStdioTransport({
        serverId: config.id,
        command: config.command,
        args: config.args,
        env: config.env,
        maxMessageBytes: this.options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES,
        ...(this.options.baseEnv !== undefined ? { baseEnv: this.options.baseEnv } : {}),
        ...(this.options.cwd !== undefined ? { cwd: this.options.cwd } : {}),
        ...(this.options.stdinGraceMs !== undefined ? { stdinGraceMs: this.options.stdinGraceMs } : {}),
        ...(this.options.termGraceMs !== undefined ? { termGraceMs: this.options.termGraceMs } : {}),
        ...(this.options.killWaitMs !== undefined ? { killWaitMs: this.options.killWaitMs } : {}),
        ...(this.options.logger !== undefined ? { logger: this.options.logger } : {}),
        ...(this.options.redactor !== undefined ? { redactor: this.options.redactor } : {}),
      });

      // Never pass mode: 'auto' on a stdio session client (AGENTS.md, design 5.2).
      const client = this.createClient({ mode: 'legacy' });
      this.transport = transport;
      this.client = client;
      this.wireTransportClose(transport);

      await client.connect(transport, {
        prior: verdict,
        timeout: config.connectTimeoutMs,
        signal,
      });
      await this.abortIfClosing();

      return await this.finishVerification(
        client,
        launchHash,
        verdict,
        fromCache,
        staleLegacy,
        signal,
        isRetryAfterStaleModern,
      );
    }

    // HTTP upstream: use cached prior when available, otherwise mode: 'auto'.
    const transport = new StreamableHTTPClientTransport(new URL(config.url), {
      requestInit: {
        headers: { ...config.headers },
        redirect: 'error',
      },
      onInsufficientScope: 'throw',
      fetch: createAuthObservingFetch(
        (info) => {
          this.observedAuthChallenge = info;
        },
        { maxMessageBytes: this.options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES },
      ),
    });

    const client = this.createClient(
      verdict !== undefined
        ? { mode: 'legacy' }
        : {
            mode: 'auto',
            probe: { timeoutMs: this.options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS },
          },
    );
    this.transport = transport;
    this.client = client;

    await client.connect(transport as Transport, {
      ...(verdict !== undefined ? { prior: verdict } : {}),
      timeout: config.connectTimeoutMs,
      signal,
    });
    await this.abortIfClosing();

    const discover = client.getDiscoverResult();
    const resolvedVerdict: EraVerdict = discover !== undefined ? { kind: 'modern', discover } : { kind: 'legacy' };

    return await this.finishVerification(
      client,
      launchHash,
      resolvedVerdict,
      fromCache,
      staleLegacy,
      signal,
      isRetryAfterStaleModern,
    );
  }

  private async finishVerification(
    client: Client,
    launchHash: string,
    verdict: EraVerdict,
    fromCache: boolean,
    staleLegacy: boolean,
    signal: AbortSignal,
    isRetryAfterStaleModern: boolean,
  ): Promise<UpstreamSnapshot> {
    await this.abortIfClosing();
    this._state = 'verifying';
    const listed = await this.fetchAllToolPages(client, signal);
    await this.abortIfClosing();

    // Cache era verdict only after real session connect and initial listing succeeded (design 5.2 step 6).
    if (!fromCache || isRetryAfterStaleModern) {
      this.options.eraCache?.set(this.options.config, launchHash, verdict);
    }

    const discover = verdict.kind === 'modern' ? verdict.discover : undefined;
    const capabilities = extractCapabilities(client, discover);
    const instructions = client.getInstructions();

    this._generation += 1;
    this._era = verdict.kind;
    this._staleLegacyVerdict = staleLegacy;
    this._capabilities = capabilities;

    const snapshot: UpstreamSnapshot = {
      serverId: this.serverId,
      generation: this._generation,
      era: verdict.kind,
      staleLegacyVerdict: staleLegacy,
      ...(instructions !== undefined ? { instructions } : {}),
      tools: listed.tools,
      capabilities,
      schemaLimitViolations: listed.schemaLimitViolations,
    };

    await this.options.onVerify?.(snapshot);
    await this.abortIfClosing();
    this._lastSnapshot = snapshot;

    // Start list-change watching (notifications / listen stream / polling).
    const watcher = new ListChangeWatcher({
      serverId: this.serverId,
      client,
      era: verdict.kind,
      supportsListChanged: capabilities.toolsListChanged,
      refreshMs: this.refreshMs,
      onToolsChanged: (reason) => {
        if (this.options.onToolsChanged !== undefined) {
          return this.options.onToolsChanged(this.serverId, reason);
        }
        return undefined;
      },
      ...(this.options.logger !== undefined ? { logger: this.options.logger } : {}),
      ...(this.options.listenBackoffMs !== undefined ? { initialBackoffMs: this.options.listenBackoffMs } : {}),
      ...(this.options.listenMaxBackoffMs !== undefined ? { maxBackoffMs: this.options.listenMaxBackoffMs } : {}),
      ...(this.options.random !== undefined ? { random: this.options.random } : {}),
    });
    this.watcher = watcher;
    watcher.start();

    if (this._state === 'verifying') {
      // Reset connection backoff only. Runtime crashes still count in the rolling failure window.
      this.consecutiveFailures = 0;
      this.backoffUntil = 0;
      this.circuitOpenUntil = 0;
      this._state = 'ready';
      this.scheduleIdleTimer();
    }
    return snapshot;
  }

  private createClient(
    versionNegotiation: { mode: 'legacy' } | { mode: 'auto'; probe: { timeoutMs: number } },
  ): Client {
    const client = new Client(
      { name: 'mcp-wicket', version: VERSION },
      {
        capabilities: {},
        logger: createSdkLogger(this.serverId, this.options.logger, this.options.redactor),
        versionNegotiation,
        jsonSchemaValidator: this.options.jsonSchemaValidator ?? REJECTING_SDK_JSON_SCHEMA_VALIDATOR,
      },
    );

    // Upstream logging notifications go to debug stderr only (design 5.9).
    client.setNotificationHandler('notifications/message', (notification) => {
      if (this.options.logger === undefined) return;
      const rawData =
        typeof notification.params.data === 'string'
          ? notification.params.data
          : JSON.stringify(notification.params.data);
      const bounded =
        rawData.length > MAX_REDACTION_INPUT_CHARS ? rawData.slice(0, MAX_REDACTION_INPUT_CHARS) : rawData;
      const redacted = this.options.redactor !== undefined ? this.options.redactor.text(bounded).value : bounded;
      const preview = redacted.length > MAX_DEBUG_PREVIEW_CHARS ? redacted.slice(0, MAX_DEBUG_PREVIEW_CHARS) : redacted;
      this.options.logger.log('debug', 'upstream log', {
        server: this.serverId,
        level: notification.params.level,
        text: escapeControlChars(preview),
      });
    });

    return client;
  }

  private wireTransportClose(transport: WicketStdioTransport): void {
    const prevOnClose = transport.onclose;
    transport.onclose = () => {
      prevOnClose?.();
      if (this.transport !== transport) return;
      if (this._state === 'ready') {
        void this.handleUnexpectedDisconnect();
      }
    };
  }

  private async handleUnexpectedDisconnect(): Promise<void> {
    if (this.isClosingOrClosed()) return;
    this.recordFailureAndTransition();
    await this.teardownActiveTransport();
  }

  private async handlePostSendDisconnect(client: Client): Promise<void> {
    if (this.client !== client || this.isClosingOrClosed()) return;
    this.recordFailureAndTransition();
    await this.teardownActiveTransport();
  }

  private async fetchAllToolPages(
    client: Client,
    signal?: AbortSignal,
  ): Promise<{
    readonly tools: readonly ToolDefinition[];
    readonly schemaLimitViolations: readonly SchemaLimitViolation[];
  }> {
    const caps = client.getServerCapabilities();
    if (caps !== undefined && caps.tools === undefined) {
      return { tools: [], schemaLimitViolations: [] };
    }

    const tools: ToolDefinition[] = [];
    const schemaLimitViolations: SchemaLimitViolation[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined;
    let pages = 0;

    for (;;) {
      pages += 1;
      if (pages > MAX_LIST_PAGES) {
        throw new WicketError(
          'UPSTREAM_UNAVAILABLE',
          `Upstream "${this.serverId}" exceeded max tools/list pages (${MAX_LIST_PAGES}).`,
        );
      }

      const page = (await client.request(
        {
          method: 'tools/list',
          ...(cursor !== undefined ? { params: { cursor } } : {}),
        },
        {
          timeout: this.options.config.connectTimeoutMs,
          ...(signal !== undefined ? { signal } : {}),
        },
      )) as { tools?: Tool[]; nextCursor?: string };

      const pageTools = Array.isArray(page.tools) ? page.tools : [];
      if (tools.length + pageTools.length > MAX_TOOLS_PER_SERVER) {
        throw new WicketError(
          'UPSTREAM_UNAVAILABLE',
          `Upstream "${this.serverId}" exceeded max tool count (${MAX_TOOLS_PER_SERVER}).`,
        );
      }

      for (const rawTool of pageTools) {
        const projected = projectTool(rawTool);
        if (exceedsJsonDepth(projected.inputSchema, MAX_JSON_NESTING_DEPTH)) {
          schemaLimitViolations.push({ tool: projected.name, reason: 'nesting_too_deep' });
        } else if (Buffer.byteLength(JSON.stringify(projected.inputSchema), 'utf8') > MAX_INPUT_SCHEMA_BYTES) {
          schemaLimitViolations.push({ tool: projected.name, reason: 'schema_too_large' });
        } else if (
          projected.outputSchema !== undefined &&
          exceedsJsonDepth(projected.outputSchema, MAX_JSON_NESTING_DEPTH)
        ) {
          schemaLimitViolations.push({ tool: projected.name, reason: 'nesting_too_deep' });
        } else if (
          projected.outputSchema !== undefined &&
          Buffer.byteLength(JSON.stringify(projected.outputSchema), 'utf8') > MAX_INPUT_SCHEMA_BYTES
        ) {
          schemaLimitViolations.push({ tool: projected.name, reason: 'schema_too_large' });
        }
        tools.push(projected);
      }

      const nextCursor = page.nextCursor;
      if (nextCursor === undefined || nextCursor === '') break;
      if (seenCursors.has(nextCursor)) {
        throw new WicketError(
          'UPSTREAM_UNAVAILABLE',
          `Upstream "${this.serverId}" repeated a tools/list pagination cursor.`,
        );
      }
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }

    return { tools, schemaLimitViolations };
  }

  private openAuthCircuit(challenge: AuthChallengeInfo): string {
    const message = formatAuthRequiredMessage(
      this.serverId,
      hasStaticAuthorizationHeader(this.options.config),
      challenge,
    );
    if (!this.isClosingOrClosed()) {
      this._state = 'failed';
      this._reason = 'auth_required';
      this._authMessage = message;
    }
    this.options.logger?.log('warn', 'upstream requires authentication', {
      server: this.serverId,
      status: challenge.status,
      ...(challenge.scheme !== undefined ? { scheme: challenge.scheme } : {}),
      insufficientScope: challenge.insufficientScope,
    });
    void this.teardownActiveTransport();
    return message;
  }

  private handleFailure(error: unknown): WicketError {
    if (this.isClosingOrClosed()) {
      void this.teardownActiveTransport();
      if (error instanceof WicketError) return error;
      return new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is closed.`);
    }

    const authChallenge = classifyAuthError(error, this.observedAuthChallenge);
    if (authChallenge !== undefined) {
      const message = this.openAuthCircuit(authChallenge);
      return new WicketError('UPSTREAM_AUTH_REQUIRED', message);
    }

    this.recordFailureAndTransition();
    void this.teardownActiveTransport();

    if (error instanceof WicketError) return error;
    const rawDetail = error instanceof Error ? error.message : String(error);
    const bounded =
      rawDetail.length > MAX_REDACTION_INPUT_CHARS ? rawDetail.slice(0, MAX_REDACTION_INPUT_CHARS) : rawDetail;
    const redacted = this.options.redactor !== undefined ? this.options.redactor.text(bounded).value : bounded;
    this.options.logger?.log('warn', 'upstream connection failed', {
      server: this.serverId,
      detail: escapeControlChars(redacted.slice(0, MAX_FAILURE_DETAIL_CHARS)),
    });
    return new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is unavailable.`);
  }

  private isClosingOrClosed(): boolean {
    return this._state === 'closing' || this._state === 'closed';
  }

  private combineWithCloseSignal(signal?: AbortSignal): AbortSignal {
    return signal !== undefined ? AbortSignal.any([this.closeController.signal, signal]) : this.closeController.signal;
  }

  private async abortIfClosing(): Promise<void> {
    if (!this.isClosingOrClosed()) return;
    await this.teardownActiveTransport();
    throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${this.serverId}" is closed.`);
  }

  private toolDefinitionsChanged(
    previous: readonly ToolDefinition[] | undefined,
    next: readonly ToolDefinition[],
  ): boolean {
    if (previous === undefined || previous.length !== next.length) return true;
    const prevHashes = new Map<string, string[]>();
    for (const tool of previous) {
      const hash = this.options.hasher.definition(tool);
      const bucket = prevHashes.get(tool.name);
      if (bucket !== undefined) bucket.push(hash);
      else prevHashes.set(tool.name, [hash]);
    }
    for (const tool of next) {
      const bucket = prevHashes.get(tool.name);
      if (bucket === undefined || bucket.length === 0) return true;
      const hash = this.options.hasher.definition(tool);
      const idx = bucket.indexOf(hash);
      if (idx === -1) return true;
      bucket.splice(idx, 1);
    }
    return false;
  }

  private recordFailureAndTransition(): void {
    const now = this.now();
    const cutoff = now - this.failureWindowMs;
    this.failureTimestamps = this.failureTimestamps.filter((ts) => ts >= cutoff);
    this.failureTimestamps.push(now);
    this.consecutiveFailures += 1;

    if (this.failureTimestamps.length >= this.circuitThreshold) {
      this._state = 'failed';
      this._reason = 'circuit_open';
      this.circuitOpenUntil = now + this.circuitOpenMs;
      this.options.logger?.log('warn', 'upstream circuit opened after repeated failures', {
        server: this.serverId,
        failures: this.failureTimestamps.length,
        openMs: this.circuitOpenMs,
      });
      return;
    }

    const exp = Math.min(this.baseBackoffMs * Math.pow(2, this.consecutiveFailures - 1), this.maxBackoffMs);
    const delayMs = Math.max(1, Math.round(exp * (0.5 + 0.5 * this.random())));
    this._state = 'backoff';
    this._reason = 'error';
    this.backoffUntil = now + delayMs;
  }

  private get idleShutdownPending(): boolean {
    return (
      this.idleExpiredDuringRefresh &&
      this._state === 'ready' &&
      this.callsWaitingForRefresh === 0 &&
      this.inFlightCalls === 0
    );
  }

  private resumeIdleShutdown(): void {
    if (!this.idleShutdownPending || this.idleTimer !== undefined) return;
    // Keep the expired flag visible to queued polls until a real call clears
    // it or the idle check runs after the waiting calls resume.
    this.armIdleTimer(0);
  }

  private scheduleIdleTimer(): void {
    if (this._state !== 'ready' && this._state !== 'verifying') return;
    this.clearIdleTimer();
    const idleTimeoutMs = this.options.config.idleTimeoutMs;
    if (idleTimeoutMs === null || idleTimeoutMs <= 0) return;
    this.armIdleTimer(idleTimeoutMs);
  }

  private armIdleTimer(delayMs: number): void {
    this.idleTimer = setTimeout(() => {
      this.idleTimer = undefined;
      if (this.inFlightCalls > 0) return;
      if (this._state === 'verifying') {
        this.idleExpiredDuringRefresh = true;
        return;
      }
      void this.shutdownForIdle();
    }, delayMs);
    this.idleTimer.unref();
  }

  private clearIdleTimer(): void {
    this.idleExpiredDuringRefresh = false;
    if (this.idleTimer !== undefined) {
      clearTimeout(this.idleTimer);
      this.idleTimer = undefined;
    }
  }

  private async shutdownForIdle(): Promise<void> {
    if (this._state !== 'ready' || this.inFlightCalls > 0 || this.callsWaitingForRefresh > 0) return;
    this._state = 'idle';
    await this.teardownActiveTransport();
  }

  private async teardownActiveTransport(): Promise<void> {
    this.clearIdleTimer();
    const watcher = this.watcher;
    this.watcher = undefined;
    const client = this.client;
    this.client = undefined;
    const transport = this.transport;
    this.transport = undefined;

    if (transport instanceof WicketStdioTransport) {
      this._lastDroppedLines = transport.droppedNonJsonLines;
    }

    if (watcher !== undefined) {
      await watcher.close().catch(() => undefined);
    }
    if (client !== undefined) {
      await client.close().catch(() => undefined);
    }
    if (transport !== undefined) {
      await transport.close().catch(() => undefined);
    }
  }
}
