/**
 * Catalog implementation and public module exports (docs/design.md sections 5.3-5.7, 6.3, 6.7, 7.1).
 *
 * Responsibilities:
 * - Loads pinned tools from PinStore and verifies cached definitions via DefinitionCache.
 * - Assigns deterministic exposed names, reserving locked names before live discoveries.
 * - Enforces exact, non-normalizing exposed and canonical lookups.
 * - Verifies live upstream snapshots against the lockfile and schema validator,
 *   sharing one concurrent verification attempt per server and binding VerifiedPin
 *   to the live connection generation.
 * - Maintains the MiniSearch BM25 index and exposes wicket_search / wicket_describe helpers.
 */
import type { LockConfig, ServerConfig, SurfaceConfig } from '../contracts/config.js';
import { WicketError } from '../contracts/errors.js';
import type { WicketErrorCode } from '../contracts/errors.js';
import type {
  Catalog,
  DefinitionHasher,
  Logger,
  PinStore,
  PolicyEngine,
  SchemaValidator,
  VerifiedPin,
} from '../contracts/ports.js';
import type {
  CanonicalToolId,
  CatalogTool,
  Decision,
  JsonObject,
  QuarantineReason,
  ToolDefinition,
} from '../contracts/types.js';
import type { UpstreamSnapshot, UpstreamStatus } from '../upstream/connection.js';
import type { ListChangeReason } from '../upstream/list-changes.js';
import type { DefinitionCache } from './cache.js';
import {
  assignExposedNames,
  buildSurfaceExposedMap,
  compareCodeUnits,
  createCanonicalToolId,
  isValidCanonicalToolId,
  isValidServerId,
  isValidToolName,
  parseCanonicalToolId,
  quarantinedInvalidToolId,
} from './names.js';
import type { ExposedNameAssignment, NameCollisionDiagnostic } from './names.js';
import { projectToolDefinition } from './project.js';
import { ToolSearchIndex } from './search.js';
import type { SearchQueryOptions, SearchResult } from './search.js';

export {
  HASHED_PREFIX_LENGTH,
  HASH_HEX_LENGTH,
  MAX_EXPOSED_NAME_LENGTH,
  RESERVED_EXPOSED_PREFIX,
  RESERVED_SERVER_ID,
  assignExposedNames,
  buildSurfaceExposedMap,
  compareCodeUnits,
  createCanonicalToolId,
  isReservedExposedName,
  isValidCanonicalToolId,
  isValidServerId,
  isValidToolName,
  parseCanonicalToolId,
  quarantinedInvalidToolId,
  tryBuildCanonicalToolId,
} from './names.js';
export type { CanonicalIdResult, ExposedNameAssignment, NameCollisionDiagnostic, ParsedCanonicalId } from './names.js';

export {
  MAX_INDEX_DESCRIPTION_CHARS,
  MAX_PROJECTION_DEPTH,
  MAX_SUMMARY_CHARS,
  extractFirstSentenceSummary,
  extractRequiredParameters,
  extractTopLevelParameterNames,
  hasUnprojectedFields,
  projectToolDefinition,
  safeTruncate,
  truncateDescriptionForIndex,
} from './project.js';

export { DEFAULT_MAX_CACHE_ENTRY_BYTES, DefinitionCache } from './cache.js';
export type { DefinitionCacheOptions } from './cache.js';

export {
  DEFAULT_SEARCH_LIMIT,
  FIELD_BOOSTS,
  MAX_SEARCH_LIMIT,
  MIN_FUZZY_TERM_LENGTH,
  MIN_PREFIX_TERM_LENGTH,
  MIN_SEARCH_LIMIT,
  ToolSearchIndex,
  splitIdentifierTokens,
} from './search.js';
export type { SearchHit, SearchPolicyHint, SearchQueryOptions, SearchResult } from './search.js';

export const MAX_DESCRIBE_TOOLS = 5;
// Keep the first search listing responsive even if a server has a long connect timeout.
const MAX_OPTIONAL_EXPOSE_WAIT_MS = 10_000;

/** Minimal upstream dependency satisfied directly by UpstreamManager (Lane A). */
export interface CatalogUpstreamSource {
  connect(serverId: string, signal?: AbortSignal): Promise<UpstreamSnapshot>;
  refresh(serverId: string, signal?: AbortSignal): Promise<UpstreamSnapshot>;
  onToolsChanged?(listener: (serverId: string, reason: ListChangeReason) => void | Promise<void>): () => void;
  status?(serverId: string): UpstreamStatus | undefined;
}

export interface WicketCatalogOptions {
  readonly servers: ReadonlyMap<string, ServerConfig>;
  readonly surface: SurfaceConfig;
  readonly lock: LockConfig;
  readonly pinStore: PinStore;
  readonly hasher: DefinitionHasher;
  readonly schemaValidator: SchemaValidator;
  readonly policy: PolicyEngine;
  readonly cache?: DefinitionCache;
  readonly upstream?: CatalogUpstreamSource;
  readonly logger?: Logger;
  readonly onConnectionFailure?: (serverId: string, error: WicketError) => void;
}

export interface ExposedToolEntry {
  readonly exposedName: string;
  readonly tool: CatalogTool;
}

export interface QuarantinedToolInfo {
  readonly id: CanonicalToolId;
  readonly server: string;
  readonly reason: QuarantineReason;
}

export type DescribeEntry =
  | {
      readonly id: CanonicalToolId;
      readonly ok: true;
      readonly name: string;
      readonly title?: string;
      readonly description?: string;
      readonly inputSchema: JsonObject;
      readonly annotations?: JsonObject;
      readonly hasOutputSchema: boolean;
      readonly policy: Decision | 'conditional';
    }
  | {
      readonly id: string;
      readonly ok: false;
      readonly code: WicketErrorCode;
      readonly message: string;
      readonly reason?: QuarantineReason;
    };

export interface DescribeResult {
  readonly tools: readonly DescribeEntry[];
}

interface WaitableAttempt {
  readonly promise: Promise<UpstreamSnapshot>;
  waiters: number;
  readonly onAllWaitersAborted: () => void;
}

interface SharedAttempt extends WaitableAttempt {
  readonly controller: AbortController;
  backgroundRefreshRequested: boolean;
}

interface PendingRefresh extends WaitableAttempt {
  readonly resolve: (snapshot: UpstreamSnapshot) => void;
  readonly reject: (error: unknown) => void;
  readonly controller: AbortController;
  started: boolean;
  cancelled: boolean;
}

function escapeDiagnostic(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
      out += `\\u${code.toString(16).padStart(4, '0')}`;
    } else {
      out += text[i] ?? '';
    }
  }
  return out;
}

function waitForAttemptWithSignal(attempt: WaitableAttempt, signal: AbortSignal): Promise<UpstreamSnapshot> {
  if (signal.aborted) {
    return Promise.reject(new WicketError('UPSTREAM_UNAVAILABLE', 'Verification cancelled.'));
  }

  attempt.waiters += 1;
  return new Promise<UpstreamSnapshot>((resolve, reject) => {
    let settled = false;
    const cleanupWaiter = (): void => {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', onAbort);
      attempt.waiters = Math.max(0, attempt.waiters - 1);
    };

    const onAbort = (): void => {
      cleanupWaiter();
      if (attempt.waiters === 0) {
        attempt.onAllWaitersAborted();
      }
      reject(new WicketError('UPSTREAM_UNAVAILABLE', 'Verification cancelled.'));
    };

    signal.addEventListener('abort', onAbort, { once: true });

    attempt.promise.then(
      (snapshot) => {
        if (settled) return;
        cleanupWaiter();
        resolve(snapshot);
      },
      (error: unknown) => {
        if (settled) return;
        cleanupWaiter();
        reject(error);
      },
    );
  });
}

export class WicketCatalog implements Catalog {
  private readonly servers: ReadonlyMap<string, ServerConfig>;
  private readonly surface: SurfaceConfig;
  private readonly searchExposedIds: ReadonlySet<string>;
  private readonly lock: LockConfig;
  private readonly pinStore: PinStore;
  private readonly hasher: DefinitionHasher;
  private readonly schemaValidator: SchemaValidator;
  private readonly policy: PolicyEngine;
  private readonly cache: DefinitionCache | undefined;
  private readonly upstream: CatalogUpstreamSource | undefined;
  private readonly logger: Logger | undefined;
  private readonly onConnectionFailure: WicketCatalogOptions['onConnectionFailure'];

  private readonly tools = new Map<string, CatalogTool>();
  private readonly lockedNames: ExposedNameAssignment;
  private nameAssignment: ExposedNameAssignment;
  private surfaceExposedMap: ReadonlyMap<string, CanonicalToolId>;
  private readonly serverSummaries: ReadonlyMap<string, string | undefined>;
  private readonly searchIndex: ToolSearchIndex;
  private readonly listeners = new Set<() => void>();

  private readonly verifiedGenerations = new Map<string, number>();
  private readonly verifiedSnapshots = new WeakSet<UpstreamSnapshot>();
  private readonly liveVerifiedTools = new Map<string, Set<CanonicalToolId>>();
  private readonly inFlightAttempts = new Map<string, SharedAttempt>();
  private readonly pendingRefreshes = new Map<string, PendingRefresh>();
  private readonly loadingServers = new Set<string>();
  private readonly discovery = new AbortController();
  private readonly retryTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private discoveryStarted = false;
  private readonly serversMissingCache = new Set<string>();
  private readonly unsubscribeUpstream: (() => void) | undefined;
  private visibleFingerprint = '';

  constructor(options: WicketCatalogOptions) {
    this.servers = new Map(options.servers);
    this.surface = options.surface;
    this.searchExposedIds = options.surface.mode === 'search' ? new Set(options.surface.expose) : new Set();
    this.lock = options.lock;
    this.pinStore = options.pinStore;
    this.hasher = options.hasher;
    this.schemaValidator = options.schemaValidator;
    this.policy = options.policy;
    this.cache = options.cache;
    this.upstream = options.upstream;
    this.logger = options.logger;
    this.onConnectionFailure = options.onConnectionFailure;

    const summaries = new Map<string, string | undefined>();
    const lockedIds: CanonicalToolId[] = [];
    const sortedServerIds = [...this.servers.keys()].sort(compareCodeUnits);

    for (const serverId of sortedServerIds) {
      const serverConfig = this.servers.get(serverId);
      if (serverConfig === undefined) continue;
      summaries.set(serverId, serverConfig.summary);

      const pinnedServer = this.pinStore.server(serverId);
      if (pinnedServer === undefined) {
        if (!this.lock.required || this.lock.onChange === 'warn') {
          this.serversMissingCache.add(serverId);
        }
        continue;
      }

      const currentLaunchHash = this.hasher.launch(serverConfig);
      const launchChanged = pinnedServer.launch !== currentLaunchHash;
      if (launchChanged) {
        this.logger?.log('warn', 'server launch settings changed from lockfile', { server: serverId });
      }

      const sortedToolNames = [...pinnedServer.tools.keys()].sort(compareCodeUnits);
      for (const toolName of sortedToolNames) {
        const pinnedTool = pinnedServer.tools.get(toolName);
        if (pinnedTool === undefined) continue;

        if (!isValidServerId(serverId) || !isValidToolName(toolName)) {
          const invalidId = quarantinedInvalidToolId(serverId, toolName);
          this.tools.set(invalidId, {
            id: invalidId,
            server: serverId,
            definitionHash: pinnedTool.definition,
            state: 'quarantined',
            quarantineReason: 'invalid_name',
            allowUnknownArguments: serverConfig.allowUnknownArguments,
          });
          continue;
        }

        const id = createCanonicalToolId(serverId, toolName);
        lockedIds.push(id);

        const rawCachedDef = this.cache?.get(pinnedTool.definition);
        const cachedDef = rawCachedDef !== undefined && rawCachedDef.name === toolName ? rawCachedDef : undefined;
        if (rawCachedDef !== undefined && cachedDef === undefined) {
          this.logger?.log('warn', 'definition cache name mismatch; ignored', {
            server: serverId,
            tool: id,
          });
        }
        if (cachedDef === undefined) {
          this.serversMissingCache.add(serverId);
        }

        const schemaValid =
          cachedDef === undefined
            ? true
            : this.schemaValidator.check(cachedDef.inputSchema).ok &&
              (cachedDef.outputSchema === undefined || this.schemaValidator.check(cachedDef.outputSchema).ok);

        let state: 'available' | 'quarantined' = 'available';
        let quarantineReason: QuarantineReason | undefined;

        if (!schemaValid) {
          state = 'quarantined';
          quarantineReason = 'invalid_schema';
        } else if (launchChanged && this.lock.onChange === 'block') {
          state = 'quarantined';
          quarantineReason = 'launch_changed';
        }

        this.tools.set(id, {
          id,
          server: serverId,
          ...(cachedDef !== undefined ? { definition: cachedDef } : {}),
          definitionHash: pinnedTool.definition,
          state,
          ...(quarantineReason !== undefined ? { quarantineReason } : {}),
          allowUnknownArguments: serverConfig.allowUnknownArguments,
        });
      }
    }

    this.serverSummaries = summaries;
    this.lockedNames = assignExposedNames(lockedIds);
    this.nameAssignment = this.lockedNames;
    if (this.surface.mode === 'search' && (!this.lock.required || this.lock.onChange === 'warn')) {
      const explicitIds = this.surface.expose.filter(isValidCanonicalToolId);
      this.nameAssignment = assignExposedNames(explicitIds, this.lockedNames);
    }
    this.surfaceExposedMap = buildSurfaceExposedMap(this.nameAssignment, this.surface);

    for (const collision of this.nameAssignment.collisions) {
      this.logger?.log('info', 'resolved exposed tool name collision', {
        baseName: collision.baseName,
        count: collision.canonicalIds.length,
      });
    }

    this.searchIndex = new ToolSearchIndex(this.surface.searchLimit);
    this.rebuildIndex();
    this.visibleFingerprint = this.computeVisibleFingerprint();

    if (this.upstream?.onToolsChanged !== undefined) {
      this.unsubscribeUpstream = this.upstream.onToolsChanged((serverId) => this.refreshInBackground(serverId));
    }
  }

  private refreshInBackground(serverId: string, pending?: PendingRefresh): void {
    if (this.discovery.signal.aborted || !this.servers.has(serverId)) return;
    const active = this.inFlightAttempts.get(serverId);
    if (active !== undefined) {
      // Coalesce change notifications without counting them as waiting callers.
      active.backgroundRefreshRequested = true;
      return;
    }
    const status = this.upstream?.status?.(serverId);
    if (status?.idleShutdownPending || status?.state === 'idle') return;
    // Give an admitted poll its own waiter, independent of the callers joining it.
    const refresh =
      pending === undefined
        ? this.refreshServer(serverId, this.discovery.signal)
        : waitForAttemptWithSignal(pending, this.discovery.signal);
    void refresh.catch((error: unknown) => {
      if (this.discovery.signal.aborted) return;
      this.logger?.log('warn', 'catalog refresh after tool-list change failed', {
        server: serverId,
        code: error instanceof WicketError ? error.code : 'UNKNOWN',
      });
    });
  }

  /** Stops discovery and unsubscribes from upstream listeners. */
  dispose(): void {
    this.stopDiscovery();
    this.unsubscribeUpstream?.();
  }

  /** Names on the current surface only: direct mode, or "expose" entries. Never normalizes. */
  resolveExposed(name: string): CatalogTool | undefined {
    const id = this.surfaceExposedMap.get(name);
    if (id === undefined) return undefined;
    return this.tools.get(id);
  }

  /** Canonical IDs only. Used by wicket_call. Never normalizes. */
  resolveCanonical(id: string): CatalogTool | undefined {
    return this.tools.get(id);
  }

  /** Returns the assigned exposed name for a canonical tool ID, if present on the current surface. */
  exposedName(id: CanonicalToolId): string | undefined {
    const candidate = this.nameAssignment.canonicalToExposed.get(id);
    if (candidate === undefined) return undefined;
    return this.surfaceExposedMap.get(candidate) === id ? candidate : undefined;
  }

  /** Returns all currently exposed surface entries, sorted by exposed name. */
  exposedEntries(): readonly ExposedToolEntry[] {
    const entries: ExposedToolEntry[] = [];
    for (const [exposedName, id] of this.surfaceExposedMap) {
      const tool = this.tools.get(id);
      if (tool === undefined) continue;
      if (this.policy.outlook(tool.id) === 'deny') continue;
      if (this.surface.mode === 'direct' && tool.state === 'quarantined') continue;
      entries.push({ exposedName, tool });
    }
    entries.sort((a, b) => compareCodeUnits(a.exposedName, b.exposedName));
    return entries;
  }

  /** Returns collision diagnostics recorded during exposed name assignment. */
  collisionDiagnostics(): readonly NameCollisionDiagnostic[] {
    return this.nameAssignment.collisions;
  }

  /** Join discovery only for uncached search entries, once per server. */
  async loadExposedDefinitions(signal: AbortSignal): Promise<void> {
    if (this.surface.mode !== 'search') return;
    const missing = new Set<string>();
    for (const id of this.surfaceExposedMap.values()) {
      const tool = this.tools.get(id);
      if (tool?.definition !== undefined || tool?.state === 'quarantined' || this.policy.outlook(id) === 'deny') {
        continue;
      }
      const server = parseCanonicalToolId(id)?.server;
      if (server !== undefined && !this.verifiedGenerations.has(server)) missing.add(server);
    }
    await Promise.all(
      [...missing].map(async (serverId) => {
        const server = this.servers.get(serverId);
        if (server === undefined) return;
        // Limit only this list's wait. Background discovery and other callers can
        // still finish the shared attempt after this surface has been frozen.
        const waiter = new AbortController();
        const abortWait = (): void => waiter.abort();
        const timer = server.required
          ? undefined
          : setTimeout(abortWait, Math.min(server.connectTimeoutMs, MAX_OPTIONAL_EXPOSE_WAIT_MS));
        timer?.unref();
        signal.addEventListener('abort', abortWait, { once: true });
        try {
          if (signal.aborted) abortWait();
          await this.runServerVerification(serverId, 'connect', waiter.signal, false);
        } catch (error) {
          if (
            !server.required &&
            !signal.aborted &&
            error instanceof WicketError &&
            (error.code === 'UPSTREAM_UNAVAILABLE' || error.code === 'UPSTREAM_AUTH_REQUIRED')
          ) {
            this.logger?.log('warn', 'omitting unavailable optional tools from the search surface', {
              server: serverId,
              code: error.code,
            });
            return;
          }
          throw new WicketError('UPSTREAM_UNAVAILABLE', 'Exposed tool definitions are not yet available.');
        } finally {
          clearTimeout(timer);
          signal.removeEventListener('abort', abortWait);
        }
      }),
    );
  }

  /** Returns all currently quarantined tools with their reason codes (for wicket_status). */
  quarantinedTools(): readonly QuarantinedToolInfo[] {
    const result: QuarantinedToolInfo[] = [];
    for (const tool of this.list()) {
      if (tool.state !== 'quarantined' || tool.quarantineReason === undefined) continue;
      result.push({ id: tool.id, server: tool.server, reason: tool.quarantineReason });
    }
    return result;
  }

  /** Lists all known tools in deterministic canonical-ID order. */
  list(): readonly CatalogTool[] {
    return [...this.tools.values()].sort((a, b) => compareCodeUnits(a.id, b.id));
  }

  /** Subscribes to visible catalog changes (e.g., quarantine or definition availability). */
  onVisibleChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** Warm eager servers and cache misses through the same shared verification path as lazy calls. */
  startBackgroundLoading(signal?: AbortSignal): void {
    if (this.upstream === undefined || signal?.aborted || this.discoveryStarted || this.discovery.signal.aborted) {
      return;
    }
    this.discoveryStarted = true;
    signal?.addEventListener('abort', () => this.stopDiscovery(), { once: true, signal: this.discovery.signal });
    for (const serverId of [...this.servers.keys()].sort(compareCodeUnits)) {
      if (this.serversMissingCache.has(serverId) || this.servers.get(serverId)?.start === 'eager') {
        this.discoverServer(serverId);
      }
    }
  }

  private stopDiscovery(): void {
    this.discovery.abort();
    for (const timer of this.retryTimers.values()) clearTimeout(timer);
    this.retryTimers.clear();
  }

  private discoverServer(serverId: string): void {
    if (this.discovery.signal.aborted || this.verifiedGenerations.has(serverId)) return;
    this.loadingServers.add(serverId);
    void this.runServerVerification(serverId, 'connect', this.discovery.signal, false)
      .catch((error: unknown) => {
        if (this.discovery.signal.aborted) return;
        this.logger?.log('warn', 'background catalog warmup failed', {
          server: serverId,
          code: error instanceof WicketError ? error.code : 'UNKNOWN',
        });
      })
      .finally(() => {
        this.loadingServers.delete(serverId);
      });
  }

  /** Retry discovery only. The connection owns the jitter and circuit deadlines. */
  private retryDiscovery(serverId: string): void {
    if (
      !this.discoveryStarted ||
      this.discovery.signal.aborted ||
      this.verifiedGenerations.has(serverId) ||
      this.retryTimers.has(serverId) ||
      this.servers.get(serverId)?.required
    ) {
      return;
    }
    const status = this.upstream?.status?.(serverId);
    if (
      status?.retryAfterMs === undefined ||
      !(status.state === 'backoff' || (status.state === 'failed' && status.reason === 'circuit_open'))
    ) {
      return;
    }
    const timer = setTimeout(
      () => {
        this.retryTimers.delete(serverId);
        this.discoverServer(serverId);
      },
      Math.max(1, status.retryAfterMs),
    );
    timer.unref();
    this.retryTimers.set(serverId, timer);
  }

  /**
   * Connects if needed, lists live tools, verifies pins against the lockfile, and
   * returns a VerifiedPin bound to the live connection generation.
   * Shares one concurrent verification attempt per server.
   */
  async ensureVerified(tool: CanonicalToolId, signal: AbortSignal): Promise<VerifiedPin> {
    if (signal.aborted) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Verification for "${tool}" was cancelled.`);
    }

    const existing = this.tools.get(tool);
    if (existing?.state === 'quarantined') {
      throw new WicketError('TOOL_QUARANTINED', this.quarantineMessage(tool, existing.quarantineReason));
    }

    const parsed = parseCanonicalToolId(tool);
    if (parsed === undefined || !this.servers.has(parsed.server)) {
      throw new WicketError('UNKNOWN_TOOL', `Unknown tool "${escapeDiagnostic(tool)}".`);
    }

    const serverId = parsed.server;
    const status = this.upstream?.status?.(serverId);
    const verifiedGen = this.verifiedGenerations.get(serverId);
    const liveSet = this.liveVerifiedTools.get(serverId);

    // Fast path: server is ready, no verification or pending refresh is active, and this generation is already verified.
    if (
      status !== undefined &&
      status.state === 'ready' &&
      status.generation > 0 &&
      verifiedGen === status.generation &&
      !this.inFlightAttempts.has(serverId) &&
      !this.pendingRefreshes.has(serverId) &&
      existing !== undefined &&
      existing.definition !== undefined &&
      liveSet?.has(tool) === true
    ) {
      return {
        tool,
        definitionHash: existing.definitionHash,
        generation: verifiedGen,
      };
    }

    if (this.upstream === undefined) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${serverId}" is not configured for live verification.`);
    }

    const mode: 'connect' | 'refresh' =
      status !== undefined &&
      (status.state === 'verifying' ||
        (status.state === 'ready' && verifiedGen !== undefined && status.generation !== verifiedGen))
        ? 'refresh'
        : 'connect';

    const snapshot = await this.runServerVerification(serverId, mode, signal, false);

    const updated = this.tools.get(tool);
    if (updated === undefined) {
      throw new WicketError('UNKNOWN_TOOL', `Unknown tool "${tool}".`);
    }
    if (updated.state === 'quarantined') {
      throw new WicketError('TOOL_QUARANTINED', this.quarantineMessage(tool, updated.quarantineReason));
    }
    if (!this.liveVerifiedTools.get(serverId)?.has(tool)) {
      throw new WicketError('TOOL_QUARANTINED', `Tool "${tool}" is not available on server "${serverId}".`);
    }

    return {
      tool,
      definitionHash: updated.definitionHash,
      generation: this.verifiedGenerations.get(serverId) ?? snapshot.generation,
    };
  }

  /** Re-lists and re-verifies a server's tools. Shares one concurrent attempt per server. */
  async refreshServer(serverId: string, signal?: AbortSignal): Promise<UpstreamSnapshot> {
    if (!this.servers.has(serverId)) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Unknown upstream server "${serverId}".`);
    }
    if (this.upstream === undefined) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${serverId}" is not configured.`);
    }
    return this.runServerVerification(serverId, 'refresh', signal ?? new AbortController().signal, true);
  }

  /**
   * Verifies a live UpstreamSnapshot against the lockfile and schema validator,
   * updating tool states, cache, and search index. Returns true if visible state changed.
   * Can be passed directly to UpstreamManager's `onVerify` callback.
   */
  verifySnapshot(snapshot: UpstreamSnapshot): boolean {
    const serverId = snapshot.serverId;
    const serverConfig = this.servers.get(serverId);
    if (serverConfig === undefined) return false;

    const currentVerifiedGen = this.verifiedGenerations.get(serverId) ?? 0;
    if (snapshot.generation > 0 && snapshot.generation < currentVerifiedGen) {
      this.logger?.log('warn', 'ignored stale out-of-order upstream snapshot', {
        server: serverId,
        snapshotGeneration: snapshot.generation,
        verifiedGeneration: currentVerifiedGen,
      });
      return false;
    }

    const pinnedServer = this.pinStore.server(serverId);
    const currentLaunchHash = this.hasher.launch(serverConfig);
    const launchChanged = pinnedServer !== undefined && pinnedServer.launch !== currentLaunchHash;

    if (pinnedServer !== undefined) {
      const liveInstructionsHash =
        snapshot.instructions !== undefined ? this.hasher.text(snapshot.instructions) : undefined;
      if (liveInstructionsHash !== pinnedServer.instructions) {
        this.logger?.log('warn', 'upstream instructions changed from lockfile', { server: serverId });
      }
    }

    const schemaViolations = new Set<string>(snapshot.schemaLimitViolations.map((v) => v.tool));
    const seenToolNames = new Set<string>();
    const liveVerified = new Set<CanonicalToolId>();

    // Pre-scan for duplicate valid tool names from a hostile server.
    const validNameCounts = new Map<string, number>();
    for (const rawTool of snapshot.tools) {
      if (isValidToolName(rawTool.name)) {
        validNameCounts.set(rawTool.name, (validNameCounts.get(rawTool.name) ?? 0) + 1);
      }
    }
    const duplicateToolNames = new Set<string>();
    for (const [name, count] of validNameCounts) {
      if (count > 1) {
        duplicateToolNames.add(name);
      }
    }
    const handledDuplicateNames = new Set<string>();

    // Remove stale quarantined invalid_name entries for this server before re-populating.
    for (const [key, entry] of this.tools) {
      if (entry.server === serverId && entry.quarantineReason === 'invalid_name') {
        this.tools.delete(key);
      }
    }

    for (const rawTool of snapshot.tools) {
      if (!isValidToolName(rawTool.name)) {
        const invalidId = quarantinedInvalidToolId(serverId, rawTool.name);
        this.tools.set(invalidId, {
          id: invalidId,
          server: serverId,
          definitionHash: '',
          state: 'quarantined',
          quarantineReason: 'invalid_name',
          allowUnknownArguments: serverConfig.allowUnknownArguments,
        });
        this.logger?.log('warn', 'quarantined upstream tool with invalid name', {
          server: serverId,
          tool: escapeDiagnostic(rawTool.name),
        });
        continue;
      }

      seenToolNames.add(rawTool.name);
      const id = createCanonicalToolId(serverId, rawTool.name);
      const previous = this.tools.get(id);
      const pinnedTool = pinnedServer?.tools.get(rawTool.name);

      if (duplicateToolNames.has(rawTool.name)) {
        liveVerified.delete(id);
        if (!handledDuplicateNames.has(rawTool.name)) {
          handledDuplicateNames.add(rawTool.name);
          this.tools.set(id, {
            id,
            server: serverId,
            ...(previous?.definition !== undefined ? { definition: previous.definition } : {}),
            definitionHash: pinnedTool?.definition ?? previous?.definitionHash ?? '',
            state: 'quarantined',
            quarantineReason: 'changed',
            allowUnknownArguments: serverConfig.allowUnknownArguments,
          });
          this.logger?.log('warn', 'quarantined tool due to duplicate tool name in upstream listing', {
            server: serverId,
            tool: id,
            count: validNameCounts.get(rawTool.name) ?? 2,
          });
        }
        continue;
      }

      const projected = projectToolDefinition(rawTool);
      if (projected === undefined || schemaViolations.has(rawTool.name)) {
        this.tools.set(id, {
          id,
          server: serverId,
          ...(previous?.definition !== undefined ? { definition: previous.definition } : {}),
          definitionHash: pinnedTool?.definition ?? previous?.definitionHash ?? '',
          state: 'quarantined',
          quarantineReason: 'invalid_schema',
          allowUnknownArguments: serverConfig.allowUnknownArguments,
        });
        continue;
      }

      const schemaCheck = this.schemaValidator.check(projected.inputSchema);
      const outputSchemaCheck =
        projected.outputSchema === undefined
          ? { ok: true as const }
          : this.schemaValidator.check(projected.outputSchema);
      if (!schemaCheck.ok || !outputSchemaCheck.ok) {
        this.tools.set(id, {
          id,
          server: serverId,
          ...(previous?.definition !== undefined ? { definition: previous.definition } : {}),
          definitionHash: pinnedTool?.definition ?? this.hasher.definition(projected),
          state: 'quarantined',
          quarantineReason: 'invalid_schema',
          allowUnknownArguments: serverConfig.allowUnknownArguments,
        });
        continue;
      }

      const liveHash = this.hasher.definition(projected);

      if (launchChanged && this.lock.onChange === 'block') {
        this.tools.set(id, {
          id,
          server: serverId,
          ...(previous?.definition !== undefined ? { definition: previous.definition } : {}),
          definitionHash: pinnedTool?.definition ?? liveHash,
          state: 'quarantined',
          quarantineReason: 'launch_changed',
          allowUnknownArguments: serverConfig.allowUnknownArguments,
        });
        continue;
      }

      if (pinnedServer === undefined || pinnedTool === undefined) {
        if (this.lock.required && this.lock.onChange === 'block') {
          this.tools.set(id, {
            id,
            server: serverId,
            definitionHash: liveHash,
            state: 'quarantined',
            quarantineReason: 'new',
            allowUnknownArguments: serverConfig.allowUnknownArguments,
          });
          continue;
        }
        if (this.lock.required && this.lock.onChange === 'warn') {
          this.logger?.log('warn', 'unpinned new tool allowed because lock.on_change is warn', {
            server: serverId,
            tool: id,
          });
        }
        this.writeCacheBestEffort(projected, id);
        this.tools.set(id, {
          id,
          server: serverId,
          definition: projected,
          definitionHash: liveHash,
          state: 'available',
          allowUnknownArguments: serverConfig.allowUnknownArguments,
        });
        liveVerified.add(id);
        continue;
      }

      if (pinnedTool.definition !== liveHash) {
        if (this.lock.onChange === 'block') {
          // Keep any previously verified pinned definition; never expose the changed one (design 5.4, 6.7).
          this.tools.set(id, {
            id,
            server: serverId,
            ...(previous?.definition !== undefined ? { definition: previous.definition } : {}),
            definitionHash: pinnedTool.definition,
            state: 'quarantined',
            quarantineReason: 'changed',
            allowUnknownArguments: serverConfig.allowUnknownArguments,
          });
          this.logger?.log('warn', 'quarantined tool due to definition drift', {
            server: serverId,
            tool: id,
          });
          continue;
        }
        this.logger?.log('warn', 'tool definition changed; allowed because lock.on_change is warn', {
          server: serverId,
          tool: id,
        });
      }

      this.writeCacheBestEffort(projected, id);
      this.tools.set(id, {
        id,
        server: serverId,
        definition: projected,
        definitionHash: liveHash,
        state: 'available',
        allowUnknownArguments: serverConfig.allowUnknownArguments,
      });
      liveVerified.add(id);
    }

    // Handle tools that disappeared from the live listing (design 5.4, 6.7: report, no failure).
    for (const [key, entry] of [...this.tools.entries()]) {
      if (entry.server !== serverId) continue;
      if (entry.quarantineReason === 'invalid_name') continue;
      const parsed = parseCanonicalToolId(key);
      if (parsed === undefined) continue;
      if (!seenToolNames.has(parsed.tool)) {
        this.logger?.log('info', 'pinned tool no longer listed by upstream server', {
          server: serverId,
          tool: key,
        });
        if (this.searchExposedIds.has(key)) {
          this.tools.set(key, {
            ...entry,
            state: 'quarantined',
            quarantineReason: entry.quarantineReason ?? 'changed',
          });
        } else {
          this.tools.delete(key);
        }
      }
    }

    this.verifiedGenerations.set(serverId, snapshot.generation);
    const retry = this.retryTimers.get(serverId);
    if (retry !== undefined) {
      clearTimeout(retry);
      this.retryTimers.delete(serverId);
    }
    this.liveVerifiedTools.set(serverId, liveVerified);
    this.serversMissingCache.delete(serverId);

    if (this.surface.mode === 'direct' && (!this.lock.required || this.lock.onChange === 'warn')) {
      // Rebuild from current tools, retaining reservations even for missing locked tools.
      const liveIds = [...this.tools.values()]
        .filter((tool) => tool.state === 'available' && this.policy.outlook(tool.id) !== 'deny')
        .map((tool) => tool.id);
      this.nameAssignment = assignExposedNames(liveIds, this.lockedNames);
      this.surfaceExposedMap = this.nameAssignment.exposedToCanonical;
    }
    this.rebuildIndex();
    const nextFingerprint = this.computeVisibleFingerprint();
    this.verifiedSnapshots.add(snapshot);
    const changed = nextFingerprint !== this.visibleFingerprint;
    if (changed) {
      this.visibleFingerprint = nextFingerprint;
      this.emitVisibleChange();
    }
    return changed;
  }

  /** Data helper for wicket_search (design 5.5 and 5.6). */
  search(query: string, options: Pick<SearchQueryOptions, 'server' | 'limit'> = {}): SearchResult {
    const availableServers = [...this.servers.keys()].sort(compareCodeUnits);
    const loading = this.currentLoadingServers();
    return this.searchIndex.search(query, {
      ...options,
      availableServers,
      ...(loading.length > 0 ? { loadingServers: loading } : {}),
    });
  }

  /**
   * Data helper for wicket_describe (design 5.5).
   * Returns pinned descriptions, input schemas, and annotations for up to 5 exact canonical IDs.
   * Omits outputSchema to save context and reports hasOutputSchema instead.
   * Unknown or quarantined IDs produce per-entry errors without failing the rest.
   */
  describe(ids: readonly string[]): DescribeResult {
    const entries: DescribeEntry[] = [];
    for (const rawId of ids.slice(0, MAX_DESCRIBE_TOOLS)) {
      const tool = this.resolveCanonical(rawId);
      if (tool === undefined) {
        entries.push({
          id: rawId,
          ok: false,
          code: 'UNKNOWN_TOOL',
          message: `Unknown tool "${escapeDiagnostic(rawId)}".`,
        });
        continue;
      }

      if (tool.state === 'quarantined') {
        entries.push({
          id: rawId,
          ok: false,
          code: 'TOOL_QUARANTINED',
          message: this.quarantineMessage(tool.id, tool.quarantineReason),
          ...(tool.quarantineReason !== undefined ? { reason: tool.quarantineReason } : {}),
        });
        continue;
      }

      if (tool.definition === undefined) {
        entries.push({
          id: rawId,
          ok: false,
          code: 'UPSTREAM_UNAVAILABLE',
          message: `Definition for "${tool.id}" is still loading.`,
        });
        continue;
      }

      const def = tool.definition;
      entries.push({
        id: tool.id,
        ok: true,
        name: def.name,
        ...(def.title !== undefined ? { title: def.title } : {}),
        ...(def.description !== undefined ? { description: def.description } : {}),
        inputSchema: def.inputSchema,
        ...(def.annotations !== undefined ? { annotations: def.annotations } : {}),
        hasOutputSchema: def.outputSchema !== undefined,
        policy: this.policy.outlook(tool.id),
      });
    }
    return { tools: entries };
  }

  private runServerVerification(
    serverId: string,
    mode: 'connect' | 'refresh',
    signal: AbortSignal,
    queueFollowUp = mode === 'refresh',
  ): Promise<UpstreamSnapshot> {
    if (signal.aborted) {
      return Promise.reject(new WicketError('UPSTREAM_UNAVAILABLE', 'Verification cancelled.'));
    }

    const upstream = this.upstream;
    if (upstream === undefined) {
      return Promise.reject(new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${serverId}" is not configured.`));
    }

    const existing = this.inFlightAttempts.get(serverId);
    if (existing !== undefined && existing.controller.signal.aborted) {
      this.inFlightAttempts.delete(serverId);
    }

    const active = this.inFlightAttempts.get(serverId);
    if (active !== undefined) {
      if (queueFollowUp || active.backgroundRefreshRequested) {
        return waitForAttemptWithSignal(this.getOrCreatePendingRefresh(serverId), signal);
      }
      const pending = this.pendingRefreshes.get(serverId);
      if (pending !== undefined && !pending.cancelled && !pending.started && !pending.controller.signal.aborted) {
        return waitForAttemptWithSignal(pending, signal);
      }
      return waitForAttemptWithSignal(active, signal);
    }

    const attempt = this.startServerAttempt(serverId, mode, upstream);
    return waitForAttemptWithSignal(attempt, signal);
  }

  private startServerAttempt(
    serverId: string,
    mode: 'connect' | 'refresh',
    upstream: CatalogUpstreamSource,
  ): SharedAttempt {
    const controller = new AbortController();
    const attemptRef: { current: SharedAttempt | undefined } = { current: undefined };
    let settled = false;

    const promise = (async (): Promise<UpstreamSnapshot> => {
      try {
        const snapshot =
          mode === 'refresh'
            ? await upstream.refresh(serverId, controller.signal)
            : await upstream.connect(serverId, controller.signal);
        if (controller.signal.aborted) {
          throw new WicketError('UPSTREAM_UNAVAILABLE', 'Verification cancelled.');
        }
        // The manager's onVerify can already have committed this exact snapshot.
        // A new listing with the same generation still needs verification.
        if (!this.verifiedSnapshots.has(snapshot)) this.verifySnapshot(snapshot);
        return snapshot;
      } catch (error) {
        const failure =
          error instanceof WicketError
            ? error
            : new WicketError('UPSTREAM_UNAVAILABLE', `Failed to verify upstream "${serverId}".`);
        if (
          !controller.signal.aborted &&
          !this.discovery.signal.aborted &&
          (failure.code === 'UPSTREAM_UNAVAILABLE' || failure.code === 'UPSTREAM_AUTH_REQUIRED')
        ) {
          this.onConnectionFailure?.(serverId, failure);
          if (failure.code === 'UPSTREAM_UNAVAILABLE') this.retryDiscovery(serverId);
        }
        throw failure;
      } finally {
        settled = true;
        if (attemptRef.current !== undefined && this.inFlightAttempts.get(serverId) === attemptRef.current) {
          this.inFlightAttempts.delete(serverId);
        }
        if (!controller.signal.aborted) {
          this.drainPendingRefresh(serverId, attemptRef.current?.backgroundRefreshRequested ?? false);
        }
      }
    })();

    // Prevent unhandled rejection when all waiters abort before settlement.
    void promise.catch(() => undefined);

    const attempt: SharedAttempt = {
      promise,
      controller,
      backgroundRefreshRequested: false,
      waiters: 0,
      onAllWaitersAborted: () => {
        if (this.inFlightAttempts.get(serverId) === attempt) {
          this.inFlightAttempts.delete(serverId);
        }
        controller.abort();
        this.drainPendingRefresh(serverId, attempt.backgroundRefreshRequested);
      },
    };
    attemptRef.current = attempt;
    if (!settled) {
      this.inFlightAttempts.set(serverId, attempt);
    }
    return attempt;
  }

  private getOrCreatePendingRefresh(serverId: string): PendingRefresh {
    const existing = this.pendingRefreshes.get(serverId);
    if (existing !== undefined && !existing.cancelled && !existing.started && !existing.controller.signal.aborted) {
      return existing;
    }

    let resolvePending: (snapshot: UpstreamSnapshot) => void = () => undefined;
    let rejectPending: (error: unknown) => void = () => undefined;
    const promise = new Promise<UpstreamSnapshot>((resolve, reject) => {
      resolvePending = resolve;
      rejectPending = reject;
    });
    // Prevent unhandled rejection when all waiters abort before settlement.
    void promise.catch(() => undefined);

    const controller = new AbortController();
    const pending: PendingRefresh = {
      promise,
      resolve: resolvePending,
      reject: rejectPending,
      controller,
      waiters: 0,
      started: false,
      cancelled: false,
      onAllWaitersAborted: () => {
        if (!pending.started) {
          pending.cancelled = true;
          if (this.pendingRefreshes.get(serverId) === pending) {
            this.pendingRefreshes.delete(serverId);
          }
          controller.abort();
          pending.reject(new WicketError('UPSTREAM_UNAVAILABLE', 'Verification cancelled.'));
        } else {
          controller.abort();
        }
      },
    };
    this.pendingRefreshes.set(serverId, pending);
    return pending;
  }

  private drainPendingRefresh(serverId: string, backgroundRefreshRequested: boolean): void {
    if (this.inFlightAttempts.has(serverId)) return;
    const pending = this.pendingRefreshes.get(serverId);
    // Recheck idleness before starting or joining the queued verification.
    if (backgroundRefreshRequested) this.refreshInBackground(serverId, pending);
    if (pending === undefined) return;
    this.pendingRefreshes.delete(serverId);
    if (pending.cancelled || pending.waiters === 0 || pending.controller.signal.aborted) {
      return;
    }
    const upstream = this.upstream;
    if (upstream === undefined) {
      pending.reject(new WicketError('UPSTREAM_UNAVAILABLE', `Upstream "${serverId}" is not configured.`));
      return;
    }
    pending.started = true;
    const nextAttempt = this.startServerAttempt(serverId, 'refresh', upstream);
    waitForAttemptWithSignal(nextAttempt, pending.controller.signal).then(
      (snapshot) => pending.resolve(snapshot),
      (error: unknown) => pending.reject(error),
    );
  }

  private currentLoadingServers(): readonly string[] {
    const loading = new Set<string>(this.loadingServers);
    for (const serverId of this.inFlightAttempts.keys()) {
      loading.add(serverId);
    }
    for (const serverId of this.pendingRefreshes.keys()) {
      loading.add(serverId);
    }
    for (const serverId of this.servers.keys()) {
      const status = this.upstream?.status?.(serverId);
      if (status !== undefined && (status.state === 'connecting' || status.state === 'verifying')) {
        loading.add(serverId);
      }
    }
    return [...loading].sort(compareCodeUnits);
  }

  private writeCacheBestEffort(def: ToolDefinition, toolId: CanonicalToolId): void {
    if (this.cache === undefined) return;
    try {
      this.cache.put(def);
    } catch (error) {
      this.logger?.log('warn', 'failed to write verified tool definition to cache', {
        tool: toolId,
        error: error instanceof Error ? error.name : 'unknown',
      });
    }
  }

  private rebuildIndex(): void {
    this.searchIndex.rebuild(this.list(), this.serverSummaries, this.policy);
  }

  private computeVisibleFingerprint(): string {
    const parts: string[] = [];
    for (const tool of this.list()) {
      if (tool.state !== 'available') continue;
      if (this.policy.outlook(tool.id) === 'deny') continue;
      const name = this.surface.mode === 'direct' ? (this.exposedName(tool.id) ?? '') : '';
      parts.push(`${tool.id}:${name}:${tool.definitionHash}:${tool.definition !== undefined ? '1' : '0'}`);
    }
    return parts.join('\n');
  }

  private emitVisibleChange(): void {
    for (const listener of [...this.listeners]) {
      if (!this.listeners.has(listener)) continue;
      try {
        listener();
      } catch (error) {
        this.logger?.log('warn', 'catalog onVisibleChange listener threw', {
          error: error instanceof Error ? error.name : 'unknown',
        });
      }
    }
  }

  private quarantineMessage(id: CanonicalToolId, reason: QuarantineReason | undefined): string {
    switch (reason) {
      case 'new':
        return `Tool "${id}" is new and not in the lockfile. Run "mcp-wicket lock" to review and approve it.`;
      case 'changed':
        return `Tool "${id}" definition changed since it was locked. Run "mcp-wicket lock" to review the diff.`;
      case 'invalid_name':
        return `Tool "${escapeDiagnostic(id)}" has an invalid tool name and is quarantined.`;
      case 'invalid_schema':
        return `Tool "${id}" has an invalid or unsupported schema and is quarantined.`;
      case 'launch_changed':
        return `Server launch settings for "${id}" changed since the lockfile was written. Run "mcp-wicket lock" to review.`;
      default:
        return `Tool "${id}" is quarantined.`;
    }
  }
}
