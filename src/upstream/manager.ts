/**
 * UpstreamManager (design 5.7, 7.1).
 *
 * Owns all configured UpstreamConnection instances, implements UpstreamCaller,
 * starts eager servers in the background, routes list-change notifications,
 * and shuts down all upstreams in parallel within a bounded timeout.
 */
import type { jsonSchemaValidator } from '@modelcontextprotocol/client';

import type { ServerConfig } from '../contracts/config.js';
import { WicketError } from '../contracts/errors.js';
import type {
  DefinitionHasher,
  LiveServer,
  Logger,
  Redactor,
  UpstreamCaller,
  VerifiedPin,
} from '../contracts/ports.js';
import type { CatalogTool, JsonObject, ProgressUpdate, UpstreamResult } from '../contracts/types.js';
import { UpstreamConnection } from './connection.js';
import type { UpstreamSnapshot, UpstreamStatus } from './connection.js';
import type { EraCache } from './era-cache.js';
import type { ListChangeReason } from './list-changes.js';

export const DEFAULT_CLOSE_ALL_TIMEOUT_MS = 5_000;

export interface UpstreamManagerOptions {
  readonly servers: ReadonlyMap<string, ServerConfig>;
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
  readonly onVerify?: (snapshot: UpstreamSnapshot) => boolean | undefined | Promise<boolean | undefined>;
}

export type ToolsChangedListener = (serverId: string, reason: ListChangeReason) => void | Promise<void>;

export class UpstreamManager implements UpstreamCaller {
  private readonly connections = new Map<string, UpstreamConnection>();
  private readonly listeners = new Set<ToolsChangedListener>();
  private readonly logger: Logger | undefined;
  private closed = false;

  constructor(options: UpstreamManagerOptions) {
    this.logger = options.logger;
    for (const [id, config] of options.servers) {
      const connection = new UpstreamConnection({
        config,
        hasher: options.hasher,
        ...(options.eraCache !== undefined ? { eraCache: options.eraCache } : {}),
        ...(options.refreshMs !== undefined ? { refreshMs: options.refreshMs } : {}),
        ...(options.maxMessageBytes !== undefined ? { maxMessageBytes: options.maxMessageBytes } : {}),
        ...(options.probeTimeoutMs !== undefined ? { probeTimeoutMs: options.probeTimeoutMs } : {}),
        ...(options.stdinGraceMs !== undefined ? { stdinGraceMs: options.stdinGraceMs } : {}),
        ...(options.termGraceMs !== undefined ? { termGraceMs: options.termGraceMs } : {}),
        ...(options.killWaitMs !== undefined ? { killWaitMs: options.killWaitMs } : {}),
        ...(options.baseEnv !== undefined ? { baseEnv: options.baseEnv } : {}),
        ...(options.cwd !== undefined ? { cwd: options.cwd } : {}),
        ...(options.baseBackoffMs !== undefined ? { baseBackoffMs: options.baseBackoffMs } : {}),
        ...(options.maxBackoffMs !== undefined ? { maxBackoffMs: options.maxBackoffMs } : {}),
        ...(options.failureWindowMs !== undefined ? { failureWindowMs: options.failureWindowMs } : {}),
        ...(options.circuitThreshold !== undefined ? { circuitThreshold: options.circuitThreshold } : {}),
        ...(options.circuitOpenMs !== undefined ? { circuitOpenMs: options.circuitOpenMs } : {}),
        ...(options.listenBackoffMs !== undefined ? { listenBackoffMs: options.listenBackoffMs } : {}),
        ...(options.listenMaxBackoffMs !== undefined ? { listenMaxBackoffMs: options.listenMaxBackoffMs } : {}),
        ...(options.jsonSchemaValidator !== undefined ? { jsonSchemaValidator: options.jsonSchemaValidator } : {}),
        ...(options.now !== undefined ? { now: options.now } : {}),
        ...(options.random !== undefined ? { random: options.random } : {}),
        ...(options.logger !== undefined ? { logger: options.logger } : {}),
        ...(options.redactor !== undefined ? { redactor: options.redactor } : {}),
        ...(options.onVerify !== undefined ? { onVerify: options.onVerify } : {}),
        onToolsChanged: (serverId, reason) => this.notifyToolsChanged(serverId, reason),
      });
      this.connections.set(id, connection);
    }
  }

  /** Lists all configured server IDs. */
  serverIds(): readonly string[] {
    return [...this.connections.keys()];
  }

  /** Returns the underlying connection for a server ID, if configured. */
  connection(serverId: string): UpstreamConnection | undefined {
    return this.connections.get(serverId);
  }

  /**
   * Starts all servers configured with `start: 'eager'` in the background.
   * Does not delay the caller (design 5.7).
   */
  startEager(signal?: AbortSignal): void {
    if (this.closed) return;
    for (const connection of this.connections.values()) {
      if (connection.config.start !== 'eager') continue;
      void connection.ensureReady(signal !== undefined ? { signal } : {}).catch((error: unknown) => {
        this.logger?.log('warn', 'eager upstream start failed', {
          server: connection.serverId,
          code: error instanceof WicketError ? error.code : 'UNKNOWN',
        });
      });
    }
  }

  /** Connects a server if needed, lists tools, and verifies pins. */
  connect(serverId: string, signal?: AbortSignal): Promise<UpstreamSnapshot> {
    const conn = this.requireConnection(serverId);
    return conn.ensureReady(signal !== undefined ? { signal } : {});
  }

  /** Always probes era fresh (for `lock` and `lock --check`, design 5.2). */
  async probeAndList(
    serverId: string,
    signal?: AbortSignal,
  ): Promise<{ snapshot: UpstreamSnapshot; live: LiveServer }> {
    const conn = this.requireConnection(serverId);
    const snapshot = await conn.ensureReady({
      forceProbe: true,
      ...(signal !== undefined ? { signal } : {}),
    });
    const live: LiveServer = {
      config: conn.config,
      ...(snapshot.instructions !== undefined ? { instructions: snapshot.instructions } : {}),
      tools: snapshot.tools,
    };
    return { snapshot, live };
  }

  /** Re-lists tools on a server and re-runs verification. */
  refresh(serverId: string, signal?: AbortSignal): Promise<UpstreamSnapshot> {
    const conn = this.requireConnection(serverId);
    return conn.refresh(signal);
  }

  /** Implements UpstreamCaller: forwards a verified call without retrying. */
  call(
    tool: CatalogTool,
    args: JsonObject,
    opts: {
      readonly pin: VerifiedPin;
      readonly signal: AbortSignal;
      readonly onProgress?: (p: ProgressUpdate) => void;
    },
  ): Promise<UpstreamResult> {
    const conn = this.connections.get(tool.server);
    if (conn === undefined) {
      return Promise.reject(new WicketError('UNKNOWN_TOOL', `Unknown upstream server "${tool.server}".`));
    }
    return conn.call(tool, args, opts);
  }

  /** Subscribes to tool-list change events from any upstream server. */
  onToolsChanged(listener: ToolsChangedListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** Safe status snapshot for one server (never exposes secrets, paths, or URLs). */
  status(serverId: string): UpstreamStatus | undefined {
    return this.connections.get(serverId)?.status();
  }

  /** Safe status snapshots for all configured servers. */
  statuses(): readonly UpstreamStatus[] {
    return [...this.connections.values()].map((conn) => conn.status());
  }

  /** Closes a single upstream server connection. */
  async close(serverId: string): Promise<void> {
    const conn = this.connections.get(serverId);
    if (conn === undefined) return;
    await conn.close();
  }

  /**
   * Stops all upstreams in parallel, bounded by timeoutMs (design 5.7).
   */
  async closeAll(timeoutMs = DEFAULT_CLOSE_ALL_TIMEOUT_MS): Promise<void> {
    this.closed = true;
    const tasks = [...this.connections.values()].map((conn) => conn.close().catch(() => undefined));
    if (tasks.length === 0) return;

    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, timeoutMs);
      timer.unref();
    });
    try {
      await Promise.race([Promise.all(tasks).then(() => undefined), timeout]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  private requireConnection(serverId: string): UpstreamConnection {
    const conn = this.connections.get(serverId);
    if (conn === undefined) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `Unknown upstream server "${serverId}".`);
    }
    return conn;
  }

  private notifyToolsChanged(serverId: string, reason: ListChangeReason): void {
    for (const listener of this.listeners) {
      try {
        const result = listener(serverId, reason);
        if (result !== undefined && typeof (result as Promise<void>).catch === 'function') {
          void (result as Promise<void>).catch((error: unknown) => {
            this.logger?.log('warn', 'upstream toolsChanged listener failed', {
              server: serverId,
              reason,
              error: error instanceof Error ? error.name : 'unknown',
            });
          });
        }
      } catch (error) {
        this.logger?.log('warn', 'upstream toolsChanged listener threw', {
          server: serverId,
          reason,
          error: error instanceof Error ? error.name : 'unknown',
        });
      }
    }
  }
}
