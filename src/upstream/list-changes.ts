/**
 * Upstream tool-list change handling (design 5.7, 5.9).
 *
 * - Legacy: unsolicited `notifications/tools/list_changed`, plus polling.
 * - Modern with `tools.listChanged`: open `client.listen({ toolsListChanged: true })`
 *   plus polling. On `'remote'` close, trigger a refresh and reopen with backoff.
 *   On `'graceful'` close, rely on polling.
 * - Modern without `tools.listChanged`: polling every `lock.refresh`.
 * - A missing or broken listen stream never makes a call fail.
 */
import type { Client, McpSubscription } from '@modelcontextprotocol/client';

import type { Logger } from '../contracts/ports.js';

export type ListChangeReason = 'notification' | 'stream-remote-close' | 'poll';

export interface ListChangeWatcherOptions {
  readonly serverId: string;
  readonly client: Client;
  readonly era: 'modern' | 'legacy';
  readonly supportsListChanged: boolean;
  readonly refreshMs: number;
  readonly onToolsChanged: (reason: ListChangeReason) => void | Promise<void>;
  readonly logger?: Logger;
  readonly initialBackoffMs?: number;
  readonly maxBackoffMs?: number;
  readonly random?: () => number;
}

const DEFAULT_INITIAL_BACKOFF_MS = 1_000;
const DEFAULT_MAX_BACKOFF_MS = 30_000;

export class ListChangeWatcher {
  private readonly options: ListChangeWatcherOptions;
  private readonly initialBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly random: () => number;
  private closed = false;
  private subscription: McpSubscription | undefined;
  private pollTimer: ReturnType<typeof setInterval> | undefined;
  private reopenTimer: ReturnType<typeof setTimeout> | undefined;
  private reopenAttempt = 0;
  private listenCount = 0;
  private streamState: 'inactive' | 'opening' | 'open' | 'reopening' | 'graceful' | 'closed' = 'inactive';

  constructor(options: ListChangeWatcherOptions) {
    this.options = options;
    this.initialBackoffMs = options.initialBackoffMs ?? DEFAULT_INITIAL_BACKOFF_MS;
    this.maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
    this.random = options.random ?? (() => Math.random());
  }

  /** Number of times client.listen() was initiated (useful for diagnostics/tests). */
  get listenAttempts(): number {
    return this.listenCount;
  }

  /** Current state of the modern listen stream, if applicable. */
  get state(): 'inactive' | 'opening' | 'open' | 'reopening' | 'graceful' | 'closed' {
    return this.streamState;
  }

  start(): void {
    if (this.closed) return;

    if (this.options.era === 'legacy' || this.options.supportsListChanged) {
      this.options.client.setNotificationHandler('notifications/tools/list_changed', () => {
        if (this.closed) return;
        this.emitChange('notification');
      });
    }

    if (this.options.era === 'modern' && this.options.supportsListChanged) {
      void this.openListenStream();
    }

    if (this.options.refreshMs > 0 && Number.isFinite(this.options.refreshMs)) {
      this.pollTimer = setInterval(() => {
        if (this.closed) return;
        this.emitChange('poll');
      }, this.options.refreshMs);
      this.pollTimer.unref();
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.streamState = 'closed';
    if (this.pollTimer !== undefined) {
      clearInterval(this.pollTimer);
      this.pollTimer = undefined;
    }
    if (this.reopenTimer !== undefined) {
      clearTimeout(this.reopenTimer);
      this.reopenTimer = undefined;
    }
    const sub = this.subscription;
    this.subscription = undefined;
    if (sub !== undefined) {
      await sub.close().catch(() => undefined);
    }
  }

  private emitChange(reason: ListChangeReason): void {
    try {
      const result = this.options.onToolsChanged(reason);
      if (result !== undefined && typeof (result as Promise<void>).catch === 'function') {
        void (result as Promise<void>).catch((error: unknown) => {
          this.options.logger?.log('warn', 'tool-list change handler failed', {
            server: this.options.serverId,
            reason,
            error: error instanceof Error ? error.name : 'unknown',
          });
        });
      }
    } catch (error) {
      this.options.logger?.log('warn', 'tool-list change handler threw', {
        server: this.options.serverId,
        reason,
        error: error instanceof Error ? error.name : 'unknown',
      });
    }
  }

  private async openListenStream(): Promise<void> {
    if (this.closed) return;
    this.streamState = 'opening';
    this.listenCount += 1;
    let sub: McpSubscription;
    try {
      sub = await this.options.client.listen({ toolsListChanged: true });
    } catch (error) {
      if (this.closed) return;
      this.options.logger?.log('debug', 'failed to open upstream listen stream', {
        server: this.options.serverId,
        attempt: this.reopenAttempt + 1,
        error: error instanceof Error ? error.name : 'unknown',
      });
      this.scheduleReopen();
      return;
    }

    if (this.closed) {
      await sub.close().catch(() => undefined);
      return;
    }

    this.subscription = sub;
    this.reopenAttempt = 0;
    this.streamState = 'open';

    if (sub.honoredFilter.toolsListChanged !== true) {
      this.options.logger?.log('debug', 'upstream listen stream did not honor toolsListChanged; relying on polling', {
        server: this.options.serverId,
      });
    }

    let closeReason: Awaited<typeof sub.closed>;
    try {
      closeReason = await sub.closed;
    } catch (error) {
      if (this.subscription === sub) {
        this.subscription = undefined;
      }
      if (this.closed) return;
      this.options.logger?.log('debug', 'upstream listen stream closed with error; refreshing and scheduling reopen', {
        server: this.options.serverId,
        error: error instanceof Error ? error.name : 'unknown',
      });
      this.emitChange('stream-remote-close');
      this.scheduleReopen();
      return;
    }
    if (this.subscription === sub) {
      this.subscription = undefined;
    }
    if (this.closed || closeReason === 'local') return;

    if (closeReason === 'graceful') {
      this.streamState = 'graceful';
      this.options.logger?.log('debug', 'upstream listen stream ended gracefully; relying on polling', {
        server: this.options.serverId,
      });
      return;
    }

    // Unexpected remote drop: refresh catalog and reopen with backoff (design 5.9).
    this.options.logger?.log('debug', 'upstream listen stream dropped remotely; refreshing and scheduling reopen', {
      server: this.options.serverId,
    });
    this.emitChange('stream-remote-close');
    this.scheduleReopen();
  }

  private scheduleReopen(): void {
    if (this.closed) return;
    this.streamState = 'reopening';
    const exp = Math.min(this.initialBackoffMs * Math.pow(2, this.reopenAttempt), this.maxBackoffMs);
    this.reopenAttempt += 1;
    // Equal jitter in [0.5 * exp, exp].
    const delayMs = Math.max(1, Math.round(exp * (0.5 + 0.5 * this.random())));
    this.reopenTimer = setTimeout(() => {
      this.reopenTimer = undefined;
      void this.openListenStream();
    }, delayMs);
    this.reopenTimer.unref();
  }
}
