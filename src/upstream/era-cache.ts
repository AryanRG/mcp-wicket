/**
 * Local protocol-era cache (design 5.2).
 *
 * - Stored in the local state directory, never in wicket.lock.json.
 * - Keyed by launch hash for stdio, and launch hash + keyed HMAC of configured
 *   HTTP credentials for HTTP servers.
 * - Legacy verdicts become stale after 24 hours; serve continues using a stale
 *   legacy verdict and reports it.
 * - Directories use mode 0700 and files use mode 0600, written atomically.
 */
import { createHmac, randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

import type { DiscoverResult } from '@modelcontextprotocol/client';

import type { ServerConfig } from '../contracts/config.js';
import type { Logger } from '../contracts/ports.js';
import type { EraVerdict } from './era-probe.js';

export const DEFAULT_LEGACY_TTL_MS = 24 * 60 * 60 * 1000;

export interface CachedEraLookup {
  readonly verdict: EraVerdict;
  readonly stale: boolean;
  readonly cachedAt: number;
}

export interface EraCacheOptions {
  readonly stateDir?: string;
  readonly cachePath?: string;
  /** Optional 32-byte HMAC key override for deterministic tests. */
  readonly hmacKey?: Buffer;
  readonly legacyTtlMs?: number;
  readonly now?: () => number;
  readonly logger?: Logger;
}

interface StoredEraEntry {
  readonly key: string;
  readonly cachedAt: number;
  readonly verdict: EraVerdict;
}

interface EraCacheFile {
  readonly version: 1;
  readonly servers: Record<string, StoredEraEntry>;
}

/** Resolves the default per-config state directory (design 6.10). */
export function resolveStateDir(
  configHash: string,
  env: Readonly<Record<string, string | undefined>> = process.env,
  platform: NodeJS.Platform = process.platform,
): string {
  const safeHash = configHash.replace(/^sha256:/, '').replace(/[^a-zA-Z0-9._-]/g, '_');
  if (platform === 'darwin') {
    return join(homedir(), 'Library', 'Application Support', 'mcp-wicket', safeHash);
  }
  const xdgState = env['XDG_STATE_HOME'];
  const base = xdgState !== undefined && xdgState !== '' ? xdgState : join(homedir(), '.local', 'state');
  return join(base, 'mcp-wicket', safeHash);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseStoredEntry(value: unknown): StoredEraEntry | undefined {
  if (!isRecord(value)) return undefined;
  const key = value['key'];
  const cachedAt = value['cachedAt'];
  const verdict = value['verdict'];
  if (typeof key !== 'string' || typeof cachedAt !== 'number' || !Number.isFinite(cachedAt)) return undefined;
  if (!isRecord(verdict)) return undefined;
  if (verdict['kind'] === 'legacy') {
    return { key, cachedAt, verdict: { kind: 'legacy' } };
  }
  if (verdict['kind'] === 'modern' && isRecord(verdict['discover'])) {
    return { key, cachedAt, verdict: { kind: 'modern', discover: verdict['discover'] as unknown as DiscoverResult } };
  }
  return undefined;
}

function ensurePrivateDir(dirPath: string): void {
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dirPath, 0o700);
  } catch {
    // Best-effort on filesystems that do not support POSIX chmod.
  }
}

function writeFileAtomicPrivate(filePath: string, content: string): void {
  const dir = dirname(filePath);
  ensurePrivateDir(dir);
  const tmpPath = `${filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    renameSync(tmpPath, filePath);
  } catch (error) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup error.
    }
    throw error;
  }
}

export class EraCache {
  private readonly cachePath: string | undefined;
  private readonly keyPath: string | undefined;
  private readonly legacyTtlMs: number;
  private readonly now: () => number;
  private readonly logger: Logger | undefined;
  private hmacKey: Buffer | undefined;
  private entries: Map<string, StoredEraEntry>;

  constructor(options: EraCacheOptions = {}) {
    this.legacyTtlMs = options.legacyTtlMs ?? DEFAULT_LEGACY_TTL_MS;
    this.now = options.now ?? (() => Date.now());
    this.logger = options.logger;
    this.hmacKey = options.hmacKey;
    if (options.cachePath !== undefined) {
      this.cachePath = options.cachePath;
      this.keyPath = join(dirname(options.cachePath), 'era-cache.key');
    } else if (options.stateDir !== undefined) {
      this.cachePath = join(options.stateDir, 'era-cache.json');
      this.keyPath = join(options.stateDir, 'era-cache.key');
    }
    this.entries = this.loadFromDisk();
  }

  /** Computes the cache key for a server (launch hash + HTTP credential HMAC). */
  cacheKey(server: ServerConfig, launchHash: string): string {
    if (server.transport === 'stdio') return launchHash;
    const hmac = createHmac('sha256', this.getOrCreateHmacKey());
    hmac.update('http-credentials-v1\0');
    hmac.update(server.url);
    hmac.update('\0');
    const sortedHeaderNames = Object.keys(server.headers).sort((a, b) => {
      const la = a.toLowerCase();
      const lb = b.toLowerCase();
      if (la !== lb) return la < lb ? -1 : 1;
      return a < b ? -1 : a > b ? 1 : 0;
    });
    for (const name of sortedHeaderNames) {
      hmac.update(name.toLowerCase());
      hmac.update(':');
      hmac.update(server.headers[name] ?? '');
      hmac.update('\0');
    }
    return `${launchHash}:hmac-sha256:${hmac.digest('hex')}`;
  }

  get(server: ServerConfig, launchHash: string): CachedEraLookup | undefined {
    const entry = this.entries.get(server.id);
    if (entry === undefined) return undefined;
    const expectedKey = this.cacheKey(server, launchHash);
    if (entry.key !== expectedKey) return undefined;
    const stale = entry.verdict.kind === 'legacy' && this.now() - entry.cachedAt > this.legacyTtlMs;
    return {
      verdict: entry.verdict,
      stale,
      cachedAt: entry.cachedAt,
    };
  }

  set(server: ServerConfig, launchHash: string, verdict: EraVerdict): void {
    const entry: StoredEraEntry = {
      key: this.cacheKey(server, launchHash),
      cachedAt: this.now(),
      verdict,
    };
    this.entries.set(server.id, entry);
    this.persist();
  }

  delete(serverId: string): void {
    if (!this.entries.delete(serverId)) return;
    this.persist();
  }

  private getOrCreateHmacKey(): Buffer {
    if (this.hmacKey !== undefined) return this.hmacKey;
    if (this.keyPath !== undefined) {
      try {
        const existing = readFileSync(this.keyPath);
        if (existing.length >= 32) {
          this.hmacKey = existing.subarray(0, 32);
          return this.hmacKey;
        }
      } catch {
        // Key does not exist yet; create one below.
      }
      const generated = randomBytes(32);
      try {
        const dir = dirname(this.keyPath);
        ensurePrivateDir(dir);
        writeFileSync(this.keyPath, generated, { mode: 0o600, flag: 'wx' });
        this.hmacKey = generated;
        return this.hmacKey;
      } catch {
        // Another process may have created it concurrently; try reading again.
        try {
          const raced = readFileSync(this.keyPath);
          if (raced.length >= 32) {
            this.hmacKey = raced.subarray(0, 32);
            return this.hmacKey;
          }
        } catch {
          // Fall back to in-memory key if disk is unwritable.
        }
      }
      this.hmacKey = generated;
      return this.hmacKey;
    }
    this.hmacKey = randomBytes(32);
    return this.hmacKey;
  }

  private loadFromDisk(): Map<string, StoredEraEntry> {
    const map = new Map<string, StoredEraEntry>();
    if (this.cachePath === undefined) return map;
    let raw: string;
    try {
      raw = readFileSync(this.cachePath, 'utf8');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        this.logger?.log('warn', 'could not read era cache; starting fresh', {
          code: (error as NodeJS.ErrnoException).code ?? 'UNKNOWN',
        });
      }
      return map;
    }
    try {
      const parsed: unknown = JSON.parse(raw);
      if (!isRecord(parsed) || parsed['version'] !== 1 || !isRecord(parsed['servers'])) return map;
      for (const [id, value] of Object.entries(parsed['servers'])) {
        const entry = parseStoredEntry(value);
        if (entry !== undefined) map.set(id, entry);
      }
    } catch {
      this.logger?.log('warn', 'corrupted era cache ignored; starting fresh');
    }
    return map;
  }

  private persist(): void {
    if (this.cachePath === undefined) return;
    const servers: Record<string, StoredEraEntry> = {};
    const sortedIds = [...this.entries.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const id of sortedIds) {
      const entry = this.entries.get(id);
      if (entry !== undefined) servers[id] = entry;
    }
    const payload: EraCacheFile = { version: 1, servers };
    try {
      writeFileAtomicPrivate(this.cachePath, `${JSON.stringify(payload, null, 2)}\n`);
    } catch (error) {
      this.logger?.log('warn', 'failed to persist era cache', {
        code: (error as NodeJS.ErrnoException).code ?? 'UNKNOWN',
      });
    }
  }
}
