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
import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

import type { DiscoverResult } from '@modelcontextprotocol/client';

import type { ServerConfig } from '../contracts/config.js';
import type { Logger } from '../contracts/ports.js';
import type { EraVerdict } from './era-probe.js';

export const DEFAULT_LEGACY_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_ERA_KEY_BYTES = 64;
export const MAX_ERA_CACHE_BYTES = 1024 * 1024;

const O_NOFOLLOW_FLAG = (constants as Partial<typeof constants>).O_NOFOLLOW ?? 0;
const O_NONBLOCK_FLAG = (constants as Partial<typeof constants>).O_NONBLOCK ?? 0;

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

function errnoCode(error: unknown): string {
  return (error as NodeJS.ErrnoException).code ?? 'UNKNOWN';
}

function makeErrnoError(message: string, code: string): NodeJS.ErrnoException {
  const err = new Error(message) as NodeJS.ErrnoException;
  err.code = code;
  return err;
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

function assertNotSymlinkDir(dirPath: string): void {
  const stat = lstatSync(dirPath);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw makeErrnoError('Era cache directory must be a real directory, not a symlink.', 'ELOOP');
  }
}

function ensurePrivateDir(dirPath: string): void {
  try {
    assertNotSymlinkDir(dirPath);
  } catch (error) {
    if (errnoCode(error) !== 'ENOENT') {
      throw error;
    }
    mkdirSync(dirPath, { recursive: true, mode: 0o700 });
    assertNotSymlinkDir(dirPath);
  }
  try {
    chmodSync(dirPath, 0o700);
  } catch {
    // Best-effort on filesystems that do not support POSIX chmod.
  }
}

function readBoundedFile(filePath: string, maxBytes: number): Buffer {
  let fd: number | undefined;
  try {
    fd = openSync(filePath, constants.O_RDONLY | O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw makeErrnoError('Era cache path is not a regular file.', 'EINVAL');
    }
    if (stat.size > maxBytes) {
      throw makeErrnoError(`Era cache file exceeds ${String(maxBytes)} byte limit.`, 'EFBIG');
    }
    const buffer = Buffer.alloc(Math.min(stat.size + 1, maxBytes + 1));
    let offset = 0;
    while (offset < buffer.length) {
      const chunk = readSync(fd, buffer, offset, buffer.length - offset, null);
      if (chunk === 0) break;
      offset += chunk;
    }
    if (offset > maxBytes) {
      throw makeErrnoError(`Era cache file exceeds ${String(maxBytes)} byte limit.`, 'EFBIG');
    }
    return buffer.subarray(0, offset);
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

function writeAllFd(fd: number, data: Buffer): void {
  let written = 0;
  while (written < data.length) {
    const n = writeSync(fd, data, written, data.length - written);
    if (n <= 0) {
      throw new Error('Short write while writing era cache file.');
    }
    written += n;
  }
}

function writeExclusivePrivateFile(filePath: string, data: Buffer): void {
  const dir = dirname(filePath);
  ensurePrivateDir(dir);
  let fd: number | undefined;
  try {
    fd = openSync(filePath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW_FLAG, 0o600);
    writeAllFd(fd, data);
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

function writeFileAtomicPrivate(filePath: string, content: string): void {
  const dir = dirname(filePath);
  ensurePrivateDir(dir);
  try {
    const existing = lstatSync(filePath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw makeErrnoError('Refusing to overwrite non-regular file or symlink in era cache.', 'ELOOP');
    }
  } catch (error) {
    if (errnoCode(error) !== 'ENOENT') {
      throw error;
    }
  }
  const tmpPath = `${filePath}.${String(process.pid)}.${randomBytes(6).toString('hex')}.tmp`;
  try {
    writeExclusivePrivateFile(tmpPath, Buffer.from(content, 'utf8'));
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
        const existing = readBoundedFile(this.keyPath, MAX_ERA_KEY_BYTES);
        if (existing.length >= 32) {
          this.hmacKey = existing.subarray(0, 32);
          return this.hmacKey;
        }
      } catch (error) {
        const code = errnoCode(error);
        if (code !== 'ENOENT') {
          this.logger?.log('warn', 'could not read era cache key; refusing unsafe key file', { code });
          this.hmacKey = randomBytes(32);
          return this.hmacKey;
        }
      }
      const generated = randomBytes(32);
      try {
        writeExclusivePrivateFile(this.keyPath, generated);
        this.hmacKey = generated;
        return this.hmacKey;
      } catch {
        // Another process may have created it concurrently; try reading again safely.
        try {
          const raced = readBoundedFile(this.keyPath, MAX_ERA_KEY_BYTES);
          if (raced.length >= 32) {
            this.hmacKey = raced.subarray(0, 32);
            return this.hmacKey;
          }
        } catch {
          // Fall back to in-memory key if disk is unwritable or unsafe.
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
      assertNotSymlinkDir(dirname(this.cachePath));
      raw = readBoundedFile(this.cachePath, MAX_ERA_CACHE_BYTES).toString('utf8');
    } catch (error) {
      if (errnoCode(error) !== 'ENOENT') {
        this.logger?.log('warn', 'could not read era cache; starting fresh', {
          code: errnoCode(error),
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
        code: errnoCode(error),
      });
    }
  }
}
