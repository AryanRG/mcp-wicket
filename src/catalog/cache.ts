/**
 * Content-addressed verified tool definition cache (docs/design.md section 5.6, 6.10).
 *
 * Security invariants:
 * - Entries are stored in the state directory keyed strictly by sha256:<64-hex>.
 * - Reads open files with O_NOFOLLOW, verify regular file + size bound, project
 *   the six pinned fields, and accept an entry ONLY if the recomputed hash matches
 *   the expected lockfile hash.
 * - Writes verify the cache directory and target path are not symlinks, open
 *   temporary files with O_CREAT | O_EXCL | O_NOFOLLOW at mode 0600, and atomically
 *   rename into place.
 */
import { randomBytes } from 'node:crypto';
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
import { join } from 'node:path';

import type { DefinitionHasher, Logger } from '../contracts/ports.js';
import type { ToolDefinition } from '../contracts/types.js';
import { hasUnprojectedFields, projectToolDefinition } from './project.js';

export const DEFAULT_MAX_CACHE_ENTRY_BYTES = 256 * 1024;
const SHA256_HASH_PATTERN = /^sha256:([0-9a-f]{64})$/;

export interface DefinitionCacheOptions {
  /** Directory storing content-addressed definition files (usually <stateDir>/definitions). */
  readonly cacheDir: string;
  readonly hasher: DefinitionHasher;
  readonly maxEntryBytes?: number;
  readonly logger?: Logger;
}

function extractHashHex(hash: string): string | undefined {
  const match = SHA256_HASH_PATTERN.exec(hash);
  return match?.[1];
}

function errnoCode(error: unknown): string {
  return (error as NodeJS.ErrnoException).code ?? 'UNKNOWN';
}

function assertNotSymlinkDir(dirPath: string): void {
  const stat = lstatSync(dirPath);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error('Definition cache directory must be a real directory, not a symlink.');
  }
}

function ensureSafeCacheDir(dirPath: string): void {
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
    // Best-effort on filesystems without POSIX chmod.
  }
}

function readBoundedFd(fd: number, maxBytes: number): Buffer | undefined {
  const stat = fstatSync(fd);
  if (!stat.isFile()) return undefined;
  if (stat.size > maxBytes) return undefined;

  // Read up to maxBytes + 1 so concurrent growth past the bound is still rejected.
  const buffer = Buffer.alloc(Math.min(stat.size + 1, maxBytes + 1));
  let offset = 0;
  while (offset < buffer.length) {
    const chunk = readSync(fd, buffer, offset, buffer.length - offset, null);
    if (chunk === 0) break;
    offset += chunk;
  }
  if (offset > maxBytes) return undefined;
  return buffer.subarray(0, offset);
}

function writeAllFd(fd: number, data: Buffer): void {
  let written = 0;
  while (written < data.length) {
    const n = writeSync(fd, data, written, data.length - written);
    if (n <= 0) {
      throw new Error('Short write while writing definition cache entry.');
    }
    written += n;
  }
}

export class DefinitionCache {
  private readonly cacheDir: string;
  private readonly hasher: DefinitionHasher;
  private readonly maxEntryBytes: number;
  private readonly logger: Logger | undefined;

  constructor(options: DefinitionCacheOptions) {
    this.cacheDir = options.cacheDir;
    this.hasher = options.hasher;
    this.maxEntryBytes = options.maxEntryBytes ?? DEFAULT_MAX_CACHE_ENTRY_BYTES;
    this.logger = options.logger;
  }

  /**
   * Loads a cached tool definition for `expectedHash`.
   * Returns undefined on miss, symlink, size violation, corruption, or hash mismatch.
   */
  get(expectedHash: string): ToolDefinition | undefined {
    const hex = extractHashHex(expectedHash);
    if (hex === undefined) return undefined;

    try {
      assertNotSymlinkDir(this.cacheDir);
    } catch (error) {
      if (errnoCode(error) !== 'ENOENT') {
        this.logger?.log('warn', 'definition cache directory check failed', { code: errnoCode(error) });
      }
      return undefined;
    }

    const filePath = join(this.cacheDir, `${hex}.json`);
    let fd: number | undefined;
    try {
      fd = openSync(filePath, constants.O_RDONLY | constants.O_NOFOLLOW);
      const bytes = readBoundedFd(fd, this.maxEntryBytes);
      if (bytes === undefined) {
        this.logger?.log('warn', 'definition cache entry exceeded size bound or was not a regular file');
        return undefined;
      }

      const parsed: unknown = JSON.parse(bytes.toString('utf8'));
      if (hasUnprojectedFields(parsed)) {
        this.logger?.log('warn', 'definition cache entry contained unprojected fields; ignored');
        return undefined;
      }

      const projected = projectToolDefinition(parsed);
      if (projected === undefined) {
        this.logger?.log('warn', 'definition cache entry failed projection; ignored');
        return undefined;
      }

      const recomputed = this.hasher.definition(projected);
      if (recomputed !== expectedHash) {
        this.logger?.log('warn', 'definition cache hash mismatch; ignored');
        return undefined;
      }

      return projected;
    } catch (error) {
      const code = errnoCode(error);
      if (code !== 'ENOENT') {
        this.logger?.log('warn', 'could not load definition cache entry', { code });
      }
      return undefined;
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

  /**
   * Projects, hashes, and atomically writes a verified tool definition to the cache.
   * Returns the computed definition hash. Throws if the target or cache directory
   * is a symlink, the definition is invalid, or the entry exceeds `maxEntryBytes`.
   */
  put(definition: ToolDefinition): string {
    const projected = projectToolDefinition(definition);
    if (projected === undefined) {
      throw new Error('Cannot cache an invalid tool definition.');
    }

    const hash = this.hasher.definition(projected);
    const hex = extractHashHex(hash);
    if (hex === undefined) {
      throw new Error('Definition hasher returned an invalid hash format.');
    }

    const payload = Buffer.from(`${JSON.stringify(projected)}\n`, 'utf8');
    if (payload.length > this.maxEntryBytes) {
      throw new Error(`Definition cache entry exceeds ${String(this.maxEntryBytes)} byte limit.`);
    }

    ensureSafeCacheDir(this.cacheDir);

    const targetPath = join(this.cacheDir, `${hex}.json`);
    try {
      const existing = lstatSync(targetPath);
      if (existing.isSymbolicLink() || !existing.isFile()) {
        throw new Error('Refusing to overwrite non-regular file or symlink in definition cache.');
      }
    } catch (error) {
      if (errnoCode(error) !== 'ENOENT') {
        throw error;
      }
    }

    const tmpPath = join(this.cacheDir, `.${hex}.${String(process.pid)}.${randomBytes(8).toString('hex')}.tmp`);
    let fd: number | undefined;
    try {
      fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      writeAllFd(fd, payload);
      closeSync(fd);
      fd = undefined;
      renameSync(tmpPath, targetPath);
      return hash;
    } catch (error) {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close errors.
        }
      }
      try {
        unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup errors.
      }
      throw error;
    }
  }

  /** Returns the filesystem path for a valid hash (useful for diagnostics/tests). */
  entryPath(hash: string): string | undefined {
    const hex = extractHashHex(hash);
    if (hex === undefined) return undefined;
    return join(this.cacheDir, `${hex}.json`);
  }
}
