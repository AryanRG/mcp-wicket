/**
 * Importer facade and safe atomic backup/write/install/restore operations (design 4.4).
 *
 * Lane A: uses only Node built-ins and sibling importer modules.
 */
import { createHash, randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, rename, unlink } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';

import { importClaude } from './claude.js';
import { importCodex } from './codex.js';
import { importCursor } from './cursor.js';
import {
  assertNoSymlinkSegmentsUnder,
  escapeControl,
  ImportError,
  importJson,
  isRecord,
  MAX_IMPORT_BYTES,
  parseJsonObject,
  type EditableJsonTarget,
  type FileSnapshot,
  type ImportOptions,
  type ImportResult,
  type ImportSource,
} from './json.js';

export { importClaude } from './claude.js';
export { importCodex } from './codex.js';
export { importCursor } from './cursor.js';
export {
  assertNoSymlinkSegmentsUnder,
  escapeControl,
  ImportError,
  importJson,
  MAX_IMPORT_BYTES,
  normalizeServerId,
  readSafeInputFile,
} from './json.js';
export type {
  EditableJsonTarget,
  FileSnapshot,
  ImportedHttpServer,
  ImportedServer,
  ImportedServerEntry,
  ImportedStdioServer,
  ImportOptions,
  ImportResult,
  ImportSource,
  OtherScopeServer,
  ShadowedServer,
} from './json.js';
export { extractSecrets } from './secrets.js';
export type { FlaggedCredential, SecretExtractionResult } from './secrets.js';

const BACKUP_FILE_PATTERN = /^(.+)\.wicket-backup-\d{8}T\d{6}Z-([0-9a-f]{16})-[0-9a-f]{8}$/;

export function importFromSource(source: ImportSource, options: ImportOptions): Promise<ImportResult> {
  switch (source) {
    case 'claude':
      return importClaude(options);
    case 'cursor':
      return importCursor(options);
    case 'codex':
      return importCodex(options);
    case 'json':
      return importJson(options);
  }
}

async function readSafeRawBytes(filePath: string, baseDir?: string): Promise<FileSnapshot> {
  const resolved = baseDir === undefined ? resolve(filePath) : resolve(baseDir, filePath);
  if (baseDir !== undefined) {
    await assertNoSymlinkSegmentsUnder(baseDir, resolved);
  }
  const safePath = escapeControl(resolved);
  const nonBlocking = (constants as Partial<typeof constants>).O_NONBLOCK ?? 0;
  const noFollow = (constants as Partial<typeof constants>).O_NOFOLLOW ?? 0;

  try {
    const handle = await open(resolved, constants.O_RDONLY | nonBlocking | noFollow);
    try {
      const stats = await handle.stat();
      if (!stats.isFile()) {
        throw new ImportError(`not a regular file: ${safePath}`);
      }
      const buffer = Buffer.alloc(MAX_IMPORT_BYTES + 1);
      let length = 0;
      while (length < buffer.length) {
        const { bytesRead } = await handle.read(buffer, length, buffer.length - length, null);
        if (bytesRead === 0) break;
        length += bytesRead;
      }
      if (length > MAX_IMPORT_BYTES) {
        throw new ImportError(`file is larger than 1 MiB: ${safePath}`);
      }
      const bytes = Buffer.from(buffer.subarray(0, length));
      const sha256 = createHash('sha256').update(bytes).digest('hex');
      return {
        path: resolved,
        bytes,
        sha256,
        dev: stats.dev,
        ino: stats.ino,
        size: stats.size,
        mtimeMs: stats.mtimeMs,
      };
    } finally {
      await handle.close();
    }
  } catch (error) {
    if (error instanceof ImportError) throw error;
    const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
    if (code === 'ELOOP') throw new ImportError(`refusing to read symlink: ${safePath}`);
    if (code === 'ENOENT') throw new ImportError(`file does not exist: ${safePath}`);
    if (code === 'EISDIR') throw new ImportError(`not a regular file: ${safePath}`);
    if (code === 'EACCES' || code === 'EPERM') throw new ImportError(`no permission to read file: ${safePath}`);
    throw new ImportError(`cannot read file: ${safePath}`);
  }
}

export async function assertNotSymlink(targetPath: string, baseDir?: string): Promise<'missing' | 'file'> {
  const resolved = baseDir === undefined ? resolve(targetPath) : resolve(baseDir, targetPath);
  if (baseDir !== undefined) {
    await assertNoSymlinkSegmentsUnder(baseDir, resolved);
  }
  const safePath = escapeControl(resolved);
  try {
    const stats = await lstat(resolved);
    if (stats.isSymbolicLink()) {
      throw new ImportError(`refusing to modify symlink: ${safePath}`);
    }
    if (!stats.isFile()) {
      throw new ImportError(`refusing to modify non-regular file: ${safePath}`);
    }
    return 'file';
  } catch (error) {
    if (error instanceof ImportError) throw error;
    const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
    if (code === 'ENOENT') return 'missing';
    throw new ImportError(`cannot inspect file: ${safePath}`);
  }
}

function formatUtcTimestamp(date: Date): string {
  const pad = (n: number): string => String(n).padStart(2, '0');
  return (
    `${String(date.getUTCFullYear())}` +
    `${pad(date.getUTCMonth() + 1)}` +
    `${pad(date.getUTCDate())}T` +
    `${pad(date.getUTCHours())}` +
    `${pad(date.getUTCMinutes())}` +
    `${pad(date.getUTCSeconds())}Z`
  );
}

async function writeExclusiveFile(filePath: string, bytes: Buffer): Promise<void> {
  const noFollow = (constants as Partial<typeof constants>).O_NOFOLLOW ?? 0;
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | noFollow;
  const handle = await open(filePath, flags, 0o600);
  try {
    await handle.chmod(0o600);
    await handle.writeFile(bytes);
    await handle.sync();
  } catch (error) {
    await handle.close().catch(() => undefined);
    await unlink(filePath).catch(() => undefined);
    throw error;
  }
  await handle.close();
}

async function createUniqueExclusiveFile(
  makePath: (randHex: string) => string,
  bytes: Buffer,
  label: string,
): Promise<string> {
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const randHex = randomBytes(4).toString('hex');
    const candidate = makePath(randHex);
    try {
      await writeExclusiveFile(candidate, bytes);
      return candidate;
    } catch (error) {
      const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
      if (code === 'EEXIST') continue;
      if (code === 'ELOOP') throw new ImportError(`refusing to write ${label} through symlink`);
      if (code === 'EACCES' || code === 'EPERM') throw new ImportError(`no permission to create ${label}`);
      if (code === 'ENOENT') throw new ImportError(`parent directory does not exist for ${label}`);
      throw new ImportError(`cannot create ${label}`);
    }
  }
  throw new ImportError(`cannot create unique ${label}`);
}

export async function createBackupFile(
  targetPath: string,
  originalBytes: Buffer,
  postEditBytes: Buffer,
  baseDir?: string,
): Promise<string> {
  const resolved = baseDir === undefined ? resolve(targetPath) : resolve(baseDir, targetPath);
  if (baseDir !== undefined) {
    await assertNoSymlinkSegmentsUnder(baseDir, resolved);
  }
  const dir = dirname(resolved);
  const base = basename(resolved);
  const stamp = formatUtcTimestamp(new Date());
  const afterHash16 = createHash('sha256').update(postEditBytes).digest('hex').slice(0, 16);

  return createUniqueExclusiveFile(
    (randHex) => join(dir, `${base}.wicket-backup-${stamp}-${afterHash16}-${randHex}`),
    originalBytes,
    `backup for ${escapeControl(resolved)}`,
  );
}

async function verifySnapshotUnchanged(snapshot: FileSnapshot, baseDir?: string): Promise<void> {
  const current = await readSafeRawBytes(snapshot.path, baseDir);
  if (current.sha256 !== snapshot.sha256 || current.dev !== snapshot.dev || current.ino !== snapshot.ino) {
    throw new ImportError(`file changed since it was read: ${escapeControl(snapshot.path)}`);
  }
}

async function writeTempAndRename(
  targetPath: string,
  bytes: Buffer,
  expectedBefore?: FileSnapshot,
  mustBeMissing = false,
  baseDir?: string,
): Promise<void> {
  const resolved = baseDir === undefined ? resolve(targetPath) : resolve(baseDir, targetPath);
  if (baseDir !== undefined) {
    await assertNoSymlinkSegmentsUnder(baseDir, resolved);
  }
  const dir = dirname(resolved);
  const base = basename(resolved);
  const safePath = escapeControl(resolved);

  const tempPath = await createUniqueExclusiveFile(
    (randHex) => join(dir, `.${base}.wicket-tmp-${randHex}`),
    bytes,
    `temporary file for ${safePath}`,
  );

  try {
    if (expectedBefore !== undefined) {
      await verifySnapshotUnchanged(expectedBefore, baseDir);
    }
    const state = await assertNotSymlink(resolved, baseDir);
    if (mustBeMissing && state !== 'missing') {
      throw new ImportError(`file already exists: ${safePath}; pass --force to back up and replace it`);
    }
    await rename(tempPath, resolved);
  } catch (error) {
    await unlink(tempPath).catch(() => undefined);
    if (error instanceof ImportError) throw error;
    throw new ImportError(`cannot replace file: ${safePath}`);
  }
}

export interface SafeWriteResult {
  readonly path: string;
  readonly backupPath?: string;
}

/**
 * Safely writes `wicket.yaml` (or another output file).
 * Refuses symlinks (including parent directories under `baseDir`), refuses overwriting
 * existing files without `--force`, and creates a mode 0600 backup before replacing with `--force`.
 */
export async function safeWriteOutputFile(
  targetPath: string,
  content: string,
  force: boolean,
  baseDir?: string,
): Promise<SafeWriteResult> {
  const resolved = baseDir === undefined ? resolve(targetPath) : resolve(baseDir, targetPath);
  const bytes = Buffer.from(content, 'utf8');
  const state = await assertNotSymlink(resolved, baseDir);

  if (state === 'missing') {
    await writeTempAndRename(resolved, bytes, undefined, true, baseDir);
    return { path: resolved };
  }

  if (!force) {
    throw new ImportError(`file already exists: ${escapeControl(resolved)}; pass --force to back up and replace it`);
  }

  const snapshot = await readSafeRawBytes(resolved, baseDir);
  const backupPath = await createBackupFile(resolved, snapshot.bytes, bytes, baseDir);
  await writeTempAndRename(resolved, bytes, snapshot, false, baseDir);
  return { path: resolved, backupPath };
}

/** Check the same snapshot before writing YAML and before installing the client entry. */
export function preflightClientJson(target: EditableJsonTarget): Record<string, unknown> {
  const parsed = parseJsonObject(target.path, target.snapshot.bytes);
  for (const key of [target.containerKey, target.secondaryContainerKey]) {
    if (key === undefined) continue;
    const container = parsed[key];
    if (isRecord(container) && Object.hasOwn(container, 'wicket')) {
      throw new ImportError(
        `refusing to replace the existing "wicket" entry in ${escapeControl(target.path)} (${key}). ` +
          'Update the managed configuration directly or restore the original client backup before reinstalling.',
      );
    }
  }
  return parsed;
}

/**
 * Safely updates a standalone JSON client config (`.mcp.json`, Cursor `mcp.json`, or standalone JSON):
 * - Removes imported (and shadowed secondary-container) servers so the client cannot bypass wicket.
 * - Inserts the pinned `wicket` entry (including extracted literal env values from this file).
 * - Creates a mode 0600 backup next to the original, verifies unchanged, writes temp, renames atomically.
 */
export async function installIntoClientJson(
  target: EditableJsonTarget,
  wicketEntry: Readonly<Record<string, unknown>>,
  baseDir?: string,
): Promise<SafeWriteResult> {
  await assertNotSymlink(target.path, baseDir);
  await verifySnapshotUnchanged(target.snapshot, baseDir);

  const parsed = preflightClientJson(target);
  const existingContainer = parsed[target.containerKey];
  if (!isRecord(existingContainer)) {
    throw new ImportError(`expected "${target.containerKey}" object in ${escapeControl(target.path)}`);
  }

  const removeSet = new Set(target.importedRawNames);
  const nextContainer: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(existingContainer)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (removeSet.has(key)) continue;
    nextContainer[key] = value;
  }
  nextContainer['wicket'] = wicketEntry;

  const secondaryKey = target.secondaryContainerKey;
  const secondaryRemoveSet = new Set(target.secondaryRemoveRawNames ?? []);
  let nextSecondaryContainer: Record<string, unknown> | undefined;
  if (secondaryKey !== undefined) {
    const existingSecondary = parsed[secondaryKey];
    if (isRecord(existingSecondary)) {
      nextSecondaryContainer = {};
      for (const [key, value] of Object.entries(existingSecondary)) {
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
        if (secondaryRemoveSet.has(key)) continue;
        nextSecondaryContainer[key] = value;
      }
    }
  }

  const updated: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(parsed)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (key === target.containerKey) {
      updated[key] = nextContainer;
    } else if (secondaryKey !== undefined && key === secondaryKey && nextSecondaryContainer !== undefined) {
      updated[key] = nextSecondaryContainer;
    } else {
      updated[key] = value;
    }
  }

  const newBytes = Buffer.from(`${JSON.stringify(updated, null, 2)}\n`, 'utf8');
  const backupPath = await createBackupFile(target.path, target.snapshot.bytes, newBytes, baseDir);
  await writeTempAndRename(target.path, newBytes, target.snapshot, false, baseDir);
  return { path: target.path, backupPath };
}

export interface RestoreResult {
  readonly targetPath: string;
  readonly backupPath: string;
}

/**
 * Restores a backup file byte-identically to its original location.
 * Refuses symlinks on both the backup and the target (including parent directories
 * under `baseDir`), and refuses to overwrite later edits unless `force` is true.
 */
export async function restoreBackupFile(
  backupFilePath: string,
  options: { readonly force: boolean; readonly baseDir?: string },
): Promise<RestoreResult> {
  const backupPath = options.baseDir === undefined ? resolve(backupFilePath) : resolve(options.baseDir, backupFilePath);
  if (options.baseDir !== undefined) {
    await assertNoSymlinkSegmentsUnder(options.baseDir, backupPath);
  }
  const safeBackup = escapeControl(backupPath);
  const match = BACKUP_FILE_PATTERN.exec(basename(backupPath));
  if (match?.[1] === undefined || match[2] === undefined) {
    throw new ImportError(`unrecognized wicket backup filename: ${safeBackup}`);
  }

  const originalBasename = match[1];
  const expectedAfterHash16 = match[2];
  if (
    originalBasename === '.' ||
    originalBasename === '..' ||
    originalBasename.includes('/') ||
    originalBasename.includes('\\')
  ) {
    throw new ImportError(`invalid backup target name in ${safeBackup}`);
  }

  const backupSnap = await readSafeRawBytes(backupPath, options.baseDir);
  const targetPath = join(dirname(backupPath), originalBasename);
  const targetState = await assertNotSymlink(targetPath, options.baseDir);

  if (targetState === 'missing') {
    await writeTempAndRename(targetPath, backupSnap.bytes, undefined, true, options.baseDir);
    return { targetPath, backupPath };
  }

  const currentSnap = await readSafeRawBytes(targetPath, options.baseDir);
  const currentHash16 = currentSnap.sha256.slice(0, 16);
  const matchesInstalled = currentHash16 === expectedAfterHash16;
  const matchesBackup = currentSnap.bytes.equals(backupSnap.bytes);

  if (!matchesInstalled && !matchesBackup && !options.force) {
    throw new ImportError(
      `refusing to overwrite later edits to ${escapeControl(targetPath)}; pass --force to overwrite`,
    );
  }

  await writeTempAndRename(targetPath, backupSnap.bytes, currentSnap, false, options.baseDir);
  return { targetPath, backupPath };
}
