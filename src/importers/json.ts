/**
 * Generic JSON MCP importer (`mcpServers` or `servers`) and shared safe-input
 * utilities for all client importers (design 4.4).
 *
 * Lane A: no imports from src/config, src/policy, or other Lane B directories.
 */
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';

export const MAX_IMPORT_BYTES = 1024 * 1024;

const SERVER_ID_PATTERN = /^(?!wicket$)[a-z][a-z0-9-]{0,23}$/;
const ENV_NAME_PATTERN = /^[^=\s\p{Cc}]+$/u;
const HEADER_NAME_PATTERN = /^(?![Mm][Cc][Pp]-)[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const COMMAND_PATTERN = /^(?:[^\s\p{Cc}]+|[^\s\p{Cc}/\\]*[/\\]\P{Cc}*)$/u;

const OAUTH_KEYS = new Set([
  'oauth',
  'oauth2',
  'auth',
  'oauth_resource',
  'oauthresource',
  'authorizationurl',
  'authorization_url',
  'tokenurl',
  'token_url',
  'clientid',
  'client_id',
  'clientsecret',
  'client_secret',
  'scopes',
  'redirecturi',
  'redirect_uri',
  'pkce',
]);

export type ImportSource = 'claude' | 'cursor' | 'codex' | 'json';

export interface FileSnapshot {
  readonly path: string;
  readonly bytes: Buffer;
  readonly sha256: string;
  readonly dev: number;
  readonly ino: number;
  readonly size: number;
  readonly mtimeMs: number;
}

export interface ImportedStdioServer {
  readonly transport: 'stdio';
  readonly command: string;
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
}

export interface ImportedHttpServer {
  readonly transport: 'http';
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly hasOAuthSettings: boolean;
}

export type ImportedServer = ImportedStdioServer | ImportedHttpServer;

export interface ImportedServerEntry {
  readonly rawName: string;
  readonly id: string;
  readonly server: ImportedServer;
  readonly sourcePath: string;
  readonly scope: string;
}

export interface ShadowedServer {
  readonly rawName: string;
  readonly sourcePath: string;
  readonly scope: string;
  readonly shadowedByPath: string;
  readonly shadowedByScope: string;
}

export interface OtherScopeServer {
  readonly rawName: string;
  readonly sourcePath: string;
  readonly scope: string;
}

export interface EditableJsonTarget {
  readonly path: string;
  readonly containerKey: 'mcpServers' | 'servers';
  readonly snapshot: FileSnapshot;
  readonly importedRawNames: readonly string[];
  readonly secondaryContainerKey?: 'mcpServers' | 'servers';
  readonly secondaryRemoveRawNames?: readonly string[];
}

export interface ImportResult {
  readonly source: ImportSource;
  readonly servers: readonly ImportedServerEntry[];
  readonly shadowed: readonly ShadowedServer[];
  readonly warnings: readonly string[];
  readonly searchedPaths: readonly string[];
  readonly readPaths: readonly string[];
  readonly editableTarget?: EditableJsonTarget;
  readonly manualTargetPath?: string;
  readonly otherScopeServers: readonly OtherScopeServer[];
}

export interface ImportOptions {
  readonly cwd: string;
  readonly home: string;
  readonly inputPath?: string;
}

/** Error raised by importers. Never contains secret or configured values. */
export class ImportError extends Error {
  override readonly name = 'ImportError';
}

/** Escapes control and bidirectional characters so untrusted paths or names stay safe on terminals. */
export function escapeControl(text: string): string {
  return text.replace(
    /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Surrogate}]/gu,
    (character) => `\\u{${(character.codePointAt(0) ?? 0).toString(16)}}`,
  );
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Walks intermediate path segments strictly below `baseDir` with `lstat` and
 * refuses traversal if any parent directory inside `baseDir` is a symlink.
 * Segments above `baseDir` (such as OS symlinks like `/var -> /private/var`)
 * are not walked so legitimate workspaces never trigger false positives.
 */
export async function assertNoSymlinkSegmentsUnder(baseDir: string, targetPath: string): Promise<void> {
  const resolvedBase = resolve(baseDir);
  const resolvedTarget = resolve(resolvedBase, targetPath);
  const rel = relative(resolvedBase, resolvedTarget);
  if (rel === '' || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    return;
  }

  const segments = rel.split(/[\\/]+/).filter((segment) => segment !== '');
  if (segments.length <= 1) return;

  let current = resolvedBase;
  for (let i = 0; i < segments.length - 1; i += 1) {
    const segment = segments[i];
    if (segment === undefined) continue;
    current = join(current, segment);
    try {
      const stats = await lstat(current);
      if (stats.isSymbolicLink()) {
        throw new ImportError(`refusing to traverse symlink: ${escapeControl(current)}`);
      }
    } catch (error) {
      if (error instanceof ImportError) throw error;
      const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
      if (code === 'ENOENT' || code === 'ENOTDIR') return;
      throw new ImportError(`cannot inspect path: ${escapeControl(current)}`);
    }
  }
}

/**
 * Safely reads a regular, non-symlink file up to MAX_IMPORT_BYTES.
 * Uses O_NOFOLLOW so symlinks are rejected atomically without TOCTOU, and
 * rejects symlinked parent directories under `baseDir` when provided.
 */
export async function readSafeInputFile(filePath: string, baseDir?: string): Promise<FileSnapshot> {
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
      try {
        new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      } catch {
        throw new ImportError(`file is not valid UTF-8: ${safePath}`);
      }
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

/** Reads an optional discovery file. Returns undefined only if missing (ENOENT). */
export async function readOptionalInputFile(filePath: string, baseDir?: string): Promise<FileSnapshot | undefined> {
  const resolved = baseDir === undefined ? resolve(filePath) : resolve(baseDir, filePath);
  try {
    return await readSafeInputFile(resolved, baseDir);
  } catch (error) {
    if (error instanceof ImportError && error.message.startsWith('file does not exist:')) {
      return undefined;
    }
    throw error;
  }
}

/** Parses UTF-8 bytes as a JSON object without echoing raw file contents on error. */
export function parseJsonObject(filePath: string, bytes: Buffer): Record<string, unknown> {
  const safePath = escapeControl(filePath);
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new ImportError(`invalid JSON in ${safePath}`);
  }
  if (!isRecord(parsed)) {
    throw new ImportError(`expected a JSON object in ${safePath}`);
  }
  return parsed;
}

/** Checks whether a raw server config entry carries OAuth settings. */
export function hasOAuthFields(entry: Record<string, unknown>): boolean {
  for (const key of Object.keys(entry)) {
    if (OAUTH_KEYS.has(key.toLowerCase())) {
      const value = entry[key];
      if (value !== undefined && value !== null && value !== false) {
        return true;
      }
    }
  }
  return false;
}

/** Returns true when a server entry already looks like an mcp-wicket proxy entry. */
export function isWicketSelfEntry(rawName: string, entry: Record<string, unknown>): boolean {
  if (rawName !== 'wicket') return false;
  const command = typeof entry['command'] === 'string' ? entry['command'] : '';
  if (command === 'mcp-wicket' || command.endsWith('/mcp-wicket')) return true;
  if (Array.isArray(entry['args'])) {
    for (const arg of entry['args']) {
      if (typeof arg === 'string' && (arg === 'mcp-wicket' || arg.startsWith('mcp-wicket@'))) {
        return true;
      }
    }
  }
  return false;
}

/** Normalizes any client server name to a valid wicket server ID (1-24 lowercase [a-z0-9-], not "wicket"). */
export function normalizeServerId(rawName: string, usedIds: Set<string>): string {
  let base = rawName
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '');

  if (base === '') {
    base = 'server';
  } else if (!/^[a-z]/.test(base)) {
    base = `s-${base}`;
  }

  base = base.slice(0, 24).replace(/-+$/g, '');
  if (base === '' || !/^[a-z]/.test(base)) {
    base = 'server';
  }
  if (base === 'wicket') {
    base = 'wicket-srv';
  }

  let candidate = base;
  let counter = 2;
  while (usedIds.has(candidate) || !SERVER_ID_PATTERN.test(candidate)) {
    const suffix = `-${String(counter)}`;
    const prefix = base.slice(0, Math.max(1, 24 - suffix.length)).replace(/-+$/g, '');
    candidate = `${prefix === '' ? 's' : prefix}${suffix}`;
    counter += 1;
  }

  usedIds.add(candidate);
  return candidate;
}

function readStringMap(
  raw: unknown,
  keyPattern: RegExp,
  kind: 'env' | 'header',
  serverLabel: string,
  warnings: string[],
): Record<string, string> {
  const out: Record<string, string> = {};
  if (raw === undefined) return out;
  if (!isRecord(raw)) {
    warnings.push(`server "${serverLabel}": ignored non-object ${kind} field`);
    return out;
  }
  const seenLower = new Set<string>();
  for (const [key, value] of Object.entries(raw)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    if (!keyPattern.test(key)) {
      warnings.push(`server "${serverLabel}": skipped invalid ${kind} name "${escapeControl(key)}"`);
      continue;
    }
    if (kind === 'header') {
      const lowered = key.toLowerCase();
      if (seenLower.has(lowered)) {
        warnings.push(`server "${serverLabel}": skipped duplicate header "${escapeControl(key)}"`);
        continue;
      }
      seenLower.add(lowered);
    }
    if (typeof value === 'string') {
      out[key] = value;
    } else if (typeof value === 'number' || typeof value === 'boolean') {
      out[key] = String(value);
    } else {
      warnings.push(`server "${serverLabel}": skipped non-scalar ${kind} "${escapeControl(key)}"`);
    }
  }
  return out;
}

function jsonServerType(entry: Record<string, unknown>): string | undefined {
  const type = typeof entry['type'] === 'string' ? entry['type'] : entry['transport'];
  return typeof type === 'string' ? type.toLowerCase() : undefined;
}

function isDisabled(entry: Record<string, unknown>): boolean {
  return entry['disabled'] === true || entry['enabled'] === false;
}

/** Parses one JSON server entry (used by Claude, Cursor, and generic JSON importers). */
export function parseJsonServerEntry(
  rawName: string,
  rawValue: unknown,
  warnings: string[],
  sourceLabel: string,
): ImportedServer | undefined {
  const safeName = escapeControl(rawName);
  if (!isRecord(rawValue)) {
    warnings.push(`${sourceLabel}: skipped non-object server "${safeName}"`);
    return undefined;
  }
  if (isDisabled(rawValue)) {
    warnings.push(`${sourceLabel}: skipped disabled server "${safeName}"`);
    return undefined;
  }
  if (isWicketSelfEntry(rawName, rawValue)) {
    warnings.push(`${sourceLabel}: skipped existing wicket entry`);
    return undefined;
  }

  const typeStr = jsonServerType(rawValue);
  if (typeStr === 'sse') {
    warnings.push(
      `${sourceLabel}: skipped server "${safeName}" with unsupported legacy SSE. It remains in the client outside wicket.`,
    );
    return undefined;
  }
  const rawUrl = typeof rawValue['url'] === 'string' ? rawValue['url'] : rawValue['serverUrl'];
  const rawCommand = rawValue['command'];

  const isHttp =
    typeStr === 'http' ||
    typeStr === 'streamable-http' ||
    typeStr === 'streamablehttp' ||
    (typeStr === undefined && typeof rawUrl === 'string' && typeof rawCommand !== 'string');

  if (isHttp) {
    if (typeof rawUrl !== 'string' || rawUrl.trim() === '') {
      warnings.push(`${sourceLabel}: skipped HTTP server "${safeName}" without a valid url`);
      return undefined;
    }
    const headers = readStringMap(rawValue['headers'], HEADER_NAME_PATTERN, 'header', safeName, warnings);
    return {
      transport: 'http',
      url: rawUrl,
      headers,
      hasOAuthSettings: hasOAuthFields(rawValue),
    };
  }

  if (typeof rawCommand !== 'string' || rawCommand === '') {
    warnings.push(`${sourceLabel}: skipped server "${safeName}" without a command or url`);
    return undefined;
  }
  if (!COMMAND_PATTERN.test(rawCommand)) {
    warnings.push(
      `${sourceLabel}: skipped server "${safeName}" because command must be a single executable without arguments`,
    );
    return undefined;
  }

  const args: string[] = [];
  if (rawValue['args'] !== undefined) {
    if (!Array.isArray(rawValue['args'])) {
      warnings.push(`${sourceLabel}: skipped server "${safeName}" because args is not an array`);
      return undefined;
    }
    for (const item of rawValue['args']) {
      if (typeof item === 'string') {
        args.push(item);
      } else {
        warnings.push(`${sourceLabel}: skipped server "${safeName}" because args contains a non-string value`);
        return undefined;
      }
    }
  }

  if (rawValue['envFile'] !== undefined) {
    warnings.push(
      `server "${safeName}": envFile is not read by init; set variables from that file in your environment`,
    );
  }
  const env = readStringMap(rawValue['env'], ENV_NAME_PATTERN, 'env', safeName, warnings);

  return {
    transport: 'stdio',
    command: rawCommand,
    args,
    env,
  };
}

export interface CollectorState {
  readonly servers: ImportedServerEntry[];
  readonly shadowed: ShadowedServer[];
  readonly warnings: string[];
  readonly usedIds: Set<string>;
  readonly winningByRawName: Map<
    string,
    { readonly sourcePath: string; readonly scope: string; readonly imported: boolean }
  >;
  readonly scopeOccurrences: { readonly rawName: string; readonly sourcePath: string; readonly scope: string }[];
}

export function createCollectorState(): CollectorState {
  return {
    servers: [],
    shadowed: [],
    warnings: [],
    usedIds: new Set<string>(),
    winningByRawName: new Map(),
    scopeOccurrences: [],
  };
}

/**
 * Collects servers from one scope in precedence order.
 * Returns the raw names of servers imported from this scope.
 */
export function collectJsonServers(
  serversObj: Record<string, unknown>,
  scope: { readonly sourcePath: string; readonly scope: string },
  state: CollectorState,
): readonly string[] {
  const acceptedRawNames: string[] = [];
  const label = `${escapeControl(scope.sourcePath)} (${scope.scope})`;

  for (const [rawName, rawValue] of Object.entries(serversObj)) {
    if (rawName === '__proto__' || rawName === 'constructor' || rawName === 'prototype') continue;

    const existing = state.winningByRawName.get(rawName);
    const legacySse = isRecord(rawValue) && jsonServerType(rawValue) === 'sse';
    if (existing !== undefined && !legacySse) {
      // Skip self-entries silently from shadow reporting.
      if (isRecord(rawValue) && isWicketSelfEntry(rawName, rawValue)) continue;
      state.shadowed.push({
        rawName,
        sourcePath: scope.sourcePath,
        scope: scope.scope,
        shadowedByPath: existing.sourcePath,
        shadowedByScope: existing.scope,
      });
      // Only remove shadowed duplicates when the winning server moved behind wicket.
      if (existing.imported) state.scopeOccurrences.push({ rawName, ...scope });
      continue;
    }

    const parsed = parseJsonServerEntry(rawName, rawValue, state.warnings, label);
    if (parsed === undefined) {
      // An active SSE entry still wins in the client, even though wicket cannot proxy it.
      if (legacySse && existing === undefined && !isDisabled(rawValue) && !isWicketSelfEntry(rawName, rawValue)) {
        state.winningByRawName.set(rawName, { ...scope, imported: false });
      }
      continue;
    }

    const id = normalizeServerId(rawName, state.usedIds);
    if (id !== rawName) {
      state.warnings.push(`renamed server "${escapeControl(rawName)}" to "${id}" to match wicket server ID rules`);
    }

    state.winningByRawName.set(rawName, { ...scope, imported: true });
    state.servers.push({
      rawName,
      id,
      server: parsed,
      sourcePath: scope.sourcePath,
      scope: scope.scope,
    });
    state.scopeOccurrences.push({ rawName, sourcePath: scope.sourcePath, scope: scope.scope });
    acceptedRawNames.push(rawName);
  }

  return acceptedRawNames;
}

/** Imports servers from a standalone JSON file with top-level `mcpServers` or `servers`. */
export async function importJson(options: ImportOptions): Promise<ImportResult> {
  if (options.inputPath === undefined || options.inputPath === '') {
    throw new ImportError('--input <path> is required when --from json is used');
  }
  const cwd = resolve(options.cwd);
  const resolved = resolve(cwd, options.inputPath);
  const snapshot = await readSafeInputFile(resolved, cwd);
  const parsed = parseJsonObject(snapshot.path, snapshot.bytes);

  const hasMcpServers = isRecord(parsed['mcpServers']);
  const hasServers = isRecord(parsed['servers']);
  if (!hasMcpServers && !hasServers) {
    throw new ImportError(`expected a top-level "mcpServers" or "servers" object in ${escapeControl(snapshot.path)}`);
  }

  const state = createCollectorState();
  const importedFromPrimary: string[] = [];
  let primaryKey: 'mcpServers' | 'servers' = 'mcpServers';
  let secondaryContainerKey: 'mcpServers' | 'servers' | undefined;
  let secondaryRemoveRawNames: string[] | undefined;

  if (hasMcpServers) {
    primaryKey = 'mcpServers';
    importedFromPrimary.push(
      ...collectJsonServers(
        parsed['mcpServers'] as Record<string, unknown>,
        { sourcePath: snapshot.path, scope: 'mcpServers' },
        state,
      ),
    );
    if (hasServers) {
      collectJsonServers(
        parsed['servers'] as Record<string, unknown>,
        { sourcePath: snapshot.path, scope: 'servers' },
        state,
      );
      secondaryContainerKey = 'servers';
      secondaryRemoveRawNames = state.scopeOccurrences
        .filter((entry) => entry.sourcePath === snapshot.path && entry.scope === 'servers')
        .map((entry) => entry.rawName);
    }
  } else if (hasServers) {
    primaryKey = 'servers';
    importedFromPrimary.push(
      ...collectJsonServers(
        parsed['servers'] as Record<string, unknown>,
        { sourcePath: snapshot.path, scope: 'servers' },
        state,
      ),
    );
  }

  return {
    source: 'json',
    servers: state.servers,
    shadowed: state.shadowed,
    warnings: state.warnings,
    searchedPaths: [snapshot.path],
    readPaths: [snapshot.path],
    editableTarget: {
      path: snapshot.path,
      containerKey: primaryKey,
      snapshot,
      importedRawNames: importedFromPrimary,
      ...(secondaryContainerKey === undefined
        ? {}
        : {
            secondaryContainerKey,
            secondaryRemoveRawNames: secondaryRemoveRawNames ?? [],
          }),
    },
    otherScopeServers: [],
  };
}
