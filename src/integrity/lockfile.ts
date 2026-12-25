/**
 * Lockfile (wicket.lock.json) PinStore and Lockfile implementation (design 6.7).
 * Enforces strict schema validation, symlink rejection (O_NOFOLLOW), atomic writes
 * (O_CREAT | O_EXCL | O_NOFOLLOW temp file + fsync + rename), and hash verification.
 */
import { randomBytes } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open, rename, unlink } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';

import type { ServerConfig } from '../contracts/config.js';
import type {
  DefinitionHasher,
  LiveServer,
  LockChange,
  Lockfile,
  PinnedServer,
  PinnedTool,
  PinStore,
} from '../contracts/ports.js';
import type { ToolDefinition } from '../contracts/types.js';
import { CanonicalJsonError, compareUtf16, createDefinitionHasher, hashCanonicalJson } from './canonical.js';
import { diffLockfile, TOOL_NAME_PATTERN } from './diff.js';
import type { DiffOptions } from './diff.js';

/** Current supported lockfile format version (design 6.7). */
export const LOCKFILE_VERSION = 1;

/** Maximum lockfile size accepted on read (16 MiB). */
export const MAX_LOCKFILE_BYTES = 16 * 1024 * 1024;

/** Valid server ID syntax matching config schema (design 4.9, 5.3). */
export const SERVER_ID_PATTERN = /^(?!wicket$)[a-z][a-z0-9-]{0,23}$/;

/** Valid SHA-256 hash format used in wicket.lock.json. */
export const SHA256_HASH_PATTERN = /^sha256:[0-9a-f]{64}$/;

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ROOT_KEYS = new Set(['lockfileVersion', 'servers']);
const SERVER_KEYS = new Set(['launch', 'instructions', 'tools']);
const TOOL_KEYS = new Set(['definition', 'description', 'inputSchema']);

export type LockfileErrorCode =
  'NOT_FOUND' | 'SYMLINK' | 'INVALID_FORMAT' | 'TOO_LARGE' | 'IO_ERROR' | 'UNRECOGNIZED_CHANGE' | 'INVALID_DEFINITION';

export class LockfileError extends Error {
  override readonly name = 'LockfileError';
  readonly code: LockfileErrorCode;

  constructor(code: LockfileErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.code = code;
  }
}

export type PinVerificationResult =
  { readonly ok: true; readonly definitionHash: string } | { readonly ok: false; readonly reason: string };

export interface LockfileOptions {
  readonly hasher?: DefinitionHasher;
  /** Optional previously pinned definitions for field-level diff summaries. */
  readonly cachedDefinitions?: DiffOptions['cachedDefinitions'];
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function getErrnoCode(error: unknown): string | undefined {
  if (typeof error !== 'object' || error === null) return undefined;
  const code = (error as { code?: unknown }).code;
  return typeof code === 'string' ? code : undefined;
}

function assertAllowedKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>, context: string): void {
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new LockfileError('INVALID_FORMAT', `${context} contains forbidden key "${key}"`);
    }
    if (!allowed.has(key)) {
      throw new LockfileError('INVALID_FORMAT', `${context} contains unknown key "${key}"`);
    }
  }
}

function assertHashString(value: unknown, context: string): string {
  if (typeof value !== 'string' || !SHA256_HASH_PATTERN.test(value)) {
    throw new LockfileError('INVALID_FORMAT', `${context} must be a sha256:<64-hex> digest`);
  }
  return value;
}

/**
 * Strictly parses and validates a `wicket.lock.json` string into a frozen map of PinnedServers.
 * Rejects invalid versions, unknown keys, prototype-pollution keys, invalid IDs/names, and bad hashes.
 */
export function parseLockfileJson(raw: string): ReadonlyMap<string, PinnedServer> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new LockfileError('INVALID_FORMAT', 'lockfile is not valid JSON', { cause: error });
  }

  if (!isPlainRecord(parsed)) {
    throw new LockfileError('INVALID_FORMAT', 'lockfile root must be a JSON object');
  }
  assertAllowedKeys(parsed, ROOT_KEYS, 'lockfile root');

  if (parsed.lockfileVersion !== LOCKFILE_VERSION) {
    throw new LockfileError('INVALID_FORMAT', `unsupported lockfileVersion (expected ${String(LOCKFILE_VERSION)})`);
  }

  const rawServers = parsed.servers;
  if (!isPlainRecord(rawServers)) {
    throw new LockfileError('INVALID_FORMAT', 'lockfile "servers" must be a JSON object');
  }

  const servers = new Map<string, PinnedServer>();
  for (const serverId of Object.keys(rawServers).sort(compareUtf16)) {
    if (FORBIDDEN_KEYS.has(serverId) || !SERVER_ID_PATTERN.test(serverId)) {
      throw new LockfileError('INVALID_FORMAT', `invalid server id "${serverId}" in lockfile`);
    }
    const rawServer = rawServers[serverId];
    if (!isPlainRecord(rawServer)) {
      throw new LockfileError('INVALID_FORMAT', `server "${serverId}" entry must be a JSON object`);
    }
    assertAllowedKeys(rawServer, SERVER_KEYS, `server "${serverId}"`);

    const launch = assertHashString(rawServer.launch, `servers.${serverId}.launch`);
    const instructions =
      rawServer.instructions !== undefined
        ? assertHashString(rawServer.instructions, `servers.${serverId}.instructions`)
        : undefined;

    const rawTools = rawServer.tools;
    if (!isPlainRecord(rawTools)) {
      throw new LockfileError('INVALID_FORMAT', `servers.${serverId}.tools must be a JSON object`);
    }

    const tools = new Map<string, PinnedTool>();
    for (const toolName of Object.keys(rawTools).sort(compareUtf16)) {
      if (FORBIDDEN_KEYS.has(toolName) || !TOOL_NAME_PATTERN.test(toolName)) {
        throw new LockfileError('INVALID_FORMAT', `invalid tool name "${toolName}" under server "${serverId}"`);
      }
      const rawTool = rawTools[toolName];
      if (!isPlainRecord(rawTool)) {
        throw new LockfileError('INVALID_FORMAT', `tool "${serverId}.${toolName}" entry must be a JSON object`);
      }
      assertAllowedKeys(rawTool, TOOL_KEYS, `tool "${serverId}.${toolName}"`);

      const definition = assertHashString(rawTool.definition, `servers.${serverId}.tools.${toolName}.definition`);
      const description =
        rawTool.description !== undefined
          ? assertHashString(rawTool.description, `servers.${serverId}.tools.${toolName}.description`)
          : undefined;
      const inputSchema = assertHashString(rawTool.inputSchema, `servers.${serverId}.tools.${toolName}.inputSchema`);

      const pinnedTool: PinnedTool = Object.freeze({
        definition,
        ...(description !== undefined ? { description } : {}),
        inputSchema,
      });
      tools.set(toolName, pinnedTool);
    }

    const pinnedServer: PinnedServer = Object.freeze({
      launch,
      ...(instructions !== undefined ? { instructions } : {}),
      tools,
    });
    servers.set(serverId, pinnedServer);
  }

  return servers;
}

function formatJsonObject(entries: readonly (readonly [string, string])[], indentLevel: number): string {
  if (entries.length === 0) return '{}';
  const childIndent = '  '.repeat(indentLevel + 1);
  const closeIndent = '  '.repeat(indentLevel);
  const lines = entries.map(([key, formattedValue]) => `${childIndent}${JSON.stringify(key)}: ${formattedValue}`);
  return `{\n${lines.join(',\n')}\n${closeIndent}}`;
}

/**
 * Formats a server pin map as deterministic, UTF-16 key-sorted `wicket.lock.json`
 * ending with a trailing newline (design 6.7).
 * Serializes sorted key-value entries directly so numeric-string tool names (e.g. "10" vs "2")
 * preserve strict UTF-16 order and prototype keys like "__proto__" can never mutate prototypes.
 */
export function formatLockfile(servers: ReadonlyMap<string, PinnedServer>): string {
  const serverEntries: [string, string][] = [];
  for (const serverId of [...servers.keys()].sort(compareUtf16)) {
    const server = servers.get(serverId);
    if (server === undefined) continue;
    const toolEntries: [string, string][] = [];
    for (const toolName of [...server.tools.keys()].sort(compareUtf16)) {
      const tool = server.tools.get(toolName);
      if (tool === undefined) continue;
      const toolFields: [string, string][] = [['definition', JSON.stringify(tool.definition)]];
      if (tool.description !== undefined) {
        toolFields.push(['description', JSON.stringify(tool.description)]);
      }
      toolFields.push(['inputSchema', JSON.stringify(tool.inputSchema)]);
      toolEntries.push([toolName, formatJsonObject(toolFields, 4)]);
    }

    const serverFields: [string, string][] = [];
    if (server.instructions !== undefined) {
      serverFields.push(['instructions', JSON.stringify(server.instructions)]);
    }
    serverFields.push(['launch', JSON.stringify(server.launch)]);
    serverFields.push(['tools', formatJsonObject(toolEntries, 3)]);
    serverEntries.push([serverId, formatJsonObject(serverFields, 2)]);
  }

  const rootEntries: [string, string][] = [
    ['lockfileVersion', JSON.stringify(LOCKFILE_VERSION)],
    ['servers', formatJsonObject(serverEntries, 1)],
  ];
  return `${formatJsonObject(rootEntries, 0)}\n`;
}

/** Builds a PinnedTool by hashing a ToolDefinition with RFC 8785 + SHA-256. */
export function buildPinnedTool(def: ToolDefinition, hasher: DefinitionHasher = createDefinitionHasher()): PinnedTool {
  const definition = hasher.definition(def);
  const inputSchema = hashCanonicalJson(def.inputSchema);
  const description = def.description !== undefined ? hasher.text(def.description) : undefined;
  return Object.freeze({
    definition,
    ...(description !== undefined ? { description } : {}),
    inputSchema,
  });
}

/** Builds a PinnedServer from a LiveServer snapshot. */
export function buildPinnedServer(live: LiveServer, hasher: DefinitionHasher = createDefinitionHasher()): PinnedServer {
  const launch = hasher.launch(live.config);
  const instructions = live.instructions !== undefined ? hasher.text(live.instructions) : undefined;
  const tools = new Map<string, PinnedTool>();
  for (const def of [...live.tools].sort((a, b) => compareUtf16(a.name, b.name))) {
    tools.set(def.name, buildPinnedTool(def, hasher));
  }
  return Object.freeze({
    launch,
    ...(instructions !== undefined ? { instructions } : {}),
    tools,
  });
}

/**
 * Recomputes hashes for `def` and verifies they match `pinned` exactly (design 6.3 step 4).
 * Never throws; returns `{ ok: false, reason }` on any mismatch or canonicalization error.
 */
export function verifyToolPin(
  pinned: PinnedTool,
  def: ToolDefinition,
  hasher: DefinitionHasher = createDefinitionHasher(),
): PinVerificationResult {
  let definitionHash: string;
  let inputSchemaHash: string;
  let descriptionHash: string | undefined;
  try {
    definitionHash = hasher.definition(def);
    inputSchemaHash = hashCanonicalJson(def.inputSchema);
    descriptionHash = def.description !== undefined ? hasher.text(def.description) : undefined;
  } catch (error) {
    const detail = error instanceof CanonicalJsonError ? error.message : 'failed to hash tool definition';
    return { ok: false, reason: detail };
  }

  if (definitionHash !== pinned.definition) {
    return { ok: false, reason: 'tool definition hash does not match lockfile' };
  }
  if (inputSchemaHash !== pinned.inputSchema) {
    return { ok: false, reason: 'tool inputSchema hash does not match lockfile' };
  }
  if (descriptionHash !== pinned.description) {
    return { ok: false, reason: 'tool description hash does not match lockfile' };
  }
  return { ok: true, definitionHash };
}

/** Recomputes a server's launch hash and verifies it matches `pinned.launch`. */
export function verifyServerLaunchPin(
  pinned: PinnedServer,
  config: ServerConfig,
  hasher: DefinitionHasher = createDefinitionHasher(),
): boolean {
  try {
    return hasher.launch(config) === pinned.launch;
  } catch {
    return false;
  }
}

/** Verifies a tool definition against a PinStore entry by server ID and tool name. */
export function verifyLockfileTool(
  pins: PinStore,
  serverId: string,
  def: ToolDefinition,
  hasher: DefinitionHasher = createDefinitionHasher(),
): PinVerificationResult {
  const server = pins.server(serverId);
  if (server === undefined) {
    return { ok: false, reason: `server "${serverId}" is not pinned in lockfile` };
  }
  const pinnedTool = server.tools.get(def.name);
  if (pinnedTool === undefined) {
    return { ok: false, reason: `tool "${serverId}.${def.name}" is not pinned in lockfile` };
  }
  return verifyToolPin(pinnedTool, def, hasher);
}

/**
 * Reads and validates a lockfile without following symlinks (O_RDONLY | O_NOFOLLOW).
 */
export async function readLockfileFile(filePath: string): Promise<ReadonlyMap<string, PinnedServer>> {
  let handle;
  try {
    handle = await open(filePath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  } catch (error) {
    const code = getErrnoCode(error);
    if (code === 'ENOENT') {
      throw new LockfileError('NOT_FOUND', `lockfile not found: ${filePath}`, { cause: error });
    }
    if (code === 'ELOOP' || code === 'EMLINK') {
      throw new LockfileError('SYMLINK', `refusing to read symlinked lockfile: ${filePath}`, { cause: error });
    }
    throw new LockfileError('IO_ERROR', `cannot open lockfile: ${filePath}`, { cause: error });
  }

  try {
    const stats = await handle.stat();
    if (!stats.isFile()) {
      throw new LockfileError('INVALID_FORMAT', `lockfile path is not a regular file: ${filePath}`);
    }
    if (stats.size > MAX_LOCKFILE_BYTES) {
      throw new LockfileError(
        'TOO_LARGE',
        `lockfile exceeds maximum size of ${String(MAX_LOCKFILE_BYTES)} bytes: ${filePath}`,
      );
    }
    const bytes = await handle.readFile();
    if (bytes.byteLength > MAX_LOCKFILE_BYTES) {
      throw new LockfileError(
        'TOO_LARGE',
        `lockfile exceeds maximum size of ${String(MAX_LOCKFILE_BYTES)} bytes: ${filePath}`,
      );
    }
    return parseLockfileJson(bytes.toString('utf8'));
  } finally {
    await handle.close();
  }
}

async function assertTargetNotSymlink(filePath: string): Promise<void> {
  try {
    const stats = await lstat(filePath);
    if (stats.isSymbolicLink()) {
      throw new LockfileError('SYMLINK', `refusing to overwrite symlinked lockfile: ${filePath}`);
    }
    if (!stats.isFile()) {
      throw new LockfileError('INVALID_FORMAT', `lockfile target is not a regular file: ${filePath}`);
    }
  } catch (error) {
    if (error instanceof LockfileError) throw error;
    if (getErrnoCode(error) === 'ENOENT') return;
    throw new LockfileError('IO_ERROR', `cannot inspect lockfile target: ${filePath}`, { cause: error });
  }
}

/**
 * Atomically writes lockfile content using an exclusive, no-follow temporary file in
 * the same directory, fsync, and atomic rename. Refuses symlinked lockfile targets.
 */
export async function writeLockfileAtomic(filePath: string, content: string): Promise<void> {
  await assertTargetNotSymlink(filePath);

  const dir = dirname(filePath);
  const base = basename(filePath);
  const tmpPath = join(dir, `.${base}.${String(process.pid)}.${randomBytes(8).toString('hex')}.tmp`);
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW;

  let handle;
  try {
    handle = await open(tmpPath, flags, 0o644);
  } catch (error) {
    const code = getErrnoCode(error);
    if (code === 'ELOOP' || code === 'EMLINK') {
      throw new LockfileError('SYMLINK', `refusing to write through symlink: ${tmpPath}`, { cause: error });
    }
    throw new LockfileError('IO_ERROR', `cannot create temporary lockfile: ${tmpPath}`, { cause: error });
  }

  let closed = false;
  try {
    await handle.writeFile(content, 'utf8');
    await handle.sync();
    await handle.close();
    closed = true;

    await assertTargetNotSymlink(filePath);
    await rename(tmpPath, filePath);
  } catch (error) {
    if (!closed) {
      try {
        await handle.close();
      } catch {
        // Ignore close errors while unwinding.
      }
    }
    try {
      await unlink(tmpPath);
    } catch {
      // Ignore cleanup errors if temp file was already moved or removed.
    }
    if (error instanceof LockfileError) throw error;
    throw new LockfileError('IO_ERROR', `failed to write lockfile atomically: ${filePath}`, { cause: error });
  }
}

/** Creates an in-memory read-only PinStore from a validated server map. */
export function createPinStore(servers: ReadonlyMap<string, PinnedServer>): PinStore {
  const copy = new Map(servers);
  return {
    server(id: string): PinnedServer | undefined {
      return copy.get(id);
    },
  };
}

/** Loads a read-only PinStore from `wicket.lock.json`. Rejects missing, symlinked, or invalid files. */
export async function loadPinStore(filePath: string): Promise<PinStore> {
  const servers = await readLockfileFile(filePath);
  return createPinStore(servers);
}

interface PendingApply {
  readonly server: string;
  readonly kind: LockChange['kind'];
  readonly tool?: string;
  readonly liveServer: LiveServer;
  readonly liveTool?: ToolDefinition;
}

function pendingKey(change: Pick<LockChange, 'server' | 'kind' | 'tool'>): string {
  return `${change.kind}\0${change.server}\0${change.tool ?? ''}`;
}

class FileLockfile implements Lockfile {
  readonly #filePath: string;
  readonly #hasher: DefinitionHasher;
  readonly #cachedDefinitions: DiffOptions['cachedDefinitions'];
  #servers: ReadonlyMap<string, PinnedServer>;
  #pendingByRef = new WeakMap<LockChange, PendingApply>();
  #pendingByKey = new Map<string, PendingApply>();

  constructor(filePath: string, servers: ReadonlyMap<string, PinnedServer>, opts: LockfileOptions = {}) {
    this.#filePath = filePath;
    this.#servers = new Map(servers);
    this.#hasher = opts.hasher ?? createDefinitionHasher();
    this.#cachedDefinitions = opts.cachedDefinitions;
  }

  server(id: string): PinnedServer | undefined {
    return this.#servers.get(id);
  }

  diff(live: ReadonlyMap<string, LiveServer>): readonly LockChange[] {
    const changes = diffLockfile(this, live, {
      hasher: this.#hasher,
      ...(this.#cachedDefinitions !== undefined ? { cachedDefinitions: this.#cachedDefinitions } : {}),
    });

    const nextByRef = new WeakMap<LockChange, PendingApply>();
    const nextByKey = new Map<string, PendingApply>();

    for (const change of changes) {
      const liveServer = live.get(change.server);
      if (liveServer === undefined) continue;
      let liveTool: ToolDefinition | undefined;
      if (change.tool !== undefined && (change.kind === 'added' || change.kind === 'changed')) {
        liveTool = liveServer.tools.find((t) => t.name === change.tool);
      }
      const entry: PendingApply = {
        server: change.server,
        kind: change.kind,
        ...(change.tool !== undefined ? { tool: change.tool } : {}),
        liveServer,
        ...(liveTool !== undefined ? { liveTool } : {}),
      };
      nextByRef.set(change, entry);
      nextByKey.set(pendingKey(change), entry);
    }

    this.#pendingByRef = nextByRef;
    this.#pendingByKey = nextByKey;
    return changes;
  }

  async write(accepted: readonly LockChange[]): Promise<void> {
    const nextServers = new Map<string, { launch: string; instructions?: string; tools: Map<string, PinnedTool> }>();

    for (const [id, pinned] of this.#servers) {
      nextServers.set(id, {
        launch: pinned.launch,
        ...(pinned.instructions !== undefined ? { instructions: pinned.instructions } : {}),
        tools: new Map(pinned.tools),
      });
    }

    for (const change of accepted) {
      const pending = this.#pendingByRef.get(change) ?? this.#pendingByKey.get(pendingKey(change));
      if (pending === undefined) {
        throw new LockfileError(
          'UNRECOGNIZED_CHANGE',
          `accepted change "${change.kind}" for "${change.server}" was not produced by diff()`,
        );
      }
      if (!SERVER_ID_PATTERN.test(pending.server)) {
        throw new LockfileError('INVALID_DEFINITION', `invalid server id "${pending.server}"`);
      }

      const ensureServer = (): { launch: string; instructions?: string; tools: Map<string, PinnedTool> } => {
        let entry = nextServers.get(pending.server);
        if (entry === undefined) {
          entry = {
            launch: this.#hasher.launch(pending.liveServer.config),
            tools: new Map<string, PinnedTool>(),
          };
          nextServers.set(pending.server, entry);
        }
        return entry;
      };

      switch (pending.kind) {
        case 'launch': {
          const entry = ensureServer();
          entry.launch = this.#hasher.launch(pending.liveServer.config);
          break;
        }
        case 'instructions': {
          const entry = ensureServer();
          if (pending.liveServer.instructions !== undefined) {
            entry.instructions = this.#hasher.text(pending.liveServer.instructions);
          } else {
            delete entry.instructions;
          }
          break;
        }
        case 'added':
        case 'changed': {
          if (pending.tool === undefined || pending.liveTool === undefined) {
            throw new LockfileError(
              'INVALID_DEFINITION',
              `missing live tool definition for "${pending.server}.${pending.tool ?? ''}"`,
            );
          }
          if (!TOOL_NAME_PATTERN.test(pending.tool)) {
            throw new LockfileError(
              'INVALID_DEFINITION',
              `refusing to pin invalid tool name "${pending.tool}" for server "${pending.server}"`,
            );
          }
          let pinnedTool: PinnedTool;
          try {
            pinnedTool = buildPinnedTool(pending.liveTool, this.#hasher);
          } catch (error) {
            throw new LockfileError(
              'INVALID_DEFINITION',
              `refusing to pin unhashable tool "${pending.server}.${pending.tool}"`,
              { cause: error },
            );
          }
          const entry = ensureServer();
          entry.tools.set(pending.tool, pinnedTool);
          break;
        }
        case 'removed': {
          if (pending.tool === undefined) {
            throw new LockfileError('INVALID_DEFINITION', `missing tool name for removal on "${pending.server}"`);
          }
          const entry = nextServers.get(pending.server);
          if (entry !== undefined) {
            entry.tools.delete(pending.tool);
          }
          break;
        }
      }
    }

    const frozenServers = new Map<string, PinnedServer>();
    for (const [id, entry] of nextServers) {
      frozenServers.set(
        id,
        Object.freeze({
          launch: entry.launch,
          ...(entry.instructions !== undefined ? { instructions: entry.instructions } : {}),
          tools: entry.tools,
        }),
      );
    }

    const formatted = formatLockfile(frozenServers);
    // Round-trip validate before writing so a corrupt lockfile can never be persisted.
    const validated = parseLockfileJson(formatted);
    await writeLockfileAtomic(this.#filePath, formatted);
    this.#servers = validated;
  }
}

/**
 * Loads an existing `wicket.lock.json` as a mutable Lockfile.
 * Rejects missing, symlinked, or invalid files.
 */
export async function loadLockfile(filePath: string, opts: LockfileOptions = {}): Promise<Lockfile> {
  const servers = await readLockfileFile(filePath);
  return new FileLockfile(filePath, servers, opts);
}

/**
 * Opens `wicket.lock.json` for `lock` workflows: reads an existing lockfile,
 * or starts empty if the file does not exist yet. Still rejects symlinks and invalid files.
 */
export async function openLockfile(filePath: string, opts: LockfileOptions = {}): Promise<Lockfile> {
  try {
    const servers = await readLockfileFile(filePath);
    return new FileLockfile(filePath, servers, opts);
  } catch (error) {
    if (error instanceof LockfileError && error.code === 'NOT_FOUND') {
      return new FileLockfile(filePath, new Map(), opts);
    }
    throw error;
  }
}
