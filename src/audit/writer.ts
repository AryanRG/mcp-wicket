/**
 * Per-process JSONL audit receipt writer and per-installation HMAC-SHA256 digest support (design 6.10).
 *
 * Security invariants:
 * - Directories use mode 0700 and files use mode 0600.
 * - Symlinks are rejected via O_NOFOLLOW and lstat checks.
 * - Each process writes its own JSONL file so concurrent processes never interleave writes or race on rotation.
 * - Argument strings are truncated to 256 characters after redaction, or omitted when `audit.arguments === 'none'`.
 * - Raw upstream results are never stored in outcome records.
 * - Decision write failures reject cleanly so the pipeline denies with AUDIT_UNAVAILABLE.
 */
import { createHmac, randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import { chmod, link, lstat, mkdir, open, unlink } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

import type { AuditConfig } from '../contracts/config.js';
import type { AuditRecord, AuditWriter, RedactionCount, Redactor } from '../contracts/ports.js';
import type { Decision, Json, JsonObject } from '../contracts/types.js';
import { truncateCodeUnits } from '../redaction/redact.js';

/** Maximum character length of any argument string stored in a decision receipt (design 6.10). */
export const MAX_AUDIT_ARG_STRING_CHARS = 256;

/** Exact confirmation answer codes recorded in audit receipts (design 6.10). */
export const CONFIRM_OUTCOME_CODES = [
  'client_accepted',
  'client_accepted_session',
  'session_remembered',
  'client_declined',
  'client_invalid',
  'unavailable',
] as const;

export type ConfirmOutcomeCode = (typeof CONFIRM_OUTCOME_CODES)[number];

const CONFIRM_OUTCOME_SET: ReadonlySet<string> = new Set(CONFIRM_OUTCOME_CODES);

const DIR_MODE = 0o700;
const FILE_MODE = 0o600;
const HMAC_KEY_BYTES = 32;
const DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024;
const DEFAULT_MAX_FILES = 10;

const ULID_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const FORBIDDEN_OUTCOME_KEYS = new Set(['result', 'content', 'structuredContent']);

/** Error thrown when an audit receipt or HMAC key cannot be securely created or written. */
export class AuditWriteError extends Error {
  override readonly name = 'AuditWriteError';
  override readonly cause?: unknown;

  constructor(message: string, cause?: unknown) {
    super(message);
    if (cause !== undefined) this.cause = cause;
  }
}

export interface StatePathOptions {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly platform?: NodeJS.Platform;
  readonly home?: string;
}

/** Resolves the per-user state root directory (design 6.10). */
export function resolveStateDir(options: StatePathOptions = {}): string {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const home = options.home ?? homedir();

  if (platform === 'darwin') {
    return join(home, 'Library', 'Application Support', 'mcp-wicket');
  }
  const xdgState = env['XDG_STATE_HOME'];
  if (xdgState !== undefined && xdgState.trim() !== '') {
    return join(xdgState, 'mcp-wicket');
  }
  return join(home, '.local', 'state', 'mcp-wicket');
}

/** Normalizes a config hash into a safe single path segment. */
export function normalizeConfigHashSegment(configHash: string): string {
  const stripped = configHash.startsWith('sha256:') ? configHash.slice('sha256:'.length) : configHash;
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(stripped)) {
    throw new AuditWriteError('invalid config hash for audit directory path');
  }
  return stripped;
}

/** Resolves the per-config audit directory (design 6.10). */
export function resolveAuditDir(configHash: string, options: StatePathOptions = {}): string {
  return join(resolveStateDir(options), normalizeConfigHashSegment(configHash), 'audit');
}

/** Resolves the per-installation HMAC-SHA256 key file path. */
export function resolveHmacKeyPath(options: StatePathOptions = {}): string {
  return join(resolveStateDir(options), 'hmac.key');
}

/** Deterministic canonical JSON stringifier (sorted object keys) for HMAC digesting. */
export function canonicalJsonForDigest(value: Json): string {
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonForDigest(item)).join(',')}]`;
  }
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, v]) => `${JSON.stringify(k)}:${canonicalJsonForDigest(v)}`);
    return `{${entries.join(',')}}`;
  }
  return JSON.stringify(value);
}

/** Computes `"hmac-sha256:<hex>"` over the canonical JSON form of `args`. */
export function computeArgsDigest(args: Json, key: Uint8Array): string {
  const canonical = canonicalJsonForDigest(args);
  const digest = createHmac('sha256', key).update(canonical, 'utf8').digest('hex');
  return `hmac-sha256:${digest}`;
}

function isJsonObject(value: Json): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Truncates every string value inside a JSON structure to `maxChars` without mutating the input. */
export function truncateAuditJsonStrings(value: Json, maxChars: number = MAX_AUDIT_ARG_STRING_CHARS): Json {
  if (typeof value === 'string') return truncateCodeUnits(value, maxChars);
  if (Array.isArray(value)) return value.map((item: Json) => truncateAuditJsonStrings(item, maxChars));
  if (typeof value === 'object' && value !== null) {
    const out: Record<string, Json> = {};
    for (const [k, v] of Object.entries(value)) {
      const truncatedVal = truncateAuditJsonStrings(v, maxChars);
      if (k === '__proto__') {
        Object.defineProperty(out, k, { value: truncatedVal, enumerable: true, writable: true, configurable: true });
      } else {
        out[k] = truncatedVal;
      }
    }
    return out;
  }
  return value;
}

/** True if `value` is one of the exact confirmation outcome codes from design 6.10. */
export function isConfirmOutcomeCode(value: string): value is ConfirmOutcomeCode {
  return CONFIRM_OUTCOME_SET.has(value);
}

/** Generates a 26-character Crockford Base32 ULID receipt ID (time-sortable, e.g. `01JG...`). */
export class ReceiptIdGenerator {
  #lastTime = -1;
  #lastRandom = new Uint8Array(10);

  next(nowMs: number = Date.now()): string {
    const time = Math.max(0, Math.floor(nowMs));
    if (time === this.#lastTime) {
      // Increment the 80-bit random component for monotonicity within the same millisecond.
      for (let i = 9; i >= 0; i -= 1) {
        const nextVal = ((this.#lastRandom[i] ?? 0) + 1) & 0xff;
        this.#lastRandom[i] = nextVal;
        if (nextVal !== 0) break;
      }
    } else {
      this.#lastTime = time;
      this.#lastRandom = randomBytes(10);
    }

    // Encode 48-bit timestamp into 10 Crockford Base32 chars.
    let timePart = '';
    let t = time;
    for (let i = 0; i < 10; i += 1) {
      timePart = ULID_ALPHABET.charAt(t % 32) + timePart;
      t = Math.floor(t / 32);
    }

    // Encode 80-bit randomness (10 bytes = 16 * 5 bits) into 16 Crockford Base32 chars.
    const r = this.#lastRandom;
    const randChars: string[] = [];
    let bitBuffer = 0;
    let bitCount = 0;
    for (let i = 0; i < 10; i += 1) {
      bitBuffer = (bitBuffer << 8) | (r[i] ?? 0);
      bitCount += 8;
      while (bitCount >= 5) {
        bitCount -= 5;
        randChars.push(ULID_ALPHABET.charAt((bitBuffer >> bitCount) & 0x1f));
      }
    }

    return timePart + randChars.join('');
  }
}

function getErrnoCode(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error && typeof error.code === 'string') {
    return error.code;
  }
  return undefined;
}

function noFollowFlag(): number {
  return (constants as Partial<typeof constants>).O_NOFOLLOW ?? 0;
}

/**
 * Ensures `dirPath` exists as a real directory (not a symlink) with mode 0700.
 * Any newly created directories are also created with mode 0700 and checked against symlinks.
 */
export async function ensureSecureDir(dirPath: string): Promise<void> {
  const abs = resolve(dirPath);

  // Find the nearest existing ancestor so we can create missing segments one by one with mode 0700.
  const toCreate: string[] = [];
  let cursor = abs;
  while (true) {
    try {
      const st = await lstat(cursor);
      if (st.isSymbolicLink()) {
        // Only reject when the target directory itself (or one of the directories inside the creation
        // chain) is a symlink. Note that on macOS `/tmp` is a symlink to `/private/tmp`, which is an
        // existing system ancestor rather than the target audit directory.
        if (cursor === abs) {
          throw new AuditWriteError('audit directory must not be a symlink');
        }
        break;
      }
      if (!st.isDirectory()) {
        throw new AuditWriteError('audit directory path is not a directory');
      }
      break;
    } catch (error) {
      if (error instanceof AuditWriteError) throw error;
      if (getErrnoCode(error) !== 'ENOENT') {
        throw new AuditWriteError('cannot inspect audit directory', error);
      }
      toCreate.push(cursor);
      const parent = dirname(cursor);
      if (parent === cursor) break;
      cursor = parent;
    }
  }

  for (let i = toCreate.length - 1; i >= 0; i -= 1) {
    const seg = toCreate[i];
    if (seg === undefined) continue;
    try {
      await mkdir(seg, { mode: DIR_MODE });
    } catch (error) {
      if (getErrnoCode(error) !== 'EEXIST') {
        throw new AuditWriteError('cannot create audit directory', error);
      }
    }
    const st = await lstat(seg);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new AuditWriteError('audit directory component is a symlink or not a directory');
    }
    await chmod(seg, DIR_MODE);
  }

  // Final verification on the target directory itself.
  const finalStat = await lstat(abs);
  if (finalStat.isSymbolicLink()) {
    throw new AuditWriteError('audit directory must not be a symlink');
  }
  if (!finalStat.isDirectory()) {
    throw new AuditWriteError('audit directory path is not a directory');
  }
  try {
    await chmod(abs, DIR_MODE);
  } catch (error) {
    throw new AuditWriteError('cannot set permissions on audit directory', error);
  }
}

async function readExistingHmacKey(keyPath: string): Promise<Buffer | undefined> {
  let handle: FileHandle | undefined;
  try {
    handle = await open(keyPath, constants.O_RDONLY | noFollowFlag());
    const st = await handle.stat();
    if (!st.isFile()) {
      throw new AuditWriteError('HMAC key path is not a regular file');
    }
    const content = await handle.readFile({ encoding: 'utf8' });
    const hex = content.trim();
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
      throw new AuditWriteError('HMAC key file is invalid');
    }
    return Buffer.from(hex, 'hex');
  } catch (error) {
    if (error instanceof AuditWriteError) throw error;
    const code = getErrnoCode(error);
    if (code === 'ENOENT') return undefined;
    if (code === 'ELOOP') throw new AuditWriteError('HMAC key path must not be a symlink', error);
    throw new AuditWriteError('cannot read HMAC key file', error);
  } finally {
    if (handle !== undefined) await handle.close();
  }
}

/**
 * Loads or atomically creates a 32-byte per-installation HMAC-SHA256 key at `keyPath` (mode 0600).
 * Rejects symlinks via O_NOFOLLOW and uses atomic temp-file + link to prevent concurrent races.
 */
export async function loadOrCreateHmacKey(keyPath: string): Promise<Buffer> {
  const absKeyPath = resolve(keyPath);
  const parentDir = dirname(absKeyPath);
  await ensureSecureDir(parentDir);

  const existing = await readExistingHmacKey(absKeyPath);
  if (existing !== undefined) return existing;

  const key = randomBytes(HMAC_KEY_BYTES);
  const tmpPath = `${absKeyPath}.${String(process.pid)}.${randomBytes(6).toString('hex')}.tmp`;
  let handle: FileHandle | undefined;
  try {
    handle = await open(tmpPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | noFollowFlag(), FILE_MODE);
    await handle.writeFile(`${key.toString('hex')}\n`, { encoding: 'utf8' });
    await handle.chmod(FILE_MODE);
    await handle.sync();
    await handle.close();
    handle = undefined;

    try {
      await link(tmpPath, absKeyPath);
      return key;
    } catch (error) {
      if (getErrnoCode(error) === 'EEXIST') {
        const winner = await readExistingHmacKey(absKeyPath);
        if (winner !== undefined) return winner;
      }
      throw new AuditWriteError('cannot install HMAC key file', error);
    }
  } catch (error) {
    if (error instanceof AuditWriteError) throw error;
    throw new AuditWriteError('cannot create HMAC key file', error);
  } finally {
    if (handle !== undefined) {
      await handle.close().catch(() => undefined);
    }
    await unlink(tmpPath).catch(() => undefined);
  }
}

function formatCompactUtc(date: Date): string {
  const pad = (n: number, len = 2): string => String(n).padStart(len, '0');
  return (
    `${String(date.getUTCFullYear())}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}T` +
    `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`
  );
}

export interface FileAuditWriterOptions {
  /** Directory for per-process JSONL files. Mutually optional with `configHash`. */
  readonly auditDir?: string;
  /** Config hash used to derive the default audit directory if `auditDir` is omitted. */
  readonly configHash?: string;
  /** Explicit path to the per-installation HMAC-SHA256 key file. */
  readonly hmacKeyPath?: string;
  /** Audit configuration (`arguments`, `maxFileBytes`, `maxFiles`). */
  readonly config?: Partial<Pick<AuditConfig, 'arguments' | 'maxFileBytes' | 'maxFiles'>>;
  /** Optional Redactor used defensively to ensure decision arguments are redacted before storage. */
  readonly redactor?: Redactor;
  /** Optional state path environment/platform overrides. */
  readonly statePaths?: StatePathOptions;
  /** Optional custom filename prefix tag (defaults to pid + random hex). */
  readonly processTag?: string;
}

export interface FileAuditWriter extends AuditWriter {
  /** Computes `"hmac-sha256:<hex>"` using the per-installation HMAC key. */
  digestArgs(args: Json): Promise<string>;
  /** Path of the currently open JSONL file, or undefined before the first write. */
  readonly currentFilePath: string | undefined;
  /** Directory where JSONL files are written. */
  readonly auditDir: string;
  /** Flushes and closes the active file descriptor. */
  close(): Promise<void>;
}

class FileAuditWriterImpl implements FileAuditWriter {
  readonly auditDir: string;
  readonly #hmacKeyPath: string;
  readonly #argumentsMode: AuditConfig['arguments'];
  readonly #maxFileBytes: number;
  readonly #maxFiles: number;
  readonly #redactor: Redactor | undefined;
  readonly #idGen = new ReceiptIdGenerator();
  readonly #filePrefix: string;
  readonly #createdFiles: string[] = [];

  #hmacKey: Buffer | undefined;
  #handle: FileHandle | undefined;
  #currentFilePath: string | undefined;
  #currentBytes = 0;
  #fileSeq = 0;
  #dirVerified = false;
  #queue: Promise<void> = Promise.resolve();

  constructor(options: FileAuditWriterOptions) {
    if (options.auditDir !== undefined) {
      this.auditDir = resolve(options.auditDir);
    } else if (options.configHash !== undefined) {
      this.auditDir = resolve(resolveAuditDir(options.configHash, options.statePaths));
    } else {
      throw new AuditWriteError('either auditDir or configHash must be provided');
    }
    this.#hmacKeyPath =
      options.hmacKeyPath !== undefined
        ? resolve(options.hmacKeyPath)
        : resolve(resolveHmacKeyPath(options.statePaths));
    this.#argumentsMode = options.config?.arguments ?? 'redacted';
    this.#maxFileBytes = Math.max(256, options.config?.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES);
    this.#maxFiles = Math.max(1, options.config?.maxFiles ?? DEFAULT_MAX_FILES);
    this.#redactor = options.redactor;
    const tag = options.processTag ?? `${String(process.pid)}-${randomBytes(4).toString('hex')}`;
    this.#filePrefix = `audit-${formatCompactUtc(new Date())}-${tag}`;
  }

  get currentFilePath(): string | undefined {
    return this.#currentFilePath;
  }

  newReceiptId(): string {
    return this.#idGen.next();
  }

  async digestArgs(args: Json): Promise<string> {
    const key = await this.#ensureHmacKey();
    return computeArgsDigest(args, key);
  }

  write(record: AuditRecord): Promise<void> {
    const next = this.#queue.then(() => this.#writeRecord(record));
    // Keep the internal chain alive even if one write rejects.
    this.#queue = next.catch(() => undefined);
    return next;
  }

  async close(): Promise<void> {
    await this.#queue;
    if (this.#handle !== undefined) {
      const handle = this.#handle;
      this.#handle = undefined;
      await handle.close();
    }
  }

  async #ensureHmacKey(): Promise<Buffer> {
    if (this.#hmacKey === undefined) {
      this.#hmacKey = await loadOrCreateHmacKey(this.#hmacKeyPath);
    }
    return this.#hmacKey;
  }

  async #sanitizeRecord(record: AuditRecord): Promise<AuditRecord> {
    const out: Record<string, Json> = {};
    for (const [k, v] of Object.entries(record)) {
      if (record.event === 'outcome' && FORBIDDEN_OUTCOME_KEYS.has(k)) continue;
      if (record.event === 'confirm_state_rejected' && k === 'args') continue;
      out[k] = v;
    }

    if (record.event === 'decision') {
      const rawArgs = Object.hasOwn(record, 'args') ? record['args'] : undefined;
      if (rawArgs !== undefined) {
        if (typeof out['argsDigest'] !== 'string') {
          const key = await this.#ensureHmacKey();
          out['argsDigest'] = computeArgsDigest(rawArgs, key);
        }
        if (this.#argumentsMode === 'none') {
          delete out['args'];
        } else {
          let prepared: Json = rawArgs;
          if (this.#redactor !== undefined && isJsonObject(prepared)) {
            prepared = this.#redactor.args(prepared).value;
          }
          out['args'] = truncateAuditJsonStrings(prepared, MAX_AUDIT_ARG_STRING_CHARS);
        }
      }
      const confirmVal = out['confirm'];
      if (typeof confirmVal === 'string' && !isConfirmOutcomeCode(confirmVal)) {
        throw new AuditWriteError(`invalid confirmation answer code "${confirmVal}"`);
      }
    }

    return out as AuditRecord;
  }

  async #openNextFile(): Promise<void> {
    if (!this.#dirVerified) {
      await ensureSecureDir(this.auditDir);
      this.#dirVerified = true;
    } else {
      // Re-verify target dir was not swapped with a symlink before opening a rotated file.
      const st = await lstat(this.auditDir).catch((err: unknown) => {
        throw new AuditWriteError('audit directory is no longer accessible', err);
      });
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new AuditWriteError('audit directory must not be a symlink');
      }
    }

    if (this.#handle !== undefined) {
      const prev = this.#handle;
      this.#handle = undefined;
      await prev.close();
    }

    this.#fileSeq += 1;
    const seqStr = String(this.#fileSeq).padStart(4, '0');
    const filePath = join(this.auditDir, `${this.#filePrefix}-${seqStr}.jsonl`);

    let handle: FileHandle;
    try {
      handle = await open(
        filePath,
        constants.O_CREAT | constants.O_APPEND | constants.O_WRONLY | noFollowFlag(),
        FILE_MODE,
      );
    } catch (error) {
      if (getErrnoCode(error) === 'ELOOP') {
        throw new AuditWriteError('audit log file must not be a symlink', error);
      }
      throw new AuditWriteError('cannot open audit log file', error);
    }

    try {
      const st = await handle.stat();
      if (!st.isFile()) {
        throw new AuditWriteError('audit log path is not a regular file');
      }
      await handle.chmod(FILE_MODE);
      this.#currentBytes = st.size;
    } catch (error) {
      await handle.close().catch(() => undefined);
      if (error instanceof AuditWriteError) throw error;
      throw new AuditWriteError('cannot initialize audit log file', error);
    }

    this.#handle = handle;
    this.#currentFilePath = filePath;
    this.#createdFiles.push(filePath);
    await this.#pruneOwnRotatedFiles();
  }

  async #pruneOwnRotatedFiles(): Promise<void> {
    while (this.#createdFiles.length > this.#maxFiles) {
      const oldest = this.#createdFiles.shift();
      if (oldest === undefined || oldest === this.#currentFilePath) continue;
      await unlink(oldest).catch(() => undefined);
    }
  }

  async #writeRecord(record: AuditRecord): Promise<void> {
    const sanitized = await this.#sanitizeRecord(record);
    const line = `${JSON.stringify(sanitized)}\n`;
    const buf = Buffer.from(line, 'utf8');

    if (
      this.#handle === undefined ||
      (this.#currentBytes > 0 && this.#currentBytes + buf.length > this.#maxFileBytes)
    ) {
      await this.#openNextFile();
    }

    const handle = this.#handle;
    if (handle === undefined) {
      throw new AuditWriteError('audit log file handle is not open');
    }

    try {
      await handle.writeFile(buf);
      this.#currentBytes += buf.length;
    } catch (error) {
      // Close broken handle so next write attempts a fresh open or fails cleanly.
      this.#handle = undefined;
      await handle.close().catch(() => undefined);
      throw new AuditWriteError('failed to write audit record', error);
    }
  }
}

/** Creates a file-backed `AuditWriter` writing per-process JSONL receipts. */
export function createAuditWriter(options: FileAuditWriterOptions): FileAuditWriter {
  return new FileAuditWriterImpl(options);
}

export interface DecisionRecordInput {
  readonly receipt: string;
  readonly ts?: string;
  readonly tool: string;
  readonly decision: Decision;
  readonly code?: string;
  readonly rules: readonly string[];
  readonly decidedBy: string;
  readonly decidingRules: readonly string[];
  readonly args?: JsonObject;
  readonly argsDigest?: string;
  readonly redactions?: readonly RedactionCount[];
  readonly policy?: string;
  readonly definition?: string;
  readonly confirm?: ConfirmOutcomeCode;
  readonly client?: { readonly name: string; readonly version?: string };
  readonly evalMs?: number;
}

/** Builds a spec-compliant decision `AuditRecord` (design 6.10). */
export function buildDecisionRecord(input: DecisionRecordInput): AuditRecord {
  const redactions: readonly Json[] = (input.redactions ?? []).map((r) => ({ type: r.type, count: r.count }));
  const client: JsonObject | undefined =
    input.client === undefined
      ? undefined
      : {
          name: input.client.name,
          ...(input.client.version === undefined ? {} : { version: input.client.version }),
        };
  return {
    v: 1,
    event: 'decision',
    receipt: input.receipt,
    ts: input.ts ?? new Date().toISOString(),
    tool: input.tool,
    decision: input.decision,
    ...(input.code === undefined ? {} : { code: input.code }),
    rules: [...input.rules],
    decidedBy: input.decidedBy,
    decidingRules: [...input.decidingRules],
    ...(input.args === undefined ? {} : { args: input.args }),
    ...(input.argsDigest === undefined ? {} : { argsDigest: input.argsDigest }),
    redactions,
    ...(input.policy === undefined ? {} : { policy: input.policy }),
    ...(input.definition === undefined ? {} : { definition: input.definition }),
    ...(input.confirm === undefined ? {} : { confirm: input.confirm }),
    ...(client === undefined ? {} : { client }),
    ...(input.evalMs === undefined ? {} : { evalMs: input.evalMs }),
  };
}

export interface OutcomeRecordInput {
  readonly receipt: string;
  readonly ts?: string;
  readonly status: 'ok' | 'error' | 'blocked' | 'unknown';
  readonly code?: string;
  readonly durationMs: number;
  readonly resultBytes?: number;
  readonly redactions?: readonly RedactionCount[];
  readonly unscanned?: boolean;
}

/** Builds a spec-compliant outcome `AuditRecord` (sizes and counts only, never raw results). */
export function buildOutcomeRecord(input: OutcomeRecordInput): AuditRecord {
  const redactions: readonly Json[] = (input.redactions ?? []).map((r) => ({ type: r.type, count: r.count }));
  return {
    v: 1,
    event: 'outcome',
    receipt: input.receipt,
    ts: input.ts ?? new Date().toISOString(),
    status: input.status,
    ...(input.code === undefined ? {} : { code: input.code }),
    durationMs: input.durationMs,
    ...(input.resultBytes === undefined ? {} : { resultBytes: input.resultBytes }),
    redactions,
    ...(input.unscanned === undefined ? {} : { unscanned: input.unscanned }),
  };
}

export interface ConfirmStateRejectedInput {
  readonly receipt: string;
  readonly ts?: string;
  readonly reason: string;
  readonly tool?: string;
}

/** Builds a `confirm_state_rejected` `AuditRecord` (never holds tool arguments). */
export function buildConfirmStateRejectedRecord(input: ConfirmStateRejectedInput): AuditRecord {
  return {
    v: 1,
    event: 'confirm_state_rejected',
    receipt: input.receipt,
    ts: input.ts ?? new Date().toISOString(),
    reason: input.reason,
    ...(input.tool === undefined ? {} : { tool: input.tool }),
  };
}
