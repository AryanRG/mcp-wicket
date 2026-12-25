/**
 * JSONL audit receipt reader, filter, summary, tail, and terminal-safe formatter (design 4.8, 6.10).
 *
 * Merges receipts across all per-process JSONL files in an audit directory ordered by timestamp,
 * skips symlinks and counts malformed lines, and escapes terminal control/invisible characters.
 */
import { constants } from 'node:fs';
import { lstat, open, readdir } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { join, resolve } from 'node:path';

import type { AuditRecord, RedactionCount } from '../contracts/ports.js';
import type { Json } from '../contracts/types.js';
import { compileToolSelector, fullMatch } from '../policy/safe-regex.js';
import type { PolicyPattern } from '../policy/safe-regex.js';
import { escapeControlAndInvisible } from '../redaction/redact.js';

const VALID_EVENTS = new Set<AuditRecord['event']>(['decision', 'outcome', 'confirm_state_rejected']);

const EVENT_SORT_ORDER: Readonly<Record<AuditRecord['event'], number>> = {
  decision: 0,
  confirm_state_rejected: 1,
  outcome: 2,
};

const DENIAL_CODES = new Set([
  'UNKNOWN_TOOL',
  'TOOL_QUARANTINED',
  'INVALID_ARGUMENTS',
  'POLICY_DENIED',
  'CONFIRM_UNAVAILABLE',
  'CONFIRM_DECLINED',
  'AUDIT_UNAVAILABLE',
  'RESULT_BLOCKED',
]);

const DENIED_CONFIRM_CODES = new Set(['client_declined', 'client_invalid', 'unavailable']);

const DURATION_UNITS_MS: Readonly<Record<string, number>> = {
  ms: 1,
  s: 1000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
};

export interface AuditFilterOptions {
  /** Include only denials (rule, schema, lockfile, declined/unavailable confirmation, rejected state). */
  readonly deniedOnly?: boolean;
  /** Tool name glob pattern compiled via RE2JS `compileToolSelector`. */
  readonly tool?: string;
  /** Duration string (e.g. `5m`, `2h`, `7d`), ISO timestamp string, Date, or epoch ms. */
  readonly since?: Date | string | number;
  /** Reference clock in ms for relative `since` durations (defaults to `Date.now()`). */
  readonly nowMs?: number;
  /** Filter by event type. */
  readonly event?: AuditRecord['event'];
  /** Maximum number of latest matching records to return (in chronological order). */
  readonly limit?: number;
}

export interface ReadAuditResult {
  readonly records: readonly AuditRecord[];
  readonly malformedLines: number;
  readonly filesRead: number;
}

export interface AuditSummary {
  readonly total: number;
  readonly decisions: number;
  readonly outcomes: number;
  readonly confirmStateRejected: number;
  readonly denied: number;
  readonly byDecision: { readonly allow: number; readonly confirm: number; readonly deny: number };
  readonly byStatus: Readonly<Record<string, number>>;
  readonly redactions: readonly RedactionCount[];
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

/** Parses a `--since` argument as either a relative duration (`30s`, `5m`, `2h`, `7d`) or ISO timestamp. */
export function parseSince(since: Date | string | number, nowMs: number = Date.now()): number {
  if (typeof since === 'number') {
    if (!Number.isFinite(since)) throw new Error('invalid since timestamp');
    return since;
  }
  if (since instanceof Date) {
    const ms = since.getTime();
    if (Number.isNaN(ms)) throw new Error('invalid since date');
    return ms;
  }
  const trimmed = since.trim();
  const durationMatch = /^(\d+)(ms|s|m|h|d)$/.exec(trimmed);
  if (durationMatch?.[1] !== undefined && durationMatch[2] !== undefined) {
    const amount = Number(durationMatch[1]);
    const unitMs = DURATION_UNITS_MS[durationMatch[2]];
    if (unitMs === undefined || !Number.isFinite(amount)) {
      throw new Error('invalid since duration');
    }
    return nowMs - amount * unitMs;
  }
  const parsed = Date.parse(trimmed);
  if (Number.isNaN(parsed)) {
    throw new Error(`invalid since value: expected duration (e.g. 5m, 2h, 7d) or ISO timestamp`);
  }
  return parsed;
}

/** Parses one JSONL line into an `AuditRecord`, returning undefined if malformed. */
export function parseAuditLine(line: string): AuditRecord | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return undefined;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return undefined;
  const obj = parsed as Record<string, unknown>;
  if (obj['v'] !== 1) return undefined;
  const event = obj['event'];
  if (typeof event !== 'string' || !VALID_EVENTS.has(event as AuditRecord['event'])) return undefined;
  if (typeof obj['receipt'] !== 'string' || obj['receipt'].length === 0) return undefined;
  if (typeof obj['ts'] !== 'string' || obj['ts'].length === 0) return undefined;
  return obj as unknown as AuditRecord;
}

/** True if the record represents a denial or rejected/declined/unavailable approval (design 4.8). */
export function isDeniedRecord(record: AuditRecord): boolean {
  if (record.event === 'confirm_state_rejected') return true;
  if (record['decision'] === 'deny') return true;
  const code = record['code'];
  if (typeof code === 'string' && DENIAL_CODES.has(code)) return true;
  const confirm = record['confirm'];
  if (typeof confirm === 'string' && DENIED_CONFIRM_CODES.has(confirm)) return true;
  if (record.event === 'outcome' && record['status'] === 'blocked') return true;
  return false;
}

interface CompiledFilter {
  readonly deniedOnly: boolean;
  readonly toolPattern: PolicyPattern | undefined;
  readonly sinceMs: number | undefined;
  readonly event: AuditRecord['event'] | undefined;
  readonly limit: number | undefined;
}

function compileFilter(options: AuditFilterOptions): CompiledFilter {
  const toolPattern = options.tool === undefined ? undefined : compileToolSelector(options.tool);
  const sinceMs = options.since === undefined ? undefined : parseSince(options.since, options.nowMs);
  return {
    deniedOnly: options.deniedOnly === true,
    toolPattern,
    sinceMs,
    event: options.event,
    limit: options.limit,
  };
}

function matchesFilter(record: AuditRecord, filter: CompiledFilter): boolean {
  if (filter.event !== undefined && record.event !== filter.event) return false;
  if (filter.deniedOnly && !isDeniedRecord(record)) return false;
  if (filter.toolPattern !== undefined) {
    const tool = record['tool'];
    if (typeof tool !== 'string' || fullMatch(filter.toolPattern, tool) !== 'match') return false;
  }
  if (filter.sinceMs !== undefined) {
    const tsMs = Date.parse(record.ts);
    if (Number.isNaN(tsMs) || tsMs < filter.sinceMs) return false;
  }
  return true;
}

function compareRecords(a: AuditRecord, b: AuditRecord): number {
  const ta = Date.parse(a.ts);
  const tb = Date.parse(b.ts);
  const aValid = !Number.isNaN(ta);
  const bValid = !Number.isNaN(tb);
  if (aValid && bValid && ta !== tb) return ta - tb;
  if (a.ts !== b.ts) return a.ts < b.ts ? -1 : 1;
  if (a.receipt !== b.receipt) return a.receipt < b.receipt ? -1 : 1;
  return EVENT_SORT_ORDER[a.event] - EVENT_SORT_ORDER[b.event];
}

async function listAuditJsonlFiles(auditDir: string): Promise<string[]> {
  const abs = resolve(auditDir);
  let dirStat;
  try {
    dirStat = await lstat(abs);
  } catch (error) {
    if (getErrnoCode(error) === 'ENOENT') return [];
    throw error;
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return [];

  const entries = await readdir(abs);
  const files: string[] = [];
  for (const name of entries) {
    if (!name.endsWith('.jsonl')) continue;
    const full = join(abs, name);
    try {
      const st = await lstat(full);
      if (st.isSymbolicLink() || !st.isFile()) continue;
      files.push(full);
    } catch {
      continue;
    }
  }
  files.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return files;
}

async function readRegularFileUtf8(filePath: string): Promise<string | undefined> {
  let handle: FileHandle | undefined;
  try {
    handle = await open(filePath, constants.O_RDONLY | noFollowFlag());
    const st = await handle.stat();
    if (!st.isFile()) return undefined;
    return await handle.readFile({ encoding: 'utf8' });
  } catch {
    return undefined;
  } finally {
    if (handle !== undefined) await handle.close();
  }
}

/**
 * Reads and merges all audit receipts from `.jsonl` files in `auditDir`, ordered chronologically.
 * Skips symlinks and counts malformed lines without throwing.
 */
export async function readAuditRecords(auditDir: string, options: AuditFilterOptions = {}): Promise<ReadAuditResult> {
  const filter = compileFilter(options);
  const files = await listAuditJsonlFiles(auditDir);
  const matched: AuditRecord[] = [];
  let malformedLines = 0;
  let filesRead = 0;

  for (const filePath of files) {
    const content = await readRegularFileUtf8(filePath);
    if (content === undefined) continue;
    filesRead += 1;
    const lines = content.split('\n');
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (line === '') continue;
      const record = parseAuditLine(line);
      if (record === undefined) {
        malformedLines += 1;
        continue;
      }
      if (matchesFilter(record, filter)) {
        matched.push(record);
      }
    }
  }

  matched.sort(compareRecords);
  const limited =
    filter.limit !== undefined && filter.limit >= 0 && matched.length > filter.limit
      ? matched.slice(matched.length - filter.limit)
      : matched;

  return {
    records: limited,
    malformedLines,
    filesRead,
  };
}

/** Aggregates counts and redaction statistics across a list of audit records. */
export function summarizeAuditRecords(records: readonly AuditRecord[]): AuditSummary {
  let decisions = 0;
  let outcomes = 0;
  let confirmStateRejected = 0;
  let denied = 0;
  let allowCount = 0;
  let confirmCount = 0;
  let denyCount = 0;
  const byStatus: Record<string, number> = {};
  const redactionMap = new Map<string, number>();

  for (const record of records) {
    if (isDeniedRecord(record)) denied += 1;
    if (record.event === 'decision') {
      decisions += 1;
      const d = record['decision'];
      if (d === 'allow') allowCount += 1;
      else if (d === 'confirm') confirmCount += 1;
      else if (d === 'deny') denyCount += 1;
    } else if (record.event === 'outcome') {
      outcomes += 1;
      const status = record['status'];
      if (typeof status === 'string') {
        byStatus[status] = (byStatus[status] ?? 0) + 1;
      }
    } else if (record.event === 'confirm_state_rejected') {
      confirmStateRejected += 1;
    }

    const redactions = record['redactions'];
    if (Array.isArray(redactions)) {
      for (const entry of redactions) {
        if (
          typeof entry === 'object' &&
          entry !== null &&
          !Array.isArray(entry) &&
          typeof entry['type'] === 'string' &&
          typeof entry['count'] === 'number' &&
          Number.isFinite(entry['count'])
        ) {
          redactionMap.set(entry['type'], (redactionMap.get(entry['type']) ?? 0) + entry['count']);
        }
      }
    }
  }

  const redactions: RedactionCount[] = [...redactionMap.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([type, count]) => ({ type, count }));

  return {
    total: records.length,
    decisions,
    outcomes,
    confirmStateRejected,
    denied,
    byDecision: { allow: allowCount, confirm: confirmCount, deny: denyCount },
    byStatus,
    redactions,
  };
}

function safeFieldText(value: Json | undefined): string {
  if (value === undefined) return '';
  const raw = typeof value === 'string' ? value : JSON.stringify(value);
  return escapeControlAndInvisible(raw, { preserveNewlinesAndTabs: false });
}

/**
 * Formats one audit record into a single human-readable line with terminal control and invisible
 * characters escaped (design 4.8).
 */
export function formatAuditRecord(record: AuditRecord): string {
  const ts = safeFieldText(record.ts);
  const receipt = safeFieldText(record.receipt);

  if (record.event === 'decision') {
    const parts = [ts, 'decision', receipt];
    if (typeof record['tool'] === 'string') parts.push(`tool=${safeFieldText(record['tool'])}`);
    if (typeof record['decision'] === 'string') parts.push(`decision=${safeFieldText(record['decision'])}`);
    if (typeof record['code'] === 'string') parts.push(`code=${safeFieldText(record['code'])}`);
    if (typeof record['decidedBy'] === 'string') parts.push(`by=${safeFieldText(record['decidedBy'])}`);
    if (typeof record['confirm'] === 'string') parts.push(`confirm=${safeFieldText(record['confirm'])}`);
    return parts.join(' ');
  }

  if (record.event === 'outcome') {
    const parts = [ts, 'outcome', receipt];
    if (typeof record['status'] === 'string') parts.push(`status=${safeFieldText(record['status'])}`);
    if (typeof record['code'] === 'string') parts.push(`code=${safeFieldText(record['code'])}`);
    if (typeof record['durationMs'] === 'number') parts.push(`durationMs=${String(record['durationMs'])}`);
    if (typeof record['resultBytes'] === 'number') parts.push(`resultBytes=${String(record['resultBytes'])}`);
    if (record['unscanned'] === true) parts.push('unscanned=true');
    return parts.join(' ');
  }

  const parts = [ts, 'confirm_state_rejected', receipt];
  if (typeof record['tool'] === 'string') parts.push(`tool=${safeFieldText(record['tool'])}`);
  if (typeof record['reason'] === 'string') parts.push(`reason=${safeFieldText(record['reason'])}`);
  return parts.join(' ');
}

export interface TailAuditOptions extends AuditFilterOptions {
  readonly signal: AbortSignal;
  readonly pollIntervalMs?: number;
  /** If true, start reading from the beginning of existing files instead of only new lines. */
  readonly fromStart?: boolean;
  readonly onMalformed?: (count: number) => void;
}

interface FileCursor {
  offset: number;
  remainder: string;
}

function delay(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.resolve();
  return new Promise((resolvePromise) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      resolvePromise();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolvePromise();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Tails new audit receipts written across all process JSONL files in `auditDir` until `signal` aborts.
 */
export async function tailAuditRecords(
  auditDir: string,
  onRecord: (record: AuditRecord) => void,
  options: TailAuditOptions,
): Promise<void> {
  const filter = compileFilter(options);
  const pollIntervalMs = Math.max(25, options.pollIntervalMs ?? 200);
  const cursors = new Map<string, FileCursor>();

  // Initialize offsets to current end-of-file unless `fromStart` is set.
  if (options.fromStart !== true) {
    const existing = await listAuditJsonlFiles(auditDir);
    for (const filePath of existing) {
      try {
        const st = await lstat(filePath);
        if (!st.isSymbolicLink() && st.isFile()) {
          cursors.set(filePath, { offset: st.size, remainder: '' });
        }
      } catch {
        continue;
      }
    }
  }

  const readNewFromFile = async (filePath: string): Promise<AuditRecord[]> => {
    const cursor = cursors.get(filePath) ?? { offset: 0, remainder: '' };
    let handle: FileHandle | undefined;
    try {
      handle = await open(filePath, constants.O_RDONLY | noFollowFlag());
      const st = await handle.stat();
      if (!st.isFile()) return [];
      if (st.size < cursor.offset) {
        cursor.offset = 0;
        cursor.remainder = '';
      }
      const bytesToRead = st.size - cursor.offset;
      if (bytesToRead <= 0) {
        cursors.set(filePath, cursor);
        return [];
      }
      const buf = Buffer.alloc(bytesToRead);
      const { bytesRead } = await handle.read(buf, 0, bytesToRead, cursor.offset);
      cursor.offset += bytesRead;
      const chunk = cursor.remainder + buf.subarray(0, bytesRead).toString('utf8');
      const lines = chunk.split('\n');
      cursor.remainder = lines.pop() ?? '';
      cursors.set(filePath, cursor);

      const records: AuditRecord[] = [];
      let malformed = 0;
      for (const rawLine of lines) {
        const trimmed = rawLine.trim();
        if (trimmed === '') continue;
        const parsed = parseAuditLine(trimmed);
        if (parsed === undefined) {
          malformed += 1;
          continue;
        }
        if (matchesFilter(parsed, filter)) records.push(parsed);
      }
      if (malformed > 0 && options.onMalformed !== undefined) {
        options.onMalformed(malformed);
      }
      return records;
    } catch {
      return [];
    } finally {
      if (handle !== undefined) await handle.close();
    }
  };

  while (!options.signal.aborted) {
    const files = await listAuditJsonlFiles(auditDir);
    const batch: AuditRecord[] = [];
    for (const filePath of files) {
      if (options.signal.aborted) break;
      const added = await readNewFromFile(filePath);
      for (const rec of added) batch.push(rec);
    }
    batch.sort(compareRecords);
    for (const rec of batch) {
      if (options.signal.aborted) break;
      onRecord(rec);
    }
    await delay(pollIntervalMs, options.signal);
  }
}
