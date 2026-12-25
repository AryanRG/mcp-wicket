/**
 * `mcp-wicket audit` command (design 4.8, 6.10). LANE B.
 *
 * Reads, filters, summarizes, and tails local JSONL audit receipts for the configured
 * wicket.yaml. Escapes all terminal control and invisible Unicode characters in human
 * output, supports `--json` with top-level `schemaVersion`, counts malformed lines
 * without throwing, and respects `io.signal` abort in `--tail` mode.
 */
import { homedir } from 'node:os';
import { resolve } from 'node:path';

import {
  formatAuditRecord,
  parseSince,
  readAuditRecords,
  resolveAuditDir,
  summarizeAuditRecords,
  tailAuditRecords,
} from '../audit/index.js';
import type { AuditFilterOptions, AuditSummary } from '../audit/index.js';
import { ConfigError, createConfigLoader } from '../config/index.js';
import type { CommandIo, CommandModule, ExitCode } from '../contracts/cli.js';
import type { AuditRecord } from '../contracts/ports.js';
import type { Json } from '../contracts/types.js';
import { escapeForTerminal } from '../integrity/index.js';
import { compileToolSelector, PatternError } from '../policy/safe-regex.js';
import { commandSpec, moduleOptions } from './options.js';

const DEFAULT_LIMIT = 50;
const MAX_SEEN_KEYS = 10_000;

export interface AuditCommandContext {
  readonly cwd?: string;
  readonly home?: string;
  readonly platform?: NodeJS.Platform;
  /** Optional explicit audit directory override (primarily for tests). */
  readonly auditDir?: string;
  /** Optional poll interval for `--tail` (milliseconds). */
  readonly pollIntervalMs?: number;
  /** Optional reference clock for relative `--since` durations (milliseconds). */
  readonly nowMs?: number;
}

function recordDedupKey(record: AuditRecord): string {
  return `${record.receipt}\0${record.event}\0${record.ts}`;
}

function formatSummaryLine(summary: AuditSummary): string {
  const parts: string[] = [
    `${String(summary.total)} record(s)`,
    `decisions: ${String(summary.decisions)} (allow=${String(summary.byDecision.allow)}, confirm=${String(summary.byDecision.confirm)}, deny=${String(summary.byDecision.deny)})`,
    `outcomes: ${String(summary.outcomes)}`,
  ];
  if (summary.confirmStateRejected > 0) {
    parts.push(`rejected_state: ${String(summary.confirmStateRejected)}`);
  }
  parts.push(`denied: ${String(summary.denied)}`);
  if (summary.redactions.length > 0) {
    const redactionText = summary.redactions
      .map((entry) => `${escapeForTerminal(entry.type)}=${String(entry.count)}`)
      .join(', ');
    parts.push(`redactions: ${redactionText}`);
  }
  return `Summary: ${parts.join('; ')}`;
}

function serializeSummary(summary: AuditSummary): { readonly [k: string]: Json } {
  const byStatus: Record<string, Json> = {};
  for (const [k, v] of Object.entries(summary.byStatus)) {
    if (k === '__proto__') {
      Object.defineProperty(byStatus, k, { value: v, enumerable: true, configurable: true, writable: true });
    } else {
      byStatus[k] = v;
    }
  }
  return {
    total: summary.total,
    decisions: summary.decisions,
    outcomes: summary.outcomes,
    confirmStateRejected: summary.confirmStateRejected,
    denied: summary.denied,
    byDecision: {
      allow: summary.byDecision.allow,
      confirm: summary.byDecision.confirm,
      deny: summary.byDecision.deny,
    },
    byStatus,
    redactions: summary.redactions.map((entry) => ({
      type: entry.type,
      count: entry.count,
    })),
  };
}

/** Runs `mcp-wicket audit`. Exported for direct testing with isolated paths and AbortSignal. */
export async function runAudit(
  options: Readonly<Record<string, unknown>>,
  io: CommandIo,
  context: AuditCommandContext = {},
): Promise<ExitCode> {
  const cwd = resolve(context.cwd ?? process.cwd());
  const envHome = io.env['HOME'];
  const home = resolve(context.home ?? (envHome !== undefined && envHome.length > 0 ? envHome : homedir()));

  const configOpt = options['config'] ?? 'wicket.yaml';
  const tailOpt = options['tail'] === true;
  const deniedOpt = options['denied'] === true;
  const toolOpt = options['tool'];
  const sinceOpt = options['since'];
  const limitOpt = options['limit'] ?? DEFAULT_LIMIT;
  const jsonOpt = options['json'] === true;

  if (toolOpt !== undefined) {
    if (typeof toolOpt !== 'string' || toolOpt.length === 0) {
      io.stderr('mcp-wicket audit: --tool requires a non-empty tool glob\n');
      return 2;
    }
    try {
      compileToolSelector(toolOpt);
    } catch (error) {
      const detail = error instanceof PatternError ? error.message : 'invalid tool glob';
      io.stderr(`mcp-wicket audit: invalid --tool pattern: ${escapeForTerminal(detail)}\n`);
      return 2;
    }
  }

  if (sinceOpt !== undefined) {
    if (typeof sinceOpt !== 'string' || sinceOpt.trim() === '') {
      io.stderr('mcp-wicket audit: --since requires a duration (e.g. 5m, 2h, 7d) or ISO timestamp\n');
      return 2;
    }
    try {
      parseSince(sinceOpt, context.nowMs);
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'invalid --since value';
      io.stderr(`mcp-wicket audit: ${escapeForTerminal(msg)}\n`);
      return 2;
    }
  }

  if (typeof limitOpt !== 'number' || !Number.isInteger(limitOpt) || limitOpt < 0) {
    io.stderr('mcp-wicket audit: --limit must be a non-negative integer\n');
    return 2;
  }

  let auditDir: string;
  if (context.auditDir !== undefined) {
    auditDir = resolve(context.auditDir);
  } else {
    if (typeof configOpt !== 'string' || configOpt.length === 0) {
      io.stderr('mcp-wicket audit: --config requires a file path\n');
      return 2;
    }
    let loaded;
    try {
      loaded = await createConfigLoader().load(resolve(cwd, configOpt), io.env, { allowUnsetEnv: true });
    } catch (error) {
      if (error instanceof ConfigError) {
        io.stderr(`mcp-wicket audit: ${error.message}\n`);
        return 2;
      }
      throw error;
    }
    auditDir = resolveAuditDir(loaded.configHash, {
      env: io.env,
      home,
      ...(context.platform !== undefined ? { platform: context.platform } : {}),
    });
  }

  const filter: AuditFilterOptions = {
    deniedOnly: deniedOpt,
    ...(typeof toolOpt === 'string' ? { tool: toolOpt } : {}),
    ...(typeof sinceOpt === 'string' ? { since: sinceOpt } : {}),
    ...(context.nowMs !== undefined ? { nowMs: context.nowMs } : {}),
    limit: limitOpt,
  };

  if (!tailOpt) {
    const result = await readAuditRecords(auditDir, filter);
    const summary = summarizeAuditRecords(result.records);

    if (jsonOpt) {
      const payload: { readonly [k: string]: Json } = {
        schemaVersion: 1,
        auditDir,
        records: result.records,
        summary: serializeSummary(summary),
        malformedLines: result.malformedLines,
        filesRead: result.filesRead,
      };
      io.stdout(`${JSON.stringify(payload, null, 2)}\n`);
    } else {
      if (result.records.length === 0) {
        io.stdout('No matching audit receipts found.\n');
      } else {
        for (const record of result.records) {
          io.stdout(`${formatAuditRecord(record)}\n`);
        }
        io.stdout(`\n${formatSummaryLine(summary)}\n`);
      }
      if (result.malformedLines > 0) {
        io.stderr(`mcp-wicket audit: skipped ${String(result.malformedLines)} malformed line(s)\n`);
      }
    }

    return 0;
  }

  // Tail mode (design 4.8): print existing matching receipts, then follow new ones until io.signal aborts.
  const seenKeys = new Set<string>();
  const emitRecord = (record: AuditRecord): void => {
    const key = recordDedupKey(record);
    if (seenKeys.has(key)) return;
    if (seenKeys.size >= MAX_SEEN_KEYS) {
      const oldest = seenKeys.values().next().value;
      if (oldest !== undefined) seenKeys.delete(oldest);
    }
    seenKeys.add(key);

    if (jsonOpt) {
      io.stdout(`${JSON.stringify({ ...record, schemaVersion: 1 })}\n`);
    } else {
      io.stdout(`${formatAuditRecord(record)}\n`);
    }
  };

  const initial = await readAuditRecords(auditDir, filter);
  for (const record of initial.records) {
    emitRecord(record);
  }
  if (initial.malformedLines > 0) {
    io.stderr(`mcp-wicket audit: skipped ${String(initial.malformedLines)} malformed line(s)\n`);
  }

  if (io.signal.aborted) {
    return 0;
  }

  await tailAuditRecords(auditDir, emitRecord, {
    deniedOnly: deniedOpt,
    ...(typeof toolOpt === 'string' ? { tool: toolOpt } : {}),
    ...(typeof sinceOpt === 'string' ? { since: sinceOpt } : {}),
    ...(context.nowMs !== undefined ? { nowMs: context.nowMs } : {}),
    signal: io.signal,
    ...(context.pollIntervalMs !== undefined ? { pollIntervalMs: context.pollIntervalMs } : {}),
    fromStart: false,
    onMalformed: (count) => {
      io.stderr(`mcp-wicket audit: skipped ${String(count)} malformed line(s)\n`);
    },
  });

  return 0;
}

const spec = commandSpec('audit');

export const command: CommandModule = {
  name: spec.name,
  summary: spec.summary,
  options: moduleOptions('audit'),
  run: (options, io) => runAudit(options, io),
};
