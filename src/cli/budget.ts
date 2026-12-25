/**
 * `mcp-wicket budget` command (docs/design.md 4.2, 4.7, 5.4, 5.5, 6.9). LANE A.
 *
 * Connects to configured upstream servers, serializes what each surface would send,
 * counts o200k_base tokens, and prints an honest comparison (including when wicket
 * costs more tokens than eager loading or client-native deferral).
 *
 * Security invariants:
 * - Every upstream connection is closed immediately after listing in a per-server
 *   finally block, plus an outer runtime.close() in finally so no child processes survive.
 * - All command lines, URLs, and errors are redacted and escaped before stderr output.
 * - Untrusted tool names and descriptions are escaped before human terminal output.
 */
import { resolve } from 'node:path';

import {
  DEFAULT_BUDGET_CALLS,
  formatBudgetReport,
  formatTokenCount,
  loadTokenizer,
  measureBudget,
} from '../budget/index.js';
import { ConfigError, createConfigLoader } from '../config/index.js';
import type { CommandIo, CommandModule, ExitCode } from '../contracts/cli.js';
import type { LoadedConfig, ServerConfig } from '../contracts/config.js';
import { WicketError } from '../contracts/errors.js';
import type { LiveServer, Redactor } from '../contracts/ports.js';
import type { Json } from '../contracts/types.js';
import { compareUtf16, escapeForTerminal } from '../integrity/index.js';
import { createPolicyEngine } from '../policy/index.js';
import { composeLockRuntime } from './compose.js';
import type { ComposePathOverrides, UpstreamTimingOverrides } from './compose.js';
import { commandSpec, moduleOptions } from './options.js';

export interface BudgetCommandContext {
  readonly paths?: ComposePathOverrides;
  readonly upstreamOptions?: UpstreamTimingOverrides;
}

interface ServerErrorInfo {
  readonly server: string;
  readonly code: string;
  readonly message: string;
}

function formatServerCommandLine(config: ServerConfig, redactor: Redactor): string {
  const safe = (value: string): string => escapeForTerminal(redactor.text(value).value);
  if (config.transport === 'stdio') {
    const argsText = config.unexpanded.args.map(safe).join(' ');
    return argsText.length > 0 ? `${safe(config.command)} ${argsText}` : safe(config.command);
  }
  return safe(config.unexpanded.url);
}

/** Runs `mcp-wicket budget`. Exported for direct testing with isolated paths and timing overrides. */
export async function runBudget(
  options: Readonly<Record<string, unknown>>,
  io: CommandIo,
  context: BudgetCommandContext = {},
): Promise<ExitCode> {
  const cwd = resolve(context.paths?.cwd ?? process.cwd());
  const configOpt = options['config'] ?? 'wicket.yaml';
  const callsOpt = options['calls'] ?? DEFAULT_BUDGET_CALLS;
  const byTool = options['byTool'] === true;
  const failOverOpt = options['failOver'];
  const jsonOutput = options['json'] === true;

  if (typeof configOpt !== 'string' || configOpt.length === 0) {
    io.stderr('mcp-wicket budget: --config requires a file path\n');
    return 2;
  }

  if (typeof callsOpt !== 'number' || !Number.isInteger(callsOpt) || callsOpt < 0) {
    io.stderr('mcp-wicket budget: --calls must be a non-negative integer\n');
    return 2;
  }

  if (
    failOverOpt !== undefined &&
    (typeof failOverOpt !== 'number' || !Number.isInteger(failOverOpt) || failOverOpt < 0)
  ) {
    io.stderr('mcp-wicket budget: --fail-over must be a non-negative integer\n');
    return 2;
  }

  let loaded: LoadedConfig;
  try {
    loaded = await createConfigLoader().load(resolve(cwd, configOpt), io.env);
  } catch (error) {
    if (error instanceof ConfigError) {
      io.stderr(`mcp-wicket budget: ${escapeForTerminal(error.message)}\n`);
      return 2;
    }
    throw error;
  }

  const runtime = composeLockRuntime({
    loaded,
    io,
    ...(context.paths !== undefined ? { paths: context.paths } : {}),
    ...(context.upstreamOptions !== undefined ? { upstreamOptions: context.upstreamOptions } : {}),
  });

  try {
    const liveServers = new Map<string, LiveServer>();
    const serverErrors: ServerErrorInfo[] = [];

    const sortedServerIds = [...loaded.config.servers.keys()].sort(compareUtf16);
    for (const serverId of sortedServerIds) {
      if (io.signal.aborted) {
        return 130;
      }
      const serverConfig = loaded.config.servers.get(serverId);
      if (serverConfig === undefined) continue;

      io.stderr(`Probing server "${serverId}": ${formatServerCommandLine(serverConfig, runtime.redactor)}\n`);

      try {
        const { live } = await runtime.upstreamManager.probeAndList(serverId, io.signal);
        liveServers.set(serverId, live);
      } catch (error) {
        if (io.signal.aborted) {
          return 130;
        }
        if (error instanceof WicketError && error.code === 'UPSTREAM_AUTH_REQUIRED') {
          const safeAuthMsg = escapeForTerminal(runtime.redactor.text(error.message).value);
          io.stderr(`${safeAuthMsg}\n`);
          serverErrors.push({ server: serverId, code: error.code, message: safeAuthMsg });
        } else {
          const code = error instanceof WicketError ? error.code : 'UPSTREAM_UNAVAILABLE';
          const rawMsg = error instanceof Error ? error.message : 'failed to connect';
          const safeMsg = escapeForTerminal(runtime.redactor.text(rawMsg).value);
          io.stderr(`mcp-wicket budget: server "${serverId}" failed (${code}): ${safeMsg}\n`);
          serverErrors.push({ server: serverId, code, message: safeMsg });
        }
      } finally {
        await runtime.upstreamManager.close(serverId).catch(() => undefined);
      }
    }

    if (serverErrors.length > 0) {
      if (jsonOutput) {
        const payload: { readonly [k: string]: Json } = {
          schemaVersion: 1,
          ok: false,
          errors: serverErrors.map((entry) => ({
            server: entry.server,
            code: entry.code,
            message: entry.message,
          })),
        };
        io.stdout(`${JSON.stringify(payload, null, 2)}\n`);
      }
      return 3;
    }

    const policy = createPolicyEngine({
      defaults: loaded.config.defaults,
      rules: loaded.config.rules,
    });
    const tokenizer = await loadTokenizer();
    const report = measureBudget({
      surface: loaded.config.surface,
      servers: loaded.config.servers,
      liveServers,
      tokenizer,
      policy,
      calls: callsOpt,
      byTool,
      ...(failOverOpt !== undefined ? { failOver: failOverOpt } : {}),
    });

    if (jsonOutput) {
      io.stdout(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      io.stdout(formatBudgetReport(report, { escapeText: escapeForTerminal }));
    }

    if (report.failOver?.exceeded === true) {
      if (!jsonOutput) {
        io.stderr(
          `mcp-wicket budget: configured "${report.failOver.surface}" surface start cost ` +
            `(${formatTokenCount(report.failOver.actual)} tokens) exceeds --fail-over ` +
            `${formatTokenCount(report.failOver.limit)}.\n`,
        );
      }
      return 1;
    }

    return 0;
  } finally {
    await runtime.close();
  }
}

const spec = commandSpec('budget');

export const command: CommandModule = {
  name: spec.name,
  summary: spec.summary,
  options: moduleOptions('budget'),
  run: (options, io) => runBudget(options, io),
};
