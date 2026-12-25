/**
 * `mcp-wicket lock` command (design 4.2, 4.5, 5.2, 5.7, 5.9, 6.7). LANE A.
 *
 * Connects to configured upstream servers (running the disposable stdio era probe
 * on stdio servers), fetches full tool lists, computes RFC 8785 SHA-256 hashes,
 * validates schemas, diffs against `wicket.lock.json` (highlighting hidden Unicode,
 * long descriptions, invalid names, unversioned runners, and every x-mcp-header
 * annotation), writes `wicket.lock.json` atomically, and populates the verified
 * local definition cache.
 */
import { resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';

import { projectToolDefinition } from '../catalog/index.js';
import { ConfigError, createConfigLoader } from '../config/index.js';
import type { CommandIo, CommandModule, ExitCode } from '../contracts/cli.js';
import type { LoadedConfig, ServerConfig } from '../contracts/config.js';
import { WicketError } from '../contracts/errors.js';
import type { LiveServer, LockChange, Lockfile, PinnedServer } from '../contracts/ports.js';
import type { Json, ToolDefinition } from '../contracts/types.js';
import {
  compareUtf16,
  escapeForTerminal,
  loadLockfile,
  LockfileError,
  openLockfile,
  readLockfileFile,
  SERVER_ID_PATTERN,
  TOOL_NAME_PATTERN,
} from '../integrity/index.js';
import type { UpstreamSnapshot } from '../upstream/index.js';
import { composeLockRuntime } from './compose.js';
import type { ComposePathOverrides, UpstreamTimingOverrides } from './compose.js';
import { commandSpec, moduleOptions } from './options.js';

export interface LockCommandContext {
  readonly paths?: ComposePathOverrides;
  readonly upstreamOptions?: UpstreamTimingOverrides;
  /** Override interactive TTY confirmation prompt (for tests). */
  readonly promptConfirm?: (question: string, signal: AbortSignal) => Promise<boolean>;
}

interface ParsedAcceptTarget {
  readonly raw: string;
  readonly server: string;
  readonly tool?: string;
}

interface ServerErrorInfo {
  readonly server: string;
  readonly code: string;
  readonly message: string;
}

interface EnrichedChange {
  readonly change: LockChange;
  readonly warnings: readonly string[];
  readonly pinnable: boolean;
  readonly skipReason?: string;
}

function parseAcceptTarget(raw: string): ParsedAcceptTarget | undefined {
  const dot = raw.indexOf('.');
  if (dot === -1) {
    if (!SERVER_ID_PATTERN.test(raw)) return undefined;
    return { raw, server: raw };
  }
  const server = raw.slice(0, dot);
  const tool = raw.slice(dot + 1);
  if (!SERVER_ID_PATTERN.test(server) || !TOOL_NAME_PATTERN.test(tool)) {
    return undefined;
  }
  return { raw, server, tool };
}

function matchesAcceptTargets(change: LockChange, targets: readonly ParsedAcceptTarget[]): boolean {
  for (const target of targets) {
    if (target.server !== change.server) continue;
    if (target.tool === undefined) return true;
    if (change.tool === target.tool) return true;
  }
  return false;
}

function formatServerCommandLine(config: ServerConfig): string {
  if (config.transport === 'stdio') {
    const argsText = config.unexpanded.args.map(escapeForTerminal).join(' ');
    return argsText.length > 0 ? `${escapeForTerminal(config.command)} ${argsText}` : escapeForTerminal(config.command);
  }
  return escapeForTerminal(config.unexpanded.url);
}

function describeOfferedNonToolCapabilities(snapshot: UpstreamSnapshot): readonly string[] {
  const offered: string[] = [];
  if (snapshot.capabilities.resources) offered.push('resources');
  if (snapshot.capabilities.prompts) offered.push('prompts');
  if (snapshot.capabilities.completions) offered.push('completions');
  return offered;
}

function buildCachedDefinitionsMap(
  pinnedServers: ReadonlyMap<string, PinnedServer>,
  getCached: (hash: string) => ToolDefinition | undefined,
): ReadonlyMap<string, ReadonlyMap<string, ToolDefinition>> {
  const byServer = new Map<string, Map<string, ToolDefinition>>();
  for (const [serverId, pinnedServer] of pinnedServers) {
    const tools = new Map<string, ToolDefinition>();
    for (const [toolName, pinnedTool] of pinnedServer.tools) {
      const cached = getCached(pinnedTool.definition);
      if (cached !== undefined && cached.name === toolName) {
        tools.set(toolName, cached);
      }
    }
    if (tools.size > 0) {
      byServer.set(serverId, tools);
    }
  }
  return byServer;
}

function collectReadOnlyHints(liveServers: ReadonlyMap<string, LiveServer>, lockfile: Lockfile): readonly string[] {
  const readOnlyIds: string[] = [];
  for (const serverId of [...liveServers.keys()].sort(compareUtf16)) {
    const live = liveServers.get(serverId);
    const pinned = lockfile.server(serverId);
    if (live === undefined || pinned === undefined) continue;
    for (const tool of [...live.tools].sort((a, b) => compareUtf16(a.name, b.name))) {
      if (!pinned.tools.has(tool.name)) continue;
      if (tool.annotations?.['readOnlyHint'] === true) {
        readOnlyIds.push(`${serverId}.${tool.name}`);
      }
    }
  }
  return readOnlyIds;
}

function formatCommentedReadOnlySuggestions(readOnlyIds: readonly string[]): string {
  if (readOnlyIds.length === 0) return '';
  const lines: string[] = [
    '',
    '# Tools declaring readOnlyHint (untrusted server hint; review before uncommenting):',
    '#   - id: allow-read-only-candidates',
    '#     effect: allow',
    '#     tools:',
  ];
  for (const id of readOnlyIds) {
    lines.push(`#       - ${JSON.stringify(id)}`);
  }
  return `${lines.join('\n')}\n`;
}

function formatReadableDiff(
  enriched: readonly EnrichedChange[],
  isFirstLock: boolean,
  capabilityNotes: readonly string[],
): string {
  const lines: string[] = [];
  if (isFirstLock) {
    lines.push(
      'First lock (trust on first use): review every tool, warning, and x-mcp-header annotation before accepting.',
    );
    lines.push('');
  }
  for (const item of enriched) {
    lines.push(item.change.display);
    for (const warning of item.warnings) {
      lines.push(`    warning: ${warning}`);
    }
    if (!item.pinnable && item.skipReason !== undefined) {
      lines.push(`    note: cannot pin (${item.skipReason}); tool will remain quarantined`);
    }
  }
  if (capabilityNotes.length > 0) {
    lines.push('');
    for (const note of capabilityNotes) {
      lines.push(`note: ${note}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function serializeChange(item: EnrichedChange): { readonly [k: string]: Json } {
  return {
    server: item.change.server,
    ...(item.change.tool !== undefined ? { tool: item.change.tool } : {}),
    kind: item.change.kind,
    display: item.change.display,
    warnings: [...item.warnings],
    pinnable: item.pinnable,
    ...(item.skipReason !== undefined ? { skipReason: item.skipReason } : {}),
  };
}

function serializeServerSummaries(
  snapshots: ReadonlyMap<string, UpstreamSnapshot>,
): readonly { readonly [k: string]: Json }[] {
  const out: { readonly [k: string]: Json }[] = [];
  for (const serverId of [...snapshots.keys()].sort(compareUtf16)) {
    const snap = snapshots.get(serverId);
    if (snap === undefined) continue;
    out.push({
      id: serverId,
      era: snap.era,
      toolCount: snap.tools.length,
      offeredUnsupportedCapabilities: [...describeOfferedNonToolCapabilities(snap)],
    });
  }
  return out;
}

async function defaultPromptConfirm(
  question: string,
  stderr: (text: string) => void,
  signal: AbortSignal,
): Promise<boolean> {
  if (signal.aborted) return false;
  const rl = createInterface({ input: process.stdin });
  try {
    stderr(question);
    const answer = await rl.question('', { signal });
    const normalized = answer.trim().toLowerCase();
    return normalized === 'y' || normalized === 'yes';
  } catch {
    return false;
  } finally {
    rl.close();
  }
}

/** Runs `mcp-wicket lock`. Exported for direct testing with isolated paths and prompts. */
export async function runLock(
  options: Readonly<Record<string, unknown>>,
  io: CommandIo,
  context: LockCommandContext = {},
): Promise<ExitCode> {
  const cwd = resolve(context.paths?.cwd ?? process.cwd());
  const configOpt = options['config'] ?? 'wicket.yaml';
  const checkMode = options['check'] === true;
  const yesMode = options['yes'] === true;
  const jsonOutput = options['json'] === true;
  const rawAccept = options['accept'];

  if (typeof configOpt !== 'string' || configOpt.length === 0) {
    io.stderr('mcp-wicket lock: --config requires a file path\n');
    return 2;
  }

  let acceptList: string[] = [];
  if (rawAccept !== undefined) {
    if (typeof rawAccept === 'string') {
      acceptList = [rawAccept];
    } else if (Array.isArray(rawAccept) && rawAccept.every((item): item is string => typeof item === 'string')) {
      acceptList = [...rawAccept];
    } else {
      io.stderr('mcp-wicket lock: --accept requires <server> or <server.tool>\n');
      return 2;
    }
  }

  if (checkMode && (yesMode || acceptList.length > 0)) {
    io.stderr('mcp-wicket lock: --check cannot be combined with --yes or --accept\n');
    return 2;
  }

  const parsedAccept: ParsedAcceptTarget[] = [];
  for (const rawTarget of acceptList) {
    const parsed = parseAcceptTarget(rawTarget);
    if (parsed === undefined) {
      io.stderr(
        `mcp-wicket lock: invalid --accept target "${escapeForTerminal(rawTarget)}" (expected <server> or <server.tool>)\n`,
      );
      return 2;
    }
    parsedAccept.push(parsed);
  }

  let loaded: LoadedConfig;
  try {
    loaded = await createConfigLoader().load(resolve(cwd, configOpt), io.env);
  } catch (error) {
    if (error instanceof ConfigError) {
      io.stderr(`mcp-wicket lock: ${error.message}\n`);
      return 2;
    }
    throw error;
  }

  for (const target of parsedAccept) {
    if (!loaded.config.servers.has(target.server)) {
      io.stderr(`mcp-wicket lock: --accept target references unknown server "${target.server}"\n`);
      return 2;
    }
  }

  const runtime = composeLockRuntime({
    loaded,
    io,
    ...(context.paths !== undefined ? { paths: context.paths } : {}),
    ...(context.upstreamOptions !== undefined ? { upstreamOptions: context.upstreamOptions } : {}),
  });

  try {
    const lockfilePath = runtime.paths.lockfilePath;
    let isFirstLock = false;
    let existingPinnedServers: ReadonlyMap<string, PinnedServer> = new Map();

    try {
      existingPinnedServers = await readLockfileFile(lockfilePath);
    } catch (error) {
      if (error instanceof LockfileError && error.code === 'NOT_FOUND') {
        if (checkMode) {
          io.stderr(
            `mcp-wicket lock: lockfile not found at ${escapeForTerminal(lockfilePath)}\n` +
              `Run "mcp-wicket lock --config ${escapeForTerminal(loaded.path)}" to create it.\n`,
          );
          return 4;
        }
        isFirstLock = true;
      } else if (error instanceof LockfileError) {
        io.stderr(`mcp-wicket lock: invalid lockfile (${error.code}): ${escapeForTerminal(error.message)}\n`);
        return 4;
      } else {
        throw error;
      }
    }

    const cachedDefinitions = buildCachedDefinitionsMap(existingPinnedServers, (hash) =>
      runtime.definitionCache.get(hash),
    );

    let lockfile: Lockfile;
    try {
      lockfile = checkMode
        ? await loadLockfile(lockfilePath, { hasher: runtime.hasher, cachedDefinitions })
        : await openLockfile(lockfilePath, { hasher: runtime.hasher, cachedDefinitions });
    } catch (error) {
      if (error instanceof LockfileError) {
        io.stderr(`mcp-wicket lock: invalid lockfile (${error.code}): ${escapeForTerminal(error.message)}\n`);
        return 4;
      }
      throw error;
    }

    const liveServers = new Map<string, LiveServer>();
    const snapshots = new Map<string, UpstreamSnapshot>();
    const serverErrors: ServerErrorInfo[] = [];
    const capabilityNotes: string[] = [];

    const sortedServerIds = [...loaded.config.servers.keys()].sort(compareUtf16);
    for (const serverId of sortedServerIds) {
      if (io.signal.aborted) {
        return 130;
      }
      const serverConfig = loaded.config.servers.get(serverId);
      if (serverConfig === undefined) continue;

      // Starting a stdio server runs third-party code: print command line first (design 4.5).
      io.stderr(`Probing server "${serverId}": ${formatServerCommandLine(serverConfig)}\n`);

      try {
        const { snapshot, live } = await runtime.upstreamManager.probeAndList(serverId, io.signal);
        liveServers.set(serverId, live);
        snapshots.set(serverId, snapshot);

        const offered = describeOfferedNonToolCapabilities(snapshot);
        if (offered.length > 0) {
          capabilityNotes.push(
            `server "${serverId}" also offers ${offered.join(', ')} (not advertised by mcp-wicket v0.1)`,
          );
        }
      } catch (error) {
        if (io.signal.aborted) {
          return 130;
        }
        if (error instanceof WicketError && error.code === 'UPSTREAM_AUTH_REQUIRED') {
          // Formatted per design 5.7 (scheme name only, never untrusted challenge detail).
          io.stderr(`${error.message}\n`);
          serverErrors.push({ server: serverId, code: error.code, message: error.message });
        } else {
          const code = error instanceof WicketError ? error.code : 'UPSTREAM_UNAVAILABLE';
          const rawMsg = error instanceof Error ? error.message : 'failed to connect';
          const safeMsg = escapeForTerminal(runtime.redactor.text(rawMsg).value);
          io.stderr(`mcp-wicket lock: server "${serverId}" failed (${code}): ${safeMsg}\n`);
          serverErrors.push({ server: serverId, code, message: safeMsg });
        }
      }
    }

    if (serverErrors.length > 0) {
      if (jsonOutput) {
        const payload: { readonly [k: string]: Json } = {
          schemaVersion: 1,
          mode: checkMode ? 'check' : 'update',
          ok: false,
          lockfile: lockfilePath,
          servers: serializeServerSummaries(snapshots),
          errors: serverErrors.map((e) => ({ server: e.server, code: e.code, message: e.message })),
          changes: [],
        };
        io.stdout(`${JSON.stringify(payload, null, 2)}\n`);
      }
      return 3;
    }

    const rawChanges = lockfile.diff(liveServers);

    const enriched: EnrichedChange[] = rawChanges.map((change) => {
      const extraWarnings: string[] = [];
      let pinnable = true;
      let skipReason: string | undefined;

      if (change.tool !== undefined && (change.kind === 'added' || change.kind === 'changed')) {
        if (!TOOL_NAME_PATTERN.test(change.tool)) {
          pinnable = false;
          skipReason = 'invalid tool name';
        }
        const liveTool = liveServers.get(change.server)?.tools.find((t) => t.name === change.tool);
        if (liveTool !== undefined) {
          const schemaCheck = runtime.schemaValidator.check(liveTool.inputSchema);
          if (!schemaCheck.ok) {
            extraWarnings.push(`schema validation failed (tool will be quarantined): ${schemaCheck.reason}`);
          }
          const projected = projectToolDefinition(liveTool);
          if (projected === undefined) {
            pinnable = false;
            skipReason = skipReason ?? 'invalid tool definition';
          } else {
            try {
              runtime.hasher.definition(projected);
            } catch {
              pinnable = false;
              skipReason = skipReason ?? 'definition cannot be canonicalized';
            }
          }
        }
      }

      const combinedWarnings = [...change.warnings, ...extraWarnings];
      return {
        change,
        warnings: combinedWarnings,
        pinnable,
        ...(skipReason !== undefined ? { skipReason } : {}),
      };
    });

    const cacheVerifiedLiveTools = (): void => {
      for (const [serverId, live] of liveServers) {
        const pinnedServer = lockfile.server(serverId);
        if (pinnedServer === undefined) continue;
        for (const tool of live.tools) {
          const pinnedTool = pinnedServer.tools.get(tool.name);
          if (pinnedTool === undefined) continue;
          const projected = projectToolDefinition(tool);
          if (projected === undefined) continue;
          try {
            if (runtime.hasher.definition(projected) === pinnedTool.definition) {
              runtime.definitionCache.put(projected);
            }
          } catch {
            // Best-effort cache population; serve can still verify live on cache miss.
          }
        }
      }
    };

    // `--check` mode: never write the lockfile; exit 0 if clean, 1 on any drift (design 4.2, 4.5).
    if (checkMode) {
      const ok = enriched.length === 0;
      if (jsonOutput) {
        const payload: { readonly [k: string]: Json } = {
          schemaVersion: 1,
          mode: 'check',
          ok,
          lockfile: lockfilePath,
          servers: serializeServerSummaries(snapshots),
          changes: enriched.map(serializeChange),
          notes: [...capabilityNotes],
        };
        io.stdout(`${JSON.stringify(payload, null, 2)}\n`);
      } else if (ok) {
        io.stdout(`Lockfile is up to date (${escapeForTerminal(lockfilePath)}).\n`);
        for (const note of capabilityNotes) {
          io.stdout(`note: ${note}\n`);
        }
      } else {
        io.stdout(formatReadableDiff(enriched, false, capabilityNotes));
      }
      return ok ? 0 : 1;
    }

    // Update mode with no drift.
    if (enriched.length === 0) {
      cacheVerifiedLiveTools();
      if (jsonOutput) {
        const payload: { readonly [k: string]: Json } = {
          schemaVersion: 1,
          mode: 'update',
          ok: true,
          updated: false,
          firstLock: false,
          lockfile: lockfilePath,
          servers: serializeServerSummaries(snapshots),
          changes: [],
          accepted: [],
          skipped: [],
          notes: [...capabilityNotes],
        };
        io.stdout(`${JSON.stringify(payload, null, 2)}\n`);
      } else {
        io.stdout(`Lockfile is up to date (${escapeForTerminal(lockfilePath)}).\n`);
        for (const note of capabilityNotes) {
          io.stdout(`note: ${note}\n`);
        }
      }
      return 0;
    }

    // Determine candidate changes based on `--accept` (if provided) or all changes.
    const selected =
      parsedAccept.length > 0 ? enriched.filter((item) => matchesAcceptTargets(item.change, parsedAccept)) : enriched;

    const acceptedItems = selected.filter((item) => item.pinnable);
    const skippedItems = enriched.filter((item) => !acceptedItems.includes(item));

    // Print diff before asking for approval in non-JSON mode.
    if (!jsonOutput) {
      io.stdout(formatReadableDiff(enriched, isFirstLock, capabilityNotes));
    }

    let approved = yesMode || parsedAccept.length > 0;
    if (!approved) {
      if (!io.isTty || jsonOutput) {
        io.stderr('mcp-wicket lock: changes require approval; re-run with --yes or --accept <server|server.tool>\n');
        if (jsonOutput) {
          const payload: { readonly [k: string]: Json } = {
            schemaVersion: 1,
            mode: 'update',
            ok: false,
            updated: false,
            needsApproval: true,
            firstLock: isFirstLock,
            lockfile: lockfilePath,
            servers: serializeServerSummaries(snapshots),
            changes: enriched.map(serializeChange),
            notes: [...capabilityNotes],
          };
          io.stdout(`${JSON.stringify(payload, null, 2)}\n`);
        }
        return 1;
      }

      const question = `Accept ${String(acceptedItems.length)} change(s) and write ${escapeForTerminal(lockfilePath)}? [y/N] `;
      approved =
        context.promptConfirm !== undefined
          ? await context.promptConfirm(question, io.signal)
          : await defaultPromptConfirm(question, io.stderr, io.signal);
      if (!approved) {
        io.stderr('Aborted; lockfile not modified.\n');
        return 1;
      }
    }

    let updated = false;
    if (acceptedItems.length > 0) {
      try {
        await lockfile.write(acceptedItems.map((item) => item.change));
        updated = true;
      } catch (error) {
        if (error instanceof LockfileError) {
          io.stderr(`mcp-wicket lock: failed to write lockfile (${error.code}): ${escapeForTerminal(error.message)}\n`);
          return 4;
        }
        throw error;
      }
    }

    cacheVerifiedLiveTools();

    const readOnlySuggestions = isFirstLock && updated ? collectReadOnlyHints(liveServers, lockfile) : [];

    if (jsonOutput) {
      const payload: { readonly [k: string]: Json } = {
        schemaVersion: 1,
        mode: 'update',
        ok: true,
        updated,
        firstLock: isFirstLock,
        lockfile: lockfilePath,
        servers: serializeServerSummaries(snapshots),
        changes: enriched.map(serializeChange),
        accepted: acceptedItems.map(serializeChange),
        skipped: skippedItems.map(serializeChange),
        readOnlyHintTools: [...readOnlySuggestions],
        notes: [...capabilityNotes],
      };
      io.stdout(`${JSON.stringify(payload, null, 2)}\n`);
    } else {
      if (updated) {
        io.stdout(
          `Updated ${escapeForTerminal(lockfilePath)} (${String(acceptedItems.length)} change(s) accepted` +
            `${skippedItems.length > 0 ? `, ${String(skippedItems.length)} skipped` : ''}).\n`,
        );
      } else {
        io.stdout('No pinnable changes matched the selection; lockfile not modified.\n');
      }
      if (readOnlySuggestions.length > 0) {
        io.stdout(formatCommentedReadOnlySuggestions(readOnlySuggestions));
      }
    }

    return 0;
  } finally {
    await runtime.close();
  }
}

const spec = commandSpec('lock');

export const command: CommandModule = {
  name: spec.name,
  summary: spec.summary,
  options: moduleOptions('lock'),
  run: (options, io) => runLock(options, io),
};
