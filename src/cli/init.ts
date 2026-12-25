/**
 * `mcp-wicket init` command (design 4.4). LANE A.
 *
 * Imports existing MCP client configurations, extracts all literal secrets into
 * `${VAR}` references, renders and validates `wicket.yaml` via ConfigLoader,
 * and supports dry-run, `--write`, `--install`, `--force`, and `--restore`.
 */
import { homedir } from 'node:os';
import { resolve } from 'node:path';

import { ConfigError, createConfigLoader } from '../config/index.js';
import type { CommandIo, CommandModule, ExitCode } from '../contracts/cli.js';
import type { Json } from '../contracts/types.js';
import {
  assertNotSymlink,
  escapeControl,
  extractSecrets,
  ImportError,
  importFromSource,
  installIntoClientJson,
  preflightClientJson,
  restoreBackupFile,
  safeWriteOutputFile,
  type ImportedServerEntry,
  type ImportSource,
} from '../importers/index.js';
import { VERSION } from '../version.js';
import { commandSpec, moduleOptions } from './options.js';

const CONFIRM_YAML_COMMENT = [
  'Calls that match no rule ask for approval. If your client does not support',
  'MCP form elicitation, those calls are DENIED until you add allow rules.',
].join('\n');

const NOTE_DIRECT_SURFACE =
  'note: surface "direct" was chosen because this client can defer MCP tools itself.\n' +
  '      Run "mcp-wicket budget" to see whether "search" would save tokens for you.\n';

const NOTE_CONFIRM_DEFAULT =
  'note: calls that match no rule ask for approval. If your client does not support\n' +
  '      MCP form elicitation, those calls are DENIED until you add allow rules.\n';

function noteHttpOAuth(serverId: string): string {
  return (
    `note: server "${serverId}" uses HTTP without a static credential. If it needs an\n` +
    '      interactive OAuth login, wicket v0.1 cannot connect to it (planned for v0.2).\n'
  );
}

function isImportSource(value: unknown): value is ImportSource {
  return value === 'claude' || value === 'cursor' || value === 'codex' || value === 'json';
}

function isSurfaceMode(value: unknown): value is 'search' | 'direct' {
  return value === 'search' || value === 'direct';
}

function hasAuthorizationHeader(headers: Readonly<Record<string, string>>): boolean {
  return Object.keys(headers).some((key) => key.toLowerCase() === 'authorization');
}

function buildServerObject(entry: ImportedServerEntry): { readonly [k: string]: Json } {
  if (entry.server.transport === 'stdio') {
    const out: Record<string, Json> = {
      transport: 'stdio',
      command: entry.server.command,
    };
    if (entry.server.args.length > 0) {
      out['args'] = [...entry.server.args];
    }
    if (Object.keys(entry.server.env).length > 0) {
      out['env'] = { ...entry.server.env };
    }
    return out;
  }

  const out: Record<string, Json> = {
    transport: 'http',
    url: entry.server.url,
  };
  if (Object.keys(entry.server.headers).length > 0) {
    out['headers'] = { ...entry.server.headers };
  }
  return out;
}

function buildCommentedRuleExamples(servers: readonly ImportedServerEntry[]): string {
  const exampleServer = servers[0]?.id ?? 'example';
  return [
    '',
    '# Example rules (uncomment and adjust to allow safe read-only calls):',
    '# rules:',
    `#   - id: ${exampleServer}-reads`,
    '#     effect: allow',
    `#     tools: ["${exampleServer}.get_*", "${exampleServer}.list_*"]`,
    '',
  ].join('\n');
}

function formatTomlString(value: string): string {
  return JSON.stringify(value);
}

function formatCodexManualSteps(
  targetPath: string,
  configPath: string,
  removedServers: readonly ImportedServerEntry[],
  requiredVars: readonly string[],
): string {
  const args = ['-y', `mcp-wicket@${VERSION}`, 'serve', '--config', configPath];
  const lines: string[] = [
    `Manual installation steps for ${escapeControl(targetPath)}:`,
    '',
    '1. Remove the imported server tables from your Codex config so Codex cannot bypass wicket:',
  ];
  for (const server of removedServers) {
    lines.push(`   - [mcp_servers.${escapeControl(server.rawName)}]`);
  }
  lines.push('');
  lines.push('2. Add this entry to your Codex config:');
  lines.push('');
  lines.push('[mcp_servers.wicket]');
  lines.push('command = "npx"');
  lines.push(`args = [${args.map(formatTomlString).join(', ')}]`);
  if (requiredVars.length > 0) {
    lines.push(`env_vars = [${requiredVars.map(formatTomlString).join(', ')}]`);
  }
  if (requiredVars.length > 0) {
    lines.push('');
    lines.push('3. Set these variables in the shell that starts Codex or under [mcp_servers.wicket.env]:');
    for (const name of requiredVars) {
      lines.push(`   - ${name}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

function formatClaudeStateManualSteps(
  targetPath: string,
  configPath: string,
  removedServers: readonly ImportedServerEntry[],
  requiredVars: readonly string[],
): string {
  const entry: Record<string, unknown> = {
    command: 'npx',
    args: ['-y', `mcp-wicket@${VERSION}`, 'serve', '--config', configPath],
  };
  if (requiredVars.length > 0) {
    const envPlaceholders: Record<string, string> = {};
    for (const name of requiredVars) {
      envPlaceholders[name] = `<set ${name}>`;
    }
    entry['env'] = envPlaceholders;
  }

  const lines: string[] = [
    `Manual installation steps for ${escapeControl(targetPath)}:`,
    '',
    '1. Remove the imported entries from "mcpServers" so Claude cannot bypass wicket:',
  ];
  for (const server of removedServers) {
    lines.push(`   - "${escapeControl(server.rawName)}" (${server.scope} scope)`);
  }
  lines.push('');
  lines.push('2. Add this "wicket" entry under "mcpServers" (and move your existing secret values into its "env"):');
  lines.push('');
  lines.push(JSON.stringify({ wicket: entry }, null, 2));
  if (requiredVars.length > 0) {
    lines.push('');
    lines.push('3. Variables to populate in the wicket "env" block (or export in your environment):');
    for (const name of requiredVars) {
      lines.push(`   - ${name}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

function printVariableNames(
  io: CommandIo,
  varNames: readonly string[],
  heading = 'Environment variables to set before running mcp-wicket:',
): void {
  if (varNames.length === 0) return;
  io.stderr(`${heading}\n`);
  for (const name of varNames) {
    io.stderr(`  ${name}\n`);
  }
}

export interface InitContext {
  readonly cwd?: string;
  readonly home?: string;
}

/** Runs `mcp-wicket init`. Exported for direct testing with isolated cwd/home. */
export async function runInit(
  options: Readonly<Record<string, unknown>>,
  io: CommandIo,
  context: InitContext = {},
): Promise<ExitCode> {
  const cwd = resolve(context.cwd ?? process.cwd());
  const home = resolve(context.home ?? io.env['HOME'] ?? homedir());

  const fromOpt = options['from'];
  const restoreOpt = options['restore'];
  const inputOpt = options['input'];
  const outputOpt = options['output'] ?? options['config'];
  const writeOpt = options['write'] === true;
  const installOpt = options['install'] === true;
  const forceOpt = options['force'] === true;
  const surfaceOpt = options['surface'];

  if (options['output'] !== undefined && options['config'] !== undefined) {
    io.stderr('mcp-wicket init: --config cannot be combined with --output\n');
    return 2;
  }
  if (outputOpt !== undefined && (typeof outputOpt !== 'string' || outputOpt === '')) {
    io.stderr('mcp-wicket init: --config or --output requires a file path\n');
    return 2;
  }

  if (restoreOpt !== undefined) {
    if (typeof restoreOpt !== 'string' || restoreOpt === '') {
      io.stderr('mcp-wicket init: --restore requires a backup file path\n');
      return 2;
    }
    if (inputOpt !== undefined || writeOpt || installOpt || surfaceOpt !== undefined) {
      io.stderr('mcp-wicket init: --restore cannot be combined with --input, --write, --install, or --surface\n');
      return 2;
    }
    try {
      const restored = await restoreBackupFile(resolve(cwd, restoreOpt), { force: forceOpt, baseDir: cwd });
      io.stderr(`restored ${escapeControl(restored.targetPath)} from ${escapeControl(restored.backupPath)}\n`);
      return 0;
    } catch (error) {
      if (error instanceof ImportError) {
        io.stderr(`mcp-wicket init: ${error.message}\n`);
        return 2;
      }
      throw error;
    }
  }

  if (!isImportSource(fromOpt)) {
    io.stderr('mcp-wicket init: specify --from <claude|cursor|codex|json> or --restore <backup-file>\n');
    return 2;
  }

  const inputPath = typeof inputOpt === 'string' ? inputOpt : undefined;
  if (fromOpt === 'json' && (inputPath === undefined || inputPath === '')) {
    io.stderr('mcp-wicket init: --input <path> is required when --from json is used\n');
    return 2;
  }

  if (surfaceOpt !== undefined && !isSurfaceMode(surfaceOpt)) {
    io.stderr('mcp-wicket init: --surface must be "search" or "direct"\n');
    return 2;
  }

  let imported;
  try {
    imported = await importFromSource(fromOpt, {
      cwd,
      home,
      ...(inputPath === undefined ? {} : { inputPath }),
    });
    if (installOpt && imported.editableTarget !== undefined) {
      preflightClientJson(imported.editableTarget);
    }
  } catch (error) {
    if (error instanceof ImportError) {
      io.stderr(`mcp-wicket init: ${error.message}\n`);
      return 2;
    }
    throw error;
  }

  for (const warning of imported.warnings) {
    io.stderr(`warning: ${warning}\n`);
  }

  if (imported.readPaths.length === 0) {
    const searched = imported.searchedPaths.map((p) => escapeControl(p)).join(', ');
    io.stderr(`mcp-wicket init: no ${fromOpt} config file found (searched: ${searched})\n`);
    return 2;
  }

  if (imported.servers.length === 0) {
    const read = imported.readPaths.map((p) => escapeControl(p)).join(', ');
    io.stderr(`mcp-wicket init: no MCP servers found in ${read}\n`);
    return 2;
  }

  for (const shadowed of imported.shadowed) {
    io.stderr(
      `shadowed: server "${escapeControl(shadowed.rawName)}" in ${escapeControl(shadowed.sourcePath)} (${shadowed.scope}) ` +
        `was shadowed by ${escapeControl(shadowed.shadowedByPath)} (${shadowed.shadowedByScope})\n`,
    );
  }

  const extracted = extractSecrets(imported.servers);

  for (const item of extracted.flagged) {
    io.stderr(
      `warning: extracted ${escapeControl(item.description)} from servers.${escapeControl(item.serverId)}.${item.location} into \${${escapeControl(item.varName)}}\n`,
    );
  }

  const surfaceMode: 'search' | 'direct' = surfaceOpt ?? (fromOpt === 'json' ? 'search' : 'direct');

  const serversRecord: Record<string, Json> = {};
  for (const entry of extracted.servers) {
    serversRecord[entry.id] = buildServerObject(entry);
  }

  const fileObject: { readonly [k: string]: Json } = {
    version: 1,
    surface: { mode: surfaceMode },
    servers: serversRecord,
    defaults: { action: 'confirm' },
    lock: { required: true },
  };

  let renderedYaml: string;
  try {
    renderedYaml = createConfigLoader().render(fileObject, { defaults: CONFIRM_YAML_COMMENT });
  } catch (error) {
    if (error instanceof ConfigError) {
      io.stderr(`mcp-wicket init: generated config failed validation:\n${error.message}\n`);
      return 2;
    }
    throw error;
  }

  const finalYaml = `${renderedYaml}${buildCommentedRuleExamples(extracted.servers)}`;

  const outputRaw = outputOpt ?? 'wicket.yaml';
  const resolvedOutput = resolve(cwd, outputRaw);
  const shouldInstall = installOpt;
  const shouldWrite = shouldInstall || writeOpt;

  if (shouldWrite) {
    // Pre-flight checks before emitting notes or modifying any file.
    try {
      if (imported.readPaths.includes(resolvedOutput)) {
        io.stderr(
          `mcp-wicket init: output path ${escapeControl(resolvedOutput)} cannot be the same as the client config file\n`,
        );
        return 2;
      }
      const outState = await assertNotSymlink(resolvedOutput, cwd);
      if (outState === 'file' && !forceOpt) {
        io.stderr(
          `mcp-wicket init: file already exists: ${escapeControl(resolvedOutput)}; pass --force to back up and replace it\n`,
        );
        return 2;
      }
      if (shouldInstall && imported.editableTarget !== undefined) {
        await assertNotSymlink(imported.editableTarget.path, cwd);
      }
    } catch (error) {
      if (error instanceof ImportError) {
        io.stderr(`mcp-wicket init: ${error.message}\n`);
        return 2;
      }
      throw error;
    }
  }

  // Emit conditional notes to stderr (design 4.4).
  if (surfaceMode === 'direct') {
    io.stderr(NOTE_DIRECT_SURFACE);
  }
  io.stderr(NOTE_CONFIRM_DEFAULT);
  for (const entry of extracted.servers) {
    if (entry.server.transport === 'http') {
      if (!hasAuthorizationHeader(entry.server.headers) || entry.server.hasOAuthSettings) {
        io.stderr(noteHttpOAuth(entry.id));
      }
    }
  }

  if (!shouldWrite) {
    io.stdout(finalYaml);
    printVariableNames(io, extracted.requiredVars);
    io.stderr(
      `Dry run: no files were changed. Pass --write to write ${escapeControl(outputRaw)}, or --install to update your client config.\n`,
    );
    return 0;
  }

  try {
    const writeResult = await safeWriteOutputFile(resolvedOutput, finalYaml, forceOpt, cwd);
    if (writeResult.backupPath !== undefined) {
      io.stderr(`backup: ${escapeControl(writeResult.backupPath)}\n`);
    }
    io.stderr(`wrote ${escapeControl(writeResult.path)}\n`);
  } catch (error) {
    if (error instanceof ImportError) {
      io.stderr(`mcp-wicket init: ${error.message}\n`);
      return 2;
    }
    throw error;
  }

  if (!shouldInstall) {
    printVariableNames(io, extracted.requiredVars);
    return 0;
  }

  const shellHeading = 'Export these variables in your shell for mcp-wicket lock and mcp-wicket budget:';
  if (imported.editableTarget !== undefined) {
    const targetPath = imported.editableTarget.path;
    const targetEnv: Record<string, string> = {};
    for (const [name, value] of Object.entries(extracted.extractedEnv)) {
      const sources = extracted.extractedVarSources[name];
      if (sources !== undefined && sources.includes(targetPath)) {
        targetEnv[name] = value;
      }
    }
    const wicketEntry: Record<string, unknown> = {
      command: 'npx',
      args: ['-y', `mcp-wicket@${VERSION}`, 'serve', '--config', resolvedOutput],
      ...(Object.keys(targetEnv).length > 0 ? { env: targetEnv } : {}),
    };

    try {
      const installed = await installIntoClientJson(imported.editableTarget, wicketEntry, cwd);
      if (installed.backupPath !== undefined) {
        io.stderr(`backup: ${escapeControl(installed.backupPath)}\n`);
      }
      io.stderr(`updated ${escapeControl(installed.path)}\n`);
      if (installed.backupPath !== undefined) {
        io.stderr(`To restore: mcp-wicket init --restore ${escapeControl(installed.backupPath)}\n`);
      }
    } catch (error) {
      if (error instanceof ImportError) {
        io.stderr(`mcp-wicket init: ${error.message}\n`);
        return 2;
      }
      throw error;
    }

    const externalOnlyVars = extracted.requiredVars.filter((name) => !Object.hasOwn(targetEnv, name));
    printVariableNames(io, externalOnlyVars, 'Set these variables in the environment that starts your MCP client:');
    printVariableNames(io, extracted.requiredVars, shellHeading);

    if (imported.otherScopeServers.length > 0) {
      io.stderr(
        'warning: the following servers also appear in other client config scopes and may bypass wicket unless removed:\n',
      );
      for (const other of imported.otherScopeServers) {
        io.stderr(`  "${escapeControl(other.rawName)}" in ${escapeControl(other.sourcePath)} (${other.scope})\n`);
      }
    }
    return 0;
  }

  printVariableNames(io, extracted.requiredVars, shellHeading);
  const manualPath = imported.manualTargetPath ?? imported.readPaths[0] ?? '';
  if (fromOpt === 'codex') {
    io.stderr(
      `note: ${escapeControl(manualPath)} was not modified automatically because rewriting TOML would lose comments.\n`,
    );
    io.stdout(formatCodexManualSteps(manualPath, resolvedOutput, extracted.servers, extracted.requiredVars));
  } else {
    io.stderr(
      `note: ${escapeControl(manualPath)} was not modified automatically because it is a live client state file.\n`,
    );
    io.stdout(formatClaudeStateManualSteps(manualPath, resolvedOutput, extracted.servers, extracted.requiredVars));
  }

  return 0;
}

export const command: CommandModule = {
  name: 'init',
  summary: commandSpec('init').summary,
  options: moduleOptions('init'),
  run(options: Readonly<Record<string, unknown>>, io: CommandIo): Promise<ExitCode> {
    return runInit(options, io);
  },
};
