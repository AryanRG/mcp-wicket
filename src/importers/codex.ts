/**
 * Codex CLI MCP importer (design 4.4).
 *
 * Reads `mcp_servers` tables from `~/.codex/config.toml` (or `--input <path>`).
 * Uses `smol-toml`. Never edits TOML files on `--install` (prints manual steps).
 */
import { join, resolve } from 'node:path';

import { parse as parseToml } from 'smol-toml';

import {
  createCollectorState,
  escapeControl,
  hasOAuthFields,
  ImportError,
  isRecord,
  isWicketSelfEntry,
  normalizeServerId,
  readOptionalInputFile,
  readSafeInputFile,
  type ImportedServer,
  type ImportOptions,
  type ImportResult,
} from './json.js';

const ENV_NAME_PATTERN = /^[^=\s\p{Cc}]+$/u;
const TEMPLATE_VAR_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const HEADER_NAME_PATTERN = /^(?![Mm][Cc][Pp]-)[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const COMMAND_PATTERN = /^(?:[^\s\p{Cc}]+|[^\s\p{Cc}/\\]*[/\\]\P{Cc}*)$/u;

function parseTomlObject(filePath: string, bytes: Buffer): Record<string, unknown> {
  const safePath = escapeControl(filePath);
  let parsed: unknown;
  try {
    parsed = parseToml(bytes.toString('utf8'));
  } catch {
    throw new ImportError(`invalid TOML in ${safePath}`);
  }
  if (!isRecord(parsed)) {
    throw new ImportError(`expected a TOML table in ${safePath}`);
  }
  return parsed;
}

function readTomlStringMap(
  raw: unknown,
  keyPattern: RegExp,
  kind: 'env' | 'header',
  serverLabel: string,
  warnings: string[],
  existingLower?: Set<string>,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (raw === undefined) return out;
  if (!isRecord(raw)) {
    warnings.push(`server "${serverLabel}": ignored non-table ${kind} setting`);
    return out;
  }
  const seenLower = existingLower ?? new Set<string>();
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

function parseCodexServer(
  rawName: string,
  rawValue: unknown,
  warnings: string[],
  sourceLabel: string,
): ImportedServer | undefined {
  const safeName = escapeControl(rawName);
  if (!isRecord(rawValue)) {
    warnings.push(`${sourceLabel}: skipped non-table server "${safeName}"`);
    return undefined;
  }
  if (rawValue['enabled'] === false || rawValue['disabled'] === true) {
    warnings.push(`${sourceLabel}: skipped disabled server "${safeName}"`);
    return undefined;
  }
  if (isWicketSelfEntry(rawName, rawValue)) {
    warnings.push(`${sourceLabel}: skipped existing wicket entry`);
    return undefined;
  }

  const rawUrl = rawValue['url'];
  const rawCommand = rawValue['command'];

  if (typeof rawUrl === 'string' && rawUrl.trim() !== '' && typeof rawCommand !== 'string') {
    const seenLower = new Set<string>();
    const headers: Record<string, string> = {
      ...readTomlStringMap(rawValue['http_headers'], HEADER_NAME_PATTERN, 'header', safeName, warnings, seenLower),
      ...readTomlStringMap(rawValue['headers'], HEADER_NAME_PATTERN, 'header', safeName, warnings, seenLower),
    };

    if (isRecord(rawValue['env_http_headers'])) {
      for (const [headerName, envVar] of Object.entries(rawValue['env_http_headers'])) {
        if (headerName === '__proto__' || headerName === 'constructor' || headerName === 'prototype') continue;
        if (!HEADER_NAME_PATTERN.test(headerName)) {
          warnings.push(`server "${safeName}": skipped invalid header name "${escapeControl(headerName)}"`);
          continue;
        }
        const lowered = headerName.toLowerCase();
        if (seenLower.has(lowered)) {
          warnings.push(`server "${safeName}": skipped duplicate header "${escapeControl(headerName)}"`);
          continue;
        }
        if (typeof envVar !== 'string' || !TEMPLATE_VAR_NAME.test(envVar)) {
          warnings.push(`server "${safeName}": skipped invalid env_http_headers entry "${escapeControl(headerName)}"`);
          continue;
        }
        seenLower.add(lowered);
        headers[headerName] = `\${${envVar}}`;
      }
    }

    const bearerVar = rawValue['bearer_token_env_var'];
    if (typeof bearerVar === 'string' && bearerVar !== '') {
      if (!TEMPLATE_VAR_NAME.test(bearerVar)) {
        warnings.push(`server "${safeName}": skipped invalid bearer_token_env_var`);
      } else if (!seenLower.has('authorization')) {
        seenLower.add('authorization');
        headers['Authorization'] = `Bearer \${${bearerVar}}`;
      }
    }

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

  const env = readTomlStringMap(rawValue['env'], ENV_NAME_PATTERN, 'env', safeName, warnings);

  if (Array.isArray(rawValue['env_vars'])) {
    for (const entry of rawValue['env_vars']) {
      if (typeof entry !== 'string' || !TEMPLATE_VAR_NAME.test(entry)) {
        warnings.push(`server "${safeName}": skipped invalid env_vars entry`);
        continue;
      }
      if (entry === '__proto__' || entry === 'constructor' || entry === 'prototype') {
        warnings.push(`server "${safeName}": skipped invalid env_vars entry`);
        continue;
      }
      if (!Object.hasOwn(env, entry)) {
        env[entry] = `\${${entry}}`;
      }
    }
  }

  return {
    transport: 'stdio',
    command: rawCommand,
    args,
    env,
  };
}

export async function importCodex(options: ImportOptions): Promise<ImportResult> {
  const cwd = resolve(options.cwd);
  const home = resolve(options.home);
  const targetPath =
    options.inputPath !== undefined ? resolve(cwd, options.inputPath) : join(home, '.codex', 'config.toml');

  const snapshot =
    options.inputPath !== undefined
      ? await readSafeInputFile(targetPath, cwd)
      : await readOptionalInputFile(targetPath);

  if (snapshot === undefined) {
    return {
      source: 'codex',
      servers: [],
      shadowed: [],
      warnings: [],
      searchedPaths: [targetPath],
      readPaths: [],
      otherScopeServers: [],
    };
  }

  const parsed = parseTomlObject(snapshot.path, snapshot.bytes);
  const state = createCollectorState();
  const mcpServers = parsed['mcp_servers'];

  if (mcpServers !== undefined && !isRecord(mcpServers)) {
    throw new ImportError(`expected "mcp_servers" to be a TOML table in ${escapeControl(snapshot.path)}`);
  }

  if (isRecord(mcpServers)) {
    const label = `${escapeControl(snapshot.path)} (codex)`;
    for (const [rawName, rawValue] of Object.entries(mcpServers)) {
      if (rawName === '__proto__' || rawName === 'constructor' || rawName === 'prototype') continue;
      const server = parseCodexServer(rawName, rawValue, state.warnings, label);
      if (server === undefined) continue;
      const id = normalizeServerId(rawName, state.usedIds);
      if (id !== rawName) {
        state.warnings.push(`renamed server "${escapeControl(rawName)}" to "${id}" to match wicket server ID rules`);
      }
      state.servers.push({
        rawName,
        id,
        server,
        sourcePath: snapshot.path,
        scope: 'codex',
      });
    }
  }

  return {
    source: 'codex',
    servers: state.servers,
    shadowed: state.shadowed,
    warnings: state.warnings,
    searchedPaths: [snapshot.path],
    readPaths: [snapshot.path],
    manualTargetPath: snapshot.path,
    otherScopeServers: [],
  };
}
