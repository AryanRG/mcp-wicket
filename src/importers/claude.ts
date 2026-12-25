/**
 * Claude Code MCP importer (design 4.4).
 *
 * Discovery precedence:
 * 1. `.mcp.json` (project scope; editable standalone JSON)
 * 2. `~/.claude.json` local entry under `projects[<cwd>].mcpServers` (manual steps only)
 * 3. `~/.claude.json` user entry under top-level `mcpServers` (manual steps only)
 */
import { realpath } from 'node:fs/promises';
import { basename, join, resolve } from 'node:path';

import {
  collectJsonServers,
  createCollectorState,
  escapeControl,
  ImportError,
  isRecord,
  parseJsonObject,
  readOptionalInputFile,
  readSafeInputFile,
  type EditableJsonTarget,
  type ImportOptions,
  type ImportResult,
  type OtherScopeServer,
} from './json.js';

const STANDALONE_KEYS = new Set(['mcpServers', '$schema']);

function isClaudeStateFile(filePath: string, parsed: Record<string, unknown>): boolean {
  if (basename(filePath) === '.claude.json') return true;
  if (isRecord(parsed['projects'])) return true;
  for (const key of Object.keys(parsed)) {
    if (!STANDALONE_KEYS.has(key)) return true;
  }
  return false;
}

async function findProjectEntry(
  projects: Record<string, unknown>,
  cwd: string,
): Promise<Record<string, unknown> | undefined> {
  const candidates = new Set<string>();
  const resolvedCwd = resolve(cwd);
  candidates.add(resolvedCwd);
  candidates.add(resolvedCwd.replace(/\/+$/, '') || '/');
  try {
    const real = await realpath(resolvedCwd);
    candidates.add(real);
    candidates.add(real.replace(/\/+$/, '') || '/');
  } catch {
    // cwd may not exist in synthetic tests; resolvedCwd is still checked.
  }

  for (const key of candidates) {
    if (Object.hasOwn(projects, key) && isRecord(projects[key])) {
      return projects[key] as Record<string, unknown>;
    }
  }
  return undefined;
}

async function collectFromClaudeState(
  parsed: Record<string, unknown>,
  filePath: string,
  cwd: string,
  state: ReturnType<typeof createCollectorState>,
): Promise<void> {
  if (isRecord(parsed['projects'])) {
    const project = await findProjectEntry(parsed['projects'], cwd);
    if (project !== undefined && isRecord(project['mcpServers'])) {
      collectJsonServers(project['mcpServers'], { sourcePath: filePath, scope: 'local' }, state);
    }
  }
  if (isRecord(parsed['mcpServers'])) {
    collectJsonServers(parsed['mcpServers'], { sourcePath: filePath, scope: 'user' }, state);
  }
}

export async function importClaude(options: ImportOptions): Promise<ImportResult> {
  const cwd = resolve(options.cwd);
  const home = resolve(options.home);
  const state = createCollectorState();

  if (options.inputPath !== undefined) {
    const resolved = resolve(cwd, options.inputPath);
    const snapshot = await readSafeInputFile(resolved, cwd);
    const parsed = parseJsonObject(snapshot.path, snapshot.bytes);

    if (isClaudeStateFile(snapshot.path, parsed)) {
      await collectFromClaudeState(parsed, snapshot.path, cwd, state);
      return {
        source: 'claude',
        servers: state.servers,
        shadowed: state.shadowed,
        warnings: state.warnings,
        searchedPaths: [snapshot.path],
        readPaths: [snapshot.path],
        manualTargetPath: snapshot.path,
        otherScopeServers: [],
      };
    }

    if (!isRecord(parsed['mcpServers'])) {
      throw new ImportError(`expected a top-level "mcpServers" object in ${escapeControl(snapshot.path)}`);
    }
    const importedRawNames = collectJsonServers(
      parsed['mcpServers'],
      { sourcePath: snapshot.path, scope: 'project' },
      state,
    );

    return {
      source: 'claude',
      servers: state.servers,
      shadowed: state.shadowed,
      warnings: state.warnings,
      searchedPaths: [snapshot.path],
      readPaths: [snapshot.path],
      editableTarget: {
        path: snapshot.path,
        containerKey: 'mcpServers',
        snapshot,
        importedRawNames,
      },
      otherScopeServers: [],
    };
  }

  const projectPath = join(cwd, '.mcp.json');
  const userStatePath = join(home, '.claude.json');
  const searchedPaths = [projectPath, userStatePath];
  const readPaths: string[] = [];

  let editableTarget: EditableJsonTarget | undefined;
  let manualTargetPath: string | undefined;

  const projectSnap = await readOptionalInputFile(projectPath, cwd);
  if (projectSnap !== undefined) {
    readPaths.push(projectSnap.path);
    const parsed = parseJsonObject(projectSnap.path, projectSnap.bytes);
    if (isRecord(parsed['mcpServers'])) {
      const importedRawNames = collectJsonServers(
        parsed['mcpServers'],
        { sourcePath: projectSnap.path, scope: 'project' },
        state,
      );
      editableTarget = {
        path: projectSnap.path,
        containerKey: 'mcpServers',
        snapshot: projectSnap,
        importedRawNames,
      };
    }
  }

  const userSnap = await readOptionalInputFile(userStatePath);
  if (userSnap !== undefined) {
    readPaths.push(userSnap.path);
    const parsed = parseJsonObject(userSnap.path, userSnap.bytes);
    await collectFromClaudeState(parsed, userSnap.path, cwd, state);
    if (editableTarget === undefined) {
      manualTargetPath = userSnap.path;
    }
  }

  const otherScopeServers: OtherScopeServer[] =
    editableTarget === undefined
      ? []
      : state.scopeOccurrences.filter((entry) => entry.sourcePath !== editableTarget.path);

  return {
    source: 'claude',
    servers: state.servers,
    shadowed: state.shadowed,
    warnings: state.warnings,
    searchedPaths,
    readPaths,
    ...(editableTarget === undefined ? {} : { editableTarget }),
    ...(manualTargetPath === undefined ? {} : { manualTargetPath }),
    otherScopeServers,
  };
}
