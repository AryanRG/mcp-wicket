/**
 * Cursor MCP importer (design 4.4).
 *
 * Discovery precedence:
 * 1. `.cursor/mcp.json` (project scope)
 * 2. `~/.cursor/mcp.json` (user scope)
 *
 * Both are standalone JSON files eligible for `--install` edits.
 */
import { join, resolve } from 'node:path';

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

export async function importCursor(options: ImportOptions): Promise<ImportResult> {
  const cwd = resolve(options.cwd);
  const home = resolve(options.home);
  const state = createCollectorState();

  if (options.inputPath !== undefined) {
    const resolved = resolve(cwd, options.inputPath);
    const snapshot = await readSafeInputFile(resolved, cwd);
    const parsed = parseJsonObject(snapshot.path, snapshot.bytes);
    if (!isRecord(parsed['mcpServers'])) {
      throw new ImportError(`expected a top-level "mcpServers" object in ${escapeControl(snapshot.path)}`);
    }
    const importedRawNames = collectJsonServers(
      parsed['mcpServers'],
      { sourcePath: snapshot.path, scope: 'input' },
      state,
    );
    return {
      source: 'cursor',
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

  const projectPath = join(cwd, '.cursor', 'mcp.json');
  const userPath = join(home, '.cursor', 'mcp.json');
  const searchedPaths = [projectPath, userPath];
  const readPaths: string[] = [];

  let editableTarget: EditableJsonTarget | undefined;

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

  const userSnap = await readOptionalInputFile(userPath);
  if (userSnap !== undefined) {
    readPaths.push(userSnap.path);
    const parsed = parseJsonObject(userSnap.path, userSnap.bytes);
    if (isRecord(parsed['mcpServers'])) {
      const importedRawNames = collectJsonServers(
        parsed['mcpServers'],
        { sourcePath: userSnap.path, scope: 'user' },
        state,
      );
      if (editableTarget === undefined) {
        editableTarget = {
          path: userSnap.path,
          containerKey: 'mcpServers',
          snapshot: userSnap,
          importedRawNames,
        };
      }
    }
  }

  const otherScopeServers: OtherScopeServer[] =
    editableTarget === undefined
      ? []
      : state.scopeOccurrences.filter((entry) => entry.sourcePath !== editableTarget.path);

  return {
    source: 'cursor',
    servers: state.servers,
    shadowed: state.shadowed,
    warnings: state.warnings,
    searchedPaths,
    readPaths,
    ...(editableTarget === undefined ? {} : { editableTarget }),
    otherScopeServers,
  };
}
