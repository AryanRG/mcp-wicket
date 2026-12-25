/**
 * `mcp-wicket test` command (design 4.6). LANE B.
 *
 * Runs policy test suites and single-call traces completely offline: zero network,
 * zero upstream servers, zero model calls. Uses the real ConfigLoader, PolicyEngine
 * (with SqlWorkerParser disposed in finally), SchemaValidator, and verified local
 * DefinitionCache / lockfile when present.
 */
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

import { resolveStateDir } from '../audit/index.js';
import { DefinitionCache } from '../catalog/cache.js';
import { ConfigError, createConfigLoader } from '../config/index.js';
import type { CommandIo, CommandModule, ExitCode } from '../contracts/cli.js';
import type { LoadedConfig } from '../contracts/config.js';
import type { PathInspector, SchemaValidator, SqlParser } from '../contracts/ports.js';
import type { CanonicalToolId, CatalogTool, Json, JsonObject } from '../contracts/types.js';
import {
  compareUtf16,
  createDefinitionHasher,
  escapeForTerminal,
  LockfileError,
  readLockfileFile,
  verifyToolPin,
} from '../integrity/index.js';
import {
  evaluateSingleCall,
  formatSingleCallTrace,
  formatSuiteReport,
  loadSuiteFile,
  runPolicySuite,
  SuiteParseError,
} from '../testing/index.js';
import type { CachedToolResolver, SingleCallEvaluation, SuiteRunResult } from '../testing/index.js';
import { commandSpec, moduleOptions } from './options.js';

const CANONICAL_TOOL_ID = /^[a-z][a-z0-9-]{0,23}\.[A-Za-z0-9_.-]{1,128}$/;
const LONE_SURROGATE = /\p{Surrogate}/u;
const MAX_ARGS_DEPTH = 64;

export interface TestCommandContext {
  readonly cwd?: string;
  readonly home?: string;
  readonly platform?: NodeJS.Platform;
  /** Override the content-addressed verified definition cache directory. */
  readonly cacheDir?: string;
  /** Override verified tool resolution (primarily for tests). */
  readonly cachedTools?: CachedToolResolver;
  readonly schemaValidator?: SchemaValidator;
  readonly pathInspector?: PathInspector;
  readonly sqlParser?: SqlParser;
}

class ArgsInputError extends Error {
  override readonly name = 'ArgsInputError';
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

function nonBlockFlag(): number {
  return (constants as Partial<typeof constants>).O_NONBLOCK ?? 0;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function validateJsonArgsTree(root: unknown): JsonObject {
  if (!isPlainRecord(root)) {
    throw new ArgsInputError('arguments must be a JSON object');
  }

  const stack: { readonly value: unknown; readonly depth: number }[] = [{ value: root, depth: 0 }];
  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) break;
    const { value, depth } = frame;
    if (depth > MAX_ARGS_DEPTH) {
      throw new ArgsInputError(`arguments exceed maximum nesting depth of ${String(MAX_ARGS_DEPTH)}`);
    }
    if (value === null || typeof value === 'boolean') continue;
    if (typeof value === 'string') {
      if (LONE_SURROGATE.test(value)) {
        throw new ArgsInputError('arguments contain an unpaired Unicode surrogate');
      }
      continue;
    }
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) {
        throw new ArgsInputError('arguments contain a non-finite number');
      }
      continue;
    }
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i += 1) {
        stack.push({ value: value[i], depth: depth + 1 });
      }
      continue;
    }
    if (!isPlainRecord(value)) {
      throw new ArgsInputError('arguments must contain only plain JSON values');
    }
    for (const key of Object.keys(value)) {
      if (key === '__proto__') {
        throw new ArgsInputError('arguments must not contain "__proto__" key');
      }
      if (LONE_SURROGATE.test(key)) {
        throw new ArgsInputError('arguments contain an unpaired Unicode surrogate in key');
      }
      stack.push({ value: value[key], depth: depth + 1 });
    }
  }

  return root as JsonObject;
}

async function readArgsFile(filePath: string, maxBytes: number): Promise<string> {
  let handle;
  try {
    handle = await open(filePath, constants.O_RDONLY | noFollowFlag() | nonBlockFlag());
    const stats = await handle.stat();
    if (!stats.isFile()) {
      throw new ArgsInputError(`arguments file is not a regular file: ${escapeForTerminal(filePath)}`);
    }
    if (stats.size > maxBytes) {
      throw new ArgsInputError(`arguments file exceeds ${String(maxBytes)} byte limit`);
    }
    const chunkSize = Math.min(64 * 1024, maxBytes + 1);
    const chunks: Buffer[] = [];
    let length = 0;
    while (length <= maxBytes) {
      const chunk = Buffer.allocUnsafe(Math.min(chunkSize, maxBytes + 1 - length));
      const { bytesRead } = await handle.read(chunk, 0, chunk.length, null);
      if (bytesRead === 0) break;
      chunks.push(bytesRead === chunk.length ? chunk : chunk.subarray(0, bytesRead));
      length += bytesRead;
    }
    if (length > maxBytes) {
      throw new ArgsInputError(`arguments file exceeds ${String(maxBytes)} byte limit`);
    }
    const bytes = chunks.length === 1 && chunks[0] !== undefined ? chunks[0] : Buffer.concat(chunks, length);
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      throw new ArgsInputError('arguments file is not valid UTF-8');
    }
  } catch (error) {
    if (error instanceof ArgsInputError) throw error;
    const code = getErrnoCode(error);
    if (code === 'ENOENT') {
      throw new ArgsInputError(`arguments file does not exist: ${escapeForTerminal(filePath)}`);
    }
    if (code === 'ELOOP' || code === 'EMLINK') {
      throw new ArgsInputError(`refusing to read symlinked arguments file: ${escapeForTerminal(filePath)}`);
    }
    throw new ArgsInputError(`cannot read arguments file: ${escapeForTerminal(filePath)}`);
  } finally {
    if (handle !== undefined) await handle.close();
  }
}

async function parseSingleCallArgs(raw: string | undefined, cwd: string, maxBytes: number): Promise<JsonObject> {
  if (raw === undefined) {
    return Object.freeze({});
  }
  let jsonText: string;
  if (raw.startsWith('@')) {
    const fileRef = raw.slice(1);
    if (fileRef.length === 0) {
      throw new ArgsInputError('--args @<file> requires a file path');
    }
    jsonText = await readArgsFile(resolve(cwd, fileRef), maxBytes);
  } else {
    if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
      throw new ArgsInputError(`--args exceeds ${String(maxBytes)} byte limit`);
    }
    jsonText = raw;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new ArgsInputError('--args must be valid JSON');
  }

  return validateJsonArgsTree(parsed);
}

async function buildCachedToolResolver(
  loaded: LoadedConfig,
  io: CommandIo,
  context: TestCommandContext,
): Promise<{ readonly resolver: CachedToolResolver; readonly warning?: string }> {
  if (context.cachedTools !== undefined) {
    return { resolver: context.cachedTools };
  }

  const lockfilePath = resolve(dirname(loaded.path), loaded.config.lock.file);
  let servers;
  try {
    servers = await readLockfileFile(lockfilePath);
  } catch (error) {
    if (error instanceof LockfileError && error.code === 'NOT_FOUND') {
      return { resolver: { resolve: () => undefined } };
    }
    const detail = error instanceof LockfileError ? error.code : 'IO_ERROR';
    return {
      resolver: { resolve: () => undefined },
      warning: `could not read lockfile (${detail}); schema checks skipped`,
    };
  }

  const lockfileTools: string[] = [];
  for (const [serverId, pinnedServer] of servers.entries()) {
    for (const toolName of pinnedServer.tools.keys()) {
      lockfileTools.push(`${serverId}.${toolName}`);
    }
  }
  lockfileTools.sort(compareUtf16);

  const hasher = createDefinitionHasher();
  const envHome = io.env['HOME'];
  const home = resolve(context.home ?? (envHome !== undefined && envHome.length > 0 ? envHome : homedir()));
  const cacheDir =
    context.cacheDir !== undefined
      ? resolve(context.cacheDir)
      : join(
          resolveStateDir({
            env: io.env,
            home,
            ...(context.platform !== undefined ? { platform: context.platform } : {}),
          }),
          'definitions',
        );
  const cache = new DefinitionCache({ cacheDir, hasher });

  const resolver: CachedToolResolver = {
    lockfileTools: Object.freeze(lockfileTools),
    resolve(toolId: string): CatalogTool | undefined {
      const dot = toolId.indexOf('.');
      if (dot <= 0) return undefined;
      const serverId = toolId.slice(0, dot);
      const toolName = toolId.slice(dot + 1);
      const pinnedServer = servers.get(serverId);
      if (pinnedServer === undefined) return undefined;
      const pinnedTool = pinnedServer.tools.get(toolName);
      if (pinnedTool === undefined) return undefined;

      const def = cache.get(pinnedTool.definition);
      if (def === undefined) return undefined;
      const verified = verifyToolPin(pinnedTool, def, hasher);
      if (!verified.ok) return undefined;

      const serverConfig = loaded.config.servers.get(serverId);
      return Object.freeze<CatalogTool>({
        id: toolId as CanonicalToolId,
        server: serverId,
        definition: def,
        definitionHash: pinnedTool.definition,
        state: 'available',
        allowUnknownArguments: serverConfig?.allowUnknownArguments ?? false,
      });
    },
  };

  return { resolver };
}

function buildSuiteJsonPayload(configPath: string, result: SuiteRunResult): { readonly [k: string]: Json } {
  return {
    schemaVersion: 1,
    mode: 'suite',
    config: configPath,
    suite: result.suitePath,
    ok: result.ok,
    summary: {
      total: result.summary.total,
      passed: result.summary.passed,
      failed: result.summary.failed,
      schemasChecked: result.summary.schemasChecked,
      schemasSkipped: result.summary.schemasSkipped,
      schemasInvalid: result.summary.schemasInvalid,
    },
    cases: result.cases.map((item) => ({
      name: item.name,
      tool: item.tool,
      passed: item.passed,
      expected: {
        decision: item.expected.decision,
        ...(item.expected.rule !== undefined ? { rule: item.expected.rule } : {}),
        ...(item.expected.rules !== undefined ? { rules: [...item.expected.rules] } : {}),
      },
      actual: {
        decision: item.policy.decision,
        decidedBy: item.policy.decidedBy,
        decidingRules: [...item.policy.decidingRules],
        matched: [...item.policy.matched],
        ...(item.policy.reason !== undefined ? { reason: item.policy.reason } : {}),
        trace: item.policy.trace.map((t) => ({
          rule: t.rule,
          effect: t.effect,
          outcome: t.outcome,
          ...(t.detail !== undefined ? { detail: t.detail } : {}),
        })),
      },
      schema:
        item.schema.status === 'invalid'
          ? { status: 'invalid', message: item.schema.message }
          : { status: item.schema.status },
      failures: [...item.failures],
      notes: [...item.notes],
    })),
    coverage: {
      totalRules: result.coverage.totalRules,
      coveredRules: result.coverage.coveredRules,
      uncoveredRules: [...result.coverage.uncoveredRules],
      coveragePercent: result.coverage.coveragePercent,
      rules: result.coverage.rules.map((r) => ({
        id: r.id,
        effect: r.effect,
        hitCount: r.hitCount,
        matchedBy: [...r.matchedBy],
        covered: r.covered,
      })),
      unmatchedSelectors: result.coverage.unmatchedSelectors.map((u) => ({
        ruleId: u.ruleId,
        selector: u.selector,
      })),
      passed: result.coverage.passed,
    },
    gates: {
      requireCoverage: result.requireCoverage,
      requireSchemas: result.requireSchemas,
      coverageFailed: result.coverageFailed,
      schemasFailed: result.schemasFailed,
    },
  };
}

function buildSingleCallJsonPayload(
  configPath: string,
  evaluation: SingleCallEvaluation,
  ok: boolean,
  requireSchemas: boolean,
): { readonly [k: string]: Json } {
  return {
    schemaVersion: 1,
    mode: 'single',
    config: configPath,
    tool: evaluation.tool,
    ok,
    schema:
      evaluation.schema.status === 'invalid'
        ? { status: 'invalid', message: evaluation.schema.message }
        : { status: evaluation.schema.status },
    decision: evaluation.policy.decision,
    decidedBy: evaluation.policy.decidedBy,
    decidingRules: [...evaluation.policy.decidingRules],
    matched: [...evaluation.policy.matched],
    ...(evaluation.policy.reason !== undefined ? { reason: evaluation.policy.reason } : {}),
    trace: evaluation.policy.trace.map((t) => ({
      rule: t.rule,
      effect: t.effect,
      outcome: t.outcome,
      ...(t.detail !== undefined ? { detail: t.detail } : {}),
    })),
    notes: [...evaluation.notes],
    gates: {
      requireSchemas,
      schemasFailed: requireSchemas && evaluation.schema.status === 'skipped',
    },
  };
}

/** Runs `mcp-wicket test`. Exported for direct testing with isolated paths and ports. */
export async function runTest(
  options: Readonly<Record<string, unknown>>,
  io: CommandIo,
  context: TestCommandContext = {},
): Promise<ExitCode> {
  const cwd = resolve(context.cwd ?? process.cwd());
  const configOpt = options['config'] ?? 'wicket.yaml';
  const suiteOpt = options['suite'];
  const toolOpt = options['tool'];
  const argsOpt = options['args'];
  const requireCoverage = options['requireCoverage'] === true;
  const requireSchemas = options['requireSchemas'] === true;
  const jsonOutput = options['json'] === true;

  if (typeof configOpt !== 'string' || configOpt.length === 0) {
    io.stderr('mcp-wicket test: --config requires a file path\n');
    return 2;
  }

  const hasSuite = suiteOpt !== undefined;
  const hasTool = toolOpt !== undefined;
  const hasArgs = argsOpt !== undefined;

  if (hasSuite && (hasTool || hasArgs)) {
    io.stderr('mcp-wicket test: --suite cannot be combined with --tool or --args\n');
    return 2;
  }

  if (!hasSuite && !hasTool) {
    if (hasArgs) {
      io.stderr('mcp-wicket test: --args requires --tool <server.tool>\n');
      return 2;
    }
    io.stderr('mcp-wicket test: specify --suite <path> or --tool <server.tool>\n');
    return 2;
  }

  if (hasTool && requireCoverage) {
    io.stderr('mcp-wicket test: --require-coverage can only be used with --suite\n');
    return 2;
  }

  if (hasSuite && (typeof suiteOpt !== 'string' || suiteOpt.length === 0)) {
    io.stderr('mcp-wicket test: --suite requires a file path\n');
    return 2;
  }

  if (hasTool && (typeof toolOpt !== 'string' || !CANONICAL_TOOL_ID.test(toolOpt))) {
    io.stderr('mcp-wicket test: --tool must be a valid canonical tool ID (e.g. github.create_pull_request)\n');
    return 2;
  }

  if (hasArgs && typeof argsOpt !== 'string') {
    io.stderr('mcp-wicket test: --args must be a JSON object string or @<file>\n');
    return 2;
  }

  let loaded: LoadedConfig;
  try {
    loaded = await createConfigLoader().load(resolve(cwd, configOpt), io.env, { allowUnsetEnv: true });
  } catch (error) {
    if (error instanceof ConfigError) {
      io.stderr(`mcp-wicket test: ${error.message}\n`);
      return 2;
    }
    throw error;
  }

  const { resolver: cachedTools, warning: lockWarning } = await buildCachedToolResolver(loaded, io, context);
  if (lockWarning !== undefined) {
    io.stderr(`mcp-wicket test: warning: ${lockWarning}\n`);
  }

  if (hasSuite && typeof suiteOpt === 'string') {
    let suite;
    try {
      suite = await loadSuiteFile(resolve(cwd, suiteOpt));
    } catch (error) {
      if (error instanceof SuiteParseError) {
        io.stderr(`mcp-wicket test: ${error.message}\n`);
        return 2;
      }
      throw error;
    }

    const result = await runPolicySuite({
      config: loaded.config,
      suite,
      requireCoverage,
      requireSchemas,
      cachedTools,
      ...(context.schemaValidator !== undefined ? { schemaValidator: context.schemaValidator } : {}),
      ...(context.pathInspector !== undefined ? { pathInspector: context.pathInspector } : {}),
      ...(context.sqlParser !== undefined ? { sqlParser: context.sqlParser } : {}),
    });

    if (jsonOutput) {
      io.stdout(`${JSON.stringify(buildSuiteJsonPayload(loaded.path, result), null, 2)}\n`);
    } else {
      io.stdout(formatSuiteReport(result));
    }

    return result.ok ? 0 : 1;
  }

  // Single-call trace mode (design 4.6).
  let parsedArgs: JsonObject;
  try {
    parsedArgs = await parseSingleCallArgs(
      typeof argsOpt === 'string' ? argsOpt : undefined,
      cwd,
      loaded.config.limits.maxArgumentBytes,
    );
  } catch (error) {
    if (error instanceof ArgsInputError) {
      io.stderr(`mcp-wicket test: ${error.message}\n`);
      return 2;
    }
    throw error;
  }

  const evaluation = await evaluateSingleCall({
    config: loaded.config,
    tool: toolOpt as string,
    args: parsedArgs,
    cachedTools,
    ...(context.schemaValidator !== undefined ? { schemaValidator: context.schemaValidator } : {}),
    ...(context.pathInspector !== undefined ? { pathInspector: context.pathInspector } : {}),
    ...(context.sqlParser !== undefined ? { sqlParser: context.sqlParser } : {}),
  });

  const schemaSkippedGate = requireSchemas && evaluation.schema.status === 'skipped';
  const ok = !schemaSkippedGate;

  if (jsonOutput) {
    io.stdout(`${JSON.stringify(buildSingleCallJsonPayload(loaded.path, evaluation, ok, requireSchemas), null, 2)}\n`);
  } else {
    io.stdout(formatSingleCallTrace(evaluation));
    if (schemaSkippedGate) {
      io.stderr('mcp-wicket test: --require-schemas failed because no verified cached schema was available\n');
    }
  }

  return ok ? 0 : 1;
}

const spec = commandSpec('test');

export const command: CommandModule = {
  name: spec.name,
  summary: spec.summary,
  options: moduleOptions('test'),
  run: (options, io) => runTest(options, io),
};
