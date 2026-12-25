/**
 * Composition root for `mcp-wicket serve` and `mcp-wicket lock` (design 5.1, 7.1).
 *
 * Wires concrete Lane A and Lane B implementations behind the shared contracts
 * once at startup and provides deterministic teardown of all resources
 * (upstream stdio process groups, SQL worker thread, nonce timer, audit writer).
 *
 * Security invariants:
 * - Never writes to stdout; all diagnostics go through `io.stderr` after redaction
 *   and terminal control-character escaping.
 * - Never logs raw arguments, results, headers, tokens, or environment values.
 * - Loads verified cached definitions synchronously into WicketCatalog BEFORE
 *   SurfaceBuilder freezes search-mode exposed tools.
 */
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

import { AjvJsonSchemaValidator } from '@modelcontextprotocol/client/validators/ajv';

import { createFsPathInspector, createSqlWorkerParser } from '../adapters/index.js';
import type { SqlWorkerParser } from '../adapters/index.js';
import {
  createAuditWriter,
  normalizeConfigHashSegment,
  resolveAuditDir,
  resolveHmacKeyPath,
  resolveStateDir as resolveStateRootDir,
} from '../audit/index.js';
import type { FileAuditWriter, StatePathOptions } from '../audit/index.js';
import { DefinitionCache, WicketCatalog } from '../catalog/index.js';
import type { CommandIo } from '../contracts/cli.js';
import type { ConfiguredValue, LoadedConfig, WicketConfig } from '../contracts/config.js';
import type {
  AuditRecord,
  AuditWriter,
  DefinitionHasher,
  Logger,
  PinStore,
  PolicyEngine,
  SchemaValidator,
} from '../contracts/ports.js';
import type { Json, JsonObject } from '../contracts/types.js';
import { createDefinitionHasher, createRe2Ajv, createSchemaValidator, escapeForTerminal } from '../integrity/index.js';
import { createCallPipeline, createNonceStore, createSessionApprovals } from '../pipeline/index.js';
import type { ManagedCallPipeline, NonceStore } from '../pipeline/index.js';
import { compileToolSelector, createConditionValidators, createPolicyEngine, fullMatch } from '../policy/index.js';
import { createConfirmStateSigner } from '../proxy/index.js';
import type { WicketProxyDeps } from '../proxy/index.js';
import { createRedactorFromConfig } from '../redaction/index.js';
import type { WicketRedactor } from '../redaction/index.js';
import { EraCache, UpstreamManager } from '../upstream/index.js';
import type { UpstreamManagerOptions } from '../upstream/index.js';

export type LogLevel = 'error' | 'warn' | 'info' | 'debug';

/** Extra framing headroom above `limits.maxResultBytes` for JSON-RPC envelopes. */
const JSON_RPC_ENVELOPE_OVERHEAD_BYTES = 64 * 1024;

const LOG_LEVEL_RANK: Readonly<Record<LogLevel, number>> = {
  error: 0,
  warn: 1,
  info: 2,
  debug: 3,
};

export interface StderrLogger extends Logger {
  /** Attaches a Redactor so all subsequent log messages and fields are scrubbed. */
  attachRedactor(redactor: WicketRedactor): void;
}

/**
 * Creates a stderr-only Logger that redacts and escapes control characters
 * before emitting structured lines (design 5.8, 6.9).
 */
export function createStderrLogger(
  stderr: (text: string) => void,
  level: LogLevel = 'info',
  initialRedactor?: WicketRedactor,
): StderrLogger {
  const maxRank = LOG_LEVEL_RANK[level];
  let redactor: WicketRedactor | undefined = initialRedactor;

  const sanitizeText = (value: string): string => {
    const scrubbed = redactor !== undefined ? redactor.text(value).value : value;
    return escapeForTerminal(scrubbed);
  };

  const sanitizeFields = (fields: JsonObject): string => {
    const scrubbed = redactor !== undefined ? redactor.args(fields).value : fields;
    let serialized: string;
    try {
      serialized = JSON.stringify(scrubbed);
    } catch {
      return '';
    }
    return ` ${escapeForTerminal(serialized)}`;
  };

  return {
    attachRedactor(next: WicketRedactor): void {
      redactor = next;
    },
    log(entryLevel: LogLevel, message: string, fields?: JsonObject): void {
      if (LOG_LEVEL_RANK[entryLevel] > maxRank) return;
      const safeMessage = sanitizeText(message);
      const safeFields = fields !== undefined && Object.keys(fields).length > 0 ? sanitizeFields(fields) : '';
      stderr(`mcp-wicket [${entryLevel}] ${safeMessage}${safeFields}\n`);
    },
  };
}

export interface ComposePathOverrides {
  readonly cwd?: string;
  readonly home?: string;
  readonly platform?: NodeJS.Platform;
  /** Override the root state directory (isolates definitions cache, era cache, audit, and HMAC key). */
  readonly stateDir?: string;
  readonly cacheDir?: string;
  readonly auditDir?: string;
  readonly eraCachePath?: string;
  readonly hmacKeyPath?: string;
  readonly lockfilePath?: string;
}

export interface ResolvedComposePaths {
  readonly cwd: string;
  readonly lockfilePath: string;
  readonly stateRootDir: string;
  readonly configStateDir: string;
  readonly cacheDir: string;
  readonly auditDir: string;
  readonly eraCachePath: string;
  readonly hmacKeyPath: string;
}

/** Resolves all local state, cache, audit, era-cache, and lockfile paths consistently across serve, lock, test, and audit. */
export function resolveComposePaths(
  loaded: LoadedConfig,
  io: Pick<CommandIo, 'env'>,
  overrides: ComposePathOverrides = {},
): ResolvedComposePaths {
  const cwd = resolve(overrides.cwd ?? process.cwd());
  const envHome = io.env['HOME'];
  const home = resolve(overrides.home ?? (envHome !== undefined && envHome.trim().length > 0 ? envHome : homedir()));
  const statePathOpts: StatePathOptions = {
    env: io.env,
    home,
    ...(overrides.platform !== undefined ? { platform: overrides.platform } : {}),
  };

  const stateRootDir =
    overrides.stateDir !== undefined ? resolve(overrides.stateDir) : resolveStateRootDir(statePathOpts);
  const configSegment = normalizeConfigHashSegment(loaded.configHash);
  const configStateDir = join(stateRootDir, configSegment);

  const lockfilePath =
    overrides.lockfilePath !== undefined
      ? resolve(cwd, overrides.lockfilePath)
      : resolve(dirname(loaded.path), loaded.config.lock.file);

  const cacheDir = overrides.cacheDir !== undefined ? resolve(overrides.cacheDir) : join(stateRootDir, 'definitions');
  const auditDir =
    overrides.auditDir !== undefined
      ? resolve(overrides.auditDir)
      : overrides.stateDir !== undefined
        ? join(configStateDir, 'audit')
        : resolveAuditDir(loaded.configHash, statePathOpts);
  const eraCachePath =
    overrides.eraCachePath !== undefined ? resolve(overrides.eraCachePath) : join(configStateDir, 'era-cache.json');
  const hmacKeyPath =
    overrides.hmacKeyPath !== undefined
      ? resolve(overrides.hmacKeyPath)
      : overrides.stateDir !== undefined
        ? join(stateRootDir, 'hmac.key')
        : resolveHmacKeyPath(statePathOpts);

  return {
    cwd,
    lockfilePath,
    stateRootDir,
    configStateDir,
    cacheDir,
    auditDir,
    eraCachePath,
    hmacKeyPath,
  };
}

export type UpstreamTimingOverrides = Partial<
  Pick<
    UpstreamManagerOptions,
    | 'probeTimeoutMs'
    | 'stdinGraceMs'
    | 'termGraceMs'
    | 'killWaitMs'
    | 'refreshMs'
    | 'baseBackoffMs'
    | 'maxBackoffMs'
    | 'circuitOpenMs'
  >
>;

export interface ComposeServeOptions {
  readonly loaded: LoadedConfig;
  readonly pinStore: PinStore;
  readonly io: CommandIo;
  readonly surfaceOverride?: 'search' | 'direct';
  readonly headless?: boolean;
  readonly httpToken?: string;
  readonly logLevel?: LogLevel;
  readonly logger?: Logger;
  readonly paths?: ComposePathOverrides;
  readonly upstreamOptions?: UpstreamTimingOverrides;
}

export interface ComposedServeRuntime {
  readonly config: WicketConfig;
  readonly paths: ResolvedComposePaths;
  readonly logger: Logger;
  readonly redactor: WicketRedactor;
  readonly hasher: DefinitionHasher;
  readonly schemaValidator: SchemaValidator;
  readonly policy: PolicyEngine;
  readonly definitionCache: DefinitionCache;
  readonly eraCache: EraCache;
  readonly upstreamManager: UpstreamManager;
  readonly catalog: WicketCatalog;
  readonly auditWriter: FileAuditWriter;
  readonly pipeline: ManagedCallPipeline;
  readonly proxyDeps: WicketProxyDeps;
  readonly outcomeWriteFailures: () => number;
  /** Deterministic, idempotent teardown of every singleton resource. */
  close(): Promise<void>;
}

interface TrackingAuditWriter extends AuditWriter {
  digestArgs(args: Json): Promise<string>;
  readonly outcomeFailures: () => number;
}

function createTrackingAuditWriter(inner: FileAuditWriter): TrackingAuditWriter {
  let outcomeFailuresCount = 0;
  return {
    newReceiptId: () => inner.newReceiptId(),
    digestArgs: (args: Json) => inner.digestArgs(args),
    async write(record: AuditRecord): Promise<void> {
      try {
        await inner.write(record);
      } catch (error) {
        if (record.event === 'outcome') {
          outcomeFailuresCount += 1;
        }
        throw error;
      }
    },
    outcomeFailures: () => outcomeFailuresCount,
  };
}

function warnUnmatchedSelectors(config: WicketConfig, pinStore: PinStore, logger: Logger): void {
  const pinnedIds: string[] = [];
  let hasPinnedServer = false;
  for (const serverId of config.servers.keys()) {
    const pinned = pinStore.server(serverId);
    if (pinned === undefined) continue;
    hasPinnedServer = true;
    for (const toolName of pinned.tools.keys()) {
      pinnedIds.push(`${serverId}.${toolName}`);
    }
  }
  if (!hasPinnedServer) return;

  for (const rule of config.rules) {
    for (const selector of rule.tools) {
      try {
        const pattern = compileToolSelector(selector);
        const matched = pinnedIds.some((id) => fullMatch(pattern, id) === 'match');
        if (!matched) {
          logger.log('warn', 'rule tool selector matched no tools in lockfile', {
            rule: rule.id,
            selector,
          });
        }
      } catch {
        // ConfigLoader already validated selectors; ignore defensively.
      }
    }
  }
}

function policyCanConfirm(config: WicketConfig): boolean {
  if (config.defaults.action === 'confirm') return true;
  if (config.secrets.input === 'confirm') return true;
  return config.rules.some((rule) => rule.effect === 'confirm');
}

/**
 * Builds all real Lane A + Lane B singletons for `mcp-wicket serve`.
 *
 * WicketCatalog synchronously hydrates verified cached definitions from
 * DefinitionCache in its constructor so SurfaceBuilder sees pinned descriptions
 * and schemas immediately in search mode (including `surface.expose` tools).
 */
export function composeServeRuntime(options: ComposeServeOptions): ComposedServeRuntime {
  const { loaded, pinStore, io } = options;
  const effectiveConfig: WicketConfig =
    options.surfaceOverride !== undefined && options.surfaceOverride !== loaded.config.surface.mode
      ? Object.freeze({
          ...loaded.config,
          surface: Object.freeze({
            ...loaded.config.surface,
            mode: options.surfaceOverride,
          }),
        })
      : loaded.config;

  const paths = resolveComposePaths(loaded, io, options.paths);
  let ownedLogger: StderrLogger | undefined;
  let logger: Logger;
  if (options.logger !== undefined) {
    logger = options.logger;
  } else {
    ownedLogger = createStderrLogger(io.stderr, options.logLevel ?? 'info');
    logger = ownedLogger;
  }

  const configuredValues: readonly ConfiguredValue[] =
    options.httpToken !== undefined && options.httpToken.length > 0
      ? [
          ...loaded.configuredValues,
          {
            server: 'wicket',
            setting: 'env',
            name: 'WICKET_HTTP_TOKEN',
            variables: ['WICKET_HTTP_TOKEN'],
            value: options.httpToken,
          },
        ]
      : loaded.configuredValues;

  const redactor = createRedactorFromConfig(effectiveConfig, configuredValues);
  ownedLogger?.attachRedactor(redactor);

  for (const warning of loaded.warnings) {
    logger.log('warn', warning);
  }
  for (const warning of redactor.warnings) {
    logger.log('warn', warning);
  }
  if (redactor.registeredSecretNames.length > 0) {
    // Log secret variable/setting names only, never values (design 6.9).
    logger.log('info', 'registered known secret names for redaction', {
      names: [...redactor.registeredSecretNames],
    });
  }

  const hasher = createDefinitionHasher();
  const schemaValidator = createSchemaValidator({
    maxArrayItems: effectiveConfig.limits.maxArrayItems,
    maxObjectKeys: effectiveConfig.limits.maxObjectKeys,
  });

  const pathInspector = createFsPathInspector();
  const sqlParser: SqlWorkerParser = createSqlWorkerParser({
    onOutput: (stream, chunk) => {
      logger.log('debug', 'sql worker output', { stream, output: chunk.slice(0, 256) });
    },
  });

  const policy = createPolicyEngine(
    { defaults: effectiveConfig.defaults, rules: effectiveConfig.rules },
    { validators: createConditionValidators({ pathInspector, sqlParser }) },
  );

  warnUnmatchedSelectors(effectiveConfig, pinStore, logger);

  const auditWriter = createAuditWriter({
    auditDir: paths.auditDir,
    hmacKeyPath: paths.hmacKeyPath,
    config: effectiveConfig.audit,
    redactor,
  });
  const trackingAudit = createTrackingAuditWriter(auditWriter);

  const definitionCache = new DefinitionCache({
    cacheDir: paths.cacheDir,
    hasher,
    logger,
  });

  const eraCache = new EraCache({
    cachePath: paths.eraCachePath,
    logger,
  });

  // Closed-over reference so UpstreamManager's onVerify forwards snapshots to WicketCatalog.
  const catalogRef: { current: WicketCatalog | undefined } = { current: undefined };

  const upstreamManager = new UpstreamManager({
    servers: effectiveConfig.servers,
    hasher,
    eraCache,
    refreshMs: options.upstreamOptions?.refreshMs ?? effectiveConfig.lock.refreshMs,
    maxMessageBytes: effectiveConfig.limits.maxResultBytes + JSON_RPC_ENVELOPE_OVERHEAD_BYTES,
    baseEnv: io.env,
    cwd: paths.cwd,
    jsonSchemaValidator: new AjvJsonSchemaValidator(createRe2Ajv()),
    logger,
    redactor,
    onVerify: (snapshot) => catalogRef.current?.verifySnapshot(snapshot),
    ...(options.upstreamOptions?.probeTimeoutMs !== undefined
      ? { probeTimeoutMs: options.upstreamOptions.probeTimeoutMs }
      : {}),
    ...(options.upstreamOptions?.stdinGraceMs !== undefined
      ? { stdinGraceMs: options.upstreamOptions.stdinGraceMs }
      : {}),
    ...(options.upstreamOptions?.termGraceMs !== undefined ? { termGraceMs: options.upstreamOptions.termGraceMs } : {}),
    ...(options.upstreamOptions?.killWaitMs !== undefined ? { killWaitMs: options.upstreamOptions.killWaitMs } : {}),
    ...(options.upstreamOptions?.baseBackoffMs !== undefined
      ? { baseBackoffMs: options.upstreamOptions.baseBackoffMs }
      : {}),
    ...(options.upstreamOptions?.maxBackoffMs !== undefined
      ? { maxBackoffMs: options.upstreamOptions.maxBackoffMs }
      : {}),
    ...(options.upstreamOptions?.circuitOpenMs !== undefined
      ? { circuitOpenMs: options.upstreamOptions.circuitOpenMs }
      : {}),
  });

  // Constructing WicketCatalog synchronously loads all verified cached definitions
  // (including surface.expose tools in search mode) before SurfaceBuilder runs.
  const catalog = new WicketCatalog({
    servers: effectiveConfig.servers,
    surface: effectiveConfig.surface,
    lock: effectiveConfig.lock,
    pinStore,
    hasher,
    schemaValidator,
    policy,
    cache: definitionCache,
    upstream: upstreamManager,
    logger,
  });
  catalogRef.current = catalog;

  const sessionApprovals = createSessionApprovals();
  const nonceStore: NonceStore = createNonceStore({ ttlMs: effectiveConfig.confirm.timeoutMs });

  const pipeline = createCallPipeline({
    config: effectiveConfig,
    catalog,
    upstream: upstreamManager,
    policy,
    schemaValidator,
    redactor,
    audit: trackingAudit,
    hasher,
    sessionApprovals,
    nonceStore,
    logger,
    ...(options.headless === true ? { headless: true } : {}),
  });

  const signer = createConfirmStateSigner({
    timeoutMs: effectiveConfig.confirm.timeoutMs,
    audit: trackingAudit,
    logger,
  });

  const proxyDeps: WicketProxyDeps = {
    surface: effectiveConfig.surface,
    servers: effectiveConfig.servers,
    confirm: effectiveConfig.confirm,
    catalog,
    pipeline,
    audit: trackingAudit,
    signer,
    upstreamStatus: upstreamManager,
    logger,
    ...(options.headless === true ? { headless: true } : {}),
    outcomeWriteFailures: trackingAudit.outcomeFailures,
    hasConfirmPolicy: policyCanConfirm(effectiveConfig),
  };

  let closePromise: Promise<void> | undefined;
  const close = async (): Promise<void> => {
    if (closePromise !== undefined) return closePromise;
    closePromise = (async () => {
      try {
        catalog.dispose();
      } catch {
        // Continue tearing down remaining resources.
      }
      try {
        pipeline.dispose();
      } catch {
        // Continue tearing down remaining resources.
      }
      try {
        nonceStore.dispose();
      } catch {
        // Continue tearing down remaining resources.
      }
      try {
        await upstreamManager.closeAll();
      } catch {
        // Continue tearing down remaining resources.
      }
      try {
        await sqlParser.close();
      } catch {
        // Continue tearing down remaining resources.
      }
      try {
        await auditWriter.close();
      } catch {
        // Best effort during shutdown.
      }
    })();
    return closePromise;
  };

  return {
    config: effectiveConfig,
    paths,
    logger,
    redactor,
    hasher,
    schemaValidator,
    policy,
    definitionCache,
    eraCache,
    upstreamManager,
    catalog,
    auditWriter,
    pipeline,
    proxyDeps,
    outcomeWriteFailures: trackingAudit.outcomeFailures,
    close,
  };
}

export interface ComposeLockOptions {
  readonly loaded: LoadedConfig;
  readonly io: CommandIo;
  readonly logLevel?: LogLevel;
  readonly logger?: Logger;
  readonly paths?: ComposePathOverrides;
  readonly upstreamOptions?: UpstreamTimingOverrides;
}

export interface ComposedLockRuntime {
  readonly paths: ResolvedComposePaths;
  readonly logger: Logger;
  readonly redactor: WicketRedactor;
  readonly hasher: DefinitionHasher;
  readonly schemaValidator: SchemaValidator;
  readonly definitionCache: DefinitionCache;
  readonly eraCache: EraCache;
  readonly upstreamManager: UpstreamManager;
  close(): Promise<void>;
}

/** Builds shared singletons for `mcp-wicket lock` (no policy engine, SQL worker, or audit writer needed). */
export function composeLockRuntime(options: ComposeLockOptions): ComposedLockRuntime {
  const { loaded, io } = options;
  const paths = resolveComposePaths(loaded, io, options.paths);
  let ownedLogger: StderrLogger | undefined;
  let logger: Logger;
  if (options.logger !== undefined) {
    logger = options.logger;
  } else {
    ownedLogger = createStderrLogger(io.stderr, options.logLevel ?? 'warn');
    logger = ownedLogger;
  }

  const redactor = createRedactorFromConfig(loaded.config, loaded.configuredValues);
  ownedLogger?.attachRedactor(redactor);

  const hasher = createDefinitionHasher();
  const schemaValidator = createSchemaValidator({
    maxArrayItems: loaded.config.limits.maxArrayItems,
    maxObjectKeys: loaded.config.limits.maxObjectKeys,
  });

  const definitionCache = new DefinitionCache({
    cacheDir: paths.cacheDir,
    hasher,
    logger,
  });

  const eraCache = new EraCache({
    cachePath: paths.eraCachePath,
    logger,
  });

  const upstreamManager = new UpstreamManager({
    servers: loaded.config.servers,
    hasher,
    eraCache,
    // Disable background refresh polling during short-lived lock probes.
    refreshMs: 0,
    maxMessageBytes: loaded.config.limits.maxResultBytes + JSON_RPC_ENVELOPE_OVERHEAD_BYTES,
    baseEnv: io.env,
    cwd: paths.cwd,
    jsonSchemaValidator: new AjvJsonSchemaValidator(createRe2Ajv()),
    logger,
    redactor,
    ...(options.upstreamOptions?.probeTimeoutMs !== undefined
      ? { probeTimeoutMs: options.upstreamOptions.probeTimeoutMs }
      : {}),
    ...(options.upstreamOptions?.stdinGraceMs !== undefined
      ? { stdinGraceMs: options.upstreamOptions.stdinGraceMs }
      : {}),
    ...(options.upstreamOptions?.termGraceMs !== undefined ? { termGraceMs: options.upstreamOptions.termGraceMs } : {}),
    ...(options.upstreamOptions?.killWaitMs !== undefined ? { killWaitMs: options.upstreamOptions.killWaitMs } : {}),
  });

  let closePromise: Promise<void> | undefined;
  const close = async (): Promise<void> => {
    if (closePromise !== undefined) return closePromise;
    closePromise = upstreamManager.closeAll().catch(() => undefined);
    return closePromise;
  };

  return {
    paths,
    logger,
    redactor,
    hasher,
    schemaValidator,
    definitionCache,
    eraCache,
    upstreamManager,
    close,
  };
}
