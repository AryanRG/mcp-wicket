/**
 * `mcp-wicket serve` command (design 4.2, 4.3, 5.2, 5.7, 5.8, 6.7, 6.11). LANE A.
 *
 * Starts the MCP proxy over stdio (default) or loopback-only Streamable HTTP.
 * Validates config, lockfile, required server launch pins, and HTTP bearer token
 * up front. Starts the client-facing server before background upstream warmup so
 * MCP clients never block on slow upstreams during initialize/discover.
 */
import { resolve } from 'node:path';
import type { Readable, Writable } from 'node:stream';

import type { Transport } from '@modelcontextprotocol/server';

import { ConfigError, createConfigLoader } from '../config/index.js';
import type { CommandIo, CommandModule, ExitCode } from '../contracts/cli.js';
import type { LoadedConfig } from '../contracts/config.js';
import { WicketError } from '../contracts/errors.js';
import type { PinStore } from '../contracts/ports.js';
import {
  createDefinitionHasher,
  createPinStore,
  escapeForTerminal,
  LockfileError,
  readLockfileFile,
  verifyServerLaunchPin,
} from '../integrity/index.js';
import { MIN_HTTP_TOKEN_LENGTH, protocolStdout, serveWicketStdio, startWicketHttpServer } from '../proxy/index.js';
import type { WicketHttpServerHandle } from '../proxy/index.js';
import { composeServeRuntime, resolveComposePaths } from './compose.js';
import type { ComposePathOverrides, LogLevel, UpstreamTimingOverrides } from './compose.js';
import { commandSpec, moduleOptions } from './options.js';

const HTTP_TOKEN_ENV_VAR = 'WICKET_HTTP_TOKEN';

export interface ServeCommandContext {
  readonly paths?: ComposePathOverrides;
  readonly upstreamOptions?: UpstreamTimingOverrides;
  /** Override stdio input stream (primarily for unit/integration tests). */
  readonly input?: Readable;
  /** Override stdio protocol output stream (defaults to saved protocolStdout()). */
  readonly output?: Writable;
  /** Override stdio transport (primarily for unit tests). */
  readonly transport?: Transport;
  /** Invoked once the HTTP server is listening (useful with `--port 0` in tests). */
  readonly onHttpListening?: (handle: WicketHttpServerHandle) => void;
  /** Invoked once the stdio server has been started (useful in tests). */
  readonly onStdioStarted?: () => void;
}

function isTransportMode(value: unknown): value is 'stdio' | 'http' {
  return value === 'stdio' || value === 'http';
}

function isSurfaceMode(value: unknown): value is 'search' | 'direct' {
  return value === 'search' || value === 'direct';
}

function isLogLevel(value: unknown): value is LogLevel {
  return value === 'error' || value === 'warn' || value === 'info' || value === 'debug';
}

/** Runs `mcp-wicket serve`. Exported for direct testing with isolated streams and paths. */
export async function runServe(
  options: Readonly<Record<string, unknown>>,
  io: CommandIo,
  context: ServeCommandContext = {},
): Promise<ExitCode> {
  const cwd = resolve(context.paths?.cwd ?? process.cwd());
  const configOpt = options['config'] ?? 'wicket.yaml';
  const transportOpt = options['transport'] ?? 'stdio';
  const surfaceOpt = options['surface'];
  const portOpt = options['port'] ?? 7717;
  const headless = options['headless'] === true;
  const logLevelOpt = options['logLevel'];

  if (typeof configOpt !== 'string' || configOpt.length === 0) {
    io.stderr('mcp-wicket serve: --config requires a file path\n');
    return 2;
  }
  if (!isTransportMode(transportOpt)) {
    io.stderr('mcp-wicket serve: --transport must be "stdio" or "http"\n');
    return 2;
  }
  if (surfaceOpt !== undefined && !isSurfaceMode(surfaceOpt)) {
    io.stderr('mcp-wicket serve: --surface must be "search" or "direct"\n');
    return 2;
  }
  if (typeof portOpt !== 'number' || !Number.isInteger(portOpt) || portOpt < 0 || portOpt > 65535) {
    io.stderr('mcp-wicket serve: --port must be an integer between 0 and 65535\n');
    return 2;
  }
  if (logLevelOpt !== undefined && !isLogLevel(logLevelOpt)) {
    io.stderr('mcp-wicket serve: --log-level must be error, warn, info, or debug\n');
    return 2;
  }

  let httpToken: string | undefined;
  if (transportOpt === 'http') {
    const rawToken = io.env[HTTP_TOKEN_ENV_VAR];
    if (typeof rawToken !== 'string' || rawToken.length < MIN_HTTP_TOKEN_LENGTH) {
      io.stderr(
        `mcp-wicket serve: HTTP mode requires ${HTTP_TOKEN_ENV_VAR} in the environment with at least ${String(MIN_HTTP_TOKEN_LENGTH)} characters.\n`,
      );
      return 2;
    }
    httpToken = rawToken;
  }

  let loaded: LoadedConfig;
  try {
    loaded = await createConfigLoader().load(resolve(cwd, configOpt), io.env);
  } catch (error) {
    if (error instanceof ConfigError) {
      io.stderr(`mcp-wicket serve: ${error.message}\n`);
      return 2;
    }
    throw error;
  }

  const paths = resolveComposePaths(loaded, io, context.paths);
  let pinStore: PinStore;
  try {
    const pinnedServers = await readLockfileFile(paths.lockfilePath);
    pinStore = createPinStore(pinnedServers);
  } catch (error) {
    if (error instanceof LockfileError) {
      if (error.code === 'NOT_FOUND') {
        if (loaded.config.lock.required) {
          io.stderr(
            `mcp-wicket serve: lockfile not found at ${escapeForTerminal(paths.lockfilePath)}\n` +
              `Run "mcp-wicket lock --config ${escapeForTerminal(loaded.path)}" to pin upstream tool definitions.\n`,
          );
          return 4;
        }
        pinStore = createPinStore(new Map());
      } else {
        io.stderr(`mcp-wicket serve: invalid lockfile (${error.code}): ${escapeForTerminal(error.message)}\n`);
        return 4;
      }
    } else {
      throw error;
    }
  }

  // Required servers must be pinned and match launch settings when lock.required && on_change=block (design 6.7).
  if (loaded.config.lock.required && loaded.config.lock.onChange === 'block') {
    const hasher = createDefinitionHasher();
    for (const [serverId, serverConfig] of loaded.config.servers) {
      if (!serverConfig.required) continue;
      const pinned = pinStore.server(serverId);
      if (pinned === undefined) {
        io.stderr(
          `mcp-wicket serve: required server "${serverId}" is not in the lockfile.\n` +
            `Run "mcp-wicket lock --config ${escapeForTerminal(loaded.path)}" to pin it.\n`,
        );
        return 4;
      }
      if (!verifyServerLaunchPin(pinned, serverConfig, hasher)) {
        io.stderr(
          `mcp-wicket serve: launch settings for required server "${serverId}" changed since the lockfile was written.\n` +
            `Run "mcp-wicket lock --config ${escapeForTerminal(loaded.path)}" to review and update.\n`,
        );
        return 4;
      }
    }
  }

  const runtime = composeServeRuntime({
    loaded,
    pinStore,
    io,
    ...(surfaceOpt !== undefined ? { surfaceOverride: surfaceOpt } : {}),
    headless,
    ...(httpToken !== undefined ? { httpToken } : {}),
    ...(logLevelOpt !== undefined ? { logLevel: logLevelOpt } : {}),
    ...(context.paths !== undefined ? { paths: context.paths } : {}),
    ...(context.upstreamOptions !== undefined ? { upstreamOptions: context.upstreamOptions } : {}),
  });

  const shutdownController = new AbortController();
  let exitCode: ExitCode = 0;
  let resolveDone: () => void = () => undefined;
  const donePromise = new Promise<void>((resolvePromise) => {
    resolveDone = resolvePromise;
  });

  let shuttingDown = false;
  const triggerShutdown = (code?: ExitCode): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    if (code !== undefined) {
      exitCode = code;
    }
    shutdownController.abort();
    resolveDone();
  };

  const onSignalAbort = (): void => {
    triggerShutdown(0);
  };

  if (io.signal.aborted) {
    await runtime.close();
    return 0;
  }
  io.signal.addEventListener('abort', onSignalAbort, { once: true });

  const startUpstreamsInBackground = (): void => {
    for (const [serverId, serverConfig] of runtime.config.servers) {
      if (serverConfig.start !== 'eager') continue;
      void runtime.upstreamManager.connect(serverId, shutdownController.signal).catch((error: unknown) => {
        if (shutdownController.signal.aborted) return;
        if (error instanceof WicketError && error.code === 'UPSTREAM_AUTH_REQUIRED') {
          io.stderr(`${error.message}\n`);
        } else {
          runtime.logger.log('warn', 'eager upstream start failed', {
            server: serverId,
            code: error instanceof WicketError ? error.code : 'UNKNOWN',
          });
        }
        if (serverConfig.required) {
          io.stderr(`mcp-wicket serve: required upstream "${serverId}" failed to start.\n`);
          triggerShutdown(3);
        }
      });
    }
    runtime.catalog.startBackgroundLoading(shutdownController.signal);
  };

  if (transportOpt === 'stdio') {
    const input = context.transport === undefined ? (context.input ?? process.stdin) : undefined;
    const stdioHandle = serveWicketStdio({
      deps: runtime.proxyDeps,
      ...(context.transport !== undefined
        ? { transport: context.transport }
        : {
            ...(input !== undefined ? { input } : {}),
            output: context.output ?? protocolStdout(),
          }),
      onInputEnd: () => {
        triggerShutdown(0);
      },
    });

    context.onStdioStarted?.();

    // Start eager upstreams and uncached catalog warmup only AFTER the stdio server
    // is ready to answer server/discover and initialize (design 5.2, 5.7).
    startUpstreamsInBackground();

    if (input !== undefined && input.readableEnded) {
      triggerShutdown(0);
    }

    try {
      await Promise.race([donePromise, stdioHandle.closed]);
    } finally {
      io.signal.removeEventListener('abort', onSignalAbort);
      shutdownController.abort();
      await stdioHandle.close().catch(() => undefined);
      await runtime.close();
    }

    return exitCode;
  }

  // Loopback-only Streamable HTTP mode (design 4.3, 6.11).
  let httpHandle: WicketHttpServerHandle;
  try {
    httpHandle = await startWicketHttpServer({
      deps: runtime.proxyDeps,
      port: portOpt,
      token: httpToken ?? '',
    });
  } catch (error) {
    io.signal.removeEventListener('abort', onSignalAbort);
    shutdownController.abort();
    await runtime.close();
    if (error instanceof RangeError) {
      io.stderr(`mcp-wicket serve: ${escapeForTerminal(error.message)}\n`);
      return 2;
    }
    const detail = error instanceof Error ? escapeForTerminal(error.message) : 'failed to bind HTTP server';
    io.stderr(`mcp-wicket serve: could not start HTTP server on 127.0.0.1:${String(portOpt)}: ${detail}\n`);
    return 70;
  }

  // Print listening URL to stderr only; never print the bearer token (design 4.3, 6.11).
  io.stderr(`mcp-wicket serve: listening on ${httpHandle.url.toString()} (surface: ${runtime.config.surface.mode})\n`);
  context.onHttpListening?.(httpHandle);

  startUpstreamsInBackground();

  try {
    await donePromise;
  } finally {
    io.signal.removeEventListener('abort', onSignalAbort);
    shutdownController.abort();
    await httpHandle.close().catch(() => undefined);
    await runtime.close();
  }

  return exitCode;
}

const spec = commandSpec('serve');

export const command: CommandModule = {
  name: spec.name,
  summary: spec.summary,
  options: moduleOptions('serve'),
  run: (options, io) => runServe(options, io),
};
