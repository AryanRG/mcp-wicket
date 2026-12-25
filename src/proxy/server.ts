/**
 * Client-facing MCP proxy Server factory and stdio runner
 * (docs/design.md sections 5.1-5.5, 5.8, 5.9, 6.8; M0 Spikes #1, #2, #4).
 *
 * Architectural invariants:
 * - Only CallPipeline calls an upstream tool. This module never imports or
 *   invokes UpstreamCaller.
 * - The server factory is cheap and side-effect-free. It binds handlers to
 *   pre-built singletons passed in WicketProxyDeps. Closing a Server instance
 *   (such as a discarded serveStdio probe instance) NEVER closes any singleton.
 * - Stdio shutdown is triggered by client stdin EOF (or explicit handle.close),
 *   never by a server instance's onclose callback.
 */
import type { Readable, Writable } from 'node:stream';

import { CLIENT_CAPABILITIES_META_KEY, CLIENT_INFO_META_KEY, Server } from '@modelcontextprotocol/server';
import type {
  CallToolResult,
  ClientCapabilities,
  Implementation,
  InputRequiredResult,
  McpRequestContext,
  McpServerFactory,
  SdkLogger,
  ServerContext,
  Transport,
} from '@modelcontextprotocol/server';
import { StdioServerTransport, serveStdio } from '@modelcontextprotocol/server/stdio';

import type { QuarantinedToolInfo, DescribeResult } from '../catalog/index.js';
import type { SearchQueryOptions, SearchResult } from '../catalog/search.js';
import type { ConfirmConfig, ServerConfig, SurfaceConfig } from '../contracts/config.js';
import type { ConfirmStateSigner } from '../contracts/confirm.js';
import { WicketError } from '../contracts/errors.js';
import type { AuditWriter, CallPipeline, CallTarget, Catalog, Logger } from '../contracts/ports.js';
import type { ProgressUpdate } from '../contracts/types.js';
import { VERSION } from '../version.js';
import { buildConfirmInputRequired, extractConfirmReply } from './confirm-state.js';
import {
  META_TOOL_CALL,
  META_TOOL_DESCRIBE,
  META_TOOL_SEARCH,
  META_TOOL_STATUS,
  handleWicketDescribe,
  handleWicketSearch,
  handleWicketStatus,
  parseWicketCallArgs,
} from './meta-tools.js';
import type { ApprovalAvailabilityMode, UpstreamStatusProvider } from './meta-tools.js';
import { protocolStdout } from './stdout-guard.js';
import {
  SurfaceBuilder,
  buildWicketInstructions,
  formatRefusalResult,
  formatUpstreamResult,
  supportsToolListChanged,
} from './surface.js';
import type { SurfaceCatalogView } from './surface.js';

export const DEFAULT_CONFIRM_MAX_ROUNDS = 4;

/** Narrow read-only catalog interface satisfied directly by WicketCatalog. */
export interface ProxyCatalog extends Catalog, SurfaceCatalogView {
  search(query: string, options?: Pick<SearchQueryOptions, 'server' | 'limit'>): SearchResult;
  describe(ids: readonly string[]): DescribeResult;
  quarantinedTools(): readonly QuarantinedToolInfo[];
}

/** Singleton dependencies constructed once at startup and shared across Server instances. */
export interface WicketProxyDeps {
  readonly surface: SurfaceConfig;
  readonly servers: ReadonlyMap<string, ServerConfig>;
  readonly confirm: ConfirmConfig;
  readonly catalog: ProxyCatalog;
  readonly pipeline: CallPipeline;
  readonly audit: AuditWriter;
  readonly signer: ConfirmStateSigner<ServerContext>;
  readonly upstreamStatus?: UpstreamStatusProvider;
  readonly logger?: Logger;
  readonly headless?: boolean;
  readonly version?: string;
  readonly outcomeWriteFailures?: () => number;
  /** True if any rule or default can require confirmation (for the one-time warning in design 6.8). */
  readonly hasConfirmPolicy?: boolean;
}

export interface ServerFactoryHooks {
  readonly onServerCreated?: (server: Server, era: 'modern' | 'legacy') => void;
  readonly onServerClosed?: (server: Server, era: 'modern' | 'legacy') => void;
}

export interface ServeWicketStdioOptions {
  readonly deps: WicketProxyDeps;
  /** Client input stream (defaults to process.stdin). */
  readonly input?: Readable;
  /** Protocol output stream (defaults to protocolStdout() from stdout-guard). */
  readonly output?: Writable;
  /** Optional custom transport (overrides input/output when provided). */
  readonly transport?: Transport;
  /** Invoked when the client stdin reaches EOF (never on discarded probe instance close). */
  readonly onInputEnd?: () => void | Promise<void>;
  readonly maxBufferSize?: number;
  readonly hooks?: ServerFactoryHooks;
}

export interface WicketStdioHandle {
  /** Resolves once the stdio server has been closed. */
  readonly closed: Promise<void>;
  /** Closes the stdio server handle and unsubscribes catalog listeners. Never closes singletons. */
  close(): Promise<void>;
}

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Checks whether a client declared form elicitation support (design 6.8).
 * Matches the SDK capability gate: either `elicitation.form` is declared, or a
 * bare `elicitation: {}` (with neither `form` nor `url`) implies form support.
 */
export function clientSupportsFormElicitation(capabilities: ClientCapabilities | undefined): boolean {
  const elicitation = capabilities?.elicitation;
  if (!isPlainRecord(elicitation)) return false;
  if (isPlainRecord(elicitation['form'])) return true;
  return elicitation['form'] === undefined && elicitation['url'] === undefined;
}

function extractClientCapabilities(
  server: Server,
  ctx: ServerContext,
  era: 'modern' | 'legacy',
): ClientCapabilities | undefined {
  if (era === 'modern') {
    const envelope = ctx.mcpReq.envelope as Readonly<Record<string, unknown>> | undefined;
    const raw = envelope?.[CLIENT_CAPABILITIES_META_KEY];
    if (isPlainRecord(raw)) {
      return raw as ClientCapabilities;
    }
  }
  return server.getClientCapabilities();
}

function extractClientInfo(
  server: Server,
  ctx: ServerContext,
  era: 'modern' | 'legacy',
): { readonly name: string; readonly version?: string } | undefined {
  let raw: Implementation | undefined;
  if (era === 'modern') {
    const envelope = ctx.mcpReq.envelope as Readonly<Record<string, unknown>> | undefined;
    const candidate = envelope?.[CLIENT_INFO_META_KEY];
    if (isPlainRecord(candidate) && typeof candidate['name'] === 'string') {
      raw = candidate as Implementation;
    }
  }
  if (raw === undefined) {
    raw = server.getClientVersion();
  }
  if (raw === undefined || typeof raw.name !== 'string') {
    return undefined;
  }
  return typeof raw.version === 'string' ? { name: raw.name, version: raw.version } : { name: raw.name };
}

function resolveApprovalAvailability(
  transport: 'stdio' | 'http',
  era: 'modern' | 'legacy',
  capabilities: ClientCapabilities | undefined,
  headless: boolean,
): { readonly canConfirm: boolean; readonly mode: ApprovalAvailabilityMode } {
  if (headless) {
    return { canConfirm: false, mode: 'headless' };
  }
  if (transport === 'http' && era === 'legacy') {
    return { canConfirm: false, mode: 'stateless_http' };
  }
  if (clientSupportsFormElicitation(capabilities)) {
    return { canConfirm: true, mode: 'supported' };
  }
  return { canConfirm: false, mode: 'no_client_capability' };
}

/** Adapts Wicket's Logger port to the SDK's SdkLogger interface without touching console or stdout. */
export function createProxySdkLogger(logger: Logger | undefined): SdkLogger {
  const emit = (level: 'warn' | 'debug', args: readonly unknown[]): void => {
    if (logger === undefined) return;
    const summary = args
      .map((item) => (typeof item === 'string' ? item : item instanceof Error ? item.name : typeof item))
      .join(' ');
    logger.log(level, 'mcp-sdk', { detail: summary.slice(0, 256) });
  };
  return {
    warn: (...args) => emit('warn', args),
    debug: (...args) => emit('debug', args),
  };
}

/**
 * Builds a cheap, side-effect-free McpServerFactory backed by singleton deps
 * (design 5.2, M0 Spike #1).
 *
 * Closing a produced Server instance (including a discarded probe instance)
 * never closes any singleton in deps.
 */
export function createWicketServerFactory(
  deps: WicketProxyDeps,
  transport: 'stdio' | 'http',
  hooks?: ServerFactoryHooks,
): McpServerFactory {
  const surface = new SurfaceBuilder(deps.surface, deps.catalog);
  const instructions = buildWicketInstructions(deps.surface.mode, deps.servers);
  const headless = deps.headless === true;
  const version = deps.version ?? VERSION;
  let warnedNoConfirm = false;

  const maybeWarnNoConfirm = (canConfirm: boolean, mode: ApprovalAvailabilityMode): void => {
    if (canConfirm || warnedNoConfirm || deps.hasConfirmPolicy !== true) return;
    warnedNoConfirm = true;
    deps.logger?.log('warn', 'client cannot show confirmation prompts; calls that match no allow rule will be denied', {
      mode,
      transport,
    });
  };

  return (requestCtx: McpRequestContext): Server => {
    const era = requestCtx.era;
    const listChanged = supportsToolListChanged(deps.surface.mode, transport, era);

    const server = new Server(
      { name: 'mcp-wicket', version },
      {
        capabilities: {
          tools: { listChanged },
        },
        instructions,
        requestState: {
          verify: (state, ctx) => deps.signer.verify(state, ctx),
        },
        inputRequired: {
          maxRounds: DEFAULT_CONFIRM_MAX_ROUNDS,
          roundTimeoutMs: deps.confirm.timeoutMs,
          legacyShim: transport === 'stdio',
        },
      },
    );

    hooks?.onServerCreated?.(server, era);

    server.oninitialized = () => {
      if (era === 'legacy' && transport === 'stdio') {
        const approval = resolveApprovalAvailability(transport, era, server.getClientCapabilities(), headless);
        maybeWarnNoConfirm(approval.canConfirm, approval.mode);
      }
    };

    server.onclose = () => {
      // Never close any singleton here: serveStdio also closes discarded probe instances.
      hooks?.onServerClosed?.(server, era);
    };

    server.setRequestHandler('tools/list', async (_request, serverCtx) => ({
      tools: await surface.listToolsWhenReady(serverCtx.mcpReq.signal),
    }));

    const executeThroughPipeline = async (
      target: CallTarget,
      args: unknown,
      serverCtx: ServerContext,
      canConfirm: boolean,
      client: { readonly name: string; readonly version?: string } | undefined,
    ): Promise<CallToolResult | InputRequiredResult> => {
      const rawConfirmation = extractConfirmReply(serverCtx);
      const confirmation =
        rawConfirmation !== undefined && transport === 'http' && rawConfirmation.state.allowSessionPermitted
          ? {
              ...rawConfirmation,
              state: { ...rawConfirmation.state, allowSessionPermitted: false },
            }
          : rawConfirmation;
      const progressToken = serverCtx.mcpReq._meta?.progressToken;
      const onProgress =
        progressToken !== undefined
          ? (update: ProgressUpdate): void => {
              void serverCtx.mcpReq
                .notify({
                  method: 'notifications/progress',
                  params: {
                    progressToken,
                    progress: update.progress,
                    ...(update.total !== undefined ? { total: update.total } : {}),
                    ...(update.message !== undefined ? { message: update.message } : {}),
                  },
                })
                .catch(() => undefined);
            }
          : undefined;

      try {
        const outcome = await deps.pipeline.execute({
          target,
          args,
          connection: {
            transport,
            canConfirm,
            ...(client !== undefined ? { client } : {}),
          },
          ...(confirmation !== undefined ? { confirmation } : {}),
          signal: serverCtx.mcpReq.signal,
          ...(onProgress !== undefined ? { onProgress } : {}),
        });

        switch (outcome.kind) {
          case 'result':
            return formatUpstreamResult(outcome.result);
          case 'refused':
            return formatRefusalResult(outcome.code, outcome.message, outcome.receipt);
          case 'needs_confirmation': {
            const prompt =
              transport === 'http' &&
              (outcome.prompt.state.allowSessionPermitted || outcome.prompt.choices.includes('allow_session'))
                ? {
                    ...outcome.prompt,
                    choices: outcome.prompt.choices.filter((choice) => choice !== 'allow_session'),
                    state: { ...outcome.prompt.state, allowSessionPermitted: false },
                  }
                : outcome.prompt;
            return await buildConfirmInputRequired(prompt, deps.signer, serverCtx);
          }
        }
      } catch (error) {
        deps.logger?.log('error', 'unexpected error from call pipeline', {
          error: error instanceof Error ? error.name : 'unknown',
        });
        if (error instanceof WicketError) {
          return formatRefusalResult(error.code, `Blocked by mcp-wicket (${error.code}): Call could not be completed.`);
        }
        return formatRefusalResult(
          'POLICY_DENIED',
          'Blocked by mcp-wicket (POLICY_DENIED): Internal error while evaluating call.',
        );
      }
    };

    server.setRequestHandler('tools/call', async (request, serverCtx) => {
      const name = request.params.name;
      const rawArgs = request.params.arguments;
      const clientCaps = extractClientCapabilities(server, serverCtx, era);
      const clientInfo = extractClientInfo(server, serverCtx, era);
      const approval = resolveApprovalAvailability(transport, era, clientCaps, headless);

      maybeWarnNoConfirm(approval.canConfirm, approval.mode);

      // Exact matching only: never trim, lowercase, or normalize tool names.
      if (name === META_TOOL_STATUS) {
        return handleWicketStatus(rawArgs, {
          version,
          surfaceMode: deps.surface.mode,
          servers: deps.servers,
          confirm: deps.confirm,
          catalog: deps.catalog,
          ...(deps.upstreamStatus !== undefined ? { upstreamStatus: deps.upstreamStatus } : {}),
          approvalsAvailable: approval.canConfirm,
          approvalMode: approval.mode,
          ...(deps.outcomeWriteFailures !== undefined ? { outcomeWriteFailures: deps.outcomeWriteFailures() } : {}),
        });
      }

      if (deps.surface.mode === 'search') {
        if (name === META_TOOL_SEARCH) {
          return handleWicketSearch(rawArgs, deps.catalog);
        }
        if (name === META_TOOL_DESCRIBE) {
          return handleWicketDescribe(rawArgs, deps.catalog);
        }
        if (name === META_TOOL_CALL) {
          const parsed = parseWicketCallArgs(rawArgs);
          if (!parsed.ok) {
            return parsed.result;
          }
          return executeThroughPipeline(
            { kind: 'canonical', id: parsed.tool },
            parsed.args,
            serverCtx,
            approval.canConfirm,
            clientInfo,
          );
        }
      }

      return executeThroughPipeline(
        { kind: 'exposed', name },
        rawArgs === undefined ? {} : rawArgs,
        serverCtx,
        approval.canConfirm,
        clientInfo,
      );
    });

    return server;
  };
}

/**
 * Serves MCP over stdio using serveStdio({ legacy: 'serve', transport })
 * (design 5.2, 5.8, 5.9; M0 Spikes #1, #2, #4).
 *
 * Listens for client stdin EOF separately from server.onclose so discarded
 * probe instances never trigger shutdown. Wires catalog.onVisibleChange to
 * sendToolListChanged() on the direct surface only.
 */
export function serveWicketStdio(options: ServeWicketStdioOptions): WicketStdioHandle {
  const { deps } = options;
  const activeServers = new Set<Server>();

  const factory = createWicketServerFactory(deps, 'stdio', {
    onServerCreated: (server, era) => {
      activeServers.add(server);
      options.hooks?.onServerCreated?.(server, era);
    },
    onServerClosed: (server, era) => {
      activeServers.delete(server);
      options.hooks?.onServerClosed?.(server, era);
    },
  });

  const input = options.transport === undefined ? (options.input ?? process.stdin) : undefined;
  const transport =
    options.transport ??
    new StdioServerTransport(
      input,
      options.output ?? protocolStdout(),
      options.maxBufferSize !== undefined ? { maxBufferSize: options.maxBufferSize } : undefined,
    );

  const stdioHandle = serveStdio(factory, {
    legacy: 'serve',
    transport,
    onerror: (error) => {
      deps.logger?.log('warn', 'stdio server error', { error: error.name });
    },
  });

  const unsubscribeCatalog =
    deps.surface.mode === 'direct'
      ? deps.catalog.onVisibleChange(() => {
          for (const server of [...activeServers]) {
            void server.sendToolListChanged().catch(() => undefined);
          }
        })
      : undefined;

  let resolveClosed: () => void = () => undefined;
  const closed = new Promise<void>((resolve) => {
    resolveClosed = resolve;
  });

  let closingPromise: Promise<void> | undefined;

  const close = async (): Promise<void> => {
    if (closingPromise !== undefined) return closingPromise;
    closingPromise = (async () => {
      if (input !== undefined) {
        input.off('end', handleInputEnd);
      }
      unsubscribeCatalog?.();
      activeServers.clear();
      try {
        await stdioHandle.close();
      } finally {
        resolveClosed();
      }
    })();
    return closingPromise;
  };

  const handleInputEnd = (): void => {
    void close()
      .then(() => options.onInputEnd?.())
      .catch((error: unknown) => {
        deps.logger?.log('error', 'error during stdio EOF shutdown', {
          error: error instanceof Error ? error.name : 'unknown',
        });
      });
  };

  if (input !== undefined) {
    input.once('end', handleInputEnd);
  }

  return {
    closed,
    close,
  };
}
