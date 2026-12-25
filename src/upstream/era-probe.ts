/**
 * Protocol-era probing for upstream stdio and HTTP servers (design 5.2).
 *
 * Stdio sessions MUST NOT use SDK `mode: 'auto'` on wicket's transport.
 * Instead, `probeStdioEra` spawns a disposable child in its own process group,
 * classifies the outcome, and stops the whole probe process group on every
 * path before returning. Callers then start a fresh session child with `prior`.
 */
import {
  Client,
  InsufficientScopeError,
  SdkErrorCode,
  SdkHttpError,
  StreamableHTTPClientTransport,
} from '@modelcontextprotocol/client';
import type { DiscoverResult, PriorDiscovery, SdkLogger, Transport } from '@modelcontextprotocol/client';

import type { HttpServerConfig, StdioServerConfig } from '../contracts/config.js';
import type { Logger, Redactor } from '../contracts/ports.js';
import { VERSION } from '../version.js';
import { DEFAULT_MAX_MESSAGE_BYTES, WicketStdioTransport, escapeControlChars } from './stdio-transport.js';

export type EraVerdict = PriorDiscovery;

export interface AuthChallengeInfo {
  readonly status: 401 | 403;
  readonly scheme?: string;
  readonly insufficientScope: boolean;
}

export type ProbeOutcome =
  | {
      readonly ok: true;
      readonly verdict: EraVerdict;
      readonly reason: 'discover' | 'fallback' | 'closed-during-probe';
    }
  | { readonly ok: false; readonly error: string; readonly authRequired?: AuthChallengeInfo };

export interface StdioProbeResult {
  readonly outcome: ProbeOutcome;
  /** Process group ID of the disposable probe child, for diagnostics and tests. */
  readonly pgid: number | null;
}

export interface StdioProbeOptions {
  readonly probeTimeoutMs?: number;
  readonly connectTimeoutMs?: number;
  readonly maxMessageBytes?: number;
  readonly stdinGraceMs?: number;
  readonly termGraceMs?: number;
  readonly killWaitMs?: number;
  readonly baseEnv?: Readonly<Record<string, string | undefined>>;
  readonly cwd?: string;
  readonly signal?: AbortSignal;
  readonly logger?: Logger;
  readonly redactor?: Redactor;
}

export interface HttpProbeOptions {
  readonly probeTimeoutMs?: number;
  readonly connectTimeoutMs?: number;
  readonly maxMessageBytes?: number;
  readonly signal?: AbortSignal;
  readonly logger?: Logger;
  readonly redactor?: Redactor;
}

export interface BoundedFetchOptions {
  readonly maxMessageBytes?: number;
}

export const DEFAULT_PROBE_TIMEOUT_MS = 5_000;

/**
 * Extracts only the authentication scheme name from a WWW-Authenticate header.
 * All remaining header parameters are untrusted and discarded (design 5.7).
 */
export function extractAuthScheme(header: string | null): string | undefined {
  if (header === null) return undefined;
  const trimmed = header.trim();
  if (trimmed === '') return undefined;
  const match = /^([A-Za-z0-9!#$%&'*+.^_`|~-]{1,64})(?:[\t ,]|$)/.exec(trimmed);
  return match?.[1];
}

/** True when a WWW-Authenticate header carries error="insufficient_scope". */
export function hasInsufficientScopeChallenge(header: string | null): boolean {
  if (header === null) return false;
  return /(?:^|[\s,])error\s*=\s*(?:"insufficient_scope"|insufficient_scope)(?:[\s,]|$)/i.test(header);
}

/** Routes MCP SDK internal diagnostics through wicket's logger, never console. */
export function createSdkLogger(serverId: string, logger?: Logger, redactor?: Redactor): SdkLogger {
  const emit = (level: 'warn' | 'debug', args: readonly unknown[]): void => {
    if (logger === undefined) return;
    const raw = args
      .map((item) => (typeof item === 'string' ? item : item instanceof Error ? item.message : String(item)))
      .join(' ');
    const redacted = redactor !== undefined ? redactor.text(raw).value : raw;
    logger.log(level, 'mcp-sdk', { server: serverId, detail: escapeControlChars(redacted) });
  };
  return {
    debug: (...args) => emit('debug', args),
    warn: (...args) => emit('warn', args),
  };
}

function isEventStreamContentType(contentType: string | null): boolean {
  if (contentType === null) return false;
  const semi = contentType.indexOf(';');
  const essence = (semi === -1 ? contentType : contentType.slice(0, semi)).trim().toLowerCase();
  return essence === 'text/event-stream';
}

function isNullBodyStatus(status: number): boolean {
  return status === 101 || status === 204 || status === 205 || status === 304;
}

function createResponseSizeLimiter(
  maxMessageBytes: number,
  isEventStream: boolean,
): TransformStream<Uint8Array, Uint8Array> {
  let bufferedBytes = 0;
  // SSE event-boundary state machine:
  // 0 = normal, 1 = saw \n, 2 = saw \r, 3 = saw \r\n, 4 = saw \r\n\r or \n\r
  let eolState = 0;

  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      if (!isEventStream) {
        bufferedBytes += chunk.byteLength;
        if (bufferedBytes > maxMessageBytes) {
          controller.error(
            new Error(
              `Upstream HTTP response exceeded size limit (${String(bufferedBytes)} > ${String(maxMessageBytes)} bytes)`,
            ),
          );
          return;
        }
        controller.enqueue(chunk);
        return;
      }

      for (let i = 0; i < chunk.byteLength; i += 1) {
        const byte = chunk[i];
        bufferedBytes += 1;
        if (bufferedBytes > maxMessageBytes) {
          controller.error(
            new Error(
              `Upstream SSE event exceeded size limit (${String(bufferedBytes)} > ${String(maxMessageBytes)} bytes)`,
            ),
          );
          return;
        }

        if (byte === 0x0a) {
          if (eolState === 1 || eolState === 3 || eolState === 4) {
            bufferedBytes = 0;
            eolState = 0;
          } else if (eolState === 2) {
            eolState = 3;
          } else {
            eolState = 1;
          }
        } else if (byte === 0x0d) {
          if (eolState === 2) {
            bufferedBytes = 0;
            eolState = 0;
          } else if (eolState === 1 || eolState === 3) {
            eolState = 4;
          } else {
            eolState = 2;
          }
        } else {
          eolState = 0;
        }
      }

      controller.enqueue(chunk);
    },
  });
}

/**
 * Wraps global fetch to observe HTTP 401/403 WWW-Authenticate scheme safely and
 * enforce streaming response byte caps (pre-checking Content-Length and wrapping
 * response.body in a byte-counting TransformStream).
 */
export function createAuthObservingFetch(
  onChallenge: (info: AuthChallengeInfo) => void,
  options: BoundedFetchOptions = {},
): typeof fetch {
  const maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
  return async (input, init) => {
    const response = await fetch(input, init);
    if (response.status === 401) {
      const header = response.headers.get('www-authenticate');
      const scheme = extractAuthScheme(header);
      onChallenge({
        status: 401,
        ...(scheme !== undefined ? { scheme } : {}),
        insufficientScope: false,
      });
    } else if (response.status === 403) {
      const header = response.headers.get('www-authenticate');
      if (hasInsufficientScopeChallenge(header)) {
        const scheme = extractAuthScheme(header);
        onChallenge({
          status: 403,
          ...(scheme !== undefined ? { scheme } : {}),
          insufficientScope: true,
        });
      }
    }

    const isEventStream = isEventStreamContentType(response.headers.get('content-type'));
    if (!isEventStream) {
      const rawContentLength = response.headers.get('content-length');
      if (rawContentLength !== null) {
        const declared = Number(rawContentLength.trim());
        if (Number.isFinite(declared) && declared > maxMessageBytes) {
          await response.body?.cancel().catch(() => undefined);
          throw new Error(
            `Upstream HTTP response exceeded size limit (${String(declared)} > ${String(maxMessageBytes)} bytes)`,
          );
        }
      }
    }

    if (response.body === null || isNullBodyStatus(response.status)) {
      return response;
    }

    const boundedBody = response.body.pipeThrough(createResponseSizeLimiter(maxMessageBytes, isEventStream));
    return new Response(boundedBody, {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers,
    });
  };
}

/** Classifies an SDK error as an upstream auth challenge, if applicable. */
export function classifyAuthError(error: unknown, observed?: AuthChallengeInfo): AuthChallengeInfo | undefined {
  if (error instanceof InsufficientScopeError) {
    return {
      status: 403,
      ...(observed?.scheme !== undefined ? { scheme: observed.scheme } : { scheme: 'Bearer' }),
      insufficientScope: true,
    };
  }
  if (error instanceof SdkHttpError) {
    if (error.code === SdkErrorCode.ClientHttpAuthentication || error.status === 401) {
      return {
        status: 401,
        ...(observed?.scheme !== undefined ? { scheme: observed.scheme } : {}),
        insufficientScope: false,
      };
    }
    if (
      error.status === 403 &&
      (error.code === SdkErrorCode.ClientHttpForbidden || observed?.insufficientScope === true)
    ) {
      if (observed?.insufficientScope === true) {
        return observed;
      }
    }
  }
  return undefined;
}

/** Formats the user-facing UPSTREAM_AUTH_REQUIRED message (design 5.7). */
export function formatAuthRequiredMessage(
  serverId: string,
  hasStaticAuthorization: boolean,
  challenge: AuthChallengeInfo,
): string {
  const envVar = `${serverId.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}_TOKEN`;
  if (challenge.insufficientScope) {
    const headerNote = hasStaticAuthorization
      ? `Server "${serverId}" rejected the configured Authorization header due to insufficient scope (HTTP 403, insufficient_scope).`
      : `Server "${serverId}" requires additional scope (HTTP 403, insufficient_scope).`;
    return [
      headerNote,
      'Interactive OAuth login is not supported in mcp-wicket v0.1. It is planned for v0.2.',
      `If the server accepts a static token with the required scope, configure it under servers.${serverId}.headers, for`,
      `example  Authorization: "Bearer \${${envVar}}"`,
    ].join('\n');
  }

  const schemeSuffix = challenge.scheme !== undefined ? `, WWW-Authenticate: ${challenge.scheme}` : '';
  if (hasStaticAuthorization) {
    return [
      `Server "${serverId}" rejected the configured Authorization header (HTTP 401${schemeSuffix}).`,
      'Interactive OAuth login is not supported in mcp-wicket v0.1. It is planned for v0.2.',
      `Check the token configured under servers.${serverId}.headers.`,
    ].join('\n');
  }
  return [
    `Server "${serverId}" requires authentication (HTTP 401${schemeSuffix}).`,
    'Interactive OAuth login is not supported in mcp-wicket v0.1. It is planned for v0.2.',
    `If the server accepts a static token, add it under servers.${serverId}.headers, for`,
    `example  Authorization: "Bearer \${${envVar}}"`,
  ].join('\n');
}

/** Probes a stdio upstream in a disposable child process and cleans up its group. */
export async function probeStdioEra(
  server: StdioServerConfig,
  options: StdioProbeOptions = {},
): Promise<StdioProbeResult> {
  const probeTimeoutMs = options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const connectTimeoutMs = options.connectTimeoutMs ?? server.connectTimeoutMs;

  const transport = new WicketStdioTransport({
    serverId: server.id,
    command: server.command,
    args: server.args,
    env: server.env,
    ...(options.baseEnv !== undefined ? { baseEnv: options.baseEnv } : {}),
    ...(options.cwd !== undefined ? { cwd: options.cwd } : {}),
    ...(options.maxMessageBytes !== undefined ? { maxMessageBytes: options.maxMessageBytes } : {}),
    ...(options.stdinGraceMs !== undefined ? { stdinGraceMs: options.stdinGraceMs } : {}),
    ...(options.termGraceMs !== undefined ? { termGraceMs: options.termGraceMs } : {}),
    ...(options.killWaitMs !== undefined ? { killWaitMs: options.killWaitMs } : {}),
    ...(options.logger !== undefined ? { logger: options.logger } : {}),
    ...(options.redactor !== undefined ? { redactor: options.redactor } : {}),
  });

  let started = false;
  const wrapStart = transport.start.bind(transport);
  transport.start = async () => {
    await wrapStart();
    started = true;
  };

  const client = new Client(
    { name: 'mcp-wicket-probe', version: VERSION },
    {
      capabilities: {},
      logger: createSdkLogger(server.id, options.logger, options.redactor),
      versionNegotiation: { mode: 'auto', probe: { timeoutMs: probeTimeoutMs } },
    },
  );

  const onAbort = (): void => {
    void transport.close();
  };
  options.signal?.addEventListener('abort', onAbort, { once: true });

  const isAborted = (): boolean => options.signal?.aborted === true;

  try {
    if (isAborted()) {
      return { outcome: { ok: false, error: 'Probe aborted before start' }, pgid: null };
    }
    try {
      await client.connect(transport, {
        timeout: Math.max(connectTimeoutMs, probeTimeoutMs + 1_000),
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      });
    } catch (error) {
      if (isAborted()) {
        return { outcome: { ok: false, error: 'Probe aborted' }, pgid: transport.pid };
      }
      // The child started and closed its pipes during the probe. The SDK
      // reports ERA_NEGOTIATION_FAILED on a custom transport; classify as
      // provisional legacy (design 5.2).
      if (started && (transport.isClosed || transport.hasChildExited)) {
        return {
          outcome: { ok: true, verdict: { kind: 'legacy' }, reason: 'closed-during-probe' },
          pgid: transport.pid,
        };
      }
      const message = error instanceof Error ? error.message : String(error);
      return { outcome: { ok: false, error: message }, pgid: transport.pid };
    }

    const discover: DiscoverResult | undefined = client.getDiscoverResult();
    if (discover !== undefined) {
      return {
        outcome: { ok: true, verdict: { kind: 'modern', discover }, reason: 'discover' },
        pgid: transport.pid,
      };
    }
    return {
      outcome: { ok: true, verdict: { kind: 'legacy' }, reason: 'fallback' },
      pgid: transport.pid,
    };
  } finally {
    options.signal?.removeEventListener('abort', onAbort);
    await transport.close();
    await client.close().catch(() => undefined);
  }
}

/** Probes an HTTP upstream using SDK mode: 'auto' without following redirects. */
export async function probeHttpEra(server: HttpServerConfig, options: HttpProbeOptions = {}): Promise<ProbeOutcome> {
  const probeTimeoutMs = options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const connectTimeoutMs = options.connectTimeoutMs ?? server.connectTimeoutMs;
  let observedChallenge: AuthChallengeInfo | undefined;

  const transport = new StreamableHTTPClientTransport(new URL(server.url), {
    requestInit: {
      headers: { ...server.headers },
      redirect: 'error',
    },
    onInsufficientScope: 'throw',
    fetch: createAuthObservingFetch(
      (info) => {
        observedChallenge = info;
      },
      { maxMessageBytes: options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES },
    ),
  });

  const client = new Client(
    { name: 'mcp-wicket-probe', version: VERSION },
    {
      capabilities: {},
      logger: createSdkLogger(server.id, options.logger, options.redactor),
      versionNegotiation: { mode: 'auto', probe: { timeoutMs: probeTimeoutMs } },
    },
  );

  try {
    if (options.signal?.aborted === true) {
      return { ok: false, error: 'Probe aborted before start' };
    }
    try {
      await client.connect(transport as Transport, {
        timeout: connectTimeoutMs,
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      });
    } catch (error) {
      const authRequired = classifyAuthError(error, observedChallenge);
      if (authRequired !== undefined) {
        return {
          ok: false,
          error: error instanceof Error ? error.message : String(error),
          authRequired,
        };
      }
      return { ok: false, error: error instanceof Error ? error.message : String(error) };
    }

    const discover = client.getDiscoverResult();
    if (discover !== undefined) {
      return { ok: true, verdict: { kind: 'modern', discover }, reason: 'discover' };
    }
    return { ok: true, verdict: { kind: 'legacy' }, reason: 'fallback' };
  } finally {
    await client.close().catch(() => undefined);
    await transport.close().catch(() => undefined);
  }
}
