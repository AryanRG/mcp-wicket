/**
 * Hardened loopback-only Streamable HTTP MCP server
 * (docs/design.md sections 4.3, 5.2, 5.9, 6.11; M0 Spike #4).
 *
 * Security controls enforced BEFORE the MCP handler runs:
 * - Binds strictly to 127.0.0.1 (no option to bind externally).
 * - Host header must be exactly "127.0.0.1" or "localhost" with an optional
 *   matching ":<port>" (403 otherwise; stops DNS rebinding).
 * - ANY request containing an Origin header is rejected with 403 (browsers are
 *   not supported; no CORS headers are ever sent).
 * - Requires Authorization: Bearer <token> (minimum 32-char configured token),
 *   compared via SHA-256 digests and crypto.timingSafeEqual (401 without detail
 *   on missing or wrong tokens of equal or different length).
 * - Enforces a 2 MiB request body cap (413 on oversized Content-Length or
 *   streamed body).
 * - Sets headersTimeout and requestTimeout to guard against slow headers/bodies.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import type { IncomingMessage, Server as HttpServer, ServerResponse } from 'node:http';

import { toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler } from '@modelcontextprotocol/server';

import { createProxySdkLogger, createWicketServerFactory } from './server.js';
import type { ServerFactoryHooks, WicketProxyDeps } from './server.js';

export const LOOPBACK_HOST = '127.0.0.1';
export const MIN_HTTP_TOKEN_LENGTH = 32;
export const MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024;
export const DEFAULT_HTTP_HEADERS_TIMEOUT_MS = 15_000;
export const DEFAULT_HTTP_REQUEST_TIMEOUT_MS = 30_000;
export const DEFAULT_HTTP_KEEP_ALIVE_TIMEOUT_MS = 5_000;

export interface WicketHttpServerOptions {
  readonly deps: WicketProxyDeps;
  /** Port to listen on (0 selects an ephemeral port). Binds only to 127.0.0.1. */
  readonly port: number;
  /** Bearer token (at least 32 characters, normally from WICKET_HTTP_TOKEN). */
  readonly token: string;
  readonly maxBodyBytes?: number;
  readonly headersTimeoutMs?: number;
  readonly requestTimeoutMs?: number;
  readonly keepAliveTimeoutMs?: number;
  readonly keepAliveSseMs?: number;
  readonly hooks?: ServerFactoryHooks;
}

export interface WicketHttpServerHandle {
  readonly host: '127.0.0.1';
  readonly port: number;
  readonly url: URL;
  readonly server: HttpServer;
  close(): Promise<void>;
}

function countRawHeaders(rawHeaders: readonly string[], lowerName: string): number {
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    if (name !== undefined && name.toLowerCase() === lowerName) {
      count += 1;
    }
  }
  return count;
}

/**
 * Validates that Host is strictly "127.0.0.1" or "localhost", optionally
 * followed by ":<boundPort>". Rejects missing, duplicate, or any other Host.
 */
export function isAllowedLoopbackHost(req: IncomingMessage, boundPort: number): boolean {
  if (countRawHeaders(req.rawHeaders, 'host') !== 1) return false;
  const host = req.headers.host;
  if (typeof host !== 'string') return false;
  return (
    host === '127.0.0.1' ||
    host === 'localhost' ||
    host === `127.0.0.1:${String(boundPort)}` ||
    host === `localhost:${String(boundPort)}`
  );
}

/** Returns true if the request carries any Origin header (even empty or localhost). */
export function hasOriginHeader(req: IncomingMessage): boolean {
  return req.headers.origin !== undefined || countRawHeaders(req.rawHeaders, 'origin') > 0;
}

/** Extracts the raw Bearer token if a single well-formed Authorization header is present. */
function extractBearerToken(req: IncomingMessage): string | undefined {
  if (countRawHeaders(req.rawHeaders, 'authorization') !== 1) return undefined;
  const header = req.headers.authorization;
  if (typeof header !== 'string' || header.length <= 7) return undefined;
  if (header.slice(0, 7).toLowerCase() !== 'bearer ') return undefined;
  return header.slice(7);
}

function sha256Digest(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

/**
 * Compares the SHA-256 digest of the presented bearer token against the
 * precomputed expected digest using crypto.timingSafeEqual (design 6.11).
 */
export function verifyBearerTokenDigest(presented: string | undefined, expectedDigest: Buffer): boolean {
  const presentedDigest = sha256Digest(presented ?? '');
  const matched = timingSafeEqual(presentedDigest, expectedDigest);
  return presented !== undefined && presented.length > 0 && matched;
}

type ContentLengthCheck = { readonly ok: true } | { readonly ok: false; readonly status: 400 | 413 };

function checkDeclaredContentLength(req: IncomingMessage, maxBodyBytes: number): ContentLengthCheck {
  const count = countRawHeaders(req.rawHeaders, 'content-length');
  if (count === 0) return { ok: true };
  if (count > 1) return { ok: false, status: 400 };
  const raw = req.headers['content-length'];
  if (typeof raw !== 'string' || !/^\d+$/.test(raw)) {
    return { ok: false, status: 400 };
  }
  const length = Number(raw);
  if (!Number.isSafeInteger(length) || length < 0) {
    return { ok: false, status: 400 };
  }
  if (length > maxBodyBytes) {
    return { ok: false, status: 413 };
  }
  return { ok: true };
}

function rejectPlain(res: ServerResponse, status: number, body = ''): void {
  res.writeHead(status, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    Connection: 'close',
  });
  res.end(body);
}

/**
 * Starts the hardened loopback-only HTTP MCP server on 127.0.0.1.
 *
 * Supports both modern (2026-07-28) and legacy stateless MCP clients via
 * createMcpHandler({ legacy: 'stateless' }) and wires catalog.onVisibleChange
 * to handler.notify.toolsChanged() on the direct surface (M0 Spike #4).
 */
export async function startWicketHttpServer(options: WicketHttpServerOptions): Promise<WicketHttpServerHandle> {
  if (typeof options.token !== 'string' || options.token.length < MIN_HTTP_TOKEN_LENGTH) {
    throw new RangeError(
      `HTTP bearer token must be at least ${String(MIN_HTTP_TOKEN_LENGTH)} characters long (design 4.3).`,
    );
  }
  if (!Number.isInteger(options.port) || options.port < 0 || options.port > 65535) {
    throw new RangeError(`HTTP port must be an integer between 0 and 65535 (got ${String(options.port)}).`);
  }

  const maxBodyBytes = options.maxBodyBytes ?? MAX_HTTP_BODY_BYTES;
  if (!Number.isFinite(maxBodyBytes) || maxBodyBytes <= 0) {
    throw new RangeError('maxBodyBytes must be a positive number.');
  }

  const expectedTokenDigest = sha256Digest(options.token);
  const { deps } = options;

  const factory = createWicketServerFactory(deps, 'http', options.hooks);
  const mcpHandler = createMcpHandler(factory, {
    legacy: 'stateless',
    maxRequestBodySize: maxBodyBytes,
    logger: createProxySdkLogger(deps.logger),
    ...(options.keepAliveSseMs !== undefined ? { keepAliveMs: options.keepAliveSseMs } : {}),
    onerror: (error) => {
      deps.logger?.log('warn', 'http mcp handler error', { error: error.name });
    },
  });

  const nodeHandler = toNodeHandler(mcpHandler, {
    maxRequestBodySize: maxBodyBytes,
    onerror: (error) => {
      deps.logger?.log('warn', 'http node adapter error', { error: error.name });
    },
  });

  const headersTimeoutMs = options.headersTimeoutMs ?? DEFAULT_HTTP_HEADERS_TIMEOUT_MS;
  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_HTTP_REQUEST_TIMEOUT_MS;
  const keepAliveTimeoutMs = options.keepAliveTimeoutMs ?? DEFAULT_HTTP_KEEP_ALIVE_TIMEOUT_MS;
  const connectionsCheckingInterval = Math.min(1_000, Math.max(50, Math.floor(headersTimeoutMs / 2)));

  let boundPort = options.port;

  const server = createServer({ connectionsCheckingInterval }, (req, res) => {
    // 1. Strict Host validation before touching MCP or reading body.
    if (!isAllowedLoopbackHost(req, boundPort)) {
      rejectPlain(res, 403, 'Forbidden');
      return;
    }

    // 2. Reject ANY Origin header (no browser requests, no CORS headers).
    if (hasOriginHeader(req)) {
      rejectPlain(res, 403, 'Forbidden');
      return;
    }

    // 3. Require valid Bearer token via constant-time SHA-256 digest comparison (401 without detail).
    const presented = extractBearerToken(req);
    if (!verifyBearerTokenDigest(presented, expectedTokenDigest)) {
      rejectPlain(res, 401);
      return;
    }

    // 4. Reject declared Content-Length over 2 MiB before buffering body.
    const lengthCheck = checkDeclaredContentLength(req, maxBodyBytes);
    if (!lengthCheck.ok) {
      rejectPlain(res, lengthCheck.status, lengthCheck.status === 413 ? 'Payload Too Large' : 'Bad Request');
      return;
    }

    // 5. Hand off to MCP handler (also enforces maxBodyBytes while streaming chunked bodies).
    void nodeHandler(req as Parameters<typeof nodeHandler>[0], res);
  });

  // Guard against slow headers and slow request bodies (design 6.11).
  server.headersTimeout = headersTimeoutMs;
  server.requestTimeout = requestTimeoutMs;
  server.keepAliveTimeout = keepAliveTimeoutMs;

  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error): void => {
      server.off('listening', onListening);
      void mcpHandler
        .close()
        .catch(() => undefined)
        .finally(() => reject(error));
    };
    const onListening = (): void => {
      server.off('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(options.port, LOOPBACK_HOST);
  });

  const address = server.address();
  if (address === null || typeof address !== 'object') {
    try {
      await mcpHandler.close();
    } finally {
      server.close();
    }
    throw new Error('Failed to resolve bound HTTP server address.');
  }
  boundPort = address.port;

  const unsubscribeCatalog =
    deps.surface.mode === 'direct'
      ? deps.catalog.onVisibleChange(() => {
          mcpHandler.notify.toolsChanged();
        })
      : undefined;

  let closingPromise: Promise<void> | undefined;
  const close = async (): Promise<void> => {
    if (closingPromise !== undefined) return closingPromise;
    closingPromise = (async () => {
      unsubscribeCatalog?.();
      try {
        await mcpHandler.close();
      } finally {
        await new Promise<void>((resolve) => {
          server.close(() => resolve());
          server.closeAllConnections();
        });
      }
    })();
    return closingPromise;
  };

  return {
    host: LOOPBACK_HOST,
    port: boundPort,
    url: new URL(`http://${LOOPBACK_HOST}:${String(boundPort)}/mcp`),
    server,
    close,
  };
}
