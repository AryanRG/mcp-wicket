/**
 * Hardened loopback HTTP server security tests (docs/design.md sections 4.3, 6.11, 8.2).
 *
 * Verifies:
 * - Binds strictly to 127.0.0.1.
 * - Rejects weak bearer tokens (< 32 chars) at startup.
 * - Rejects bad/missing/duplicate Host headers with 403 and zero CORS headers.
 * - Rejects ANY Origin header (including localhost and empty Origin) with 403 and zero CORS headers.
 * - Rejects missing, malformed, and wrong bearer tokens (equal, shorter, and longer length)
 *   with 401 and empty detail body, zero CORS headers.
 * - Rejects > 2 MiB bodies (both declared Content-Length and streamed chunked) with 413.
 * - Enforces headersTimeout and requestTimeout against slow headers.
 * - Every rejected request results in ZERO CallPipeline invocations.
 */
import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import { createConnection } from 'node:net';
import type { AddressInfo } from 'node:net';

import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { WicketCatalog } from '../../../src/catalog/index.ts';
import type { ServerConfig } from '../../../src/contracts/config.ts';
import type { ToolDefinition } from '../../../src/contracts/types.ts';
import {
  DEFAULT_HTTP_HEADERS_TIMEOUT_MS,
  DEFAULT_HTTP_REQUEST_TIMEOUT_MS,
  LOOPBACK_HOST,
  MAX_HTTP_BODY_BYTES,
  createConfirmStateSigner,
  startWicketHttpServer,
} from '../../../src/proxy/index.ts';
import type { WicketHttpServerHandle, WicketProxyDeps } from '../../../src/proxy/index.ts';
import { createAuthObservingFetch } from '../../../src/upstream/era-probe.ts';
import {
  FakeAuditWriter,
  FakeCallPipeline,
  FakeDefinitionHasher,
  FakeLogger,
  FakePinStore,
  FakePolicyEngine,
  FakeSchemaValidator,
  stdioServer,
} from '../../fakes/index.ts';

function makeRuntimeToken(): string {
  // Built from parts at runtime (AGENTS.md: never commit realistic tokens).
  return ['wicket', 'sec', 'test', 'token', '9f8e7d6c5b4a3210'].join('-');
}

function makeDeps() {
  const hasher = new FakeDefinitionHasher();
  const policy = new FakePolicyEngine();
  const schemaValidator = new FakeSchemaValidator();
  const audit = new FakeAuditWriter();
  const logger = new FakeLogger();
  const pipeline = new FakeCallPipeline();

  const srv = stdioServer('demo', { command: 'mock-demo' });
  const servers = new Map<string, ServerConfig>([['demo', srv]]);
  const tool: ToolDefinition = {
    name: 'ping',
    description: 'Ping.',
    inputSchema: { type: 'object', properties: {} },
  };
  const pinStore = FakePinStore.from(hasher, {
    demo: { launch: hasher.launch(srv), tools: [tool] },
  });
  policy.setOutlook('demo.ping', 'allow');

  const catalog = new WicketCatalog({
    servers,
    surface: { mode: 'search', expose: [], searchLimit: 8 },
    lock: { file: 'wicket.lock.json', required: true, onChange: 'block', refreshMs: 60_000 },
    pinStore,
    hasher,
    schemaValidator,
    policy,
  });
  catalog.verifySnapshot({
    serverId: 'demo',
    generation: 1,
    era: 'modern',
    staleLegacyVerdict: false,
    tools: [tool],
    capabilities: { toolsListChanged: false, resources: false, prompts: false, completions: false },
    schemaLimitViolations: [],
  });

  const signer = createConfirmStateSigner({ timeoutMs: 300_000, audit, logger });
  const deps: WicketProxyDeps = {
    surface: { mode: 'search', expose: [], searchLimit: 8 },
    servers,
    confirm: { unavailable: 'deny', timeoutMs: 300_000 },
    catalog,
    pipeline,
    audit,
    signer,
    logger,
  };
  return { deps, pipeline };
}

interface RawHttpReply {
  readonly status: number;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly body: string;
}

function sendHttpRequest(options: {
  port: number;
  method?: string;
  path?: string;
  headers: Record<string, string>;
  body?: string | Buffer;
}): Promise<RawHttpReply> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: LOOPBACK_HOST,
        port: options.port,
        method: options.method ?? 'POST',
        path: options.path ?? '/mcp',
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

function sendRawTcpHttp(port: number, rawRequest: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host: LOOPBACK_HOST, port }, () => {
      socket.write(rawRequest);
    });
    let data = '';
    socket.on('data', (chunk: Buffer) => {
      data += chunk.toString('utf8');
    });
    socket.on('end', () => resolve(data));
    socket.on('error', (error) => {
      if (data.length > 0) resolve(data);
      else reject(error);
    });
  });
}

function assertNoCorsHeaders(headers: Readonly<Record<string, string | string[] | undefined>>): void {
  for (const key of Object.keys(headers)) {
    expect(key.toLowerCase().startsWith('access-control-')).toBe(false);
  }
}

const VALID_DISCOVER_BODY = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'server/discover',
  params: {
    _meta: {
      'io.modelcontextprotocol/protocolVersion': '2026-07-28',
      'io.modelcontextprotocol/clientInfo': { name: 'sec-test', version: '1.0' },
      'io.modelcontextprotocol/clientCapabilities': {},
    },
  },
});

describe('HTTP server security hardening (design 6.11)', () => {
  const token = makeRuntimeToken();
  let handle: WicketHttpServerHandle;
  let pipeline: FakeCallPipeline;

  beforeAll(async () => {
    const built = makeDeps();
    pipeline = built.pipeline;
    handle = await startWicketHttpServer({ deps: built.deps, port: 0, token, keepAliveSseMs: 0 });
  });

  afterAll(async () => {
    await handle.close();
  });

  beforeEach(() => {
    pipeline.requests.length = 0;
  });

  it('binds strictly to 127.0.0.1 and configures headersTimeout and requestTimeout', () => {
    const addr = handle.server.address();
    expect(typeof addr).toBe('object');
    expect(addr).not.toBeNull();
    if (typeof addr === 'object' && addr !== null) {
      expect(addr.address).toBe('127.0.0.1');
    }
    expect(handle.server.headersTimeout).toBe(DEFAULT_HTTP_HEADERS_TIMEOUT_MS);
    expect(handle.server.requestTimeout).toBe(DEFAULT_HTTP_REQUEST_TIMEOUT_MS);
  });

  it('refuses to start with a bearer token shorter than 32 characters', async () => {
    const { deps } = makeDeps();
    await expect(startWicketHttpServer({ deps, port: 0, token: 'too-short' })).rejects.toThrow(/32/);
  });

  it('accepts valid Host values (127.0.0.1, localhost, with or without matching port) and valid Bearer token', async () => {
    const allowedHosts = [
      `127.0.0.1:${String(handle.port)}`,
      `localhost:${String(handle.port)}`,
      '127.0.0.1',
      'localhost',
    ];
    for (const host of allowedHosts) {
      const reply = await sendHttpRequest({
        port: handle.port,
        headers: {
          Host: host,
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          'MCP-Protocol-Version': '2026-07-28',
          'MCP-Method': 'server/discover',
        },
        body: VALID_DISCOVER_BODY,
      });
      expect(reply.status).toBe(200);
      assertNoCorsHeaders(reply.headers);
    }
  });

  it('rejects bad, mismatched-port, trailing-dot, IPv6, and duplicate Host headers with 403 and no CORS headers', async () => {
    const badHosts = [
      'evil.example',
      'localhost.evil.example',
      '127.0.0.1.evil.example',
      '127.0.0.1:9999',
      'localhost:9999',
      '[::1]',
      `[::1]:${String(handle.port)}`,
      'localhost.',
      `localhost.:${String(handle.port)}`,
      '127.0.0.1@evil.example',
    ];

    for (const host of badHosts) {
      const reply = await sendHttpRequest({
        port: handle.port,
        headers: {
          Host: host,
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: VALID_DISCOVER_BODY,
      });
      expect(reply.status).toBe(403);
      assertNoCorsHeaders(reply.headers);
    }

    // Duplicate Host header on raw TCP socket.
    const rawDupHost = await sendRawTcpHttp(
      handle.port,
      [
        'POST /mcp HTTP/1.1',
        `Host: 127.0.0.1:${String(handle.port)}`,
        'Host: evil.example',
        `Authorization: Bearer ${token}`,
        'Content-Length: 0',
        'Connection: close',
        '',
        '',
      ].join('\r\n'),
    );
    expect(rawDupHost).toMatch(/^HTTP\/1\.1 (400|403)\b/);
    expect(rawDupHost.toLowerCase()).not.toContain('access-control-');
    expect(pipeline.requests).toHaveLength(0);
  });

  it('rejects ANY request with an Origin header (including localhost, null, empty, and OPTIONS preflight) with 403 and no CORS headers', async () => {
    const origins = [
      'https://evil.example',
      `http://localhost:${String(handle.port)}`,
      `http://127.0.0.1:${String(handle.port)}`,
      'http://localhost',
      'null',
    ];

    for (const origin of origins) {
      const reply = await sendHttpRequest({
        port: handle.port,
        headers: {
          Host: `127.0.0.1:${String(handle.port)}`,
          Origin: origin,
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: VALID_DISCOVER_BODY,
      });
      expect(reply.status).toBe(403);
      assertNoCorsHeaders(reply.headers);
    }

    // OPTIONS preflight with Origin must return 403 and no CORS headers.
    const preflight = await sendHttpRequest({
      port: handle.port,
      method: 'OPTIONS',
      headers: {
        Host: `127.0.0.1:${String(handle.port)}`,
        Origin: 'https://evil.example',
        'Access-Control-Request-Method': 'POST',
      },
    });
    expect(preflight.status).toBe(403);
    assertNoCorsHeaders(preflight.headers);

    // Empty Origin header on raw TCP socket must also be rejected.
    const rawEmptyOrigin = await sendRawTcpHttp(
      handle.port,
      [
        'POST /mcp HTTP/1.1',
        `Host: 127.0.0.1:${String(handle.port)}`,
        'Origin: ',
        `Authorization: Bearer ${token}`,
        'Content-Length: 0',
        'Connection: close',
        '',
        '',
      ].join('\r\n'),
    );
    expect(rawEmptyOrigin).toMatch(/^HTTP\/1\.1 403\b/);
    expect(rawEmptyOrigin.toLowerCase()).not.toContain('access-control-');
    expect(pipeline.requests).toHaveLength(0);
  });

  it('rejects missing, malformed, equal-length wrong, shorter wrong, and longer wrong bearer tokens with 401 and no detail', async () => {
    const equalLengthWrong = `${token.slice(0, -1)}${token.at(-1) === '0' ? '1' : '0'}`;
    expect(equalLengthWrong.length).toBe(token.length);

    const authHeaders: (string | undefined)[] = [
      undefined,
      '',
      'Bearer ',
      `Basic ${Buffer.from('user:pass').toString('base64')}`,
      `Bearer ${equalLengthWrong}`,
      `Bearer ${token.slice(0, 10)}`,
      `Bearer ${token}extra-suffix-bytes`,
    ];

    for (const auth of authHeaders) {
      const headers: Record<string, string> = {
        Host: `127.0.0.1:${String(handle.port)}`,
        'Content-Type': 'application/json',
      };
      if (auth !== undefined) {
        headers['Authorization'] = auth;
      }
      const reply = await sendHttpRequest({
        port: handle.port,
        headers,
        body: VALID_DISCOVER_BODY,
      });
      expect(reply.status).toBe(401);
      expect(reply.body).toBe('');
      assertNoCorsHeaders(reply.headers);
    }
    expect(pipeline.requests).toHaveLength(0);
  });

  it('rejects bodies larger than 2 MiB (both declared Content-Length and chunked stream) with 413', async () => {
    // 1. Declared Content-Length over 2 MiB.
    const rawOversized = await sendRawTcpHttp(
      handle.port,
      [
        'POST /mcp HTTP/1.1',
        `Host: 127.0.0.1:${String(handle.port)}`,
        `Authorization: Bearer ${token}`,
        'Content-Type: application/json',
        `Content-Length: ${String(MAX_HTTP_BODY_BYTES + 1)}`,
        'Connection: close',
        '',
        '',
      ].join('\r\n'),
    );
    expect(rawOversized).toMatch(/^HTTP\/1\.1 413\b/);
    expect(rawOversized.toLowerCase()).not.toContain('access-control-');

    // 2. Chunked body exceeding 2 MiB without Content-Length.
    const chunkedStatus = await new Promise<RawHttpReply>((resolve, reject) => {
      const req = httpRequest(
        {
          host: LOOPBACK_HOST,
          port: handle.port,
          method: 'POST',
          path: '/mcp',
          headers: {
            Host: `127.0.0.1:${String(handle.port)}`,
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
            'Transfer-Encoding': 'chunked',
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => {
            resolve({
              status: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks).toString('utf8'),
            });
          });
        },
      );
      req.on('error', (err) => {
        // Ignore EPIPE/ECONNRESET if server closes after responding 413.
        if ((err as NodeJS.ErrnoException).code === 'EPIPE' || (err as NodeJS.ErrnoException).code === 'ECONNRESET') {
          return;
        }
        reject(err);
      });
      const chunk = Buffer.alloc(64 * 1024, 'a');
      for (let i = 0; i < 34; i += 1) {
        if (req.destroyed) break;
        req.write(chunk);
      }
      if (!req.destroyed) req.end();
    });
    expect(chunkedStatus.status).toBe(413);
    assertNoCorsHeaders(chunkedStatus.headers);
    expect(pipeline.requests).toHaveLength(0);
  });

  it('closes slow-header connections when headersTimeout elapses', async () => {
    const { deps } = makeDeps();
    const fastTimeoutServer = await startWicketHttpServer({
      deps,
      port: 0,
      token,
      headersTimeoutMs: 150,
      requestTimeoutMs: 500,
      keepAliveSseMs: 0,
    });
    try {
      const result = await new Promise<{ closed: boolean; data: string }>((resolve) => {
        let data = '';
        const socket = createConnection({ host: LOOPBACK_HOST, port: fastTimeoutServer.port }, () => {
          // Send incomplete headers and stall.
          socket.write('POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n');
        });
        socket.on('data', (chunk: Buffer) => {
          data += chunk.toString('utf8');
        });
        const timer = setTimeout(() => {
          socket.destroy();
          resolve({ closed: false, data });
        }, 2000);
        socket.once('close', () => {
          clearTimeout(timer);
          resolve({ closed: true, data });
        });
      });
      expect(result.closed).toBe(true);
      expect(result.data).toMatch(/^HTTP\/1\.1 408\b/);
    } finally {
      await fastTimeoutServer.close();
    }
  });

  it('aborts oversized HTTP upstream JSON and SSE responses without OOM (F-05)', async () => {
    const server = createHttpServer((req, res) => {
      if (req.url === '/content-length-big') {
        const body = JSON.stringify({ data: 'A'.repeat(4096) });
        res.writeHead(200, {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(body)),
        });
        res.end(body);
        return;
      }
      if (req.url === '/chunked-big') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.write('{"data":"');
        for (let i = 0; i < 16; i += 1) {
          res.write('B'.repeat(256));
        }
        res.end('"}');
        return;
      }
      if (req.url === '/sse-multi-ok') {
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        // Three separate 600-byte events (total 1800 > 1024 limit, each event < 1024).
        for (let i = 0; i < 3; i += 1) {
          res.write(`data: ${'C'.repeat(580)}\n\n`);
        }
        res.end();
        return;
      }
      if (req.url === '/sse-single-big') {
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        res.write('data: ');
        for (let i = 0; i < 8; i += 1) {
          res.write('D'.repeat(256));
        }
        res.end('\n\n');
        return;
      }
      res.writeHead(404).end();
    });

    await new Promise<void>((resolve) => server.listen(0, LOOPBACK_HOST, resolve));
    const port = (server.address() as AddressInfo).port;
    const boundedFetch = createAuthObservingFetch(() => undefined, { maxMessageBytes: 1024 });

    try {
      // 1. Declared Content-Length > maxMessageBytes rejects immediately before body consumption.
      await expect(boundedFetch(`http://${LOOPBACK_HOST}:${String(port)}/content-length-big`)).rejects.toThrow(
        /exceeded size limit/,
      );

      // 2. Chunked JSON response without Content-Length > maxMessageBytes aborts mid-stream.
      const chunkedRes = await boundedFetch(`http://${LOOPBACK_HOST}:${String(port)}/chunked-big`);
      await expect(chunkedRes.text()).rejects.toThrow(/exceeded size limit/);

      // 3. Multiple small SSE events whose total exceeds maxMessageBytes still succeed (resets on \n\n).
      const sseOkRes = await boundedFetch(`http://${LOOPBACK_HOST}:${String(port)}/sse-multi-ok`);
      const sseText = await sseOkRes.text();
      expect(sseText.length).toBeGreaterThan(1024);

      // 4. Single SSE event exceeding maxMessageBytes without event boundary aborts mid-stream.
      const sseBigRes = await boundedFetch(`http://${LOOPBACK_HOST}:${String(port)}/sse-single-big`);
      await expect(sseBigRes.text()).rejects.toThrow(/exceeded size limit/);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
