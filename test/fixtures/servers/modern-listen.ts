/**
 * Fixture `modern-listen` (design 8.1): a 2026-07-28 server over stdio and HTTP
 * that serves `subscriptions/listen` and can drop the stream (remotely or
 * gracefully) or mutate its tool list.
 *
 * Usage: node test/fixtures/servers/modern-listen.ts
 * Env:
 *   TRANSPORT=stdio|http      (default: stdio)
 *   NO_LIST_CHANGED=1         omit tools.listChanged capability
 *   FIXTURE_PORT=<port>       HTTP port (default: 0)
 *   FIXTURE_RECORD=<file>
 */
import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { Readable } from 'node:stream';

import { toNodeHandler } from '@modelcontextprotocol/node';
import { Server, createMcpHandler } from '@modelcontextprotocol/server';
import type { Tool } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';

import { record } from './shared.ts';

const transportMode = process.env['TRANSPORT'] ?? 'stdio';
const advertiseListChanged = process.env['NO_LIST_CHANGED'] !== '1';

let mutated = false;

function currentTools(): Tool[] {
  const base: Tool[] = [
    {
      name: 'echo',
      description: 'Echo text.',
      inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
    },
    {
      name: 'notify_tools_changed',
      description: 'Mutate tool list and notify open listen streams.',
      inputSchema: { type: 'object', properties: {} },
    },
    {
      name: 'drop_stream',
      description: 'Abruptly drop open HTTP listen streams (remote close).',
      inputSchema: { type: 'object', properties: {} },
    },
    {
      name: 'graceful_close_stream',
      description: 'End open HTTP listen streams gracefully.',
      inputSchema: { type: 'object', properties: {} },
    },
  ];
  if (mutated) {
    base.push({
      name: 'added_tool',
      description: 'Tool added after notify_tools_changed.',
      inputSchema: { type: 'object', properties: {} },
    });
  }
  return base;
}

if (transportMode === 'stdio') {
  serveStdio(({ era }) => {
    const server = new Server(
      { name: 'mock-modern-listen', version: '1.0.0' },
      { capabilities: { tools: advertiseListChanged ? { listChanged: true } : {} } },
    );
    server.setRequestHandler('tools/list', () => ({ tools: currentTools() }));
    server.setRequestHandler('tools/call', async (request) => {
      const name = request.params.name;
      const args = (request.params.arguments ?? {}) as Record<string, unknown>;
      record({ fixture: 'modern-listen', era, tool: name, args });
      if (name === 'echo') {
        return { content: [{ type: 'text', text: String(args['text'] ?? '') }] };
      }
      if (name === 'notify_tools_changed') {
        mutated = true;
        await server.sendToolListChanged();
        return { content: [{ type: 'text', text: 'notified' }] };
      }
      return { isError: true, content: [{ type: 'text', text: `unsupported tool: ${name}` }] };
    });
    return server;
  });
} else {
  interface TrackedListen {
    readonly res: ServerResponse;
    readonly requestId: string | number | undefined;
  }
  const activeListens = new Set<TrackedListen>();

  const handler = createMcpHandler(
    ({ era }) => {
      const server = new Server(
        { name: 'mock-modern-listen', version: '1.0.0' },
        { capabilities: { tools: advertiseListChanged ? { listChanged: true } : {} } },
      );
      server.setRequestHandler('tools/list', () => ({ tools: currentTools() }));
      server.setRequestHandler('tools/call', (request) => {
        const name = request.params.name;
        const args = (request.params.arguments ?? {}) as Record<string, unknown>;
        record({ fixture: 'modern-listen', era, tool: name, args });
        if (name === 'echo') {
          return { content: [{ type: 'text', text: String(args['text'] ?? '') }] };
        }
        if (name === 'notify_tools_changed') {
          mutated = true;
          handler.notify.toolsChanged();
          return { content: [{ type: 'text', text: 'notified' }] };
        }
        if (name === 'drop_stream') {
          mutated = true;
          for (const entry of activeListens) {
            entry.res.destroy();
          }
          activeListens.clear();
          return { content: [{ type: 'text', text: 'dropped' }] };
        }
        if (name === 'graceful_close_stream') {
          for (const entry of activeListens) {
            if (entry.requestId !== undefined && !entry.res.writableEnded) {
              const payload = JSON.stringify({ jsonrpc: '2.0', id: entry.requestId, result: {} });
              entry.res.write(`event: message\ndata: ${payload}\n\n`);
              entry.res.end();
            }
          }
          activeListens.clear();
          return { content: [{ type: 'text', text: 'graceful' }] };
        }
        return { isError: true, content: [{ type: 'text', text: `unsupported tool: ${name}` }] };
      });
      return server;
    },
    { legacy: 'stateless' },
  );

  const nodeHandler = toNodeHandler(handler);
  const httpServer = createServer((req: IncomingMessage, res: ServerResponse) => {
    const isListen = req.headers['mcp-method'] === 'subscriptions/listen';
    if (!isListen) {
      void nodeHandler(req as Parameters<typeof nodeHandler>[0], res);
      return;
    }

    // Buffer the small listen request body to capture its JSON-RPC id so we
    // can simulate both abrupt remote drops and graceful subscription close.
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      let requestId: string | number | undefined;
      try {
        const parsed = JSON.parse(body.toString('utf8')) as { id?: unknown };
        if (typeof parsed.id === 'string' || typeof parsed.id === 'number') {
          requestId = parsed.id;
        }
      } catch {
        // Ignore parse failure and let SDK handle it.
      }
      const tracked: TrackedListen = { res, requestId };
      activeListens.add(tracked);
      res.once('close', () => activeListens.delete(tracked));

      // Replay the buffered body into a fresh IncomingMessage-like stream.
      const replay = Readable.from([body]) as unknown as IncomingMessage;
      replay.headers = req.headers;
      replay.rawHeaders = req.rawHeaders;
      replay.method = req.method;
      replay.url = req.url;
      replay.httpVersion = req.httpVersion;
      replay.socket = req.socket;
      void nodeHandler(replay as Parameters<typeof nodeHandler>[0], res);
    });
  });

  const port = Number(process.env['FIXTURE_PORT'] ?? '0');
  httpServer.listen(port, '127.0.0.1', () => {
    const address = httpServer.address();
    const actual = typeof address === 'object' && address !== null ? address.port : port;
    process.stdout.write(`${JSON.stringify({ port: actual })}\n`);
  });

  function shutdown(): void {
    for (const entry of activeListens) entry.res.destroy();
    activeListens.clear();
    void handler.close();
    httpServer.close();
    httpServer.closeAllConnections();
  }
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
  process.stdin.on('end', shutdown);
  process.stdin.resume();
}
