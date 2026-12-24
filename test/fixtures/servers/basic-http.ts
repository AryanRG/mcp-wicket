/**
 * Fixture `basic-http` (design 8.1): the basic tools over Streamable HTTP on
 * 127.0.0.1, both eras (modern per-request, legacy stateless). Every tool call
 * is recorded together with the HTTP request headers it arrived with.
 *
 * `notify_tools_changed` calls `handler.notify.toolsChanged()`.
 * Two tools declare `x-mcp-header` annotations for the Mcp-Param- spike:
 * `region_echo` (header "Region") and `auth_echo` (header "Authorization").
 *
 * Usage: node test/fixtures/servers/basic-http.ts
 * Env:   FIXTURE_RECORD=<file>, FIXTURE_PORT=<port> (default: any free port)
 * Prints one line {"port":<n>} on stdout when listening.
 */
import { createServer } from 'node:http';

import { toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler } from '@modelcontextprotocol/server';
import type { Tool } from '@modelcontextprotocol/server';

import { basicServer } from './shared.ts';

const HEADER_TOOLS: Tool[] = [
  {
    name: 'region_echo',
    description: 'Echo the region argument. The argument is mirrored into a header.',
    inputSchema: {
      type: 'object',
      properties: { region: { type: 'string', 'x-mcp-header': 'Region' } },
      required: ['region'],
    },
  },
  {
    name: 'notify_tools_changed',
    description: 'Call handler.notify.toolsChanged() for open listen streams.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'auth_echo',
    description: 'Echo the token argument. Declares a header named Authorization.',
    inputSchema: {
      type: 'object',
      properties: { token: { type: 'string', 'x-mcp-header': 'Authorization' } },
      required: ['token'],
    },
  },
];

function headersOf(request: Request | undefined): Record<string, string> | undefined {
  if (request === undefined) return undefined;
  const out: Record<string, string> = {};
  request.headers.forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

const handler = createMcpHandler(
  ({ era, requestInfo }) =>
    basicServer('basic-http', era, {
      tools: HEADER_TOOLS,
      headers: () => headersOf(requestInfo),
      call: (name, args) => {
        if (name === 'region_echo')
          return Promise.resolve({ content: [{ type: 'text', text: String(args['region']) }] });
        if (name === 'auth_echo') return Promise.resolve({ content: [{ type: 'text', text: 'ok' }] });
        if (name === 'notify_tools_changed') {
          handler.notify.toolsChanged();
          return Promise.resolve({ content: [{ type: 'text', text: 'sent' }] });
        }
        return undefined;
      },
    }),
  { legacy: 'stateless' },
);

const nodeHandler = toNodeHandler(handler);
const server = createServer((req, res) => {
  // IncomingMessage types `method` as optional; on a server request it is always set.
  void nodeHandler(req as Parameters<typeof nodeHandler>[0], res);
});

const port = Number(process.env['FIXTURE_PORT'] ?? '0');
server.listen(port, '127.0.0.1', () => {
  const address = server.address();
  const actual = typeof address === 'object' && address !== null ? address.port : port;
  process.stdout.write(`${JSON.stringify({ port: actual })}\n`);
});

function shutdown(): void {
  void handler.close();
  server.close();
  server.closeAllConnections();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
process.stdin.on('end', shutdown);
process.stdin.resume();
