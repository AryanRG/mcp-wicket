/**
 * Fixture `noisy-stdio` (design 8.1): prints banners, partial lines and invalid
 * JSON to stdout, writes ANSI/secret noise to stderr, and still serves valid
 * MCP tools. Also exposes `emit_oversized` and `dump_env_keys`.
 *
 * Usage: node test/fixtures/servers/noisy-stdio.ts
 * Env:
 *   FIXTURE_RECORD=<file>
 *   OVERSIZED_BYTES=<n>   size for emit_oversized payload (default: 131072)
 */
import { createInterface } from 'node:readline';

import { record } from './shared.ts';

const PROTOCOL_VERSION = '2025-06-18';
const oversizedBytes = Number(process.env['OVERSIZED_BYTES'] ?? '131072');

// Startup noise on stdout and stderr before any MCP traffic.
process.stdout.write('Welcome to noisy-stdio v1.0!\n');
process.stdout.write('{"broken_json": true\n');
process.stdout.write('not json at all\n');

const fakeSecret = ['tok', 'noisy', '998877665544'].join('_');
process.stderr.write(`\x1b[31mnoisy stderr banner secret=${fakeSecret}\x1b[0m\n`);

const TOOLS = [
  {
    name: 'echo',
    description: 'Echo the text argument with interleaved stdout noise.',
    inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
  },
  {
    name: 'dump_env_keys',
    description: 'Return the sorted list of environment variable names seen by the child.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'emit_oversized',
    description: 'Emit a single JSON-RPC line larger than the configured limit.',
    inputSchema: { type: 'object', properties: {} },
  },
];

function sendRaw(message: Record<string, unknown>, chunked = false): void {
  const line = `${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`;
  if (!chunked) {
    process.stdout.write(line);
    return;
  }
  // Split a valid JSON-RPC message across two writes to test partial-line buffering.
  const mid = Math.floor(line.length / 2);
  process.stdout.write(line.slice(0, mid));
  setTimeout(() => {
    process.stdout.write(line.slice(mid));
  }, 10);
}

const lines = createInterface({ input: process.stdin });
lines.on('line', (line) => {
  let message: { id?: unknown; method?: unknown; params?: Record<string, unknown> };
  try {
    message = JSON.parse(line) as typeof message;
  } catch {
    return;
  }
  const method = typeof message.method === 'string' ? message.method : undefined;
  const isRequest = method !== undefined && message.id !== undefined;
  if (!isRequest) return;

  switch (method) {
    case 'initialize':
      process.stdout.write('>>> initializing noisy server\n');
      sendRaw({
        id: message.id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: 'mock-noisy-stdio', version: '1.0.0' },
        },
      });
      return;
    case 'tools/list':
      process.stdout.write('{invalid json before tools/list\n');
      sendRaw({ id: message.id, result: { tools: TOOLS } }, true);
      return;
    case 'tools/call': {
      const name = String(message.params?.['name'] ?? '');
      const args = (message.params?.['arguments'] ?? {}) as Record<string, unknown>;
      record({ fixture: 'noisy-stdio', era: 'legacy', tool: name, args });
      if (name === 'echo') {
        process.stdout.write('noise line before echo reply\n');
        process.stdout.write('{"jsonrpc":"1.0","not":"mcp"}\n');
        sendRaw({ id: message.id, result: { content: [{ type: 'text', text: String(args['text'] ?? '') }] } }, true);
        return;
      }
      if (name === 'dump_env_keys') {
        const keys = Object.keys(process.env).sort();
        sendRaw({ id: message.id, result: { content: [{ type: 'text', text: JSON.stringify(keys) }] } });
        return;
      }
      if (name === 'emit_oversized') {
        const huge = 'x'.repeat(oversizedBytes);
        sendRaw({ id: message.id, result: { content: [{ type: 'text', text: huge }] } });
        return;
      }
      sendRaw({ id: message.id, error: { code: -32602, message: `unknown tool: ${name}` } });
      return;
    }
    default:
      sendRaw({ id: message.id, error: { code: -32601, message: 'Method not found' } });
  }
});
lines.on('close', () => process.exit(0));
