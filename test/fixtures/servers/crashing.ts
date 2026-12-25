/**
 * Fixture `crashing` (design 8.1): exits before connect, during a call, or
 * after recording a side effect.
 *
 * Usage: node test/fixtures/servers/crashing.ts
 * Env:
 *   VARIANT=before-connect      (default) exit 1 immediately on startup
 *   VARIANT=during-call         exit 1 on tools/call before answering
 *   VARIANT=after-side-effect   record the call to FIXTURE_RECORD, then exit 1
 *   FIXTURE_RECORD=<file>
 */
import { createInterface } from 'node:readline';

import { record } from './shared.ts';

const variant = process.env['VARIANT'] ?? 'before-connect';
const PROTOCOL_VERSION = '2025-06-18';

if (variant === 'before-connect') {
  process.exit(1);
}

const TOOLS = [
  {
    name: 'write_item',
    description: 'Perform a side-effecting write (crashes in crashing fixture).',
    inputSchema: { type: 'object', properties: { value: { type: 'string' } }, required: ['value'] },
  },
];

function send(message: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
}

const lines = createInterface({ input: process.stdin });
lines.on('line', (line) => {
  let message: { id?: unknown; method?: unknown; params?: Record<string, unknown> };
  try {
    message = JSON.parse(line) as typeof message;
  } catch {
    process.exit(1);
  }
  const method = typeof message.method === 'string' ? message.method : undefined;
  const isRequest = method !== undefined && message.id !== undefined;
  if (!isRequest) return;

  switch (method) {
    case 'initialize':
      send({
        id: message.id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: 'mock-crashing', version: '1.0.0' },
        },
      });
      return;
    case 'tools/list':
      send({ id: message.id, result: { tools: TOOLS } });
      return;
    case 'tools/call': {
      const name = String(message.params?.['name'] ?? '');
      const args = (message.params?.['arguments'] ?? {}) as Record<string, unknown>;
      if (variant === 'after-side-effect') {
        record({ fixture: 'crashing', era: 'legacy', tool: name, args });
      }
      process.exit(1);
      return;
    }
    default:
      send({ id: message.id, error: { code: -32601, message: 'Method not found' } });
  }
});
lines.on('close', () => process.exit(0));
