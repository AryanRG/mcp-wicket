/**
 * Fixture `stubborn` (design 8.1): ignores stdin close and SIGTERM, and starts
 * a long-lived grandchild that also ignores SIGTERM. Only SIGKILL to the whole
 * process group stops both processes.
 *
 * Usage: node test/fixtures/servers/stubborn.ts
 * Env:
 *   CHILD_PID_FILE=<file>       where the direct child writes its PID
 *   GRANDCHILD_PID_FILE=<file>  where the direct child writes the grandchild PID
 *   FIXTURE_RECORD=<file>
 */
import { spawn } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

import { record } from './shared.ts';

const PROTOCOL_VERSION = '2025-06-18';

// Ignore SIGTERM and keep the event loop alive even after stdin closes.
process.on('SIGTERM', () => {
  // Intentionally ignored.
});
setInterval(() => {}, 10_000);

const childPidFile = process.env['CHILD_PID_FILE'];
if (childPidFile !== undefined && childPidFile !== '') {
  writeFileSync(childPidFile, String(process.pid));
}

const grandchild = spawn(process.execPath, ['-e', "process.on('SIGTERM', () => {}); setInterval(() => {}, 10000);"], {
  stdio: 'ignore',
});
const grandchildPidFile = process.env['GRANDCHILD_PID_FILE'];
if (grandchildPidFile !== undefined && grandchildPidFile !== '' && grandchild.pid !== undefined) {
  writeFileSync(grandchildPidFile, String(grandchild.pid));
}
grandchild.unref();

const TOOLS = [
  {
    name: 'echo',
    description: 'Echo text from the stubborn server.',
    inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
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
    return;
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
          serverInfo: { name: 'mock-stubborn', version: '1.0.0' },
        },
      });
      return;
    case 'tools/list':
      send({ id: message.id, result: { tools: TOOLS } });
      return;
    case 'tools/call': {
      const name = String(message.params?.['name'] ?? '');
      const args = (message.params?.['arguments'] ?? {}) as Record<string, unknown>;
      record({ fixture: 'stubborn', era: 'legacy', tool: name, args });
      send({ id: message.id, result: { content: [{ type: 'text', text: String(args['text'] ?? '') }] } });
      return;
    }
    default:
      send({ id: message.id, error: { code: -32601, message: 'Method not found' } });
  }
});
// Intentionally do NOT exit when stdin closes.
