/**
 * Fixture `exits-on-probe` (design 8.1): a legacy stdio server that exits on
 * any request before `initialize`, as Rust SDK servers do. It is hand-rolled
 * JSON-RPC with no SDK, so its behavior does not depend on SDK fallbacks.
 *
 * Usage: node test/fixtures/servers/exits-on-probe.ts
 * Env:
 *   VARIANT=exit                (default) exit 1 on a request before initialize
 *   VARIANT=silent              ignore requests before initialize, never answer them
 *   VARIANT=grandchild          start a long-lived grandchild, then behave like `exit`
 *   VARIANT=crash-on-initialize exit 1 on any request, initialize included
 *   GRANDCHILD_PID_FILE=<file>  where the grandchild variant writes the grandchild pid
 *   FIXTURE_RECORD=<file>       append one JSON line per received request
 */
import { spawn } from 'node:child_process';
import { appendFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const variant = process.env['VARIANT'] ?? 'exit';
const recordFile = process.env['FIXTURE_RECORD'];
const PROTOCOL_VERSION = '2025-06-18';

function record(entry: Record<string, unknown>): void {
  if (recordFile !== undefined && recordFile !== '') {
    appendFileSync(recordFile, `${JSON.stringify({ fixture: 'exits-on-probe', variant, ...entry })}\n`);
  }
}

function send(message: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
}

if (variant === 'grandchild') {
  const grandchild = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
    stdio: 'ignore',
  });
  const pidFile = process.env['GRANDCHILD_PID_FILE'];
  if (pidFile !== undefined && grandchild.pid !== undefined) writeFileSync(pidFile, String(grandchild.pid));
  grandchild.unref();
}

const TOOLS = [
  {
    name: 'echo',
    description: 'Echo the text argument.',
    inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
  },
];

let initialized = false;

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
  if (method !== undefined) record({ method, initialized });

  if (variant === 'crash-on-initialize' && isRequest) process.exit(1);

  if (!initialized && method !== 'initialize') {
    if (!isRequest) return;
    if (variant === 'silent') return;
    process.exit(1);
  }
  if (!isRequest) return;

  switch (method) {
    case 'initialize':
      initialized = true;
      send({
        id: message.id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: 'mock-exits-on-probe', version: '1.0.0' },
        },
      });
      return;
    case 'ping':
      send({ id: message.id, result: {} });
      return;
    case 'tools/list':
      send({ id: message.id, result: { tools: TOOLS } });
      return;
    case 'tools/call': {
      const args = (message.params?.['arguments'] ?? {}) as Record<string, unknown>;
      send({ id: message.id, result: { content: [{ type: 'text', text: String(args['text']) }] } });
      return;
    }
    default:
      send({ id: message.id, error: { code: -32601, message: 'Method not found' } });
  }
});
lines.on('close', () => process.exit(0));
