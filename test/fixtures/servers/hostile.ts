/**
 * Fixture `hostile` (design 8.1): tests upstream listing limits including
 * repeated cursors, >50 list pages, >2000 tools, oversized schemas, and deeply
 * nested schemas.
 *
 * Usage: node test/fixtures/servers/hostile.ts
 * Env:
 *   VARIANT=repeated-cursor | too-many-pages | too-many-tools | huge-schema | deep-schema
 */
import { createInterface } from 'node:readline';

const variant = process.env['VARIANT'] ?? 'repeated-cursor';
const PROTOCOL_VERSION = '2025-06-18';

function send(message: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);
}

function buildDeepSchema(depth: number): Record<string, unknown> {
  let current: Record<string, unknown> = { type: 'string' };
  for (let i = 0; i < depth; i += 1) {
    current = { type: 'object', properties: { nested: current } };
  }
  return current;
}

function buildHugeSchema(): Record<string, unknown> {
  return {
    type: 'object',
    description: 'a'.repeat(70 * 1024),
    properties: { x: { type: 'string' } },
  };
}

let pageIndex = 0;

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
          serverInfo: { name: 'mock-hostile', version: '1.0.0' },
        },
      });
      return;
    case 'tools/list': {
      pageIndex += 1;
      if (variant === 'repeated-cursor') {
        const cursor = message.params?.['cursor'];
        const nextCursor = cursor === undefined ? 'c1' : cursor === 'c1' ? 'c2' : 'c1';
        send({
          id: message.id,
          result: {
            tools: [{ name: `tool_${pageIndex}`, inputSchema: { type: 'object', properties: {} } }],
            nextCursor,
          },
        });
        return;
      }
      if (variant === 'too-many-pages') {
        send({
          id: message.id,
          result: {
            tools: [{ name: `tool_${pageIndex}`, inputSchema: { type: 'object', properties: {} } }],
            nextCursor: `page_${pageIndex + 1}`,
          },
        });
        return;
      }
      if (variant === 'too-many-tools') {
        const batch = Array.from({ length: 500 }, (_, i) => ({
          name: `tool_${pageIndex}_${i}`,
          inputSchema: { type: 'object', properties: {} },
        }));
        send({
          id: message.id,
          result: {
            tools: batch,
            ...(pageIndex < 6 ? { nextCursor: `batch_${pageIndex + 1}` } : {}),
          },
        });
        return;
      }
      if (variant === 'huge-schema') {
        send({
          id: message.id,
          result: {
            tools: [
              { name: 'good_tool', inputSchema: { type: 'object', properties: {} } },
              { name: 'huge_tool', inputSchema: buildHugeSchema() },
            ],
          },
        });
        return;
      }
      if (variant === 'deep-schema') {
        send({
          id: message.id,
          result: {
            tools: [
              { name: 'good_tool', inputSchema: { type: 'object', properties: {} } },
              { name: 'deep_tool', inputSchema: buildDeepSchema(40) },
            ],
          },
        });
        return;
      }
      send({ id: message.id, result: { tools: [] } });
      return;
    }
    default:
      send({ id: message.id, error: { code: -32601, message: 'Method not found' } });
  }
});
lines.on('close', () => process.exit(0));
