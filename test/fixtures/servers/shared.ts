/**
 * Shared tool set for the mock upstreams (design 8.1): echo, add, slow and
 * failing tools. Every call is appended to the file named by FIXTURE_RECORD,
 * so tests can assert how many calls an upstream received.
 *
 * Runs directly under Node through type stripping. Keep it erasable TypeScript.
 */
import { appendFileSync } from 'node:fs';

import { ProtocolError, ProtocolErrorCode, Server } from '@modelcontextprotocol/server';
import type { CallToolResult, ServerContext, Tool } from '@modelcontextprotocol/server';

export interface RecordedFixtureCall {
  readonly fixture: string;
  readonly era: string;
  readonly tool: string;
  readonly args: unknown;
  readonly headers?: Record<string, string>;
}

export function record(entry: RecordedFixtureCall): void {
  const file = process.env['FIXTURE_RECORD'];
  if (file !== undefined && file !== '') appendFileSync(file, `${JSON.stringify(entry)}\n`);
}

export const BASIC_TOOLS: Tool[] = [
  {
    name: 'echo',
    description: 'Echo the given text.',
    inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'add',
    description: 'Add two numbers.',
    inputSchema: {
      type: 'object',
      properties: { a: { type: 'number' }, b: { type: 'number' } },
      required: ['a', 'b'],
    },
    outputSchema: { type: 'object', properties: { sum: { type: 'number' } }, required: ['sum'] },
  },
  {
    name: 'slow',
    description: 'Wait, reporting progress, then answer.',
    inputSchema: { type: 'object', properties: { ms: { type: 'integer', minimum: 0, maximum: 60000 } } },
  },
  {
    name: 'fail',
    description: 'Return a tool error result.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'fail_rpc',
    description: 'Answer with a JSON-RPC error.',
    inputSchema: { type: 'object', properties: {} },
  },
];

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, ms);
    signal.addEventListener(
      'abort',
      () => {
        clearTimeout(timer);
        reject(new Error('cancelled'));
      },
      { once: true },
    );
  });
}

export async function callBasicTool(
  name: string,
  args: Record<string, unknown>,
  ctx: ServerContext,
): Promise<CallToolResult> {
  switch (name) {
    case 'echo':
      return { content: [{ type: 'text', text: String(args['text']) }] };
    case 'add': {
      const sum = Number(args['a']) + Number(args['b']);
      return { content: [{ type: 'text', text: String(sum) }], structuredContent: { sum } };
    }
    case 'slow': {
      const ms = typeof args['ms'] === 'number' ? args['ms'] : 200;
      const token = ctx.mcpReq._meta?.progressToken;
      const steps = 4;
      for (let step = 1; step <= steps; step += 1) {
        await sleep(ms / steps, ctx.mcpReq.signal);
        if (token !== undefined) {
          await ctx.mcpReq.notify({
            method: 'notifications/progress',
            params: { progressToken: token, progress: step, total: steps, message: `step ${step}` },
          });
        }
      }
      return { content: [{ type: 'text', text: `waited ${ms}ms` }] };
    }
    case 'fail':
      return { isError: true, content: [{ type: 'text', text: 'this tool always fails' }] };
    case 'fail_rpc':
      throw new ProtocolError(ProtocolErrorCode.InternalError, 'fixture failure', { detail: 'fail_rpc' });
    default:
      throw new ProtocolError(ProtocolErrorCode.InvalidParams, `unknown tool: ${name}`);
  }
}

/** Builds a low-level Server that serves BASIC_TOOLS plus any extra tools. */
export function basicServer(
  fixture: string,
  era: string,
  extra: {
    tools?: Tool[];
    call?: (name: string, args: Record<string, unknown>, ctx: ServerContext) => Promise<CallToolResult> | undefined;
    headers?: () => Record<string, string> | undefined;
  } = {},
): Server {
  const server = new Server(
    { name: `mock-${fixture}`, version: '1.0.0' },
    { capabilities: { tools: { listChanged: true } } },
  );
  const tools = [...BASIC_TOOLS, ...(extra.tools ?? [])];
  server.setRequestHandler('tools/list', () => ({ tools }));
  server.setRequestHandler('tools/call', async (request, ctx) => {
    const name = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;
    const headers = extra.headers?.();
    record({ fixture, era, tool: name, args, ...(headers !== undefined ? { headers } : {}) });
    const custom = extra.call?.(name, args, ctx);
    if (custom !== undefined) return custom;
    return callBasicTool(name, args, ctx);
  });
  return server;
}
