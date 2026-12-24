/**
 * Spike server shaped like wicket's client-facing stdio side (design 5.2, 6.8):
 * stdout guard, `serveStdio` with a custom `StdioServerTransport` over the
 * saved protocol stream, the low-level `Server`, and a request-state codec.
 * A3 builds the real one in src/proxy/. This is test support only.
 *
 * Tools:
 * - `guarded`: asks for confirmation through `inputRequired` with a minted
 *   `requestState`, then reports the verified payload it received.
 * - `trigger_change`: calls `sendToolListChanged()` on its instance.
 *
 * Env: SPIKE_EVENTS=<file> appends one JSON line per event (factory, verify,
 * handler, instance close, shutdown). Shutdown happens only on stdin end.
 */
import { appendFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

import { Server, acceptedContent, createRequestStateCodec, inputRequired } from '@modelcontextprotocol/server';
import type { ServerContext } from '@modelcontextprotocol/server';
import { StdioServerTransport, serveStdio } from '@modelcontextprotocol/server/stdio';

import { installStdoutGuard, protocolStdout, saveStdoutWrite } from '../../../src/proxy/stdout-guard.ts';

saveStdoutWrite();
installStdoutGuard();

const eventsFile = process.env['SPIKE_EVENTS'];
function event(entry: Record<string, unknown>): void {
  if (eventsFile !== undefined && eventsFile !== '')
    appendFileSync(eventsFile, `${JSON.stringify({ pid: process.pid, ...entry })}\n`);
}

interface ConfirmState {
  nonce: string;
  tool: string;
}

// Built once at startup, like wicket's singletons. Instances never close it.
const codec = createRequestStateCodec<ConfirmState>({
  key: randomBytes(32),
  ttlSeconds: 300,
  bind: (ctx: ServerContext) => ctx.mcpReq.method,
});

// Something written to stdout by accident must land on stderr.
console.log('banner that must not reach the protocol stream');

let instances = 0;

const handle = serveStdio(
  ({ era }) => {
    instances += 1;
    const id = instances;
    event({ type: 'factory', era, id });
    const server = new Server(
      { name: 'spike-proxy', version: '0.0.0' },
      {
        capabilities: { tools: { listChanged: true } },
        requestState: {
          verify: async (state, ctx) => {
            try {
              const payload = await codec.verify(state, ctx);
              event({ type: 'verify', ok: true, id });
              return payload;
            } catch (error) {
              event({ type: 'verify', ok: false, reason: (error as Error).message, id });
              throw error;
            }
          },
        },
        inputRequired: { maxRounds: 3, roundTimeoutMs: 10_000 },
      },
    );
    server.onclose = () => event({ type: 'instance-close', id, era });
    server.setRequestHandler('tools/list', () => ({
      tools: [
        { name: 'guarded', description: 'Needs confirmation.', inputSchema: { type: 'object', properties: {} } },
        { name: 'trigger_change', description: 'Send list_changed.', inputSchema: { type: 'object', properties: {} } },
      ],
    }));
    server.setRequestHandler('tools/call', async (request, ctx) => {
      const name = request.params.name;
      if (name === 'trigger_change') {
        await server.sendToolListChanged();
        event({ type: 'handler', tool: name, id });
        return { content: [{ type: 'text', text: 'sent' }] };
      }
      if (name !== 'guarded') throw new Error(`unknown tool ${name}`);
      const state = ctx.mcpReq.requestState<ConfirmState>();
      event({ type: 'handler', tool: name, id, hasState: state !== undefined, stateType: typeof state });
      if (state === undefined) {
        const minted = await codec.mint({ nonce: randomBytes(8).toString('hex'), tool: name }, ctx);
        return inputRequired({
          inputRequests: {
            confirm: inputRequired.elicit({
              message: 'Approve guarded?',
              requestedSchema: {
                type: 'object',
                properties: { approve: { type: 'boolean' } },
                required: ['approve'],
              },
            }),
          },
          requestState: minted,
        });
      }
      const answer = acceptedContent<{ approve: boolean }>(ctx.mcpReq.inputResponses, 'confirm');
      event({ type: 'handler-confirmed', id, nonce: typeof state === 'object' ? state.nonce : null, answer });
      return {
        content: [{ type: 'text', text: `confirmed tool=${state.tool} approve=${String(answer?.approve)}` }],
      };
    });
    return server;
  },
  {
    legacy: 'serve',
    transport: new StdioServerTransport(process.stdin, protocolStdout()),
    onerror: (error) => event({ type: 'onerror', message: error.message }),
  },
);

process.stdin.on('end', () => {
  event({ type: 'shutdown', instances });
  void handle.close().finally(() => process.exit(0));
});
