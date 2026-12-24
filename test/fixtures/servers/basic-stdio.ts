/**
 * Fixture `basic-stdio` (design 8.1): echo, add, slow and failing tools over
 * stdio, in both protocol eras. serveStdio picks the era from the opening
 * exchange. The extra tool `notify_tools_changed` sends a tool-list change.
 *
 * Usage: node test/fixtures/servers/basic-stdio.ts
 * Env:   FIXTURE_RECORD=<file>  append one JSON line per tool call
 */
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import type { Server } from '@modelcontextprotocol/server';

import { basicServer } from './shared.ts';

serveStdio(({ era }) => {
  const server: Server = basicServer('basic-stdio', era, {
    tools: [
      {
        name: 'notify_tools_changed',
        description: 'Send notifications/tools/list_changed.',
        inputSchema: { type: 'object', properties: {} },
      },
    ],
    call: (name) => {
      if (name !== 'notify_tools_changed') return undefined;
      return server.sendToolListChanged().then(() => ({ content: [{ type: 'text' as const, text: 'sent' }] }));
    },
  });
  return server;
});
