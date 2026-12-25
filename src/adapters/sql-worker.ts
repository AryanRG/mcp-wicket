/**
 * Dedicated worker thread running libpg-query (design 6.6).
 * Captures stdout/stderr via the parent's Worker options and never touches process.stdout.
 */
import { parentPort } from 'node:worker_threads';

import { loadModule, parseSync, SqlError } from 'libpg-query';

import type { Json } from '../contracts/types.js';

export interface SqlWorkerRequest {
  readonly id: number;
  readonly sql: string;
}

export type SqlWorkerResponse =
  | { readonly id: 0; readonly outcome: 'ready' }
  | { readonly id: number; readonly outcome: 'ok'; readonly ast: Json }
  | { readonly id: number; readonly outcome: 'syntax' }
  | { readonly id: number; readonly outcome: 'failure' };

const port = parentPort;
if (port === null) {
  throw new Error('sql-worker must run in a worker thread');
}

await loadModule();
parseSync('SELECT 1');
port.postMessage({ id: 0, outcome: 'ready' } satisfies SqlWorkerResponse);

port.on('message', (request: SqlWorkerRequest) => {
  try {
    const ast = parseSync(request.sql) as unknown as Json;
    port.postMessage({ id: request.id, outcome: 'ok', ast } satisfies SqlWorkerResponse);
  } catch (error) {
    // Only a plain SqlError with no cause is an ordinary parse error (docs/m0-spikes.md spike 7).
    // Stack overflows wrap a RangeError in error.cause and require replacing the worker.
    if (error instanceof SqlError && error.cause === undefined) {
      port.postMessage({ id: request.id, outcome: 'syntax' } satisfies SqlWorkerResponse);
    } else {
      port.postMessage({ id: request.id, outcome: 'failure' } satisfies SqlWorkerResponse);
    }
  }
});
