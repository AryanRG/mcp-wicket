// Spike 7 worker: runs libpg-query parses for sql-host.ts. Test hooks (spin, crash, exit and the
// output probes) exist only to exercise the host's failure handling.
import { parentPort } from 'node:worker_threads';
import { writeSync } from 'node:fs';
import { createRequire } from 'node:module';
import { loadModule, parseSync, SqlError } from 'libpg-query';

export type WorkerRequest =
  | { id: number; type: 'parse'; sql: string }
  | { id: number; type: 'raw-nul'; sql: string }
  | { id: number; type: 'spin'; ms: number }
  | { id: number; type: 'crash' }
  | { id: number; type: 'exit'; code: number }
  | { id: number; type: 'print' }
  | { id: number; type: 'write-fd1' };

export type WorkerResponse =
  | { id: number; outcome: 'ok'; stmts: string[]; ms: number }
  | { id: number; outcome: 'syntax'; message: string; ms: number }
  | { id: number; outcome: 'failure'; message: string; errorName: string; causeName?: string; ms: number }
  | { id: 0; outcome: 'ready'; loadMs: number };

interface RawModule {
  _malloc: (n: number) => number;
  _free: (p: number) => void;
  HEAPU8: Uint8Array;
  getValue: (p: number, t: string) => number;
  UTF8ToString: (p: number) => string;
  _wasm_parse_query_raw: (p: number) => number;
  _wasm_free_parse_result: (p: number) => void;
}

const port = parentPort;
if (port === null) throw new Error('sql-worker must run in a worker thread');

function rootTypes(tree: unknown): string[] {
  const stmts = (tree as { stmts?: { stmt?: Record<string, unknown> }[] }).stmts ?? [];
  return stmts.map((entry) => Object.keys(entry.stmt ?? {}).join(','));
}

async function rawParse(sql: string): Promise<string[]> {
  const require = createRequire(import.meta.url);
  const factory = require('libpg-query/wasm/libpg-query.js') as () => Promise<RawModule>;
  const raw = await factory();
  const bytes = new TextEncoder().encode(sql);
  const ptr = raw._malloc(bytes.length + 1);
  raw.HEAPU8.set(bytes, ptr);
  raw.HEAPU8[ptr + bytes.length] = 0;
  const result = raw._wasm_parse_query_raw(ptr);
  try {
    if (raw.getValue(result + 8, 'i32') !== 0) throw new Error('raw parse error');
    return rootTypes(JSON.parse(raw.UTF8ToString(raw.getValue(result, 'i32'))));
  } finally {
    raw._wasm_free_parse_result(result);
    raw._free(ptr);
  }
}

const loadStart = performance.now();
await loadModule();
parseSync('SELECT 1');
port.postMessage({ id: 0, outcome: 'ready', loadMs: performance.now() - loadStart } satisfies WorkerResponse);

port.on('message', (request: WorkerRequest) => {
  void handle(request).then((response) => {
    if (response !== undefined) port.postMessage(response);
  });
});

async function handle(request: WorkerRequest): Promise<WorkerResponse | undefined> {
  const start = performance.now();
  const ms = (): number => performance.now() - start;
  try {
    switch (request.type) {
      case 'parse':
        return { id: request.id, outcome: 'ok', stmts: rootTypes(parseSync(request.sql)), ms: ms() };
      case 'raw-nul':
        return { id: request.id, outcome: 'ok', stmts: await rawParse(request.sql), ms: ms() };
      case 'spin': {
        const until = performance.now() + request.ms;
        while (performance.now() < until) {
          // Busy wait: the event loop is blocked, like a parse that never returns.
        }
        return { id: request.id, outcome: 'ok', stmts: [], ms: ms() };
      }
      case 'crash':
        setTimeout(() => {
          throw new Error('spike crash');
        }, 0);
        return undefined;
      case 'exit':
        process.exit(request.code);
        return undefined;
      case 'print':
        // Both go to the worker's captured stdout and stderr streams, not to fd 1 and 2.
        console.log('worker console.log');
        process.stdout.write('worker process.stdout.write\n');
        console.error('worker console.error');
        return { id: request.id, outcome: 'ok', stmts: [], ms: ms() };
      case 'write-fd1':
        // A direct write to file descriptor 1 bypasses the Worker stdout capture.
        writeSync(1, 'WORKER-FD1\n');
        return { id: request.id, outcome: 'ok', stmts: [], ms: ms() };
    }
  } catch (error) {
    if (error instanceof SqlError && error.cause === undefined) {
      return { id: request.id, outcome: 'syntax', message: error.message, ms: ms() };
    }
    const err = error instanceof Error ? error : new Error(String(error));
    const cause = err.cause;
    return {
      id: request.id,
      outcome: 'failure',
      message: err.message,
      errorName: err.name,
      ...(cause instanceof Error ? { causeName: cause.name } : {}),
      ms: ms(),
    };
  }
}
