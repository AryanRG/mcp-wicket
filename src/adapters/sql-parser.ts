/**
 * SqlParser implementation backed by a dedicated, replaceable worker thread (design 6.6).
 * Serializes parse requests, enforces a 1 second timeout, captures worker stdout/stderr, and
 * terminates and replaces the worker after any failure other than an ordinary syntax error.
 */
import { Worker } from 'node:worker_threads';

import type { SqlParser } from '../contracts/ports.js';
import type { SqlWorkerRequest, SqlWorkerResponse } from './sql-worker.js';

export type SqlParseResult = Awaited<ReturnType<SqlParser['parse']>>;

export interface SqlWorkerParserOptions {
  /** Per-parse time limit in milliseconds. Defaults to 1000 ms (design 6.6). */
  readonly timeoutMs?: number;
  /** Time limit for loading the worker and WebAssembly module. Defaults to 10000 ms. */
  readonly startupTimeoutMs?: number;
  /** Override the worker script URL (used by unit tests to inject faulty workers). */
  readonly workerUrl?: URL;
  /** Optional sink for captured worker stdout/stderr output. Never forwarded to process.stdout. */
  readonly onOutput?: (stream: 'stdout' | 'stderr', chunk: string) => void;
}

export interface SqlWorkerParser extends SqlParser {
  /** Number of worker threads started so far. Useful for diagnostics and recovery tests. */
  readonly workersStarted: number;
  /** Terminates any active worker and rejects future parses as unclear. */
  close(): Promise<void>;
}

const DEFAULT_PARSE_TIMEOUT_MS = 1_000;
const DEFAULT_STARTUP_TIMEOUT_MS = 10_000;
const DEFAULT_WORKER_URL = new URL(
  import.meta.url.endsWith('.ts') ? './sql-worker.ts' : './sql-worker.js',
  import.meta.url,
);

interface PendingRequest {
  readonly id: number;
  readonly resolve: (outcome: InternalOutcome) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

type InternalOutcome =
  | { readonly result: SqlParseResult; readonly replaceWorker: false }
  | { readonly result: { readonly ok: false; readonly reason: 'unclear' }; readonly replaceWorker: true };

const UNCLEAR_REPLACE: InternalOutcome = {
  result: { ok: false, reason: 'unclear' },
  replaceWorker: true,
};

class WorkerSqlParser implements SqlWorkerParser {
  readonly #timeoutMs: number;
  readonly #startupTimeoutMs: number;
  readonly #workerUrl: URL;
  readonly #onOutput: ((stream: 'stdout' | 'stderr', chunk: string) => void) | undefined;

  #workersStarted = 0;
  #worker: Worker | undefined;
  #ready: Promise<boolean> | undefined;
  #pending: PendingRequest | undefined;
  #nextId = 1;
  #closed = false;
  #queue: Promise<void> = Promise.resolve();

  constructor(options: SqlWorkerParserOptions = {}) {
    this.#timeoutMs = options.timeoutMs ?? DEFAULT_PARSE_TIMEOUT_MS;
    this.#startupTimeoutMs = options.startupTimeoutMs ?? DEFAULT_STARTUP_TIMEOUT_MS;
    this.#workerUrl = options.workerUrl ?? DEFAULT_WORKER_URL;
    this.#onOutput = options.onOutput;
  }

  get workersStarted(): number {
    return this.#workersStarted;
  }

  parse(sql: string): Promise<SqlParseResult> {
    if (this.#closed) return Promise.resolve({ ok: false, reason: 'unclear' });
    const run = this.#queue.then(() => this.#parseSerialized(sql));
    this.#queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async close(): Promise<void> {
    this.#closed = true;
    this.#settlePending(UNCLEAR_REPLACE);
    await this.#terminateWorker();
    await this.#queue;
  }

  async #parseSerialized(sql: string): Promise<SqlParseResult> {
    if (this.#closed) return { ok: false, reason: 'unclear' };

    const ready = await this.#ensureWorker();
    if (!ready || this.#closed || this.#worker === undefined) {
      await this.#terminateWorker();
      return { ok: false, reason: 'unclear' };
    }

    const worker = this.#worker;
    worker.ref();
    const id = this.#nextId++;
    const outcome = await new Promise<InternalOutcome>((resolve) => {
      const timer = setTimeout(() => {
        this.#settlePending(UNCLEAR_REPLACE);
      }, this.#timeoutMs);
      this.#pending = { id, resolve, timer };
      try {
        worker.postMessage({ id, sql } satisfies SqlWorkerRequest);
      } catch {
        this.#settlePending(UNCLEAR_REPLACE);
      }
    });

    if (outcome.replaceWorker || this.#closed) {
      await this.#terminateWorker();
    } else {
      worker.unref();
    }
    return outcome.result;
  }

  async #ensureWorker(): Promise<boolean> {
    if (this.#worker !== undefined && this.#ready !== undefined) return this.#ready;
    if (this.#closed) return false;

    let worker: Worker;
    try {
      worker = new Worker(this.#workerUrl, { stdout: true, stderr: true });
    } catch {
      return false;
    }

    this.#worker = worker;
    this.#workersStarted += 1;

    const attachStream = (stream: NodeJS.ReadableStream | null, name: 'stdout' | 'stderr'): void => {
      if (stream === null) return;
      stream.setEncoding('utf8');
      stream.on('data', (chunk: string) => {
        this.#onOutput?.(name, chunk);
      });
    };
    attachStream(worker.stdout, 'stdout');
    attachStream(worker.stderr, 'stderr');

    let readySettled = false;
    const readyPromise = new Promise<boolean>((resolve) => {
      const finishReady = (ok: boolean): void => {
        if (readySettled) return;
        readySettled = true;
        clearTimeout(startupTimer);
        resolve(ok);
      };
      const startupTimer = setTimeout(() => finishReady(false), this.#startupTimeoutMs);

      const onMessage = (message: SqlWorkerResponse): void => {
        if (message.outcome === 'ready') {
          finishReady(true);
          return;
        }
        if (this.#worker !== worker) return;
        const pending = this.#pending;
        if (pending === undefined || pending.id !== message.id) return;
        if (message.outcome === 'ok') {
          this.#settlePending({ result: { ok: true, ast: message.ast }, replaceWorker: false });
        } else if (message.outcome === 'syntax') {
          this.#settlePending({ result: { ok: false, reason: 'syntax' }, replaceWorker: false });
        } else {
          this.#settlePending(UNCLEAR_REPLACE);
        }
      };

      const onFatal = (): void => {
        finishReady(false);
        if (this.#worker === worker) {
          this.#worker = undefined;
          this.#ready = undefined;
          this.#settlePending(UNCLEAR_REPLACE);
        }
      };

      worker.on('message', onMessage);
      worker.on('error', onFatal);
      worker.on('exit', onFatal);
    });

    this.#ready = readyPromise;
    return readyPromise;
  }

  #settlePending(outcome: InternalOutcome): void {
    const pending = this.#pending;
    if (pending === undefined) return;
    this.#pending = undefined;
    clearTimeout(pending.timer);
    pending.resolve(outcome);
  }

  async #terminateWorker(): Promise<void> {
    const old = this.#worker;
    this.#worker = undefined;
    this.#ready = undefined;
    if (old !== undefined) {
      try {
        await old.terminate();
      } catch {
        // Worker may already have exited.
      }
    }
  }
}

/** Creates a replaceable worker-backed SqlParser (design 6.6). */
export function createSqlWorkerParser(options?: SqlWorkerParserOptions): SqlWorkerParser {
  return new WorkerSqlParser(options);
}
