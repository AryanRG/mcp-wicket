// Spike 7 host: runs libpg-query in one dedicated worker thread with a per-request timeout, and
// replaces the worker after anything other than a success or an ordinary parse error.
import { Worker } from 'node:worker_threads';
import type { WorkerRequest, WorkerResponse } from './sql-worker.ts';

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
type RequestBody = DistributiveOmit<WorkerRequest, 'id'>;

export type Outcome =
  | { kind: 'ok'; stmts: string[]; ms: number }
  | { kind: 'syntax'; message: string; ms: number }
  | { kind: 'failure'; message: string; errorName: string; causeName?: string; ms: number }
  | { kind: 'timeout'; ms: number }
  | { kind: 'error'; message: string; ms: number }
  | { kind: 'exit'; code: number; ms: number };

interface Pending {
  id: number;
  start: number;
  resolve: (outcome: Outcome) => void;
  timer: NodeJS.Timeout;
}

export class SqlWorkerHost {
  readonly timeoutMs: number;
  workersStarted = 0;
  workerStdout = '';
  workerStderr = '';
  readyTimes: number[] = [];
  loadTimes: number[] = [];
  private worker: Worker | undefined;
  private ready: Promise<void> | undefined;
  private pending: Pending | undefined;
  private nextId = 1;

  constructor(timeoutMs = 1_000) {
    this.timeoutMs = timeoutMs;
  }

  private start(): Promise<void> {
    const startedAt = performance.now();
    const worker = new Worker(new URL('./sql-worker.ts', import.meta.url), { stdout: true, stderr: true });
    this.worker = worker;
    this.workersStarted += 1;
    worker.stdout.setEncoding('utf8');
    worker.stderr.setEncoding('utf8');
    worker.stdout.on('data', (chunk: string) => {
      this.workerStdout += chunk;
    });
    worker.stderr.on('data', (chunk: string) => {
      this.workerStderr += chunk;
    });
    this.ready = new Promise<void>((resolve, reject) => {
      const onReady = (message: WorkerResponse): void => {
        if (message.outcome !== 'ready') return;
        worker.off('message', onReady);
        this.readyTimes.push(performance.now() - startedAt);
        this.loadTimes.push(message.loadMs);
        resolve();
      };
      worker.on('message', onReady);
      worker.once('error', reject);
    });
    worker.on('message', (message: WorkerResponse) => {
      if (message.outcome === 'ready') return;
      const pending = this.pending;
      if (pending === undefined || pending.id !== message.id) return;
      if (message.outcome === 'ok') this.settle({ kind: 'ok', stmts: message.stmts, ms: message.ms });
      else if (message.outcome === 'syntax') this.settle({ kind: 'syntax', message: message.message, ms: message.ms });
      else {
        this.settle({
          kind: 'failure',
          message: message.message,
          errorName: message.errorName,
          ...(message.causeName !== undefined ? { causeName: message.causeName } : {}),
          ms: message.ms,
        });
      }
    });
    worker.on('error', (error: Error) => {
      if (this.worker === worker) this.settle({ kind: 'error', message: error.message, ms: this.elapsed() });
    });
    worker.on('exit', (code: number) => {
      if (this.worker === worker) this.settle({ kind: 'exit', code, ms: this.elapsed() });
    });
    return this.ready;
  }

  private elapsed(): number {
    return this.pending === undefined ? 0 : performance.now() - this.pending.start;
  }

  private settle(outcome: Outcome): void {
    const pending = this.pending;
    if (pending === undefined) return;
    this.pending = undefined;
    clearTimeout(pending.timer);
    pending.resolve(outcome);
  }

  private async replace(): Promise<void> {
    const old = this.worker;
    this.worker = undefined;
    this.ready = undefined;
    if (old !== undefined) await old.terminate();
  }

  async request(body: RequestBody): Promise<Outcome> {
    if (this.pending !== undefined) throw new Error('one request at a time');
    if (this.worker === undefined || this.ready === undefined) await this.start();
    else await this.ready;
    const worker = this.worker;
    if (worker === undefined) throw new Error('worker missing');
    const id = this.nextId++;
    const outcome = await new Promise<Outcome>((resolve) => {
      const start = performance.now();
      const timer = setTimeout(() => this.settle({ kind: 'timeout', ms: performance.now() - start }), this.timeoutMs);
      this.pending = { id, start, resolve, timer };
      worker.postMessage({ ...body, id });
    });
    if (outcome.kind !== 'ok' && outcome.kind !== 'syntax') await this.replace();
    return outcome;
  }

  parse(sql: string): Promise<Outcome> {
    return this.request({ type: 'parse', sql });
  }

  async close(): Promise<void> {
    await this.replace();
  }
}
