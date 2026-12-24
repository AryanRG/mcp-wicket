// Spike 7 child entry: runs every failure case through SqlWorkerHost in its own process, so the
// parent test can assert that nothing reached file descriptor 1. Results go over IPC only.
// Usage: node sql-child.ts [cases|fd1]
import { SqlWorkerHost } from './sql-host.ts';
import type { Outcome } from './sql-host.ts';

export interface ChildCase {
  name: string;
  outcome: Outcome;
  workersStarted: number;
  after?: Outcome;
}

export interface ChildReport {
  cases: ChildCase[];
  workersStarted: number;
  readyTimes: number[];
  loadTimes: number[];
  workerStdout: string;
  workerStderr: string;
}

const mode = process.argv[2] ?? 'cases';
const host = new SqlWorkerHost(1_000);
const cases: ChildCase[] = [];

const nest = (n: number): string => `SELECT ${'('.repeat(n)}1${')'.repeat(n)}`;
const chain = (n: number, op: string): string => `SELECT ${Array.from({ length: n }, () => '1').join(op)}`;
const union = (n: number): string => Array.from({ length: n }, () => 'SELECT 1').join(' UNION ALL ');

async function run(name: string, body: () => Promise<Outcome>): Promise<void> {
  const outcome = await body();
  const workersStarted = host.workersStarted;
  // Every case is followed by a normal query, which must still work.
  const after = await host.parse('SELECT count(*) FROM orders');
  cases.push({ name, outcome, workersStarted, after });
}

if (mode === 'fd1') {
  await run('write-fd1', () => host.request({ type: 'write-fd1' }));
} else {
  await run('normal', () => host.parse('SELECT 1'));
  await run('syntax error', () => host.parse('SELEC 1'));
  await run('NUL through the 18.3.0 wrapper', () => host.parse('SELECT 1\u0000; DROP TABLE users'));
  await run('NUL through the raw C parser', () =>
    host.request({ type: 'raw-nul', sql: 'SELECT 1\u0000; DROP TABLE users' }),
  );
  await run('parens 10000', () => host.parse(nest(10_000)));
  await run('parens 50000', () => host.parse(nest(50_000)));
  await run('parens 100000', () => host.parse(nest(100_000)));
  await run('plus chain 1000', () => host.parse(chain(1_000, '+')));
  await run('plus chain 10000', () => host.parse(chain(10_000, '+')));
  await run('plus chain 30000', () => host.parse(chain(30_000, '+')));
  await run('plus chain 100000', () => host.parse(chain(100_000, '+')));
  await run('cast chain 30000', () => host.parse(`SELECT 1${'::int'.repeat(30_000)}`));
  await run('union all 30000', () => host.parse(union(30_000)));
  await run('and chain 40000', () =>
    host.parse(`SELECT 1 WHERE ${Array.from({ length: 40_000 }, () => 'a').join(' AND ')}`),
  );
  await run('worker console output', () => host.request({ type: 'print' }));
  await run('timeout (blocked worker)', () => host.request({ type: 'spin', ms: 5_000 }));
  await run('uncaught exception in worker', () => host.request({ type: 'crash' }));
  await run('process.exit in worker', () => host.request({ type: 'exit', code: 7 }));
}

const report: ChildReport = {
  cases,
  workersStarted: host.workersStarted,
  readyTimes: host.readyTimes,
  loadTimes: host.loadTimes,
  workerStdout: host.workerStdout,
  workerStderr: host.workerStderr,
};
await host.close();
const send = process.send;
if (send === undefined) {
  process.stderr.write(`${JSON.stringify(report, null, 2)}\n`);
} else {
  send.call(process, report, () => process.disconnect());
}
