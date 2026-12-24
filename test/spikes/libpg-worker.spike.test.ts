// M0 spike 7 (docs/design.md 6.6 `sql` and 8.5): libpg-query in a worker_threads Worker.
// Confirms the NUL truncation, drives deeply nested SQL into failure, recovers with a new worker,
// and checks that no byte reaches file descriptor 1.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { SqlWorkerHost } from './support/sql-host.ts';
import type { ChildCase, ChildReport } from './support/sql-child.ts';

const CHILD = fileURLToPath(new URL('./support/sql-child.ts', import.meta.url));

interface ChildRun {
  stdout: Buffer;
  stderr: string;
  code: number | null;
  report: ChildReport | undefined;
  ms: number;
}

function runChild(mode: 'cases' | 'fd1'): Promise<ChildRun> {
  return new Promise((resolve, reject) => {
    const start = performance.now();
    const child = spawn(process.execPath, [CHILD, mode], { stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
    const out: Buffer[] = [];
    let stderr = '';
    let report: ChildReport | undefined;
    const { stdout, stderr: errStream } = child;
    if (stdout === null || errStream === null) throw new Error('child streams missing');
    stdout.on('data', (chunk: Buffer) => out.push(chunk));
    errStream.setEncoding('utf8');
    errStream.on('data', (chunk: string) => {
      stderr += chunk;
    });
    child.on('message', (message) => {
      report = message as ChildReport;
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ stdout: Buffer.concat(out), stderr, code, report, ms: performance.now() - start });
    });
  });
}

function byName(report: ChildReport | undefined, name: string): ChildCase {
  const found = report?.cases.find((c) => c.name === name);
  if (found === undefined) throw new Error(`missing case ${name}`);
  return found;
}

describe('spike 7: worker host in a child process', () => {
  let run: ChildRun;

  beforeAll(async () => {
    run = await runChild('cases');
  });

  it('the child exits cleanly and reports over IPC', () => {
    expect(run.code).toBe(0);
    expect(run.report).toBeDefined();
    expect(run.stderr).toBe('');
  });

  it('(d) no byte reaches file descriptor 1 across all cases', () => {
    expect(run.stdout.length).toBe(0);
    // Worker console output was captured by the Worker stdout and stderr streams instead.
    expect(run.report?.workerStdout).toBe('worker console.log\nworker process.stdout.write\n');
    expect(run.report?.workerStderr).toBe('worker console.error\n');
  });

  it('(a) NUL: the raw C parser truncates, the 18.3.0 wrapper refuses', () => {
    const raw = byName(run.report, 'NUL through the raw C parser');
    expect(raw.outcome).toMatchObject({ kind: 'ok', stmts: ['SelectStmt'] });
    const wrapped = byName(run.report, 'NUL through the 18.3.0 wrapper');
    expect(wrapped.outcome).toMatchObject({
      kind: 'failure',
      message: expect.stringMatching(/must not contain a NUL/),
    });
  });

  it('(b) deeply nested parentheses give an ordinary parser error, not a trap', () => {
    for (const n of ['10000', '50000', '100000']) {
      const c = byName(run.report, `parens ${n}`);
      expect(c.outcome).toMatchObject({
        kind: 'syntax',
        message: expect.stringMatching(/^memory exhausted at or near/),
      });
    }
  });

  it('(b) a long left-deep expression overflows the host stack inside WebAssembly', () => {
    // In a worker (default 4 MB stack) 30,000 terms still parse. 100,000 terms overflow V8's
    // stack inside the WASM call. The wrapper catches the RangeError, drops the instance and
    // rethrows a SqlError "stack depth limit exceeded" with the RangeError as cause.
    expect(byName(run.report, 'plus chain 30000').outcome).toMatchObject({ kind: 'ok' });
    const overflow = byName(run.report, 'plus chain 100000');
    expect(overflow.outcome).toMatchObject({
      kind: 'failure',
      errorName: 'SqlError',
      causeName: 'RangeError',
      message: 'stack depth limit exceeded',
    });
  });

  it('(c) every case is followed by a normal query that works', () => {
    for (const c of run.report?.cases ?? []) {
      expect([c.name, c.after]).toMatchObject([c.name, { kind: 'ok', stmts: ['SelectStmt'] }]);
    }
  });

  it('timeout, uncaught exception and exit are detected and the worker is replaced', () => {
    const timeout = byName(run.report, 'timeout (blocked worker)');
    expect(timeout.outcome.kind).toBe('timeout');
    expect(timeout.outcome.ms).toBeGreaterThanOrEqual(999);
    expect(timeout.outcome.ms).toBeLessThan(1_500);
    expect(byName(run.report, 'uncaught exception in worker').outcome).toMatchObject({ kind: 'error' });
    expect(byName(run.report, 'process.exit in worker').outcome).toMatchObject({ kind: 'exit', code: 7 });
    // One initial worker plus one replacement per non-syntax failure: NUL wrapper, overflow,
    // timeout, crash, exit. The worker after the last case is the sixth.
    expect(run.report?.workersStarted).toBe(6);
    expect(byName(run.report, 'syntax error').workersStarted).toBe(1);
  });

  it('records timings', () => {
    const report = run.report;
    const parse = (name: string): string => byName(report, name).outcome.ms.toFixed(1);
    console.info(
      `[spike7] child total ${run.ms.toFixed(0)} ms; worker ready ${report?.readyTimes.map((t) => t.toFixed(0)).join('/')} ms; ` +
        `loadModule+first parse in worker ${report?.loadTimes.map((t) => t.toFixed(0)).join('/')} ms; ` +
        `parens 50000 ${parse('parens 50000')} ms; plus 30000 ${parse('plus chain 30000')} ms; ` +
        `plus 100000 ${parse('plus chain 100000')} ms; and 40000 ${parse('and chain 40000')} ms; ` +
        `timeout ${parse('timeout (blocked worker)')} ms`,
    );
    expect(report?.readyTimes.every((t) => t < 2_000)).toBe(true);
  });
});

describe('spike 7: direct writes to fd 1', () => {
  it('a direct fs.writeSync(1) in a worker bypasses the Worker stdout capture', async () => {
    const result = await runChild('fd1');
    expect(result.code).toBe(0);
    expect(result.stdout.toString('utf8')).toBe('WORKER-FD1\n');
  });

  it('the libpg-query 18.3.0 glue never writes to fd 1 directly', () => {
    const require = createRequire(import.meta.url);
    const glue = readFileSync(require.resolve('libpg-query/wasm/libpg-query.js'), 'utf8');
    // Emscripten output goes through console.log and console.error, which the Worker captures.
    expect(glue).not.toMatch(/writeSync/);
    expect(glue).not.toMatch(/process\.stdout/);
    expect(glue).toContain('var out=console.log.bind(console);var err=console.error.bind(console)');
  });
});

describe('spike 7: worker host in the test process', () => {
  const host = new SqlWorkerHost(1_000);

  afterAll(async () => {
    await host.close();
  });

  it('parses, survives a syntax error, and replaces the worker after an overflow', async () => {
    expect(await host.parse('SELECT 1')).toMatchObject({ kind: 'ok', stmts: ['SelectStmt'] });
    expect(await host.parse('SELECT (')).toMatchObject({ kind: 'syntax' });
    expect(host.workersStarted).toBe(1);
    const overflow = await host.parse(`SELECT ${Array.from({ length: 100_000 }, () => '1').join('+')}`);
    expect(overflow).toMatchObject({ kind: 'failure', causeName: 'RangeError' });
    expect(await host.parse('SELECT 2')).toMatchObject({ kind: 'ok' });
    expect(host.workersStarted).toBe(2);
    expect(host.workerStdout).toBe('');
  });
});
