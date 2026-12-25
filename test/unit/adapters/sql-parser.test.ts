import { readFileSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, describe, expect, it } from 'vitest';

import { createSqlWorkerParser } from '../../../src/adapters/sql-parser.ts';

describe('createSqlWorkerParser: real libpg-query worker', () => {
  const parser = createSqlWorkerParser({ timeoutMs: 1_000 });

  afterAll(async () => {
    await parser.close();
  });

  it('parses valid SQL and reuses the worker across ordinary syntax errors', async () => {
    const ok = await parser.parse('SELECT 1');
    expect(ok.ok).toBe(true);
    expect(parser.workersStarted).toBe(1);

    const bad = await parser.parse('SELECT (');
    expect(bad).toEqual({ ok: false, reason: 'syntax' });
    expect(parser.workersStarted).toBe(1);

    const after = await parser.parse('SELECT count(*) FROM orders');
    expect(after.ok).toBe(true);
    expect(parser.workersStarted).toBe(1);
  });

  it('serializes concurrent parse requests cleanly', async () => {
    const results = await Promise.all([
      parser.parse('SELECT 1'),
      parser.parse('SELECT ('),
      parser.parse('SELECT 2'),
      parser.parse('SELECT 3'),
    ]);
    expect(results.map((r) => r.ok)).toEqual([true, false, true, true]);
    expect(results[1]).toEqual({ ok: false, reason: 'syntax' });
    expect(parser.workersStarted).toBe(1);
  });

  it('survives 50,000 nested parentheses and recovers after a 100,000-term stack overflow', async () => {
    const parens = `SELECT ${'('.repeat(50_000)}1${')'.repeat(50_000)}`;
    const parenResult = await parser.parse(parens);
    expect(parenResult.ok).toBe(false);
    expect((await parser.parse('SELECT 42')).ok).toBe(true);

    const beforeOverflow = parser.workersStarted;
    const chain = `SELECT ${Array.from({ length: 100_000 }, () => '1').join('+')}`;
    const overflowResult = await parser.parse(chain);
    expect(overflowResult).toEqual({ ok: false, reason: 'unclear' });

    const recovered = await parser.parse('SELECT 99');
    expect(recovered.ok).toBe(true);
    expect(parser.workersStarted).toBe(beforeOverflow + 1);
  });

  it('returns unclear after close()', async () => {
    const disposable = createSqlWorkerParser();
    expect((await disposable.parse('SELECT 1')).ok).toBe(true);
    await disposable.close();
    expect(await disposable.parse('SELECT 1')).toEqual({ ok: false, reason: 'unclear' });
  });

  it('verifies the libpg-query WASM glue never writes directly to fd 1', () => {
    const require = createRequire(import.meta.url);
    const glue = readFileSync(require.resolve('libpg-query/wasm/libpg-query.js'), 'utf8');
    // Emscripten output goes through console.log and console.error, which the Worker captures.
    expect(glue).not.toMatch(/writeSync/);
    expect(glue).not.toMatch(/process\.stdout/);
    expect(glue).toContain('var out=console.log.bind(console);var err=console.error.bind(console)');
  });
});

describe('createSqlWorkerParser: timeout, crash, exit and output capture', () => {
  let dir = '';

  afterAll(async () => {
    if (dir !== '') await rm(dir, { recursive: true, force: true });
  });

  it('replaces the worker on timeout, crash and exit, and captures stdout/stderr', async () => {
    dir = await mkdtemp(join(tmpdir(), 'wicket-sql-worker-'));
    const script = join(dir, 'faulty-worker.mjs');
    await writeFile(
      script,
      [
        "import { parentPort } from 'node:worker_threads';",
        "parentPort.postMessage({ id: 0, outcome: 'ready' });",
        "parentPort.on('message', (req) => {",
        "  if (req.sql === 'SPIN') { const end = Date.now() + 2000; while (Date.now() < end) {} }",
        "  if (req.sql === 'CRASH') { setTimeout(() => { throw new Error('boom'); }, 0); return; }",
        "  if (req.sql === 'EXIT') { process.exit(7); }",
        "  if (req.sql === 'NOISY') {",
        "    console.log('worker-out');",
        "    console.error('worker-err');",
        "    parentPort.postMessage({ id: req.id, outcome: 'ok', ast: { stmts: [] } });",
        '    return;',
        '  }',
        "  parentPort.postMessage({ id: req.id, outcome: 'ok', ast: { stmts: [{ stmt: { SelectStmt: {} } }] } });",
        '});',
      ].join('\n'),
    );

    const captured: { stream: string; text: string }[] = [];
    const parser = createSqlWorkerParser({
      timeoutMs: 120,
      workerUrl: pathToFileURL(script),
      onOutput: (stream, chunk) => captured.push({ stream, text: chunk }),
    });
    try {
      expect((await parser.parse('NOISY')).ok).toBe(true);
      expect(captured.some((c) => c.stream === 'stdout' && c.text.includes('worker-out'))).toBe(true);
      expect(captured.some((c) => c.stream === 'stderr' && c.text.includes('worker-err'))).toBe(true);

      expect(await parser.parse('SPIN')).toEqual({ ok: false, reason: 'unclear' });
      expect((await parser.parse('OK')).ok).toBe(true);

      expect(await parser.parse('CRASH')).toEqual({ ok: false, reason: 'unclear' });
      expect((await parser.parse('OK')).ok).toBe(true);

      expect(await parser.parse('EXIT')).toEqual({ ok: false, reason: 'unclear' });
      expect((await parser.parse('OK')).ok).toBe(true);

      // 1 initial + 3 replacements (timeout, crash, exit).
      expect(parser.workersStarted).toBe(4);
    } finally {
      await parser.close();
    }
  });
});
