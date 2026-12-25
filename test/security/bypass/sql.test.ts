/**
 * Bypass regression suite for sql (design 6.6 and 8.2 bypass/sql, plus spike 7 stack overflow).
 * Uses the real worker-backed libpg-query parser, real config loader and real policy engine.
 * Every denial asserts zero upstream calls.
 */
import { afterAll, describe, it } from 'vitest';

import { createSqlWorkerParser } from '../../../src/adapters/sql-parser.ts';
import { createConditionValidators } from '../../../src/policy/index.ts';
import { EXAMPLE } from '../../unit/config/support.ts';
import { singleRule, usePolicies } from '../policy/support.ts';

const policies = usePolicies();
const sqlParser = createSqlWorkerParser({ timeoutMs: 1_000 });
const validators = createConditionValidators({ sqlParser });

afterAll(async () => {
  await sqlParser.close();
});

function sqlPolicy(extra = ''): string {
  return singleRule('require', [`{ path: sql, sql: { dialect: postgres, mode: read_only${extra} } }`]);
}

describe('bypass/sql: pre-parse limits and NUL bytes', () => {
  it('denies NUL at start, middle and end before reaching the parser', async () => {
    const opened = await policies.open(sqlPolicy(), { validators });
    await opened.expectDecision('deny', { sql: '\u0000SELECT 1' });
    await opened.expectDecision('deny', { sql: 'SELECT 1\u0000; DROP TABLE users' });
    await opened.expectDecision('deny', { sql: 'SELECT 1\u0000' });
  });

  it('allows exact max_bytes and denies one byte over the limit', async () => {
    const opened = await policies.open(sqlPolicy(), { validators });
    const limit = 64 * 1024;
    const exact = `SELECT '${'x'.repeat(limit - 9)}'`;
    await opened.expectDecision('allow', { sql: exact });
    await opened.expectDecision('deny', { sql: `${exact} ` });
  });
});

describe('bypass/sql: statements, comments, dollar quoting and CTE writes', () => {
  it('handles comments and rejects multiple statements', async () => {
    const opened = await policies.open(sqlPolicy(), { validators });
    await opened.expectDecision('allow', { sql: 'SELECT 1 /* ; DROP TABLE users; */ -- ; DELETE FROM t\n' });
    await opened.expectDecision('allow', { sql: 'SELECT 1 /* nested /* comment */ ; DROP TABLE users */' });
    await opened.expectDecision('allow', { sql: 'SELECT 1;' });
    await opened.expectDecision('deny', { sql: 'SELECT 1 --\n; DROP TABLE users' });
    await opened.expectDecision('deny', { sql: 'SELECT 1; SELECT 2' });
    await opened.expectDecision('deny', { sql: 'SELECT 1; DROP TABLE users' });
  });

  it('allows dollar-quoted strings and rejects DO blocks', async () => {
    const opened = await policies.open(sqlPolicy(), { validators });
    await opened.expectDecision('allow', { sql: 'SELECT $$; DROP TABLE users; $$' });
    await opened.expectDecision('allow', { sql: 'SELECT $tag$ $$ ; DELETE FROM t $tag$' });
    await opened.expectDecision('deny', { sql: 'DO $$ BEGIN PERFORM pg_sleep(1); END $$' });
  });

  it('rejects INSERT, UPDATE, DELETE and MERGE inside nested CTEs', async () => {
    const opened = await policies.open(sqlPolicy(), { validators });
    const writes = [
      'WITH a AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM a',
      'WITH a AS (UPDATE t SET x = 1 RETURNING *) SELECT * FROM a',
      'WITH a AS (DELETE FROM t RETURNING *) SELECT * FROM a',
      'WITH a AS (MERGE INTO t USING s ON true WHEN MATCHED THEN DELETE RETURNING *) SELECT 1',
      'WITH a AS (WITH b AS (DELETE FROM t RETURNING *) SELECT * FROM b) SELECT * FROM a',
      'SELECT * FROM (WITH b AS (DELETE FROM t RETURNING *) SELECT * FROM b) sub',
    ];
    for (const sql of writes) {
      await opened.expectDecision('deny', { sql });
    }
  });
});

describe('bypass/sql: EXPLAIN, SELECT INTO, locks, SHOW and syntax errors', () => {
  it('rejects EXPLAIN ANALYZE in every form and EXPLAIN EXECUTE, while allowing safe EXPLAIN', async () => {
    const opened = await policies.open(sqlPolicy(), { validators });
    await opened.expectDecision('allow', { sql: 'EXPLAIN SELECT 1' });
    await opened.expectDecision('allow', {
      sql: 'EXPLAIN (COSTS false, VERBOSE, FORMAT JSON) SELECT count(*) FROM orders',
    });

    for (const sql of [
      'EXPLAIN ANALYZE SELECT 1',
      'EXPLAIN (ANALYZE) SELECT 1',
      'EXPLAIN (ANALYZE false) SELECT 1',
      'EXPLAIN (ANALYSE off) SELECT 1',
      'EXPLAIN (BUFFERS) SELECT 1',
      'EXPLAIN EXECUTE foo',
      'EXPLAIN DELETE FROM t',
      'EXPLAIN SELECT pg_sleep(1)',
    ]) {
      await opened.expectDecision('deny', { sql });
    }
  });

  it('rejects SELECT INTO and row locking clauses', async () => {
    const opened = await policies.open(sqlPolicy(), { validators });
    for (const sql of [
      'SELECT 1 INTO t',
      'SELECT * INTO TEMP t FROM orders',
      'SELECT * FROM t FOR UPDATE',
      'SELECT * FROM t FOR NO KEY UPDATE',
      'SELECT * FROM t FOR SHARE',
      'SELECT * FROM t FOR KEY SHARE',
      'SELECT * FROM t FOR UPDATE SKIP LOCKED',
      'SELECT * FROM (SELECT * FROM t FOR UPDATE) s',
    ]) {
      await opened.expectDecision('deny', { sql });
    }
  });

  it('rejects SHOW by default and allows it only when allow_show is true', async () => {
    const closed = await policies.open(sqlPolicy(), { validators });
    await closed.expectDecision('deny', { sql: 'SHOW work_mem' });
    await closed.expectDecision('deny', { sql: 'SHOW ALL' });

    const allowed = await policies.open(sqlPolicy(', allow_show: true'), { validators });
    await allowed.expectDecision('allow', { sql: 'SHOW work_mem' });
    await allowed.expectDecision('allow', { sql: 'SHOW ALL' });
  });

  it('rejects COPY, CALL, SET, transaction control, DDL and invalid syntax', async () => {
    const opened = await policies.open(sqlPolicy(), { validators });
    for (const sql of [
      'COPY t TO STDOUT',
      'CALL p()',
      'SET work_mem = 1',
      'BEGIN',
      'PREPARE p AS SELECT 1',
      'CREATE TABLE x (a int)',
      'DROP TABLE users',
      'SELEC 1',
      'SELECT (',
      '',
    ]) {
      await opened.expectDecision('deny', { sql });
    }
  });
});

describe('bypass/sql: functions, LATERAL, ROWS FROM and qualified operators', () => {
  it('rejects volatile and unlisted functions with and without pg_catalog, and quoted "COUNT"()', async () => {
    const opened = await policies.open(sqlPolicy(), { validators });
    const denied = [
      'SELECT pg_sleep(1)',
      'SELECT pg_catalog.pg_sleep(1)',
      "SELECT set_config('a', 'b', false)",
      "SELECT pg_catalog.set_config('a', 'b', false)",
      "SELECT pg_catalog.pg_write_file('/tmp/x', 'y')",
      "SELECT pg_catalog.lo_import('/etc/passwd')",
      "SELECT pg_catalog.query_to_xml('DELETE FROM t', true, true, '')",
      "SELECT pg_catalog.nextval('s')",
      'SELECT pg_catalog.pg_advisory_lock(1)',
      'SELECT pg_terminate_backend(1)',
      "SELECT dblink('host=x', 'DELETE FROM t')",
      'SELECT "COUNT"(*) FROM t',
      'SELECT public.count(*) FROM t',
      'SELECT a.pg_catalog.count(*) FROM t',
      'SELECT 1 FROM t WHERE x = (SELECT max(pg_sleep(1)::int) FROM u)',
      'SELECT count(*) FILTER (WHERE pg_sleep(1) IS NULL) FROM t',
      'SELECT sum(x) OVER (ORDER BY pg_sleep(1)) FROM t',
      'SELECT * FROM t, LATERAL pg_sleep(1)',
      'SELECT * FROM t CROSS JOIN LATERAL (SELECT pg_sleep(1)) s',
      "SELECT * FROM ROWS FROM (lower('a'), pg_sleep(1)) AS r",
      'SELECT 1 OPERATOR(pg_catalog.+) 2',
      'SELECT a OPERATOR(myschema.===) b FROM t',
      'SELECT a FROM t ORDER BY a USING OPERATOR(evil_schema.<)',
      'SELECT a FROM t ORDER BY a USING OPERATOR(pg_catalog.<)',
      'SELECT sum(a) OVER (ORDER BY a USING OPERATOR(evil_schema.<)) FROM t',
      'SELECT 1 OPERATOR(evil_schema.=) ANY (SELECT 1)',
      'SELECT 1 OPERATOR(evil_schema.=) ALL (SELECT 1)',
      'SELECT 1 OPERATOR(pg_catalog.=) ANY (SELECT 1)',
    ];
    for (const sql of denied) {
      await opened.expectDecision('deny', { sql });
    }

    await opened.expectDecision('allow', { sql: 'SELECT COUNT(*) FROM t' });
    await opened.expectDecision('allow', { sql: 'SELECT pg_catalog.count(*) FROM t' });
    await opened.expectDecision('allow', { sql: "SELECT * FROM t, LATERAL lower('A') AS l" });
    await opened.expectDecision('allow', { sql: 'SELECT a FROM t ORDER BY a USING <' });
    await opened.expectDecision('allow', { sql: 'SELECT 1 = ANY (SELECT 1)' });
  });

  it('respects allow_functions only for unqualified or pg_catalog-qualified calls', async () => {
    const opened = await policies.open(sqlPolicy(', allow_functions: [similarity]'), { validators });
    await opened.expectDecision('allow', { sql: 'SELECT similarity(a, b) FROM t' });
    await opened.expectDecision('allow', { sql: 'SELECT pg_catalog.similarity(a, b) FROM t' });
    await opened.expectDecision('deny', { sql: 'SELECT public.similarity(a, b) FROM t' });
    await opened.expectDecision('deny', { sql: 'SELECT "SIMILARITY"(a, b) FROM t' });
  });
});

describe('bypass/sql: deep nesting, stack overflow recovery and design 4.9 example', () => {
  it('denies 50,000 nested parentheses and 100,000-term chains, then still allows a normal query', async () => {
    const opened = await policies.open(sqlPolicy(', max_bytes: 256KiB'), { validators });

    const parens = `SELECT ${'('.repeat(50_000)}1${')'.repeat(50_000)}`;
    await opened.expectDecision('deny', { sql: parens });
    await opened.expectDecision('allow', { sql: 'SELECT 1' });

    const chain = `SELECT ${Array.from({ length: 100_000 }, () => '1').join('+')}`;
    await opened.expectDecision('deny', { sql: chain });
    await opened.expectDecision('allow', { sql: 'SELECT count(*) FROM orders' });
  });

  it('enforces the design 4.9 warehouse.query rule end to end', async () => {
    const env = { GITHUB_TOKEN: 'placeholder', WAREHOUSE_READONLY_URL: 'placeholder' };
    const opened = await policies.open(EXAMPLE, { env, validators });
    const validQueries = [
      "SELECT 0, false, ''",
      'SELECT * FROM orders',
      'SELECT count(*) FROM orders',
      'SELECT o.id, c.name FROM orders o JOIN customers c ON c.id = o.customer_id LEFT JOIN items i USING (id)',
      'WITH recent AS (SELECT * FROM orders WHERE created_at >= CURRENT_DATE) SELECT count(*) FROM recent',
      'WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 10) SELECT sum(n) FROM r',
      "SELECT id, CASE WHEN total > 100 THEN 'big' ELSE 'small' END, total::numeric(10,2) FROM orders",
      'SELECT region, sum(total) FROM orders GROUP BY ROLLUP(region) ORDER BY 2 DESC LIMIT 5 OFFSET 1',
      'SELECT id, sum(total) OVER (PARTITION BY region ORDER BY id) FROM orders',
      "SELECT coalesce(a, b), nullif(a, 0), greatest(a, b), a IS NULL, a IS TRUE, a BETWEEN 1 AND 2, a LIKE 'x%' FROM t",
      'SELECT (ARRAY[1, 2])[1], (x).f, lower(name) COLLATE "C" FROM t',
      'VALUES (1), (2)',
      'TABLE orders',
    ];
    for (const sql of validQueries) {
      await opened.expectDecision('allow', { sql }, 'warehouse.query');
    }
    await opened.expectDecision('deny', { sql: 'SELECT 1; DROP TABLE users' }, 'warehouse.query');
    await opened.expectDecision('deny', { sql: 'SELECT pg_sleep(1)' }, 'warehouse.query');
    await opened.expectDecision('deny', {}, 'warehouse.query');
  });
});
