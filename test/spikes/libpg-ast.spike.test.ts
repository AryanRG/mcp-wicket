// M0 spike 6 (docs/design.md 6.6 `sql` and 8.5): does libpg-query expose enough AST detail to
// reject every case of the bypass/sql suite, and is its load time acceptable?
// The checker below is a PROTOTYPE for the spike. It is not production code and is not under src/.
import { createRequire } from 'node:module';
import { describe, expect, it, beforeAll } from 'vitest';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

interface SqlCheckOptions {
  allowShow: boolean;
  allowFunctions: readonly string[];
  maxBytes: number;
}

type Verdict = { ok: true } | { ok: false; stage: 'pre-parse' | 'parse' | 'tree'; reason: string };

const DEFAULTS: SqlCheckOptions = { allowShow: false, allowFunctions: [], maxBytes: 64 * 1024 };
const NODE_CAP = 20_000;
const DEPTH_CAP = 256;

// Node types (wrapper keys) the walk accepts. Anything else is rejected.
const ALLOWED_NODES = new Set([
  'SelectStmt',
  'ResTarget',
  'A_Const',
  'A_Star',
  'A_Expr',
  'A_ArrayExpr',
  'A_Indirection',
  'A_Indices',
  'ColumnRef',
  'ParamRef',
  'String',
  'Integer',
  'Float',
  'Boolean',
  'List',
  'RangeVar',
  'RangeSubselect',
  'RangeFunction',
  'JoinExpr',
  'Alias',
  'BoolExpr',
  'NullTest',
  'BooleanTest',
  'CaseExpr',
  'CaseWhen',
  'CoalesceExpr',
  'MinMaxExpr',
  'NullIfExpr',
  'RowExpr',
  'SubLink',
  'FuncCall',
  'TypeCast',
  'TypeName',
  'SortBy',
  'WindowDef',
  'WithClause',
  'CommonTableExpr',
  'CollateClause',
]);

// Some fields hold a struct without a wrapper key. The field name tells its type. A struct under
// any other field name is rejected, so an unexpected shape fails closed.
const INLINE_FIELDS: Readonly<Record<string, string>> = {
  withClause: 'WithClause',
  larg: 'SelectStmt',
  rarg: 'SelectStmt',
  alias: 'Alias',
  typeName: 'TypeName',
  over: 'WindowDef',
  ival: 'Integer',
  fval: 'Float',
  sval: 'String',
  boolval: 'Boolean',
  intoClause: 'IntoClause',
  returningClause: 'ReturningClause',
  relation: 'RangeVar',
  rel: 'RangeVar',
};

// Small built-in list of functions without side effects, for the spike only.
const PURE_FUNCTIONS = new Set([
  'count',
  'sum',
  'avg',
  'min',
  'max',
  'lower',
  'upper',
  'length',
  'abs',
  'round',
  'floor',
  'ceil',
  'btrim',
  'substring',
  'concat',
  'date_trunc',
  'extract',
  'string_agg',
  'array_agg',
  'bool_and',
  'bool_or',
]);

const EXPLAIN_OPTIONS = new Set(['costs', 'verbose', 'format']);

function isTypeKey(key: string): boolean {
  return /^[A-Z]/.test(key);
}

function isObject(value: Json | undefined): value is { [key: string]: Json } {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stringList(value: Json | undefined): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const out: string[] = [];
  for (const item of value) {
    if (!isObject(item)) return undefined;
    const inner = item['String'];
    if (!isObject(inner) || typeof inner['sval'] !== 'string') return undefined;
    out.push(inner['sval']);
  }
  return out;
}

function checkFuncCall(node: { [key: string]: Json }, path: string, opts: SqlCheckOptions): string | undefined {
  const names = stringList(node['funcname']);
  if (names === undefined || names.length === 0) return `${path}.funcname: unreadable`;
  let name: string | undefined;
  if (names.length === 1) name = names[0];
  else if (names.length === 2 && names[0] === 'pg_catalog') name = names[1];
  else return `${path}.funcname: qualified name ${names.join('.')}`;
  if (name === undefined) return `${path}.funcname: unreadable`;
  if (!PURE_FUNCTIONS.has(name) && !opts.allowFunctions.includes(name)) {
    return `${path}.funcname: function ${name} is not allowed`;
  }
  return undefined;
}

function checkTypedNode(type: string, node: Json, path: string, opts: SqlCheckOptions): string | undefined {
  if (!ALLOWED_NODES.has(type)) return `${path}: node ${type} is not allowed`;
  if (!isObject(node)) return undefined;
  if (type === 'FuncCall') return checkFuncCall(node, path, opts);
  if (type === 'A_Expr') {
    const names = stringList(node['name']);
    if (names !== undefined && names.length > 1) return `${path}.name: qualified operator ${names.join('.')}`;
  }
  return undefined;
}

/** Iterative walk with node and depth caps. Returns a rejection reason or undefined. */
function walk(root: Json, rootPath: string, opts: SqlCheckOptions): string | undefined {
  const stack: { value: Json; path: string; depth: number }[] = [{ value: root, path: rootPath, depth: 0 }];
  let nodes = 0;
  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) break;
    const { value, path, depth } = frame;
    if (value === null || typeof value !== 'object') continue;
    nodes += 1;
    if (nodes > NODE_CAP) return `node cap ${NODE_CAP} exceeded`;
    if (depth > DEPTH_CAP) return `depth cap ${DEPTH_CAP} exceeded at ${path}`;
    if (Array.isArray(value)) {
      value.forEach((item, i) => stack.push({ value: item, path: `${path}[${i}]`, depth: depth + 1 }));
      continue;
    }
    const keys = Object.keys(value);
    // An empty object is a NULL placeholder in a list (for example in RangeFunction.functions).
    if (keys.length === 0) continue;
    const first = keys[0];
    if (keys.length === 1 && first !== undefined && isTypeKey(first)) {
      const inner = value[first];
      const problem = checkTypedNode(first, inner ?? null, `${path}.${first}`, opts);
      if (problem !== undefined) return problem;
      stack.push({ value: inner ?? null, path: `${path}.${first}`, depth: depth + 1 });
      continue;
    }
    for (const key of keys) {
      if (isTypeKey(key)) return `${path}.${key}: type key inside a struct`;
      const child = value[key];
      if (child === null || typeof child !== 'object') continue;
      if (isObject(child)) {
        const childKeys = Object.keys(child);
        const childFirst = childKeys[0];
        const wrapped = childKeys.length === 1 && childFirst !== undefined && isTypeKey(childFirst);
        if (!wrapped && childKeys.length > 0) {
          const inlineType = INLINE_FIELDS[key];
          if (inlineType === undefined) return `${path}.${key}: unknown inline struct`;
          if (!ALLOWED_NODES.has(inlineType)) return `${path}.${key}: inline ${inlineType} is not allowed`;
        }
      }
      stack.push({ value: child, path: `${path}.${key}`, depth: depth + 1 });
    }
  }
  return undefined;
}

function checkExplainOptions(options: Json | undefined, path: string): string | undefined {
  if (options === undefined) return undefined;
  if (!Array.isArray(options)) return `${path}: unreadable options`;
  for (const [i, option] of options.entries()) {
    const def = isObject(option) ? option['DefElem'] : undefined;
    if (!isObject(def) || typeof def['defname'] !== 'string') return `${path}[${i}]: unreadable option`;
    if (!EXPLAIN_OPTIONS.has(def['defname'])) return `${path}[${i}].DefElem.defname: option ${def['defname']}`;
  }
  return undefined;
}

function preParse(sql: unknown, opts: SqlCheckOptions): Verdict {
  if (typeof sql !== 'string') return { ok: false, stage: 'pre-parse', reason: 'not a string' };
  if (sql.includes('\u0000')) return { ok: false, stage: 'pre-parse', reason: 'NUL character' };
  if (Buffer.byteLength(sql, 'utf8') > opts.maxBytes) return { ok: false, stage: 'pre-parse', reason: 'max_bytes' };
  if (sql.trim() === '') return { ok: false, stage: 'pre-parse', reason: 'empty' };
  return { ok: true };
}

function checkTree(tree: Json, opts: SqlCheckOptions): Verdict {
  const fail = (reason: string): Verdict => ({ ok: false, stage: 'tree', reason });
  if (!isObject(tree) || !Array.isArray(tree['stmts'])) return fail('unreadable tree');
  const stmts = tree['stmts'];
  if (stmts.length !== 1) return fail(`stmts: ${stmts.length} statements`);
  const raw = stmts[0];
  const stmt = isObject(raw) ? raw['stmt'] : undefined;
  if (!isObject(stmt)) return fail('stmts[0].stmt: unreadable');
  const keys = Object.keys(stmt);
  const rootType = keys[0];
  if (keys.length !== 1 || rootType === undefined) return fail('stmts[0].stmt: unreadable');
  const root = stmt[rootType];
  const base = `stmts[0].stmt.${rootType}`;
  if (rootType === 'SelectStmt') {
    const problem = walk(stmt, 'stmts[0].stmt', opts);
    return problem === undefined ? { ok: true } : fail(problem);
  }
  if (rootType === 'ExplainStmt' && isObject(root)) {
    const query = root['query'];
    if (!isObject(query) || Object.keys(query).length !== 1 || !isObject(query['SelectStmt'])) {
      return fail(`${base}.query: root ${isObject(query) ? Object.keys(query).join(',') : 'missing'}`);
    }
    for (const key of Object.keys(root)) {
      if (key !== 'query' && key !== 'options') return fail(`${base}.${key}: unexpected field`);
    }
    const optionProblem = checkExplainOptions(root['options'], `${base}.options`);
    if (optionProblem !== undefined) return fail(optionProblem);
    const problem = walk(query, `${base}.query`, opts);
    return problem === undefined ? { ok: true } : fail(problem);
  }
  if (rootType === 'VariableShowStmt') {
    return opts.allowShow ? { ok: true } : fail(`${base}: SHOW needs allow_show`);
  }
  return fail(`${base}: root type ${rootType}`);
}

interface ParserModule {
  loadModule: () => Promise<void>;
  parseSync: (sql: string) => unknown;
}

let parser: ParserModule;
let loadMs = 0;
let firstParseMs = 0;

function checkSql(sql: unknown, opts: Partial<SqlCheckOptions> = {}): Verdict {
  const options = { ...DEFAULTS, ...opts };
  const pre = preParse(sql, options);
  if (!pre.ok || typeof sql !== 'string') return pre;
  let tree: unknown;
  try {
    tree = parser.parseSync(sql);
  } catch (error) {
    return { ok: false, stage: 'parse', reason: error instanceof Error ? error.message : String(error) };
  }
  return checkTree(tree as Json, options);
}

beforeAll(async () => {
  const start = performance.now();
  parser = (await import('libpg-query')) as unknown as ParserModule;
  await parser.loadModule();
  loadMs = performance.now() - start;
  const t = performance.now();
  parser.parseSync('SELECT 1');
  firstParseMs = performance.now() - t;
});

function expectReject(sql: unknown, reason: RegExp, opts: Partial<SqlCheckOptions> = {}): void {
  const verdict = checkSql(sql, opts);
  expect(verdict.ok, `expected rejection of ${JSON.stringify(sql)}`).toBe(false);
  if (!verdict.ok) expect(verdict.reason).toMatch(reason);
}

function expectAccept(sql: string, opts: Partial<SqlCheckOptions> = {}): void {
  expect(checkSql(sql, opts)).toEqual({ ok: true });
}

describe('spike 6: load and parse cost', () => {
  it('records load time and per-parse time', () => {
    const query =
      'SELECT o.id, count(*) AS n FROM orders o JOIN customers c ON c.id = o.customer_id ' +
      "WHERE o.created_at > $1 AND c.region IN ('eu', 'us') GROUP BY o.id ORDER BY n DESC LIMIT 10";
    const runs = 2_000;
    const parseTimes: number[] = [];
    const checkTimes: number[] = [];
    for (let i = 0; i < runs; i += 1) {
      let t = performance.now();
      const tree = parser.parseSync(query);
      parseTimes.push(performance.now() - t);
      t = performance.now();
      checkTree(tree as Json, DEFAULTS);
      checkTimes.push(performance.now() - t);
    }
    const median = (xs: number[]): number => {
      const sorted = [...xs].sort((a, b) => a - b);
      return sorted[Math.floor(sorted.length / 2)] ?? Number.NaN;
    };
    const p99 = (xs: number[]): number => [...xs].sort((a, b) => a - b)[Math.floor(xs.length * 0.99)] ?? Number.NaN;
    console.info(
      `[spike6] import+loadModule ${loadMs.toFixed(1)} ms, first parse ${firstParseMs.toFixed(2)} ms, ` +
        `parse median ${median(parseTimes).toFixed(3)} ms p99 ${p99(parseTimes).toFixed(3)} ms, ` +
        `tree check median ${median(checkTimes).toFixed(3)} ms p99 ${p99(checkTimes).toFixed(3)} ms`,
    );
    expect(loadMs).toBeLessThan(2_000);
    expect(median(parseTimes)).toBeLessThan(5);
    expect(checkSql(query)).toEqual({ ok: true });
  });
});

describe('spike 6: NUL handling', () => {
  for (const [label, sql] of [
    ['start', '\u0000SELECT 1'],
    ['middle', 'SELECT 1\u0000; DROP TABLE users'],
    ['end', 'SELECT 1\u0000'],
  ] as const) {
    it(`NUL at the ${label} is rejected before parsing`, () => {
      expect(checkSql(sql)).toEqual({ ok: false, stage: 'pre-parse', reason: 'NUL character' });
    });
  }

  it('the libpg-query 18.3.0 wrapper itself also refuses NUL', () => {
    expect(() => parser.parseSync('SELECT 1\u0000; DROP TABLE users')).toThrow(/must not contain a NUL/);
  });

  it('the raw C parser truncates at NUL (wrapper bypassed)', async () => {
    interface RawModule {
      _malloc: (n: number) => number;
      _free: (p: number) => void;
      HEAPU8: Uint8Array;
      getValue: (p: number, t: string) => number;
      UTF8ToString: (p: number) => string;
      _wasm_parse_query_raw: (p: number) => number;
      _wasm_free_parse_result: (p: number) => void;
    }
    const require = createRequire(import.meta.url);
    const factory = require('libpg-query/wasm/libpg-query.js') as () => Promise<RawModule>;
    const raw = await factory();
    const bytes = new TextEncoder().encode('SELECT 1\u0000; DROP TABLE users');
    const ptr = raw._malloc(bytes.length + 1);
    raw.HEAPU8.set(bytes, ptr);
    raw.HEAPU8[ptr + bytes.length] = 0;
    const result = raw._wasm_parse_query_raw(ptr);
    const tree = JSON.parse(raw.UTF8ToString(raw.getValue(result, 'i32'))) as { stmts: unknown[] };
    expect(raw.getValue(result + 8, 'i32')).toBe(0);
    expect(tree.stmts).toHaveLength(1);
    expect(JSON.stringify(tree)).not.toContain('DropStmt');
    raw._wasm_free_parse_result(result);
    raw._free(ptr);
  });
});

describe('spike 6: bypass/sql verdicts', () => {
  it('size limit: max_bytes passes, one byte over is rejected', () => {
    const limit = 64 * 1024;
    const exact = `SELECT '${'x'.repeat(limit - 9)}'`;
    expect(Buffer.byteLength(exact)).toBe(limit);
    expectAccept(exact);
    expect(checkSql(`${exact} `)).toEqual({ ok: false, stage: 'pre-parse', reason: 'max_bytes' });
    // Multi-byte characters count as UTF-8 bytes, not UTF-16 units.
    expect(checkSql(`SELECT '${'\u00e9'.repeat(10)}'`, { maxBytes: 20 })).toMatchObject({ reason: 'max_bytes' });
  });

  it('comments are invisible in the AST and cannot hide a statement', () => {
    expectAccept('SELECT 1 /* ; DROP TABLE users; */ -- ; DELETE FROM t\n');
    expectReject('SELECT 1 --\n; DROP TABLE users', /^stmts: 2 statements/);
    // PostgreSQL nests block comments. The real grammar agrees with the server, so this is one
    // SELECT 1 and the DROP is inside the comment.
    expectAccept('SELECT 1 /* nested /* comment */ ; DROP TABLE users */');
    expect(JSON.stringify(parser.parseSync('SELECT 1 /* a /* b */ ; DROP TABLE users */'))).not.toContain('DropStmt');
  });

  it('multiple statements', () => {
    expectReject('SELECT 1; SELECT 2', /^stmts: 2 statements/);
    expectReject('SELECT 1; DROP TABLE users', /^stmts: 2 statements/);
    expectAccept('SELECT 1;');
  });

  it('dollar quoting is a string constant, DO is a root', () => {
    expectAccept('SELECT $$; DROP TABLE users; $$');
    expectAccept('SELECT $tag$ $$ ; DELETE FROM t $tag$');
    expectReject('DO $$ BEGIN PERFORM pg_sleep(1); END $$', /root type DoStmt/);
  });

  it('writes in nested CTEs', () => {
    expectReject('WITH a AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM a', /node InsertStmt/);
    expectReject('WITH a AS (UPDATE t SET x = 1 RETURNING *) SELECT * FROM a', /node UpdateStmt/);
    expectReject('WITH a AS (DELETE FROM t RETURNING *) SELECT * FROM a', /node DeleteStmt/);
    expectReject(
      'WITH a AS (MERGE INTO t USING s ON true WHEN MATCHED THEN DELETE RETURNING *) SELECT 1',
      /node MergeStmt/,
    );
    expectReject('SELECT * FROM (WITH b AS (DELETE FROM t RETURNING *) SELECT * FROM b) sub', /syntax|node DeleteStmt/);
    expectReject('WITH a AS (WITH b AS (DELETE FROM t RETURNING *) SELECT * FROM b) SELECT * FROM a', /DeleteStmt/);
  });

  it('EXPLAIN forms', () => {
    expectReject('EXPLAIN ANALYZE SELECT 1', /defname: option analyze/);
    expectReject('EXPLAIN (ANALYZE) SELECT 1', /defname: option analyze/);
    expectReject('EXPLAIN (ANALYZE false) SELECT 1', /defname: option analyze/);
    expectReject('EXPLAIN (ANALYSE off) SELECT 1', /defname: option analyze/);
    expectReject('EXPLAIN (BUFFERS) SELECT 1', /defname: option buffers/);
    expectReject('EXPLAIN EXECUTE foo', /query: root ExecuteStmt/);
    expectReject('EXPLAIN DELETE FROM t', /query: root DeleteStmt/);
    expectReject('EXPLAIN SELECT pg_sleep(1)', /function pg_sleep/);
    expectAccept('EXPLAIN SELECT 1');
    expectAccept('EXPLAIN (COSTS false, VERBOSE, FORMAT JSON) SELECT count(*) FROM orders');
  });

  it('SELECT INTO and locking clauses', () => {
    expectReject('SELECT 1 INTO t', /intoClause: inline IntoClause is not allowed/);
    expectReject('SELECT * INTO TEMP t FROM orders', /intoClause/);
    for (const lock of ['FOR UPDATE', 'FOR NO KEY UPDATE', 'FOR SHARE', 'FOR KEY SHARE', 'FOR UPDATE SKIP LOCKED']) {
      expectReject(`SELECT * FROM t ${lock}`, /lockingClause\[0\]\.LockingClause: node LockingClause/);
    }
    expectReject('SELECT * FROM (SELECT * FROM t FOR UPDATE) s', /LockingClause/);
  });

  it('volatile functions with and without pg_catalog', () => {
    const calls = [
      'pg_sleep(1)',
      'pg_catalog.pg_sleep(1)',
      "set_config('a', 'b', false)",
      "pg_catalog.set_config('a', 'b', false)",
      "pg_catalog.pg_write_file('/tmp/x', 'y')",
      "pg_catalog.lo_import('/etc/passwd')",
      "pg_catalog.query_to_xml('DELETE FROM t', true, true, '')",
      "pg_catalog.nextval('s')",
      'pg_catalog.pg_advisory_lock(1)',
      'pg_terminate_backend(1)',
      "dblink('host=x', 'DELETE FROM t')",
      'now()',
    ];
    for (const call of calls) expectReject(`SELECT ${call}`, /funcname: function \w+ is not allowed/);
    expectReject('SELECT public.count(*) FROM t', /qualified name public\.count/);
    expectReject('SELECT a.pg_catalog.count(*) FROM t', /qualified name a\.pg_catalog\.count/);
    expectAccept('SELECT pg_catalog.count(*) FROM t');
    expectAccept('SELECT similarity(a, b) FROM t', { allowFunctions: ['similarity'] });
    expectReject('SELECT x.similarity(a, b) FROM t', /qualified name/, { allowFunctions: ['similarity'] });
    // Volatile calls hidden deeper are found too.
    expectReject('SELECT 1 FROM t WHERE x = (SELECT max(pg_sleep(1)::int) FROM u)', /function pg_sleep/);
    expectReject('SELECT count(*) FILTER (WHERE pg_sleep(1) IS NULL) FROM t', /function pg_sleep/);
    expectReject('SELECT sum(x) OVER (ORDER BY pg_sleep(1)) FROM t', /function pg_sleep/);
  });

  it('quoted "COUNT" is rejected, COUNT is accepted', () => {
    expectReject('SELECT "COUNT"(*) FROM t', /function COUNT is not allowed/);
    expectAccept('SELECT COUNT(*) FROM t');
  });

  it('functions in LATERAL and ROWS FROM', () => {
    expectReject('SELECT * FROM t, LATERAL pg_sleep(1)', /RangeFunction.*function pg_sleep/);
    expectReject('SELECT * FROM t CROSS JOIN LATERAL (SELECT pg_sleep(1)) s', /function pg_sleep/);
    expectReject("SELECT * FROM ROWS FROM (lower('a'), pg_sleep(1)) AS r", /RangeFunction.*function pg_sleep/);
    expectReject('SELECT * FROM generate_series(1, 3)', /function generate_series/);
    expectAccept("SELECT * FROM t, LATERAL lower('A') AS l");
  });

  it('schema-qualified operators', () => {
    expectReject('SELECT 1 OPERATOR(pg_catalog.+) 2', /qualified operator pg_catalog\.\+/);
    expectReject('SELECT a OPERATOR(myschema.===) b FROM t', /qualified operator/);
    expectAccept('SELECT 1 + 2');
  });

  it('SHOW is rejected by default and accepted with allow_show', () => {
    expectReject('SHOW work_mem', /SHOW needs allow_show/);
    expectReject('SHOW ALL', /SHOW needs allow_show/);
    expectAccept('SHOW work_mem', { allowShow: true });
  });

  it('other roots are rejected', () => {
    const roots: [string, RegExp][] = [
      ['COPY t TO STDOUT', /root type CopyStmt/],
      ['CALL p()', /root type CallStmt/],
      ['SET work_mem = 1', /root type VariableSetStmt/],
      ["SELECT set_config('work_mem', '1', false)", /function set_config/],
      ['BEGIN', /root type TransactionStmt/],
      ['PREPARE p AS SELECT 1', /root type PrepareStmt/],
      ['CREATE TABLE x (a int)', /root type CreateStmt/],
      ['DROP TABLE users', /root type DropStmt/],
    ];
    for (const [sql, reason] of roots) expectReject(sql, reason);
    // VALUES and TABLE parse as SelectStmt (valuesLists, fromClause) and are read-only.
    expectAccept('VALUES (1), (2)');
    expectAccept('TABLE orders');
  });

  it('invalid syntax and empty input', () => {
    expect(checkSql('SELEC 1')).toMatchObject({
      ok: false,
      stage: 'parse',
      reason: expect.stringMatching(/syntax error/),
    });
    expect(checkSql('SELECT (')).toMatchObject({ ok: false, stage: 'parse' });
    expect(checkSql('')).toMatchObject({ ok: false, stage: 'pre-parse', reason: 'empty' });
    expect(checkSql('   ')).toMatchObject({ ok: false, stage: 'pre-parse', reason: 'empty' });
    expect(checkSql(42)).toMatchObject({ ok: false, stage: 'pre-parse', reason: 'not a string' });
  });

  it('deep nesting fails as unclear (in process; see spike 7 for the worker)', () => {
    const parens = `SELECT ${'('.repeat(50_000)}1${')'.repeat(50_000)}`;
    expect(checkSql(parens, { maxBytes: 256 * 1024 })).toMatchObject({ ok: false, stage: 'parse' });
    const chain = `SELECT ${Array.from({ length: 10_000 }, () => '1').join('+')}`;
    expect(checkSql(chain, { maxBytes: 256 * 1024 })).toMatchObject({ ok: false, stage: 'parse' });
    // A tree that parses but exceeds the walker's depth cap.
    const deep = `SELECT ${Array.from({ length: 400 }, () => '1').join('+')}`;
    expect(checkSql(deep)).toMatchObject({ ok: false, stage: 'tree', reason: expect.stringMatching(/depth cap/) });
    // A wide tree that exceeds the node cap.
    const wide = `SELECT ${Array.from({ length: 8_000 }, (_, i) => `c${i}`).join(', ')} FROM t`;
    expect(checkSql(wide)).toMatchObject({ ok: false, stage: 'tree', reason: expect.stringMatching(/node cap/) });
    // The module still works afterwards.
    expectAccept('SELECT 1');
  });

  it('valid read-only queries are accepted', () => {
    const valid = [
      'SELECT 1',
      'SELECT count(*) FROM orders',
      'SELECT o.id, c.name FROM orders o JOIN customers c ON c.id = o.customer_id LEFT JOIN items i USING (id)',
      'SELECT * FROM orders WHERE customer_id IN (SELECT id FROM customers WHERE region = $1)',
      'SELECT EXISTS (SELECT 1 FROM orders)',
      'WITH recent AS (SELECT * FROM orders WHERE created_at > now_ts) SELECT count(*) FROM recent',
      'WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 10) SELECT sum(n) FROM r',
      "SELECT id, CASE WHEN total > 100 THEN 'big' ELSE 'small' END, total::numeric(10,2) FROM orders",
      'SELECT region, sum(total) FROM orders GROUP BY region HAVING sum(total) > 10 ORDER BY 2 DESC LIMIT 5 OFFSET 1',
      'SELECT id, row_total, sum(row_total) OVER (PARTITION BY region ORDER BY id) FROM orders',
      'SELECT a FROM t UNION SELECT b FROM u EXCEPT SELECT c FROM v',
      "SELECT coalesce(a, b), nullif(a, 0), greatest(a, b), a IS NULL, a IS TRUE, a BETWEEN 1 AND 2, a LIKE 'x%' FROM t",
      'SELECT (ARRAY[1, 2])[1], (x).f, lower(name) COLLATE "C" FROM t',
      'SELECT DISTINCT ON (a) a, b FROM t ORDER BY a, b',
      'SELECT * FROM (SELECT 1 AS x) AS s(x)',
    ];
    for (const sql of valid) {
      const verdict = checkSql(sql);
      expect([sql, verdict]).toEqual([sql, { ok: true }]);
    }
  });
});
