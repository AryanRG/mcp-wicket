import { describe, expect, it } from 'vitest';

import type { SqlCheck } from '../../../../src/contracts/config.ts';
import type { SqlParser } from '../../../../src/contracts/ports.ts';
import type { Json } from '../../../../src/contracts/types.ts';
import {
  BUILTIN_PURE_FUNCTIONS,
  MAX_AST_DEPTH,
  MAX_AST_NODES,
  validateSql,
  validateSqlAst,
} from '../../../../src/policy/validators/sql.ts';
import { FakeSqlParser } from '../../../fakes/runtime.ts';

function check(overrides: Partial<SqlCheck> = {}): SqlCheck {
  return {
    dialect: 'postgres',
    mode: 'read_only',
    allowFunctions: [],
    allowShow: false,
    maxBytes: 64 * 1024,
    ...overrides,
  };
}

const SELECT_1_AST: Json = {
  stmts: [
    {
      stmt: {
        SelectStmt: {
          targetList: [{ ResTarget: { val: { A_Const: { ival: { ival: 1 } } } } }],
        },
      },
    },
  ],
};

describe('validateSql: pre-parse checks and parser port', () => {
  it('never invokes the parser when NUL or max_bytes or empty input fails pre-parse', async () => {
    const parser = new FakeSqlParser();
    parser.setAst('SELECT 1', SELECT_1_AST);

    expect(await validateSql('\u0000SELECT 1', check(), parser)).toBe('unclear');
    expect(await validateSql('SELECT 1\u0000; DROP TABLE users', check(), parser)).toBe('unclear');
    expect(await validateSql('SELECT 1\u0000', check(), parser)).toBe('unclear');
    expect(await validateSql('SELECT 1', check({ maxBytes: 7 }), parser)).toBe('unclear');
    // Multi-byte UTF-8 counts bytes, not UTF-16 code units.
    expect(await validateSql(`SELECT '${'\u00e9'.repeat(10)}'`, check({ maxBytes: 25 }), parser)).toBe('unclear');
    expect(await validateSql('   ', check(), parser)).toBe('fail');
    expect(parser.inputs).toEqual([]);

    expect(await validateSql('SELECT 1', check({ maxBytes: 8 }), parser)).toBe('pass');
    expect(parser.inputs).toEqual(['SELECT 1']);
  });

  it('maps parser syntax, unclear and thrown errors to unclear', async () => {
    const parser = new FakeSqlParser();
    parser.set('BAD', { ok: false, reason: 'syntax' });
    parser.set('CRASH', { ok: false, reason: 'unclear' });

    expect(await validateSql('BAD', check(), parser)).toBe('unclear');
    expect(await validateSql('CRASH', check(), parser)).toBe('unclear');

    const throwing: SqlParser = {
      parse: () => Promise.reject(new Error('worker died')),
    };
    expect(await validateSql('SELECT 1', check(), throwing)).toBe('unclear');
  });
});

describe('validateSqlAst: roots, allowlist, functions and bounds', () => {
  it('rejects multiple or zero statements and malformed ASTs', () => {
    expect(validateSqlAst({ stmts: [] }, check())).toBe('fail');
    expect(
      validateSqlAst(
        {
          stmts: [{ stmt: { SelectStmt: {} } }, { stmt: { SelectStmt: {} } }],
        },
        check(),
      ),
    ).toBe('fail');
    expect(validateSqlAst(null, check())).toBe('unclear');
    expect(validateSqlAst({ stmts: [{}] }, check())).toBe('unclear');
    expect(validateSqlAst({ stmts: [{ stmt: { SelectStmt: {}, Extra: {} } }] }, check())).toBe('unclear');
  });

  it('checks ExplainStmt options and query strictly', () => {
    const explainSelect = (options?: Json): Json => ({
      stmts: [
        {
          stmt: {
            ExplainStmt: {
              query: { SelectStmt: { targetList: [] } },
              ...(options === undefined ? {} : { options }),
            },
          },
        },
      ],
    });
    expect(validateSqlAst(explainSelect(), check())).toBe('pass');
    expect(
      validateSqlAst(
        explainSelect([
          { DefElem: { defname: 'costs', arg: { String: { sval: 'false' } } } },
          { DefElem: { defname: 'verbose' } },
          { DefElem: { defname: 'format', arg: { String: { sval: 'json' } } } },
        ]),
        check(),
      ),
    ).toBe('pass');
    expect(validateSqlAst(explainSelect([{ DefElem: { defname: 'analyze' } }]), check())).toBe('fail');
    expect(
      validateSqlAst(explainSelect([{ DefElem: { defname: 'analyze', arg: { String: { sval: 'false' } } } }]), check()),
    ).toBe('fail');
    expect(validateSqlAst(explainSelect([{ DefElem: { defname: 'buffers' } }]), check())).toBe('fail');
    expect(
      validateSqlAst({ stmts: [{ stmt: { ExplainStmt: { query: { ExecuteStmt: { name: 'p' } } } } }] }, check()),
    ).toBe('fail');
  });

  it('checks every CTE in a SELECT wrapped by EXPLAIN', () => {
    const explain = (secondQuery: Json): Json => {
      const ctes: Json[] = [
        { CommonTableExpr: { ctename: 'recent', ctequery: { SelectStmt: {} } } },
        { CommonTableExpr: { ctename: 'totals', ctequery: secondQuery } },
      ];
      const query = { SelectStmt: { withClause: { ctes } } };
      return { stmts: [{ stmt: { ExplainStmt: { query } } }] };
    };

    expect(validateSqlAst(explain({ SelectStmt: {} }), check())).toBe('pass');
    expect(validateSqlAst(explain({ UpdateStmt: {} }), check())).toBe('fail');
  });

  it('checks both inline SELECT branches of a UNION for row locks', () => {
    const union = (larg: Json, rarg: Json): Json => ({
      stmts: [{ stmt: { SelectStmt: { op: 'SETOP_UNION', all: true, larg, rarg } } }],
    });
    const read = { targetList: [{ ResTarget: { val: { A_Const: { ival: { ival: 1 } } } } }] };
    const locked = { ...read, lockingClause: [{ LockingClause: { strength: 'LCS_FORUPDATE' } }] };

    expect(validateSqlAst(union(read, read), check())).toBe('pass');
    expect(validateSqlAst(union(locked, read), check())).toBe('fail');
    expect(validateSqlAst(union(read, locked), check())).toBe('fail');
  });

  it('gates VariableShowStmt on allowShow', () => {
    const showAst: Json = { stmts: [{ stmt: { VariableShowStmt: { name: 'work_mem' } } }] };
    expect(validateSqlAst(showAst, check({ allowShow: false }))).toBe('fail');
    expect(validateSqlAst(showAst, check({ allowShow: true }))).toBe('pass');
  });

  it('checks FuncCall names case-sensitively with optional pg_catalog schema only', () => {
    const funcAst = (parts: readonly string[]): Json => ({
      stmts: [
        {
          stmt: {
            SelectStmt: {
              targetList: [
                {
                  ResTarget: {
                    val: {
                      FuncCall: {
                        funcname: parts.map((sval) => ({ String: { sval } })),
                      },
                    },
                  },
                },
              ],
            },
          },
        },
      ],
    });

    expect(validateSqlAst(funcAst(['count']), check())).toBe('pass');
    expect(validateSqlAst(funcAst(['pg_catalog', 'count']), check())).toBe('pass');
    expect(validateSqlAst(funcAst(['COUNT']), check())).toBe('fail');
    expect(validateSqlAst(funcAst(['public', 'count']), check())).toBe('fail');
    expect(validateSqlAst(funcAst(['a', 'pg_catalog', 'count']), check())).toBe('fail');
    expect(validateSqlAst(funcAst(['pg_sleep']), check())).toBe('fail');
    expect(validateSqlAst(funcAst(['pg_catalog', 'pg_write_file']), check())).toBe('fail');
    expect(validateSqlAst(funcAst(['similarity']), check())).toBe('fail');
    expect(validateSqlAst(funcAst(['similarity']), check({ allowFunctions: ['similarity'] }))).toBe('pass');
    expect(validateSqlAst(funcAst(['pg_catalog', 'similarity']), check({ allowFunctions: ['similarity'] }))).toBe(
      'pass',
    );
    expect(validateSqlAst(funcAst(['myschema', 'similarity']), check({ allowFunctions: ['similarity'] }))).toBe('fail');
  });

  it('excludes dangerous functions from BUILTIN_PURE_FUNCTIONS', () => {
    for (const dangerous of [
      'pg_write_file',
      'pg_read_file',
      'set_config',
      'current_setting',
      'lo_import',
      'lo_export',
      'query_to_xml',
      'nextval',
      'setval',
      'pg_advisory_lock',
      'pg_sleep',
      'pg_terminate_backend',
      'dblink',
      'repeat',
      'generate_series',
    ]) {
      expect(BUILTIN_PURE_FUNCTIONS.has(dangerous), dangerous).toBe(false);
    }
  });

  it('rejects intoClause, lockingClause, qualified operators, unknown inline structs and user SQLValueFunction', () => {
    expect(
      validateSqlAst({ stmts: [{ stmt: { SelectStmt: { intoClause: { rel: { relname: 't' } } } } }] }, check()),
    ).toBe('fail');
    expect(
      validateSqlAst({ stmts: [{ stmt: { SelectStmt: { lockingClause: [{ LockingClause: {} }] } } }] }, check()),
    ).toBe('fail');
    expect(
      validateSqlAst(
        {
          stmts: [
            {
              stmt: {
                SelectStmt: {
                  targetList: [
                    {
                      ResTarget: {
                        val: {
                          A_Expr: { name: [{ String: { sval: 'pg_catalog' } }, { String: { sval: '+' } }] },
                        },
                      },
                    },
                  ],
                },
              },
            },
          ],
        },
        check(),
      ),
    ).toBe('fail');
    expect(validateSqlAst({ stmts: [{ stmt: { SelectStmt: { unknownInline: { a: 1 } } } }] }, check())).toBe('fail');
    expect(
      validateSqlAst(
        {
          stmts: [
            {
              stmt: {
                SelectStmt: {
                  targetList: [{ ResTarget: { val: { SQLValueFunction: { op: 'SVFOP_CURRENT_TIMESTAMP' } } } }],
                },
              },
            },
          ],
        },
        check(),
      ),
    ).toBe('pass');
    expect(
      validateSqlAst(
        {
          stmts: [
            {
              stmt: {
                SelectStmt: {
                  targetList: [{ ResTarget: { val: { SQLValueFunction: { op: 'SVFOP_CURRENT_USER' } } } }],
                },
              },
            },
          ],
        },
        check(),
      ),
    ).toBe('fail');
  });

  it('rejects schema-qualified or malformed operators in SortBy.useOp and SubLink.operName', () => {
    const sortByAst = (useOp: Json): Json => ({
      stmts: [{ stmt: { SelectStmt: { sortClause: [{ SortBy: { useOp } }] } } }],
    });
    const windowSortByAst = (useOp: Json): Json => ({
      stmts: [
        {
          stmt: {
            SelectStmt: {
              targetList: [
                {
                  ResTarget: {
                    val: {
                      FuncCall: {
                        funcname: [{ String: { sval: 'sum' } }],
                        over: { orderClause: [{ SortBy: { useOp } }] },
                      },
                    },
                  },
                },
              ],
            },
          },
        },
      ],
    });
    const subLinkAst = (operName: Json): Json => ({
      stmts: [
        {
          stmt: {
            SelectStmt: {
              targetList: [
                {
                  ResTarget: {
                    val: {
                      SubLink: {
                        operName,
                        subselect: { SelectStmt: {} },
                      },
                    },
                  },
                },
              ],
            },
          },
        },
      ],
    });

    expect(validateSqlAst(sortByAst([{ String: { sval: '<' } }]), check())).toBe('pass');
    expect(validateSqlAst(sortByAst([{ String: { sval: 'evil_schema' } }, { String: { sval: '<' } }]), check())).toBe(
      'fail',
    );
    expect(validateSqlAst(sortByAst([]), check())).toBe('fail');
    expect(validateSqlAst(sortByAst('bad'), check())).toBe('fail');

    expect(
      validateSqlAst(windowSortByAst([{ String: { sval: 'evil_schema' } }, { String: { sval: '<' } }]), check()),
    ).toBe('fail');

    expect(validateSqlAst(subLinkAst([{ String: { sval: '=' } }]), check())).toBe('pass');
    expect(validateSqlAst(subLinkAst([{ String: { sval: 'evil_schema' } }, { String: { sval: '=' } }]), check())).toBe(
      'fail',
    );
    expect(validateSqlAst(subLinkAst([]), check())).toBe('fail');
    expect(validateSqlAst(subLinkAst('bad'), check())).toBe('fail');
  });

  it('rejects unwrapped plain objects inside AST arrays while permitting empty NULL placeholders', () => {
    expect(validateSqlAst({ stmts: [{ stmt: { SelectStmt: { targetList: [{ bad: 1 }] } } }] }, check())).toBe('fail');
    expect(
      validateSqlAst({ stmts: [{ stmt: { SelectStmt: { targetList: [{ ResTarget: {}, extra: 1 }] } } }] }, check()),
    ).toBe('fail');
    expect(validateSqlAst({ stmts: [{ stmt: { SelectStmt: { targetList: [{}] } } }] }, check())).toBe('pass');
  });

  it('stops as unclear when MAX_AST_DEPTH or MAX_AST_NODES is exceeded', () => {
    let deep: Json = { A_Const: { ival: { ival: 1 } } };
    for (let i = 0; i < MAX_AST_DEPTH + 5; i += 1) {
      deep = { A_Expr: { name: [{ String: { sval: '+' } }], lexpr: deep } };
    }
    expect(
      validateSqlAst({ stmts: [{ stmt: { SelectStmt: { targetList: [{ ResTarget: { val: deep } }] } } }] }, check()),
    ).toBe('unclear');

    const wide = Array.from({ length: Math.ceil(MAX_AST_NODES / 2) }, () => ({
      ResTarget: { val: { A_Const: { ival: { ival: 1 } } } },
    }));
    expect(validateSqlAst({ stmts: [{ stmt: { SelectStmt: { targetList: wide } } }] }, check())).toBe('unclear');
  });
});
