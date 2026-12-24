/** Precedence, explanations, hostile input, outlook and the worked decisions of Appendix A. */
import { describe, expect, it } from 'vitest';

import type { RuleConfig } from '../../../src/contracts/config.ts';
import type { Decision } from '../../../src/contracts/types.ts';
import type { ConditionValidators, Verdict } from '../../../src/policy/index.ts';
import {
  engine,
  equals,
  exists,
  fsPath,
  hostile,
  isIn,
  notEquals,
  range,
  rule,
  sql,
  TOOL,
  toolId,
  url,
  when,
} from './support.ts';

const yes = [when('a', equals(1))];
const no = [when('a', equals(2))];
const args = { a: 1 };
// A rest parameter, so that an explicit undefined reaches the engine.
const run = (rules: readonly RuleConfig[], action: Decision = 'confirm', ...input: readonly unknown[]) =>
  engine(rules, action).evaluate(toolId(TOOL), hostile(input.length === 0 ? args : input[0]));

describe('precedence', () => {
  const ALL = [
    rule('allow', 'a-allow', yes),
    rule('confirm', 'b-confirm', yes),
    rule('require', 'c-require', no),
    rule('deny', 'd-deny', yes),
  ];
  it.each([
    ['deny first', ALL, 'deny', ['d-deny']],
    ['failed require second', ALL.slice(0, 3), 'deny', ['c-require']],
    ['confirm third', ALL.slice(0, 2), 'confirm', ['b-confirm']],
    ['allow fourth', ALL.slice(0, 1), 'allow', ['a-allow']],
    ['default last', [], 'confirm', ['default']],
  ] as const)('%s', async (_name, rules, decision, deciding) => {
    const result = await run(rules);
    expect(result.decision).toBe(decision);
    expect(result.decidingRules).toEqual(deciding);
    expect(result.decidedBy).toBe(deciding[0]);
    expect(await run([...rules].reverse())).toEqual(result);
  });

  it.each(['deny', 'confirm', 'allow'] as const)('uses defaults.action %s', async (action) => {
    const result = await run([rule('allow', 'x', no)], action);
    expect(result).toEqual({
      decision: action,
      decidingRules: ['default'],
      decidedBy: 'default',
      matched: [],
      confirmRules: action === 'confirm' ? [{ id: 'default', remember: 'session' }] : [],
      trace: [{ rule: 'x', effect: 'allow', outcome: 'not_matched', detail: 'a (equals): does not match' }],
    });
  });

  it('a satisfied require grants nothing', async () => {
    const result = await run([rule('require', 'r', yes)], 'deny');
    expect(result).toMatchObject({ decision: 'deny', decidedBy: 'default', matched: ['r'] });
    expect(await run([rule('require', 'r')], 'confirm')).toMatchObject({ decision: 'confirm', matched: ['r'] });
  });

  it('lists every rule of the winning step, sorted by code units', async () => {
    const reason = (id: string) => ({ reason: `reason ${id}` });
    const ids = ['b', 'a1', 'a-1', 'a'];
    for (const effect of ['deny', 'require', 'confirm', 'allow'] as const) {
      const rules = ids.map((id) => rule(effect, id, effect === 'require' ? no : yes, reason(id)));
      const result = await run([...rules, rule('allow', 'zz')]);
      expect(result.decidingRules).toEqual(
        effect === 'allow' ? ['a', 'a-1', 'a1', 'b', 'zz'] : ['a', 'a-1', 'a1', 'b'],
      );
      expect(result.decidedBy).toBe('a');
      expect(result.reason).toBe('reason a');
      expect(result.matched).toEqual(['a', 'a-1', 'a1', 'b', 'zz']);
    }
  });

  it('takes the reason only from the deciding rule', async () => {
    const result = await run([rule('deny', 'a'), rule('deny', 'b', [], { reason: 'other' })]);
    expect(Object.hasOwn(result, 'reason')).toBe(false);
  });

  it('returns every confirm rule with its own remember and reason', async () => {
    const rules = [
      rule('confirm', 'b', yes, { remember: 'session' }),
      rule('confirm', 'a', yes, { reason: 'Ask first.' }),
      rule('confirm', 'c', no),
      rule('allow', 'd'),
    ];
    expect(await run(rules)).toMatchObject({
      decision: 'confirm',
      reason: 'Ask first.',
      confirmRules: [
        { id: 'a', remember: 'none', reason: 'Ask first.' },
        { id: 'b', remember: 'session' },
      ],
    });
    expect((await run([...rules, rule('deny', 'x')])).confirmRules).toEqual([]);
  });

  it('records redact rules without letting them decide', async () => {
    const redact: RuleConfig = {
      id: 'a-redact',
      effect: 'redact',
      tools: ['srv.*'],
      patterns: [{ name: 'mail', regex: 'x@y' }],
    };
    const result = await run([redact, rule('allow', 'b')]);
    expect(result).toMatchObject({ decision: 'allow', decidingRules: ['b'], matched: ['a-redact', 'b'] });
    expect(result.trace.map((entry) => entry.rule)).toEqual(['b']);
    expect(engine([redact, rule('allow', 'b')]).outlook(toolId(TOOL))).toBe('allow');
  });

  it('matches tool names exactly', async () => {
    const e = engine([rule('allow', 'a', [], { tools: ['srv.get_*', 'srv.one'] })], 'deny');
    const decide = async (id: string) => (await e.evaluate(toolId(id), {})).decision;
    expect(await decide('srv.get_x')).toBe('allow');
    expect(await decide('srv.one')).toBe('allow');
    for (const id of ['srv.GET_x', 'srv.One', 'srv.one2', 'xsrv.one', 'srv2.one']) {
      expect(await decide(id)).toBe('deny');
    }
  });
});

describe('trace', () => {
  const rules = [
    rule('allow', 'a1', yes),
    rule('allow', 'a2', no),
    rule('allow', 'a3', [when('s', equals(1))]),
    rule('allow', 'a4', [when('gone', equals(1))]),
    rule('confirm', 'c1', [when('s', equals(1)), when('gone', notEquals('x'))]),
    rule('deny', 'd1', no),
    rule('deny', 'd2', [], { tools: ['other.*'] }),
    rule('require', 'r1', yes),
    rule('require', 'r2', no),
    rule('require', 'r3', [when('s', equals(1))]),
  ];
  it('explains each rule without argument values', async () => {
    const { trace } = await run([...rules].reverse(), 'confirm', { a: 1, s: 'private-value' });
    expect(trace).toEqual([
      { rule: 'a1', effect: 'allow', outcome: 'matched' },
      { rule: 'a2', effect: 'allow', outcome: 'not_matched', detail: 'a (equals): does not match' },
      { rule: 'a3', effect: 'allow', outcome: 'unclear', detail: 's (equals): unclear value' },
      { rule: 'a4', effect: 'allow', outcome: 'not_matched', detail: 'gone (equals): missing' },
      {
        rule: 'c1',
        effect: 'confirm',
        outcome: 'matched',
        detail: 's (equals): unclear value, counted as a match; gone (not_equals): missing, counted as a match',
      },
      { rule: 'd1', effect: 'deny', outcome: 'not_matched' },
      { rule: 'r1', effect: 'require', outcome: 'satisfied' },
      { rule: 'r2', effect: 'require', outcome: 'failed', detail: 'a (equals): does not match' },
      { rule: 'r3', effect: 'require', outcome: 'unclear', detail: 's (equals): unclear value' },
    ]);
  });

  it('never contains argument values, keys or validator errors', async () => {
    const validators: ConditionValidators = { url: (value) => Promise.reject(new Error(value)) };
    const e = engine([rule('deny', 'd', [when('u[*].v', url('h.example'))])], 'allow', validators);
    const result = await e.evaluate(toolId(TOOL), { u: [{ v: 'SECRET1' }], SECRET2: 1 });
    expect(result.decision).toBe('deny');
    expect(JSON.stringify(result)).not.toContain('SECRET');
  });
});

describe('hostile input', () => {
  const thrower = (): never => {
    throw new Error('trap');
  };
  const proxy = new Proxy({}, { get: thrower, getOwnPropertyDescriptor: thrower, has: thrower, ownKeys: thrower });
  const getter = Object.defineProperty({}, 'a', { enumerable: true, get: thrower });

  it.each([
    ['null', null],
    ['undefined', undefined],
    ['text', 'x'],
    ['array', [{ a: 1 }]],
    ['Map', new Map([['a', 1]])],
    ['inherited', Object.create({ a: 1 }) as unknown],
    ['throwing prototype trap', new Proxy({}, { getPrototypeOf: thrower })],
  ])('denies arguments that are not a plain object: %s', async (_name, input) => {
    const result = await run([rule('allow', 'a')], 'allow', input);
    expect(result).toMatchObject({ decision: 'deny', decidingRules: ['default'], matched: [], confirmRules: [] });
    expect(result.reason).toBeTypeOf('string');
  });

  it.each([
    ['proxy', proxy],
    ['getter', getter],
  ])('counts an exception as unclear: %s', async (_name, input) => {
    expect((await run([rule('allow', 'r', yes)], 'deny', input)).decision).toBe('deny');
    expect((await run([rule('require', 'r', yes)], 'allow', input)).decision).toBe('deny');
    expect((await run([rule('deny', 'r', yes)], 'allow', input)).decision).toBe('deny');
    expect((await run([rule('confirm', 'r', yes)], 'allow', input)).decision).toBe('confirm');
    expect((await run([rule('allow', 'r', [when('a', exists(false))])], 'deny', input)).decision).toBe('deny');
  });

  it('counts an array that lies about its length as unclear', async () => {
    const list = new Proxy(['x'], { get: (target, key) => (key === 'length' ? 'many' : Reflect.get(target, key)) });
    const conditions = [when('a[*]', equals('y'))];
    expect((await run([rule('deny', 'r', conditions)], 'allow', { a: list })).decision).toBe('deny');
    expect((await run([rule('require', 'r', conditions)], 'allow', { a: list })).decision).toBe('deny');
  });

  it('handles cyclic and very deep arguments', async () => {
    const cyclic: Record<string, unknown> = { a: 1 };
    cyclic.self = cyclic;
    expect((await run([rule('allow', 'r', yes)], 'deny', cyclic)).decision).toBe('allow');
    let deep: unknown = 1;
    for (let i = 0; i < 100_000; i += 1) deep = { a: deep };
    expect((await run([rule('allow', 'r', yes)], 'deny', deep)).decision).toBe('deny');
  });

  it.each(['', 'tool', 'srv.', '.tool', 'Srv.tool', 'srv.to ol', 'srv.tool\n', 'srv_x.tool', `srv.${'a'.repeat(129)}`])(
    'denies the invalid tool id %j',
    async (id) => {
      const e = engine([rule('allow', 'a', [], { tools: ['*'] })], 'allow');
      expect(await e.evaluate(toolId(id), {})).toMatchObject({ decision: 'deny', decidingRules: ['default'] });
      expect(e.outlook(toolId(id))).toBe('deny');
    },
  );

  it('denies a tool id that is not text', async () => {
    const e = engine([rule('allow', 'a', [], { tools: ['*'] })], 'allow');
    for (const id of [undefined, null, {}, ['srv.tool']]) {
      expect((await e.evaluate(id as never, {})).decision).toBe('deny');
      expect(e.outlook(id as never)).toBe('deny');
    }
  });

  it('denies when the options themselves fail', async () => {
    const validators = Object.defineProperty({}, 'url', { get: thrower }) as ConditionValidators;
    const e = engine([rule('require', 'r', [when('u', url('h.example'))])], 'allow', validators);
    expect((await e.evaluate(toolId(TOOL), { u: 'x' })).decision).toBe('deny');
  });
});

describe('outlook', () => {
  const sure = (effect: Parameters<typeof rule>[0], id: string) => rule(effect, id);
  const maybe = (effect: Parameters<typeof rule>[0], id: string) => rule(effect, id, yes);
  it.each<[string, readonly RuleConfig[], Decision, Decision | 'conditional']>([
    ['no rules', [], 'confirm', 'confirm'],
    ['deny always', [sure('deny', 'd'), maybe('allow', 'a')], 'allow', 'deny'],
    ['deny sometimes', [maybe('deny', 'd')], 'allow', 'conditional'],
    ['deny sometimes, default deny', [maybe('deny', 'd')], 'deny', 'deny'],
    ['require sometimes', [maybe('require', 'r'), sure('allow', 'a')], 'deny', 'conditional'],
    ['require sometimes, nothing else', [maybe('require', 'r')], 'deny', 'deny'],
    ['require without conditions', [sure('require', 'r'), sure('allow', 'a')], 'deny', 'allow'],
    ['confirm always', [sure('confirm', 'c'), maybe('allow', 'a')], 'deny', 'confirm'],
    ['confirm sometimes', [maybe('confirm', 'c'), sure('allow', 'a')], 'deny', 'conditional'],
    ['confirm sometimes, default confirm', [maybe('confirm', 'c')], 'confirm', 'confirm'],
    ['allow always', [sure('allow', 'a')], 'deny', 'allow'],
    ['allow sometimes', [maybe('allow', 'a')], 'deny', 'conditional'],
    ['allow sometimes, default allow', [maybe('allow', 'a')], 'allow', 'allow'],
    ['another tool', [rule('deny', 'd', [], { tools: ['other.*'] })], 'confirm', 'confirm'],
  ])('%s', (_name, rules, action, expected) => {
    expect(engine(rules, action).outlook(toolId(TOOL))).toBe(expected);
  });
});

describe('Appendix A', () => {
  const site = '/work/site';
  const rules: readonly RuleConfig[] = [
    rule('allow', 'github-reads', [], { tools: ['github.get_*', 'github.list_*', 'github.search_*'] }),
    rule('allow', 'github-draft-prs', [when('owner', equals('acme')), when('repo', isIn('web', 'docs'))], {
      tools: ['github.create_pull_request'],
    }),
    rule('require', 'github-prs-must-be-draft', [when('draft', equals(true))], {
      tools: ['github.create_pull_request'],
      reason: 'Agents may open draft pull requests only.',
    }),
    rule('deny', 'github-no-delete', [], { tools: ['github.delete_*'], reason: 'Deletions are done by people.' }),
    rule('allow', 'warehouse-queries', [], { tools: ['warehouse.query'] }),
    rule('require', 'warehouse-read-only', [when('sql', sql())], { tools: ['warehouse.query'] }),
    rule('allow', 'file-access', [], { tools: ['files.read_file', 'files.list_directory'] }),
    rule('require', 'files-stay-in-site', [when('path', fsPath(site))], {
      tools: ['files.read_file', 'files.list_directory'],
    }),
    rule('require', 'no-env-files', [when('path', fsPath(site, ['**/.env*']))], { tools: ['files.*'] }),
    {
      id: 'hide-emails',
      effect: 'redact',
      tools: ['warehouse.query'],
      patterns: [{ name: 'email', regex: '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}' }],
    },
  ];

  /** Fixed answers in place of the B2 validators. They check the wiring, not the validators. */
  const resolved: Readonly<Record<string, string>> = {
    [`${site}/index.html`]: `${site}/index.html`,
    [`${site}/.env.local`]: `${site}/.env.local`,
    [`${site}/readme.txt`]: `${site}/.env`,
    [`${site}/out.txt`]: '/tmp/outside/pwn',
  };
  const safeSql = 'SELECT count(*) FROM orders';
  const stubs: ConditionValidators = {
    fsPath: (path, check) => {
      const target = resolved[path];
      if (target === undefined) return Promise.resolve<Verdict>('unclear');
      const excluded = check.excludeGlobs.length > 0 && target.startsWith(`${site}/.env`);
      return Promise.resolve<Verdict>(target.startsWith(`${site}/`) && !excluded ? 'pass' : 'fail');
    },
    sql: (text) => Promise.resolve<Verdict>(text.includes('\0') ? 'unclear' : text === safeSql ? 'pass' : 'fail'),
  };

  const pr = { owner: 'acme', repo: 'web', draft: true };
  const file = (path: string) => ({ path: `${site}/${path}` });
  const github: readonly (readonly [string, object, Decision, readonly string[]])[] = [
    ['github.get_issue', {}, 'allow', ['github-reads']],
    ['github.create_pull_request', pr, 'allow', ['github-draft-prs']],
    ['github.create_pull_request', { owner: 'acme', repo: 'web' }, 'deny', ['github-prs-must-be-draft']],
    ['github.create_pull_request', { ...pr, draft: false }, 'deny', ['github-prs-must-be-draft']],
    ['github.create_pull_request', { ...pr, draft: 'true' }, 'deny', ['github-prs-must-be-draft']],
    ['github.create_pull_request', { ...pr, owner: 'other' }, 'confirm', ['default']],
    ['github.create_pull_request', { ...pr, owner: 'ACME' }, 'confirm', ['default']],
    ['github.delete_file', {}, 'deny', ['github-no-delete']],
    ['files.move_file', { source: `${site}/a`, destination: `${site}/b` }, 'deny', ['no-env-files']],
  ];
  const validated: readonly (readonly [string, object, Decision, readonly string[]])[] = [
    ['warehouse.query', { sql: 'SELECT 1; DROP TABLE users' }, 'deny', ['warehouse-read-only']],
    ['warehouse.query', { sql: 'SELECT 1\0; DROP TABLE users' }, 'deny', ['warehouse-read-only']],
    ['warehouse.query', { sql: safeSql }, 'allow', ['warehouse-queries']],
    ['warehouse.query', { sql: 'SELECT pg_catalog.pg_sleep(60)' }, 'deny', ['warehouse-read-only']],
    ['files.read_file', file('../.ssh/id_rsa'), 'deny', ['files-stay-in-site', 'no-env-files']],
    ['files.read_file', file('index.html'), 'allow', ['file-access']],
    ['files.read_file', file('.env.local'), 'deny', ['no-env-files']],
    ['files.read_file', file('readme.txt'), 'deny', ['no-env-files']],
    ['files.read_file', file('out.txt'), 'deny', ['files-stay-in-site', 'no-env-files']],
    ['files.write_file', file('index.html'), 'confirm', ['default']],
  ];

  it.each([...github, ...validated])('%s %j: %s', async (tool, input, decision, deciding) => {
    const result = await engine(rules, 'confirm', stubs).evaluate(toolId(tool), hostile(input));
    expect(result.decision).toBe(decision);
    expect(result.decidingRules).toEqual(deciding);
  });

  it.each(github)('without validators: %s %j: %s', async (tool, input, decision, deciding) => {
    const result = await engine(rules).evaluate(toolId(tool), hostile(input));
    expect(result).toMatchObject({ decision, decidingRules: deciding });
  });

  it.each(validated)('without validators: %s %j is denied', async (tool, input) => {
    expect((await engine(rules).evaluate(toolId(tool), hostile(input))).decision).toBe('deny');
  });

  it('records the redact rule of a query', async () => {
    const result = await engine(rules, 'confirm', stubs).evaluate(toolId('warehouse.query'), { sql: safeSql });
    expect(result.matched).toEqual(['hide-emails', 'warehouse-queries', 'warehouse-read-only']);
  });
});

describe('concurrent calls', () => {
  it('do not affect each other', async () => {
    const e = engine([rule('allow', 'a', [when('n', range({ max: 10 }))])], 'deny');
    const results = await Promise.all(Array.from({ length: 50 }, (_, n) => e.evaluate(toolId(TOOL), { n })));
    expect(results.map((r) => r.decision)).toEqual(results.map((_, n) => (n <= 10 ? 'allow' : 'deny')));
  });
});
