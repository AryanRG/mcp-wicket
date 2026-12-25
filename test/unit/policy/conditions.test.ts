/** The decision tables of design 6.5, for every effect. Each verdict is read from the decision. */
import { describe, expect, it } from 'vitest';

import type { ConditionConfig, Operator } from '../../../src/contracts/config.ts';
import type { Verdict } from '../../../src/policy/index.ts';
import {
  EFFECTS,
  engine,
  equals,
  exists,
  fsPath,
  glob,
  holds,
  hostile,
  isIn,
  maxLength,
  notEquals,
  notGlob,
  notIn,
  notRegex,
  range,
  regex,
  rule,
  sql,
  TOOL,
  toolId,
  url,
  when,
} from './support.ts';

const POSITIVE: readonly Operator[] = [
  equals('dev'),
  isIn('dev'),
  glob('d*'),
  regex('dev'),
  range({ min: 1 }),
  maxLength(3),
  url('a.example'),
];
const NEGATED: readonly Operator[] = [notEquals('dev'), notIn('dev'), notGlob('d*'), notRegex('dev')];
const GRANT_ONLY: readonly Operator[] = [fsPath(), sql()];
const pass = {
  fsPath: () => Promise.resolve<Verdict>('pass'),
  sql: () => Promise.resolve<Verdict>('pass'),
  url: () => 'pass' as const,
};

/** Which effects take hold, in the order allow, require, deny, confirm. */
async function effects(condition: ConditionConfig, args: unknown): Promise<string> {
  const held: string[] = [];
  for (const effect of EFFECTS) if (await holds(effect, condition, args, pass)) held.push(effect);
  return held.join(' ');
}

describe('missing and unclear values', () => {
  it.each(POSITIVE)('path missing, $op: matches nowhere', async (operator) => {
    expect(await effects(when('branch', operator), {})).toBe('');
    expect(await effects(when('a.branch', operator), {})).toBe('');
    expect(await effects(when('a[2]', operator), { a: ['dev'] })).toBe('');
  });

  it.each(NEGATED)('path missing, $op: matches in deny and confirm', async (operator) => {
    expect(await effects(when('branch', operator), {})).toBe('deny confirm');
    expect(await effects(when('a.branch', operator), { a: {} })).toBe('deny confirm');
    expect(await effects(when('a[2]', operator), { a: ['dev'] })).toBe('deny confirm');
  });

  it.each([...POSITIVE, ...NEGATED])('wrong type, $op: matches in deny and confirm', async (operator) => {
    for (const branch of [null, {}, true]) {
      expect(await effects(when('branch', operator), { branch })).toBe('deny confirm');
    }
    // A wrong type on the way to the value.
    for (const a of [null, 'x', 1, []]) {
      expect(await effects(when('a.branch', operator), { a })).toBe('deny confirm');
    }
    expect(await effects(when('a[0]', operator), { a: { 0: 'dev' } })).toBe('deny confirm');
  });

  it.each(GRANT_ONLY)('$op in allow and require', async (operator) => {
    for (const effect of ['allow', 'require'] as const) {
      expect(await holds(effect, when('p', operator), {}, pass)).toBe(false);
      expect(await holds(effect, when('p', operator), { p: 1 }, pass)).toBe(false);
      expect(await holds(effect, when('p', operator), { p: 'x' }, pass)).toBe(true);
      expect(await holds(effect, when('p', operator), { p: 'x' })).toBe(false);
      expect(await holds(effect, when('p[*]', operator), { p: ['x', 'y'] }, pass)).toBe(true);
      expect(await holds(effect, when('p[*]', operator), { p: ['x', 1] }, pass)).toBe(false);
      expect(await holds(effect, when('p', operator, { optional: true }), {})).toBe(true);
    }
  });

  it.each([...POSITIVE, ...NEGATED, ...GRANT_ONLY])('optional: true, $op: covers absence only', async (operator) => {
    for (const effect of ['allow', 'require'] as const) {
      const condition = when('a.branch', operator, { optional: true });
      expect(await holds(effect, condition, {}, pass)).toBe(true);
      expect(await holds(effect, condition, { a: {} }, pass)).toBe(true);
      expect(await holds(effect, condition, { a: null }, pass)).toBe(false);
      expect(await holds(effect, condition, { a: { branch: null } }, pass)).toBe(false);
    }
  });

  it('uses own properties only', async () => {
    expect(await effects(when('constructor', notEquals('x')), {})).toBe('deny confirm');
    expect(await effects(when('toString', exists(true)), {})).toBe('');
    expect(await effects(when('__proto__', exists(false)), {})).toBe('allow require deny confirm');
  });

  it('denies a call that omits a branch, as in the design', async () => {
    const condition = when('branch', notIn('dev'));
    expect(await holds('deny', condition, {})).toBe(true);
    expect(await holds('deny', condition, { branch: 'dev' })).toBe(false);
    // Folding would loosen a negated operator in a deny rule.
    expect(await holds('deny', condition, { branch: 'DEV' })).toBe(true);
  });
});

describe('exists', () => {
  const ALL = 'allow require deny confirm';
  it.each([
    ['present', { a: { b: 1 } }, ALL, ''],
    ['present null', { a: { b: null } }, ALL, ''],
    ['missing leaf', { a: {} }, '', ALL],
    ['missing parent', {}, '', ALL],
    ['wrong type on the way', { a: 'x' }, 'deny confirm', 'deny confirm'],
    ['undefined', { a: { b: undefined } }, 'deny confirm', 'deny confirm'],
  ])('%s', async (_name, args, whenTrue, whenFalse) => {
    expect(await effects(when('a.b', exists(true)), args)).toBe(whenTrue);
    expect(await effects(when('a.b', exists(false)), args)).toBe(whenFalse);
  });
});

describe('wildcards', () => {
  it('follows the require table of the design', async () => {
    const op = glob('/work/site/**');
    const plain = when('files[*].path', op);
    const optional = when('files[*].path', op, { optional: true });
    const allowEmpty = when('files[*].path', op, { allowEmpty: true });
    const both = when('files[*].path', op, { optional: true, allowEmpty: true });
    const rows: readonly (readonly [unknown, boolean, boolean, boolean, boolean])[] = [
      [{}, false, true, false, true],
      [{ files: [] }, false, false, true, true],
      [{ files: [{ path: '/work/site/a' }, { other: 1 }] }, false, false, false, false],
      [{ files: 'x' }, false, false, false, false],
      [{ files: null }, false, false, false, false],
      [{ files: [null] }, false, false, false, false],
      [{ files: [{ path: '/work/site/a' }] }, true, true, true, true],
      [{ files: [{ path: '/work/site/a' }, { path: '/etc/b' }] }, false, false, false, false],
    ];
    for (const effect of ['allow', 'require'] as const) {
      for (const [args, ...expected] of rows) {
        const actual = [];
        for (const condition of [plain, optional, allowEmpty, both]) actual.push(await holds(effect, condition, args));
        expect(actual, `${effect} ${JSON.stringify(args)}`).toEqual(expected);
      }
    }
  });

  it('covers deny and confirm', async () => {
    const rows: readonly (readonly [unknown, boolean, boolean, boolean])[] = [
      // args, equals prod, not_in [dev], not_in [dev] with allow_empty
      [{}, false, true, true],
      [{ targets: [] }, false, true, false],
      [{ targets: ['dev'] }, false, false, false],
      [{ targets: ['dev', 'prod'] }, true, true, true],
      [{ targets: ['prod', 'dev'] }, true, true, true],
      [{ targets: ['dev', null] }, true, true, true],
      [{ targets: 'prod' }, true, true, true],
      [{ targets: null }, true, true, true],
    ];
    for (const effect of ['deny', 'confirm'] as const) {
      for (const [args, ...expected] of rows) {
        const actual = [
          await holds(effect, when('targets[*]', equals('prod')), args),
          await holds(effect, when('targets[*]', notIn('dev')), args),
          await holds(effect, when('targets[*]', notIn('dev'), { allowEmpty: true }), args),
        ];
        expect(actual, `${effect} ${JSON.stringify(args)}`).toEqual(expected);
      }
      const leaf = { files: [{ path: 'ok' }, { other: 1 }] };
      expect(await holds(effect, when('files[*].path', notEquals('ok')), leaf)).toBe(true);
      expect(await holds(effect, when('files[*].path', equals('bad')), leaf)).toBe(false);
    }
  });

  it('applies the rules at each level', async () => {
    const nested = when('a[*].b[*]', equals('x'));
    const nestedEmpty = when('a[*].b[*]', equals('x'), { allowEmpty: true });
    expect(await effects(nested, { a: [{ b: ['x'] }, { b: ['x', 'x'] }] })).toBe('allow require deny confirm');
    expect(await effects(nested, { a: [{ b: ['x'] }, { b: [] }] })).toBe('deny confirm');
    expect(await effects(nestedEmpty, { a: [{ b: ['x'] }, { b: [] }] })).toBe('allow require deny confirm');
    expect(await effects(nestedEmpty, { a: [{ b: [] }] })).toBe('allow require');
    expect(await effects(nestedEmpty, { a: [{}] })).toBe('');
    // optional covers the part before the first wildcard only.
    const optional = when('a[*].b[*]', equals('x'), { optional: true });
    expect(await holds('require', optional, {})).toBe(true);
    expect(await holds('require', optional, { a: [{}] })).toBe(false);
  });

  it('is unclear when there are too many elements', async () => {
    const args = { a: new Array(100_001).fill('x') };
    expect(await effects(when('a[*]', equals('x')), args)).toBe('deny confirm');
    expect(await effects(when('a[*]', equals('y')), args)).toBe('deny confirm');
    expect(await effects(when('a[*]', equals('x')), { a: args.a.slice(1) })).toBe('allow require deny confirm');
  });

  it('stops calling a hook once the condition is settled', async () => {
    let calls = 0;
    const validators = { url: (value: string): Verdict => (calls++, value === 'bad' ? 'fail' : 'pass') };
    const args = { u: ['a', 'bad', 'b', 'c'] };
    expect(await holds('require', when('u[*]', url('a.example')), args, validators)).toBe(false);
    expect(calls).toBe(2);
    expect(await holds('deny', when('u[*]', url('a.example')), args, validators)).toBe(true);
    expect(calls).toBe(3);
  });

  it('makes zero validator calls when MAX_WILDCARD_ELEMENTS is exceeded', async () => {
    let sqlCalls = 0;
    let fsCalls = 0;
    let urlCalls = 0;
    const validators = {
      sql: (): Promise<Verdict> => {
        sqlCalls += 1;
        return Promise.resolve('pass');
      },
      fsPath: (): Promise<Verdict> => {
        fsCalls += 1;
        return Promise.resolve('pass');
      },
      url: (): Verdict => {
        urlCalls += 1;
        return 'fail';
      },
    };
    const overLimit = { items: new Array<string>(100_001).fill('SELECT 1') };

    expect(await holds('require', when('items[*]', sql()), overLimit, validators)).toBe(false);
    expect(sqlCalls).toBe(0);

    expect(await holds('require', when('items[*]', fsPath()), overLimit, validators)).toBe(false);
    expect(fsCalls).toBe(0);

    expect(await holds('deny', when('items[*]', url('a.example')), overLimit, validators)).toBe(true);
    expect(urlCalls).toBe(0);
  });

  it('short-circuits synchronous missing or wrong-type elements in grant rules before calling hooks', async () => {
    let calls = 0;
    const validators = {
      fsPath: (): Promise<Verdict> => {
        calls += 1;
        return Promise.resolve('pass');
      },
    };

    expect(
      await holds(
        'require',
        when('files[*].path', fsPath()),
        { files: [{ path: '/work/site/a' }, { other: 1 }] },
        validators,
      ),
    ).toBe(false);
    expect(calls).toBe(0);

    expect(
      await holds('require', when('files[*].path', fsPath()), { files: [{ path: '/work/site/a' }, null] }, validators),
    ).toBe(false);
    expect(calls).toBe(0);
  });
});

describe('several conditions', () => {
  it.each(EFFECTS)('%s combines them with AND', async (effect) => {
    const conditions = [when('a', equals(1)), when('b', equals(2))];
    const e = engine([rule(effect, 'r', conditions)], effect === 'allow' ? 'deny' : 'allow');
    const decide = async (args: unknown) => (await e.evaluate(toolId(TOOL), hostile(args))).decision;
    const held = { allow: 'allow', require: 'allow', deny: 'deny', confirm: 'confirm' }[effect];
    const notHeld = { allow: 'deny', require: 'deny', deny: 'allow', confirm: 'allow' }[effect];
    expect(await decide({ a: 1, b: 2 })).toBe(held);
    expect(await decide({ a: 1, b: 3 })).toBe(notHeld);
    expect(await decide({ a: 3, b: 2 })).toBe(notHeld);
    // The order of the conditions does not matter for an unclear one either.
    expect(await decide({ a: 'x', b: 3 })).toBe(notHeld);
    expect(await decide({ a: 3, b: 'x' })).toBe(notHeld);
  });
});
