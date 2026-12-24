/** Operators on one present value (design 6.5). */
import { describe, expect, it } from 'vitest';

import type { FsPathCheck, Operator, SqlCheck, UrlCheck } from '../../../src/contracts/config.ts';
import { compileOperator, copyOperator, OperatorError } from '../../../src/policy/operators.ts';
import type { ConditionValidators, Polarity, Verdict } from '../../../src/policy/operators.ts';
import { MAX_INPUT_BYTES, PatternError } from '../../../src/policy/safe-regex.ts';
import {
  equals,
  exists,
  fsPath,
  glob,
  isIn,
  maxLength,
  notEquals,
  notGlob,
  notIn,
  notRegex,
  range,
  regex,
  sql,
  url,
} from './support.ts';

const POLARITIES: readonly Polarity[] = ['grant', 'restrict'];
const FULLWIDTH_MAIN = '\uff4d\uff41\uff49\uff4e';
const ZERO_WIDTH = 'ma\u200bin';

function test(operator: Operator, value: unknown, polarity: Polarity): Verdict {
  const compiled = compileOperator(operator, polarity);
  if (compiled.kind !== 'value') throw new Error('not a value operator');
  return compiled.test(value);
}

/** [name, operator, value, verdict in grant, verdict in restrict] */
type Row = readonly [string, Operator, unknown, Verdict, Verdict];

const ROWS: readonly Row[] = [
  ['equals: same string', equals('main'), 'main', 'pass', 'pass'],
  ['equals: other string', equals('main'), 'dev', 'fail', 'fail'],
  ['equals: prefix only', equals('main'), 'main2', 'fail', 'fail'],
  ['equals: other case', equals('main'), 'MAIN', 'fail', 'pass'],
  ['equals: fullwidth letters', equals('main'), FULLWIDTH_MAIN, 'fail', 'pass'],
  ['equals: configured in capitals', equals('MAIN'), 'main', 'fail', 'pass'],
  ['equals: sharp s', equals('strasse'), 'stra\u00dfe', 'fail', 'pass'],
  ['equals: Kelvin sign', equals('k'), '\u212a', 'fail', 'pass'],
  ['equals: Cyrillic lookalike', equals('main'), 'm\u0430in', 'fail', 'fail'],
  ['equals: zero-width character', equals('main'), ZERO_WIDTH, 'unclear', 'unclear'],
  ['equals: tag character', equals('main'), 'main\u{e0041}', 'unclear', 'unclear'],
  ['equals: bidirectional control', equals('main'), '\u202emain', 'unclear', 'unclear'],
  ['equals: lone surrogate', equals('main'), 'main\ud800', 'unclear', 'unclear'],
  ['equals: true', equals(true), true, 'pass', 'pass'],
  ['equals: false against true', equals(true), false, 'fail', 'fail'],
  ['equals: the text "true"', equals(true), 'true', 'unclear', 'unclear'],
  ['equals: 1 against true', equals(true), 1, 'unclear', 'unclear'],
  ['equals: number', equals(1), 1, 'pass', 'pass'],
  ['equals: other number', equals(1), 2, 'fail', 'fail'],
  ['equals: numeric text', equals(1), '1', 'unclear', 'unclear'],
  ['equals: negative zero', equals(0), -0, 'pass', 'pass'],
  ['equals: null against text', equals('main'), null, 'unclear', 'unclear'],
  ['equals: null', equals(null), null, 'pass', 'pass'],
  ['equals: text against null', equals(null), 'main', 'unclear', 'unclear'],
  ['equals: array', equals('main'), ['main'], 'unclear', 'unclear'],
  ['equals: object', equals('main'), {}, 'unclear', 'unclear'],
  ['equals: undefined', equals('main'), undefined, 'unclear', 'unclear'],

  ['not_equals: same', notEquals('main'), 'main', 'fail', 'fail'],
  ['not_equals: other', notEquals('main'), 'dev', 'pass', 'pass'],
  ['not_equals: other case', notEquals('main'), 'MAIN', 'fail', 'pass'],
  ['not_equals: fullwidth letters', notEquals('main'), FULLWIDTH_MAIN, 'fail', 'pass'],
  ['not_equals: zero-width character', notEquals('main'), ZERO_WIDTH, 'unclear', 'unclear'],
  ['not_equals: null', notEquals('main'), null, 'unclear', 'unclear'],
  ['not_equals: number against text', notEquals('1'), 1, 'unclear', 'unclear'],
  ['not_equals: other number', notEquals(1), 2, 'pass', 'pass'],

  ['in: member', isIn('web', 'docs'), 'docs', 'pass', 'pass'],
  ['in: not a member', isIn('web', 'docs'), 'api', 'fail', 'fail'],
  ['in: other case', isIn('web', 'docs'), 'Docs', 'fail', 'pass'],
  ['in: type of another member', isIn('web', 1), 2, 'fail', 'fail'],
  ['in: type of no member', isIn('web', 1), true, 'unclear', 'unclear'],
  ['in: numeric text', isIn(1, 2), '1', 'unclear', 'unclear'],
  ['in: listed null', isIn('web', null), null, 'pass', 'pass'],
  ['in: null not listed', isIn('web'), null, 'unclear', 'unclear'],
  ['in: array', isIn('web'), ['web'], 'unclear', 'unclear'],

  ['not_in: member', notIn('main', 'prod'), 'prod', 'fail', 'fail'],
  ['not_in: not a member', notIn('main', 'prod'), 'dev', 'pass', 'pass'],
  ['not_in: other case', notIn('main', 'prod'), 'PROD', 'fail', 'pass'],
  ['not_in: wrong type', notIn('main', 'prod'), 7, 'unclear', 'unclear'],
  ['not_in: zero-width character', notIn('main'), ZERO_WIDTH, 'unclear', 'unclear'],

  ['glob: match', glob('src/*.ts'), 'src/a.ts', 'pass', 'pass'],
  ['glob: * stops at a slash', glob('src/*.ts'), 'src/a/b.ts', 'fail', 'fail'],
  ['glob: ** crosses a slash', glob('src/**'), 'src/a/b.ts', 'pass', 'pass'],
  ['glob: leading **/ matches nothing', glob('**/.env'), '.env', 'pass', 'pass'],
  ['glob: full string', glob('acme'), 'evil-acme', 'fail', 'fail'],
  ['glob: other case', glob('release/*'), 'RELEASE/1', 'fail', 'pass'],
  ['glob: folding adds a character', glob('?'), '\u00df', 'pass', 'pass'],
  ['glob: folding would add a slash', glob('*'), '\u2100', 'pass', 'pass'],
  ['glob: zero-width character', glob('*'), ZERO_WIDTH, 'unclear', 'unclear'],
  ['glob: number', glob('*'), 1, 'unclear', 'unclear'],
  ['glob: null', glob('*'), null, 'unclear', 'unclear'],
  ['not_glob: match', notGlob('release/*'), 'release/1', 'fail', 'fail'],
  ['not_glob: other case', notGlob('release/*'), 'RELEASE/1', 'fail', 'pass'],
  ['not_glob: no match', notGlob('release/*'), 'dev', 'pass', 'pass'],
  ['not_glob: folding adds a character', notGlob('?'), '\u00df', 'fail', 'fail'],
  ['not_glob: array', notGlob('*'), [], 'unclear', 'unclear'],

  ['regex: full string', regex('acme'), 'acme', 'pass', 'pass'],
  ['regex: not a search', regex('acme'), 'evil-acme', 'fail', 'fail'],
  ['regex: alternation is anchored', regex('a|b'), 'ab', 'fail', 'fail'],
  ['regex: trailing line break', regex('acme'), 'acme\n', 'fail', 'fail'],
  ['regex: never folded', regex('main'), 'MAIN', 'fail', 'fail'],
  ['regex: (?i)', regex('(?i)main'), 'MAIN', 'pass', 'pass'],
  ['regex: zero-width character', regex('.*'), ZERO_WIDTH, 'unclear', 'unclear'],
  ['regex: number', regex('.*'), 1, 'unclear', 'unclear'],
  ['not_regex: match', notRegex('ma.n'), 'main', 'fail', 'fail'],
  ['not_regex: no match', notRegex('ma.n'), 'dev', 'pass', 'pass'],
  ['not_regex: never folded', notRegex('main'), 'MAIN', 'pass', 'pass'],
  ['not_regex: wrong type', notRegex('main'), {}, 'unclear', 'unclear'],

  ['range: min is included', range({ min: 1, max: 3 }), 1, 'pass', 'pass'],
  ['range: max is included', range({ min: 1, max: 3 }), 3, 'pass', 'pass'],
  ['range: below', range({ min: 1, max: 3 }), 0.999, 'fail', 'fail'],
  ['range: above', range({ min: 1, max: 3 }), 3.001, 'fail', 'fail'],
  ['range: only min', range({ min: 1 }), 1e300, 'pass', 'pass'],
  ['range: only max', range({ max: 1 }), -1e300, 'pass', 'pass'],
  ['range: numeric text', range({ min: 1 }), '2', 'unclear', 'unclear'],
  ['range: null', range({ max: 1 }), null, 'unclear', 'unclear'],
  ['range: NaN', range({ max: 1 }), NaN, 'unclear', 'unclear'],
  ['range: infinity', range({ min: 1 }), Infinity, 'unclear', 'unclear'],

  ['max_length: at the limit', maxLength(3), 'abc', 'pass', 'pass'],
  ['max_length: over the limit', maxLength(3), 'abcd', 'fail', 'fail'],
  ['max_length: UTF-16 code units', maxLength(1), '\u{1f600}', 'fail', 'fail'],
  ['max_length: array', maxLength(2), [1, 2], 'pass', 'pass'],
  ['max_length: long array', maxLength(2), [1, 2, 3], 'fail', 'fail'],
  ['max_length: number', maxLength(2), 1, 'unclear', 'unclear'],
  ['max_length: object with length', maxLength(2), { length: 1 }, 'unclear', 'unclear'],
  ['max_length: null', maxLength(2), null, 'unclear', 'unclear'],
  ['max_length: invisible character', maxLength(9), 'ab\u200b', 'unclear', 'unclear'],
  ['max_length: lone surrogate', maxLength(2), '\ud800', 'unclear', 'unclear'],
];

describe('operators', () => {
  it.each(ROWS)('%s', (_name, operator, value, inGrant, inRestrict) => {
    expect(test(operator, value, 'grant')).toBe(inGrant);
    expect(test(operator, value, 'restrict')).toBe(inRestrict);
  });

  it.each([
    equals('a'),
    notEquals('a'),
    isIn('a'),
    notIn('a'),
    glob('**'),
    notGlob('a'),
    regex('(?s).*'),
    notRegex('a'),
  ])('$op: text over the input limit is unclear', (operator) => {
    for (const polarity of POLARITIES) {
      expect(test(operator, 'b'.repeat(MAX_INPUT_BYTES + 1), polarity)).toBe('unclear');
      expect(test(operator, 'b'.repeat(MAX_INPUT_BYTES), polarity)).not.toBe('unclear');
    }
  });

  it('is unclear if only the folded text is over the limit', () => {
    // One character of three bytes, 18 characters after NFKC.
    const text = '\ufdfa'.repeat(10_000);
    expect(test(equals('a'), text, 'restrict')).toBe('unclear');
    expect(test(notEquals('a'), text, 'grant')).toBe('unclear');
    expect(test(glob('a'), text, 'restrict')).toBe('unclear');
    expect(test(notGlob('a'), text, 'grant')).toBe('unclear');
    expect(test(equals('a'), text, 'grant')).toBe('fail');
  });

  it('marks only the not_* operators as negated', () => {
    const negated = [notEquals('a'), notIn('a'), notGlob('a'), notRegex('a')];
    const positive = [equals('a'), isIn('a'), glob('a'), regex('a'), range({ min: 1 }), maxLength(1)];
    for (const operator of [...negated, ...positive]) {
      expect(compileOperator(operator, 'grant')).toMatchObject({ kind: 'value', negated: negated.includes(operator) });
    }
    expect(compileOperator(exists(true), 'grant')).toEqual({ kind: 'exists', value: true });
  });
});

describe('hooks', () => {
  const run = (operator: Operator, value: unknown, validators: ConditionValidators, polarity: Polarity = 'grant') => {
    const compiled = compileOperator(operator, polarity);
    if (compiled.kind !== 'hook') throw new Error('not a hook');
    return compiled.run(value, validators);
  };

  it.each([fsPath(), sql(), url('a.example')])('$op is unclear without a hook', async (operator) => {
    expect(await run(operator, 'x', {})).toBe('unclear');
  });

  it('passes the value, a frozen check and the polarity', async () => {
    const calls: unknown[][] = [];
    const validators: ConditionValidators = {
      fsPath: (...args: [string, FsPathCheck]) => (calls.push(args), Promise.resolve('pass')),
      sql: (...args: [string, SqlCheck]) => (calls.push(args), Promise.resolve('fail')),
      url: (...args: [string, UrlCheck, Polarity]) => (calls.push(args), 'pass'),
    };
    expect(await run(fsPath('/w', ['*.key']), 'p', validators)).toBe('pass');
    expect(await run(sql(), 's', validators)).toBe('fail');
    expect(await run(url('a.example'), 'u', validators, 'restrict')).toBe('pass');
    expect(calls).toEqual([
      ['p', { within: ['/w'], excludeGlobs: ['*.key'], resolveSymlinks: true }],
      ['s', expect.objectContaining({ dialect: 'postgres', maxBytes: 65_536 })],
      ['u', { hosts: ['a.example'] }, 'restrict'],
    ]);
    for (const call of calls) expect(Object.isFrozen(call[1])).toBe(true);
  });

  it('never calls a hook with something else than well-formed text', async () => {
    let calls = 0;
    const validators: ConditionValidators = { fsPath: () => (calls++, Promise.resolve('pass')) };
    for (const value of [null, 1, true, ['/work/site'], {}, undefined, '/work/\ud800']) {
      expect(await run(fsPath(), value, validators)).toBe('unclear');
    }
    expect(calls).toBe(0);
  });

  it('treats a throw, a rejection and unknown answers as unclear', async () => {
    const bad: ConditionValidators['url'][] = [
      () => {
        throw new Error('x');
      },
      () => Promise.reject(new Error('x')),
      ...[true, 1, 'PASS', undefined, null, { verdict: 'pass' }].map((answer) => () => answer as unknown as Verdict),
      () => 'unclear',
    ];
    for (const hook of bad) {
      if (hook === undefined) continue;
      expect(await run(url('a.example'), 'u', { url: hook })).toBe('unclear');
    }
  });
});

describe('invalid operators', () => {
  const bad = (operator: unknown): Operator => operator as Operator;
  const fsCheck = { within: ['/w'], excludeGlobs: [], resolveSymlinks: true };
  const sqlCheck = { dialect: 'postgres', mode: 'read_only', allowFunctions: [], allowShow: false, maxBytes: 1 };
  const rows: readonly (readonly [string, unknown, string])[] = [
    ['no operator', undefined, 'no operator'],
    ['null operator', null, 'no operator'],
    ['unknown operator', { op: 'prefix', value: 'a' }, 'unknown operator'],
    ['inherited name', { op: 'toString' }, 'unknown operator'],
    ['extra key', { op: 'range', min: 1, maximum: 2 }, 'unknown key'],
    ['equals without a value', { op: 'equals' }, 'compared value'],
    ['equals with an object', { op: 'equals', value: {} }, 'compared value'],
    ['equals with NaN', { op: 'equals', value: NaN }, 'compared value'],
    ['empty in', { op: 'in', values: [] }, 'must have an entry'],
    ['in without a list', { op: 'in', values: 'a' }, 'must have an entry'],
    ['in with a list inside', { op: 'not_in', values: [['a']] }, 'compared value'],
    ['in with a hole', { op: 'in', values: new Array(1) }, 'compared value'],
    ['range without bounds', { op: 'range' }, 'min or max'],
    ['range reversed', { op: 'range', min: 2, max: 1 }, 'greater'],
    ['range with text', { op: 'range', min: '1' }, 'finite'],
    ['range with NaN', { op: 'range', max: NaN }, 'finite'],
    ['negative max_length', { op: 'max_length', value: -1 }, 'whole number'],
    ['fractional max_length', { op: 'max_length', value: 1.5 }, 'whole number'],
    ['exists with text', { op: 'exists', value: 'true' }, 'true or false'],
    ['fs_path without a check', { op: 'fs_path' }, 'check is missing'],
    ['fs_path without roots', { op: 'fs_path', check: { ...fsCheck, within: [] } }, 'at least one directory'],
    ['fs_path with a hole', { op: 'fs_path', check: { ...fsCheck, within: new Array(1) } }, 'at least one directory'],
    ['fs_path relative root', { op: 'fs_path', check: { ...fsCheck, within: ['w'] } }, 'absolute'],
    ['fs_path root with ..', { op: 'fs_path', check: { ...fsCheck, within: ['/w/../x'] } }, 'absolute'],
    ['fs_path relative base', { op: 'fs_path', check: { ...fsCheck, base: 'w' } }, 'base'],
    ['fs_path globs missing', { op: 'fs_path', check: { ...fsCheck, excludeGlobs: undefined } }, 'exclude_globs'],
    ['fs_path absolute glob', { op: 'fs_path', check: { ...fsCheck, excludeGlobs: ['/a'] } }, 'exclude_globs'],
    ['fs_path links', { op: 'fs_path', check: { ...fsCheck, resolveSymlinks: 'no' } }, 'resolve_symlinks'],
    ['fs_path extra key', { op: 'fs_path', check: { ...fsCheck, exclude: ['.env'] } }, 'unknown key'],
    ['url without a check', { op: 'url' }, 'check is missing'],
    ['url without keys', { op: 'url', check: {} }, 'at least one key'],
    ['url empty hosts', { op: 'url', check: { hosts: [] } }, 'hosts'],
    ['url empty host', { op: 'url', check: { hosts: [''] } }, 'host'],
    ['url empty schemes', { op: 'url', check: { schemes: [] } }, 'schemes'],
    ['url scheme in capitals', { op: 'url', check: { schemes: ['HTTPS'] } }, 'lowercase'],
    ['url scheme for grants', { op: 'url', check: { schemes: ['file'] } }, 'http, https, ws and wss'],
    ['url empty ports', { op: 'url', check: { ports: [] } }, 'ports'],
    ['url port 0', { op: 'url', check: { ports: [0] } }, 'port'],
    ['url port 65536', { op: 'url', check: { ports: [65_536] } }, 'port'],
    ['sql dialect', { op: 'sql', check: { ...sqlCheck, dialect: 'mysql' } }, 'dialect'],
    ['sql mode', { op: 'sql', check: { ...sqlCheck, mode: 'write' } }, 'mode'],
    ['sql functions', { op: 'sql', check: { ...sqlCheck, allowFunctions: 'x' } }, 'allow_functions'],
    ['sql qualified function', { op: 'sql', check: { ...sqlCheck, allowFunctions: ['a.b'] } }, 'without a schema'],
    ['sql show', { op: 'sql', check: { ...sqlCheck, allowShow: 1 } }, 'allow_show'],
    ['sql size', { op: 'sql', check: { ...sqlCheck, maxBytes: 262_145 } }, 'max_bytes'],
  ];

  it.each(rows)('%s', (_name, operator, message) => {
    expect(() => compileOperator(bad(operator), 'grant')).toThrow(OperatorError);
    expect(() => compileOperator(bad(operator), 'grant')).toThrow(message);
  });

  it.each([fsPath(), sql()])('$op is an error in deny and confirm, and the message names require', (operator) => {
    expect(() => compileOperator(operator, 'restrict')).toThrow(/write a require rule/);
  });

  it('accepts any scheme in deny and confirm', () => {
    const operator: Operator = { op: 'url', check: { schemes: ['file'], ports: [443] } };
    expect(copyOperator(operator, 'restrict')).toEqual(operator);
    expect(copyOperator({ op: 'url', check: { ports: 'any' } }, 'grant')).toEqual({
      op: 'url',
      check: { ports: 'any' },
    });
  });

  it.each([regex('('), regex('(?=a)'), regex('(a)\\1'), glob('a'.repeat(1025)), notRegex('(?<!a)b')])(
    'rejects an invalid pattern in $op',
    (operator) => {
      expect(() => compileOperator(operator, 'grant')).toThrow(PatternError);
    },
  );
});
