/** Compile errors and the policy hash. */
import { describe, expect, it } from 'vitest';

import type { RuleConfig } from '../../../src/contracts/config.ts';
import { compilePolicy, createPolicyEngine, PolicyCompileError } from '../../../src/policy/index.ts';
import type { PolicyInput } from '../../../src/policy/index.ts';
import { makeConfig } from '../../fakes/config.ts';
import { equals, exists, fsPath, isIn, maxLength, notIn, policy, regex, rule, sql, url, when } from './support.ts';

const SECRET = 'do-not-print-me';
const loose = (value: unknown): RuleConfig => value as RuleConfig;
const base = { id: 'r', effect: 'allow', tools: ['srv.tool'] };
const redact = { id: 'r', effect: 'redact', tools: ['srv.tool'] };

function errorOf(input: unknown): PolicyCompileError {
  try {
    compilePolicy(input as PolicyInput);
  } catch (error) {
    if (error instanceof PolicyCompileError) return error;
    throw error;
  }
  throw new Error('the policy compiled');
}

describe('compile errors', () => {
  const rows: readonly (readonly [string, unknown, RegExp])[] = [
    ['not an object', null, /must be an object/],
    ['id missing', { ...base, id: undefined }, /rule id must match/],
    ['id with a capital', { ...base, id: SECRET.toUpperCase() }, /rule id must match/],
    ['id with a line break', { ...base, id: 'r\n' }, /rule id must match/],
    ['id with a dot', { ...base, id: 'secrets.input' }, /rule id must match/],
    ['id too long', { ...base, id: 'r'.repeat(65) }, /rule id must match/],
    ['reserved id', { ...base, id: 'default' }, /reserved/],
    ['unknown effect', { ...base, effect: SECRET }, /unknown effect/],
    ['inherited effect', { ...base, effect: 'constructor' }, /unknown effect/],
    ['unknown key', { ...base, When: [] }, /unknown key/],
    ['remember in allow', { ...base, remember: 'none' }, /unknown key/],
    ['when in redact', { ...redact, patterns: [{ name: 'a', regex: 'a' }], when: [] }, /unknown key/],
    ['reason', { ...base, reason: 1 }, /reason/],
    ['tools missing', { ...base, tools: undefined }, /at least one entry/],
    ['tools empty', { ...base, tools: [] }, /at least one entry/],
    ['tools as text', { ...base, tools: 'srv.tool' }, /at least one entry/],
    ['selector empty', { ...base, tools: [''] }, /tool selector/],
    ['selector with a space', { ...base, tools: ['srv.tool '] }, /tool selector/],
    ['selector with braces', { ...base, tools: ['srv.{a,b}'] }, /tool selector/],
    ['selector not text', { ...base, tools: [1] }, /not a string/],
    ['selector hole', { ...base, tools: new Array(1) }, /not a string/],
    ['when empty', { ...base, when: [] }, /leave it out/],
    ['when undefined', { ...base, when: undefined }, /leave it out/],
    ['when null', { ...base, when: null }, /leave it out/],
    ['confirm without remember', { ...base, effect: 'confirm' }, /remember/],
    ['redact without patterns', redact, /patterns/],
    ['redact with no patterns', { ...redact, patterns: [] }, /patterns/],
    ['redact without a name', { ...redact, patterns: [{ regex: 'a' }] }, /needs a name/],
    ['redact invalid', { ...redact, patterns: [{ name: 'a', regex: `(${SECRET}` }] }, /invalid pattern/],
    ['redact empty match', { ...redact, patterns: [{ name: 'a', regex: 'a*' }] }, /empty string/],
  ];
  it.each(rows)('%s', (_name, input, message) => {
    const error = errorOf(policy([loose(input)]));
    expect(error.message).toMatch(message);
    expect(error.message.toLowerCase()).not.toContain(SECRET);
    expect(error.condition).toBeUndefined();
  });

  const ok = when('a', equals(1));
  const conditions: readonly (readonly [string, 'allow' | 'deny', unknown, RegExp])[] = [
    ['not an object', 'allow', 'x', /must be an object/],
    ['unknown key', 'allow', { ...ok, allow_empty: true }, /unknown key/],
    ['optional missing', 'allow', { ...ok, optional: undefined }, /optional/],
    ['allowEmpty missing', 'allow', { ...ok, allowEmpty: undefined }, /allow_empty/],
    ['path invalid', 'allow', when(`${SECRET}..x`, equals(1)), /invalid path/],
    ['path filter', 'allow', when('a[?(@.b)]', equals(1)), /invalid path/],
    ['path not text', 'allow', { ...ok, path: 1 }, /invalid path/],
    ['operator missing', 'allow', { ...ok, operator: undefined }, /no operator/],
    ['operator unknown', 'allow', { ...ok, operator: { op: 'eq', value: 1 } }, /unknown operator/],
    ['regex invalid', 'allow', when('a', regex(`(${SECRET}`)), /invalid pattern/],
    ['in empty', 'allow', when('a', isIn()), /must have an entry/],
    ['optional in deny', 'deny', when('a', equals(1), { optional: true }), /optional cannot be used/],
    ['allow_empty without a wildcard', 'allow', when('a', equals(1), { allowEmpty: true }), /needs a path with/],
    ['exists with a wildcard', 'allow', when('a[*]', exists(true)), /exists cannot be used/],
    ['exists with optional', 'allow', when('a', exists(true), { optional: true }), /exists cannot be combined/],
    ['fs_path in deny', 'deny', when('a', fsPath()), /require rule/],
    ['sql in deny', 'deny', when('a', sql()), /require rule/],
  ];
  it.each(conditions)('condition: %s', (_name, effect, condition, message) => {
    const error = errorOf(policy([loose({ ...base, effect, when: [ok, condition] })]));
    expect(error.message).toMatch(message);
    expect(error.message).toMatch(/^rule r, condition 2: /);
    expect(error.message).not.toContain(SECRET);
    expect(error).toMatchObject({ rule: 'r', condition: 1 });
  });

  it.each(['deny', 'confirm'] as const)('fs_path, sql and optional are errors in %s', (effect) => {
    for (const condition of [when('a', fsPath()), when('a', sql()), when('a', equals(1), { optional: true })]) {
      expect(() => compilePolicy(policy([rule(effect, 'r', [condition])]))).toThrow(PolicyCompileError);
    }
  });

  it('rejects duplicate ids', () => {
    expect(errorOf(policy([rule('allow', 'a'), rule('deny', 'a')])).message).toBe(
      'rule a: this id is used more than once',
    );
  });

  it('rejects bad defaults and a bad rule list', () => {
    expect(errorOf(null).message).toMatch(/defaults/);
    expect(errorOf({ rules: [] }).message).toMatch(/defaults/);
    expect(errorOf({ rules: [], defaults: { action: 'ask', remember: 'none' } }).message).toMatch(/action/);
    expect(errorOf({ rules: [], defaults: { action: 'deny' } }).message).toMatch(/remember/);
    expect(errorOf({ rules: {}, defaults: { action: 'deny', remember: 'none' } }).message).toMatch(/list/);
  });

  it('hides unexpected errors', () => {
    const condition = Object.defineProperty({ ...ok }, 'operator', {
      enumerable: true,
      get: () => {
        throw new Error(SECRET);
      },
    });
    expect(errorOf(policy([loose({ ...base, when: [condition] })])).message).toBe(
      'rule r, condition 1: the condition cannot be compiled',
    );
  });

  it('accepts a whole config and sorts the rules by code units', () => {
    const rules = [rule('allow', 'b'), rule('allow', 'a1'), rule('allow', 'a-1')];
    expect(compilePolicy(makeConfig({ rules })).rules.map(({ id }) => id)).toEqual(['a-1', 'a1', 'b']);
  });
});

describe('hash', () => {
  const rules = [
    rule('allow', 'a', [when('x', isIn(1, 'b')), when('y[*]', maxLength(3), { allowEmpty: true })], { reason: 'why' }),
    rule('confirm', 'b', [when('u', url('a.example'))], { remember: 'session' }),
    rule('require', 'c', [when('p', fsPath('/w', ['*.key'])), when('q', sql(), { optional: true })]),
    loose({ ...redact, id: 'd', patterns: [{ name: 'mail', regex: 'a@b' }] }),
  ];
  const hash = (list: readonly RuleConfig[], ...rest: [('deny' | 'confirm')?, ('none' | 'session')?]) =>
    createPolicyEngine(policy(list, ...rest)).hash;

  it('is stable', () => {
    expect(hash(rules)).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(hash([...rules].reverse())).toBe(hash(rules));
    // The order of the keys does not matter either.
    const reversedKeys = rules.map((r) => Object.fromEntries(Object.entries(r).reverse()) as unknown as RuleConfig);
    expect(hash(reversedKeys)).toBe(hash(rules));
  });

  it('changes with everything that can change a result', () => {
    const changed = (index: number, change: Record<string, unknown>) =>
      hash(rules.map((r, i) => (i === index ? loose({ ...r, ...change }) : r)));
    const x = when('x', isIn(1, 'b'));
    const y = when('y[*]', maxLength(3), { allowEmpty: true });
    const hashes = [
      hash(rules),
      hash(rules, 'deny'),
      hash(rules, 'confirm', 'none'),
      hash(rules.slice(1)),
      hash([]),
      changed(0, { id: 'z' }),
      changed(0, { effect: 'deny' }),
      changed(0, { reason: 'other' }),
      changed(0, { tools: ['srv.*'] }),
      changed(0, { when: [x] }),
      changed(0, { when: [{ ...x, path: 'z' }, y] }),
      changed(0, { when: [{ ...x, optional: true }, y] }),
      changed(0, { when: [x, { ...y, allowEmpty: false }] }),
      changed(0, { when: [when('x', isIn('1', 'b')), y] }),
      changed(0, { when: [when('x', notIn(1, 'b')), y] }),
      changed(1, { remember: 'none' }),
      changed(1, { when: [when('u', { op: 'url', check: { hosts: ['a.example'], ports: 'any' } })] }),
      changed(2, { when: [when('p', fsPath('/w')), when('q', sql(), { optional: true })] }),
      changed(3, { patterns: [{ name: 'mail', regex: 'a@c' }] }),
    ];
    expect(new Set(hashes).size).toBe(hashes.length);
  });

  it('does not follow later changes of the input', async () => {
    const values = ['main'];
    const tools = ['srv.tool'];
    const list = [loose({ ...base, effect: 'deny', tools, when: [when('b', { op: 'in', values })] })];
    const e = createPolicyEngine(policy(list, 'confirm'));
    const before = e.hash;
    values[0] = 'other';
    tools[0] = 'x.y';
    list.pop();
    expect((await e.evaluate('srv.tool' as never, { b: 'main' })).decision).toBe('deny');
    expect(e.hash).toBe(before);
  });
});
