/** bypass/redos: hostile patterns and inputs for policy regexes and globs (design 6.5, "Bounds"). */
import { describe, expect, it } from 'vitest';

import type { Decision } from '../../../src/contracts/types.ts';
import { decisionFor, GRANTS, RESTRICTIONS, singleRule, TOOL, usePolicies } from './support.ts';
import type { Effect } from './support.ts';

const policies = usePolicies();

/** Far above the linear time, far below what a backtracking engine needs. */
const GENEROUS_MS = 10_000;
const LIMIT = 65_536;

async function timed(yaml: string, text: string, decision: Decision): Promise<void> {
  const opened = await policies.open(yaml);
  const start = performance.now();
  await opened.expectDecision(decision, { text });
  expect(performance.now() - start).toBeLessThan(GENEROUS_MS);
}

const rule = (effect: Effect, operator: string): string => singleRule(effect, [`{ path: text, ${operator} }`]);

describe('catastrophic patterns finish in linear time', () => {
  const input = `${'a'.repeat(LIMIT - 1)}!`;
  it.each([
    'regex: "(a+)+"',
    'regex: "(a*)*b"',
    'regex: "(a|aa)+"',
    'regex: "(a|a?)+"',
    'regex: "(.*)*x"',
    'regex: "(.*a){20}"',
    'regex: "([a-zA-Z]+)*"',
    `glob: "${'*a'.repeat(30)}*b"`,
    `glob: "${'**a'.repeat(30)}**b"`,
    `glob: "${'?*'.repeat(30)}b"`,
  ])('%s', async (operator) => {
    await timed(rule('allow', operator), input, 'deny');
    await timed(rule('require', operator), input, 'deny');
    await timed(rule('deny', operator), input, 'allow');
  });

  it('the same patterns still match what they should', async () => {
    await timed(rule('deny', 'regex: "(a+)+!"'), input, 'deny');
    await timed(rule('confirm', `glob: "${'*a'.repeat(30)}*!"`), input, 'confirm');
  });
});

describe('patterns that RE2 does not have are config errors', () => {
  it.each([
    ['backreference', '(a+)\\1'],
    ['named backreference', '(?P<x>a)\\k<x>'],
    ['lookahead', '(?=a)a'],
    ['negative lookahead', '(?!main).*'],
    ['lookbehind', '(?<=a)b'],
    ['negative lookbehind', '(?<!a)b'],
    ['atomic group', '(?>a+)'],
    ['unclosed group', '(a'],
    ['repeat over the limit', 'a{1001}'],
    ['nested repeats over the limit', '((a{100}){100}){100}'],
  ])('%s', async (_name, pattern) => {
    for (const effect of ['allow', 'require', 'deny', 'confirm'] as const) {
      for (const operator of ['regex', 'not_regex']) {
        await policies.expectInvalid(rule(effect, `${operator}: '${pattern}'`), undefined, { text: 'a' });
      }
    }
  });
});

describe('pattern length', () => {
  it.each(['regex', 'not_regex', 'glob', 'not_glob'])('%s: 1024 characters load, 1025 do not', async (operator) => {
    await policies.open(rule('deny', `${operator}: "${'a'.repeat(1024)}"`));
    await policies.expectInvalid(rule('deny', `${operator}: "${'a'.repeat(1025)}"`), undefined, { text: 'a' });
  });
});

describe('input length', () => {
  const atLimit = [
    ['ASCII', 'a'.repeat(LIMIT)],
    ['two-byte characters', '\u00e9'.repeat(LIMIT / 2)],
    ['four-byte characters', '\u{1f600}'.repeat(LIMIT / 4)],
  ] as const;

  it.each(atLimit)('%s: the limit counts UTF-8 bytes', async (_name, text) => {
    for (const operator of ['regex: "(?s).*"', 'glob: "**"']) {
      for (const effect of GRANTS) {
        const opened = await policies.open(rule(effect, operator));
        await opened.expectDecision('allow', { text });
        await opened.expectDecision('deny', { text: `${text}a` });
      }
    }
  });

  it.each(atLimit)('%s: padding does not carry a value past a rule', async (_name, text) => {
    const operators = [
      'regex: main',
      'not_regex: "(?s).*"',
      'glob: main',
      'not_glob: "**"',
      'equals: main',
      'not_equals: main',
    ];
    for (const operator of operators) {
      for (const effect of RESTRICTIONS) {
        const opened = await policies.open(rule(effect, operator));
        await opened.expectDecision(decisionFor(effect, true), { text: `${text}a` });
      }
      for (const effect of GRANTS) {
        const opened = await policies.open(rule(effect, operator));
        await opened.expectDecision('deny', { text: `${text}a` });
      }
    }
  });

  it('text that grows over the limit while folding is unclear', async () => {
    // U+FDFA has 3 bytes. Its NFKC form has 33.
    const text = '\ufdfa'.repeat(20_000);
    for (const operator of ['equals: main', 'glob: main']) {
      for (const effect of RESTRICTIONS) await timed(rule(effect, operator), text, effect);
    }
    await timed(rule('require', 'not_glob: main'), text, 'deny');
  });

  it('a long run of combining marks does not stall the fold', async () => {
    // NFKC turns U+FF9E and U+FF9F into combining marks, although they are letters.
    for (const text of [
      `a${'\u0301\u0316'.repeat(16_000)}`,
      `a${'\u0301\uff9e'.repeat(10_900)}`,
      `a${'\uff9e\uff9f'.repeat(10_900)}`,
    ]) {
      await timed(rule('deny', 'equals: main'), text, 'deny');
      await timed(rule('require', 'not_equals: main'), text, 'deny');
    }
  });

  it('many glob rules on one long text share the work of folding it', async () => {
    const rules = Array.from(
      { length: 100 },
      (_, i) =>
        `  - { id: r${String(i)}, effect: deny, tools: ["${TOOL}"], when: [{ path: branch, glob: "main${String(i)}*" }] }`,
    );
    const { expectDecision } = await policies.open(`version: 1\nrules:\n${rules.join('\n')}\n`);
    const start = performance.now();
    for (const text of ['\u0390'.repeat(32_700), 'a\u0301\u0316'.repeat(13_000)]) {
      await expectDecision('confirm', { branch: text });
    }
    expect(performance.now() - start).toBeLessThan(10_000);
  });

  it('a long text in a script with combining marks is not unclear', async () => {
    const { expectDecision } = await policies.open(singleRule('deny', ['{ path: branch, glob: "main*" }']));
    for (const text of [
      '\u0e17\u0e35\u0e48\u0e19\u0e35\u0e48'.repeat(3_600),
      '\u0939\u093f\u0928\u094d\u0926\u0940 '.repeat(2_900),
    ]) {
      await expectDecision(decisionFor('deny', false), { branch: text });
    }
  });
});
