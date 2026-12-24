/** bypass/wildcards: the tables of design 6.5 for every effect. */
import { describe, expect, it } from 'vitest';

import type { JsonObject } from '../../../src/contracts/types.ts';
import { decisionFor, GRANTS, RESTRICTIONS, singleRule, usePolicies } from './support.ts';

const policies = usePolicies();

const NEGATED = ['not_equals: dev', 'not_in: [dev]', 'not_glob: "dev*"', 'not_regex: "dev.*"'];
const POSITIVE = [
  'equals: main',
  'in: [main]',
  'glob: "main*"',
  'regex: "main.*"',
  'range: { min: 1 }',
  'max_length: 4',
];

/** Arguments for `targets[*].name` that a server may read as "everything". */
const MISSING: readonly (readonly [string, JsonObject])[] = [
  ['the array is omitted', {}],
  ['the array is empty', { targets: [] }],
  ['the only element has no leaf', { targets: [{}] }],
  ['one element of several has no leaf', { targets: [{ name: 'dev' }, { other: 1 }, { name: 'dev' }] }],
];

describe('deny and confirm: a missing value matches a negated operator', () => {
  for (const effect of RESTRICTIONS) {
    for (const operator of NEGATED) {
      it.each(MISSING)(`${effect} ${operator}: %s`, async (_name, args) => {
        await policies.expectHolds(effect, `{ path: "targets[*].name", ${operator} }`, args, true);
      });
    }

    it(`${effect} not_in does not match if every element is listed`, async () => {
      const args = { targets: [{ name: 'dev' }, { name: 'dev' }] };
      await policies.expectHolds(effect, '{ path: "targets[*].name", not_in: [dev] }', args, false);
    });

    it.each([[{}], [{ targets: [] }]])(`${effect} not_in on a list of scalars: %j`, async (args) => {
      await policies.expectHolds(effect, '{ path: "targets[*]", not_in: [dev] }', args, true);
    });

    it(`${effect} not_in on a plain path matches an omitted value`, async () => {
      await policies.expectHolds(effect, '{ path: branch, not_in: [dev] }', {}, true);
    });
  }
});

describe('deny and confirm: a missing value does not match a positive operator', () => {
  for (const effect of RESTRICTIONS) {
    it.each(POSITIVE)(`${effect} %s`, async (operator) => {
      const opened = await policies.open(singleRule(effect, [`{ path: "targets[*].name", ${operator} }`]));
      for (const args of [{}, { targets: [] }, { targets: [{}] }]) {
        await opened.expectDecision('allow', args);
      }
    });
  }
});

describe('deny and confirm: one matching or unclear element is enough', () => {
  for (const effect of RESTRICTIONS) {
    it.each<[string, JsonObject]>([
      ['first', { targets: [{ name: 'main' }, { name: 'dev' }] }],
      ['last', { targets: [{ name: 'dev' }, { name: 'dev' }, { name: 'main' }] }],
      ['after a missing leaf', { targets: [{}, { name: 'main' }] }],
      ['null leaf', { targets: [{ name: 'dev' }, { name: null }] }],
      ['number leaf', { targets: [{ name: 'dev' }, { name: 7 }] }],
      ['nested array leaf', { targets: [{ name: ['main'] }] }],
      ['null element', { targets: [{ name: 'dev' }, null] }],
      ['string element', { targets: ['main'] }],
      ['array element', { targets: [[{ name: 'main' }]] }],
      ['string in place of the array', { targets: 'main' }],
      ['object in place of the array', { targets: { 0: { name: 'main' }, length: 1 } }],
      ['null in place of the array', { targets: null }],
    ])(`${effect} equals: %s`, async (_name, args) => {
      await policies.expectHolds(effect, '{ path: "targets[*].name", equals: main }', args, true);
    });
  }
});

describe('allow and require: every element must pass and there must be one', () => {
  for (const effect of GRANTS) {
    for (const operator of [...NEGATED, ...POSITIVE]) {
      it(`${effect} ${operator} fails for every missing form`, async () => {
        const opened = await policies.open(singleRule(effect, [`{ path: "targets[*].name", ${operator} }`]));
        for (const [, args] of MISSING) await opened.expectDecision('deny', args);
      });
    }

    it.each<[string, JsonObject]>([
      ['one bad element among good ones', { targets: [{ name: 'dev' }, { name: 'main' }, { name: 'dev' }] }],
      ['null element', { targets: [{ name: 'dev' }, null] }],
      ['wrong type', { targets: [{ name: 'dev' }, { name: 1 }] }],
      ['no array', { targets: { name: 'dev' } }],
    ])(`${effect} equals: %s`, async (_name, args) => {
      await policies.expectHolds(effect, '{ path: "targets[*].name", equals: dev }', args, false);
    });

    it(`${effect} holds if every element passes`, async () => {
      const args = { targets: [{ name: 'dev' }, { name: 'dev' }] };
      await policies.expectHolds(effect, '{ path: "targets[*].name", equals: dev }', args, true);
    });
  }
});

describe('the flag table of design 6.5', () => {
  const rows: readonly (readonly [JsonObject, boolean, boolean, boolean])[] = [
    // arguments, plain, optional, allow_empty
    [{}, false, true, false],
    [{ files: [] }, false, false, true],
    [{ files: [{ path: '/work/site/a' }, { other: 1 }] }, false, false, false],
    [{ files: 'x' }, false, false, false],
    [{ files: null }, false, false, false],
    [{ files: [{ path: '/work/site/a' }] }, true, true, true],
  ];
  const flags = ['', ', optional: true', ', allow_empty: true'];
  for (const effect of GRANTS) {
    it.each(rows)(`${effect}: %j`, async (args, ...expected) => {
      for (const [i, holds] of expected.entries()) {
        const condition = `{ path: "files[*].path", glob: "/work/site/**"${flags[i] ?? ''} }`;
        await policies.expectHolds(effect, condition, args, holds);
      }
    });
  }

  it.each(RESTRICTIONS)('%s with allow_empty excuses only the empty array', async (effect) => {
    const condition = '{ path: "targets[*]", not_in: [dev], allow_empty: true }';
    await policies.expectHolds(effect, condition, { targets: [] }, false);
    await policies.expectHolds(effect, condition, {}, true);
    await policies.expectHolds(effect, condition, { targets: ['main'] }, true);
    await policies.expectHolds(effect, condition, { targets: null }, true);
  });

  it.each(RESTRICTIONS)('%s with optional is a config error', async (effect) => {
    const yaml = singleRule(effect, ['{ path: branch, not_in: [dev], optional: true }']);
    const issues = await policies.expectInvalid(yaml, undefined, { branch: 'main' });
    expect(issues[0]?.path).toContain('optional');
  });
});

describe('plain paths', () => {
  const wrongTypes: readonly JsonObject[] = [
    { branch: null },
    { branch: 1 },
    { branch: true },
    { branch: ['main'] },
    { branch: { name: 'main' } },
  ];
  it.each(wrongTypes)('a wrong type never grants: %j', async (args) => {
    for (const operator of ['equals: main', 'not_equals: dev', 'glob: "**"', 'not_glob: dev', 'regex: ".*"']) {
      for (const effect of GRANTS) await policies.expectHolds(effect, `{ path: branch, ${operator} }`, args, false);
      for (const effect of RESTRICTIONS)
        await policies.expectHolds(effect, `{ path: branch, ${operator} }`, args, true);
    }
  });

  it('several wildcards apply the rules at each level', async () => {
    const condition = '{ path: "a[*].b[*]", not_in: [dev] }';
    const suspicious: readonly JsonObject[] = [
      {},
      { a: [] },
      { a: [{}] },
      { a: [{ b: [] }] },
      { a: [{ b: ['dev'] }, { b: [] }] },
      { a: [{ b: ['dev'] }, { b: ['dev', 'main'] }] },
    ];
    for (const effect of RESTRICTIONS) {
      const opened = await policies.open(singleRule(effect, [condition]));
      for (const args of suspicious) await opened.expectDecision(decisionFor(effect, true), args);
      await opened.expectDecision('allow', { a: [{ b: ['dev'] }, { b: ['dev'] }] });
    }
  });

  it('more elements than the traversal limit are unclear, even if all seen elements are fine', async () => {
    const args = { targets: Array.from({ length: 100_001 }, () => 1) };
    await policies.expectHolds('require', '{ path: "targets[*]", equals: 1 }', args, false);
    await policies.expectHolds('deny', '{ path: "targets[*]", equals: 2 }', args, true);
  });
});
