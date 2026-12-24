/** The order of the rules in the file changes nothing (design 6.4). */
import { describe, expect, it } from 'vitest';

import type { Decision, JsonObject } from '../../../src/contracts/types.ts';
import { usePolicies } from './support.ts';

const policies = usePolicies();

function permutations<T>(items: readonly T[]): T[][] {
  if (items.length < 2) return [[...items]];
  return items.flatMap((item, i) =>
    permutations([...items.slice(0, i), ...items.slice(i + 1)]).map((rest) => [item, ...rest]),
  );
}

const file = (rules: readonly string[]): string =>
  ['version: 1', 'defaults: { action: deny }', 'rules:', ...rules.map((rule) => `  - ${rule}`), ''].join('\n');

const RULES = {
  allow: '{ id: m-allow, effect: allow, tools: ["srv.*"], reason: allowed }',
  allow2: '{ id: a-allow, effect: allow, tools: ["*"], reason: allowed too }',
  deny: '{ id: z-deny, effect: deny, tools: ["srv.*"], when: [{ path: branch, equals: main }], reason: no main }',
  require:
    '{ id: k-require, effect: require, tools: ["srv.tool"], when: [{ path: draft, equals: true }], reason: draft }',
  confirm: '{ id: b-confirm, effect: confirm, tools: ["srv.*"], when: [{ path: force, equals: true }], reason: ask }',
};

describe('every order of the rules', () => {
  const calls: readonly (readonly [JsonObject, Decision, string])[] = [
    [{ branch: 'dev', draft: true }, 'allow', 'a-allow'],
    [{ branch: 'dev', draft: true, force: true }, 'confirm', 'b-confirm'],
    [{ branch: 'dev', force: true }, 'deny', 'k-require'],
    [{ branch: 'main', draft: true, force: true }, 'deny', 'z-deny'],
    [{ branch: 'main' }, 'deny', 'z-deny'],
    [{}, 'deny', 'k-require'],
  ];

  it('gives the same result, reason, trace and hash', async () => {
    const orders = permutations(Object.values(RULES));
    expect(orders).toHaveLength(120);
    const first = await policies.open(file(orders[0] ?? []));
    const expected = [];
    for (const [args, decision, decidedBy] of calls) {
      const result = await first.expectDecision(decision, args);
      expect(result.decidedBy).toBe(decidedBy);
      expected.push(result);
    }
    for (const order of orders) {
      const opened = await policies.open(file(order));
      expect(opened.engine.hash).toBe(first.engine.hash);
      expect(opened.engine.outlook('srv.tool' as never)).toBe('conditional');
      for (const [i, [args, decision]] of calls.entries()) {
        expect(await opened.expectDecision(decision, args)).toEqual(expected[i]);
      }
    }
  });
});

describe('precedence', () => {
  it('a broad allow does not disable a deny, before or after it', async () => {
    for (const order of permutations([RULES.allow, RULES.allow2, '{ id: d, effect: deny, tools: [srv.tool] }'])) {
      const result = await (await policies.open(file(order))).expectDecision('deny', { draft: true });
      expect(result.decidingRules).toEqual(['d']);
      expect(result.matched).toEqual(['a-allow', 'd', 'm-allow']);
    }
  });

  it('a satisfied require rule never grants access by itself', async () => {
    const opened = await policies.open(file([RULES.require]));
    const result = await opened.expectDecision('deny', { draft: true });
    expect(result.decidingRules).toEqual(['default']);
  });

  it('one satisfied require rule does not stand in for another', async () => {
    const other = '{ id: c-require, effect: require, tools: ["srv.*"], when: [{ path: owner, equals: acme }] }';
    for (const order of permutations([RULES.allow, RULES.require, other])) {
      const opened = await policies.open(file(order));
      await opened.expectDecision('allow', { draft: true, owner: 'acme' });
      const one = await opened.expectDecision('deny', { draft: true });
      expect(one.decidingRules).toEqual(['c-require']);
      const both = await opened.expectDecision('deny', {});
      expect(both.decidingRules).toEqual(['c-require', 'k-require']);
    }
  });

  it('every matching confirm rule is listed, whatever the order', async () => {
    const rules = [
      '{ id: c2, effect: confirm, tools: ["srv.*"], remember: session }',
      '{ id: c1, effect: confirm, tools: ["*"], remember: none, reason: one }',
      '{ id: c10, effect: confirm, tools: [srv.tool] }',
      RULES.allow,
    ];
    for (const order of permutations(rules)) {
      const result = await (await policies.open(file(order))).expectDecision('confirm', {});
      expect(result.confirmRules).toEqual([
        { id: 'c1', remember: 'none', reason: 'one' },
        { id: 'c10', remember: 'none' },
        { id: 'c2', remember: 'session' },
      ]);
      expect(result.decidingRules).toEqual(['c1', 'c10', 'c2']);
    }
  });

  it('the order of conditions does not change a decision with unclear values', async () => {
    const conditions = [
      '{ path: a, equals: x }',
      '{ path: b, not_equals: x }',
      '{ path: "c[*]", glob: "x*" }',
      '{ path: d, regex: "x+" }',
    ];
    const samples: readonly JsonObject[] = [
      { a: 'x', b: 1, c: ['x'], d: 'x' },
      { a: 1, b: 'x', c: null, d: 'x' },
      { a: null, c: [null], d: [] },
      { a: 'y', b: null, c: 'x', d: 1 },
    ];
    for (const effect of ['allow', 'require', 'deny', 'confirm']) {
      for (const args of samples) {
        const seen = new Set<Decision>();
        for (const order of permutations(conditions)) {
          const rule = `{ id: r, effect: ${effect}, tools: ["srv.*"], when: [${order.join(', ')}] }`;
          const { engine } = await policies.open(file(effect === 'allow' ? [rule] : [RULES.allow, rule]));
          seen.add((await engine.evaluate('srv.tool' as never, args)).decision);
        }
        expect(seen.size).toBe(1);
        if (effect === 'allow' || effect === 'require') expect([...seen]).toEqual(['deny']);
      }
    }
  });
});
