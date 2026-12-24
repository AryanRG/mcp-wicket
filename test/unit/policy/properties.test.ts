/** Property tests (design 8.2). A small independent model checks the conditions and the precedence. */
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';

import type { ConditionConfig, Operator, RuleConfig, Scalar } from '../../../src/contracts/config.ts';
import type { Decision, PolicyResult } from '../../../src/contracts/types.ts';
import { createPolicyEngine } from '../../../src/policy/index.ts';
import type { ConditionValidators, PolicyInput, Verdict } from '../../../src/policy/index.ts';
import { engine, holds, hostile, policy, TOOL, toolId } from './support.ts';

const RUNS = { numRuns: 1_000 };
const STRICTNESS: Readonly<Record<Decision, number>> = { allow: 0, confirm: 1, deny: 2 };

// Generators. The alphabets are small, so rules and arguments meet often.

const TEXTS = ['dev', 'DEV', 'main', 'Main', 'a/b', 'A/B', '', 'de\u200bv'];
const scalar: fc.Arbitrary<Scalar> = fc.constantFrom<Scalar>(...TEXTS.slice(0, 7), 0, 1, 2, true, false, null);
const leaf = fc.oneof(
  { weight: 6, arbitrary: scalar },
  { weight: 1, arbitrary: fc.constantFrom<unknown>(TEXTS[7], undefined, NaN, {}, []) },
);
const inner = fc.oneof(
  leaf,
  fc.array(leaf, { maxLength: 3 }),
  fc.dictionary(fc.constantFrom('x', 'y'), fc.oneof(leaf, fc.array(leaf, { maxLength: 2 })), { maxKeys: 2 }),
);
const argsArb = fc.dictionary(fc.constantFrom('x', 'y', 'z'), fc.oneof(inner, fc.array(inner, { maxLength: 3 })), {
  maxKeys: 3,
});

const GLOBS = ['dev', 'd*', '*', '**', 'a/*', '???'];
const REGEXES = ['dev', '(?i)dev', 'd.*', 'main|dev'];
const valueOperator: fc.Arbitrary<Operator> = fc.oneof(
  fc.record({ op: fc.constantFrom('equals', 'not_equals'), value: scalar }),
  fc.record({ op: fc.constantFrom('in', 'not_in'), values: fc.array(scalar, { minLength: 1, maxLength: 3 }) }),
  fc.record({ op: fc.constantFrom('glob', 'not_glob'), pattern: fc.constantFrom(...GLOBS) }),
  fc.record({ op: fc.constantFrom('regex', 'not_regex'), pattern: fc.constantFrom(...REGEXES) }),
  fc.constantFrom<Operator>({ op: 'range', min: 1 }, { op: 'range', max: 1 }, { op: 'range', min: 1, max: 1 }),
  fc.record({ op: fc.constant('max_length'), value: fc.constantFrom(0, 1, 3) }),
  fc.constant<Operator>({ op: 'url', check: { hosts: ['h.example'] } }),
);
const existsOperator: fc.Arbitrary<Operator> = fc.record({ op: fc.constant('exists'), value: fc.boolean() });

const PLAIN_PATHS = ['x', 'y', 'x.y', 'x[0]', 'x[1].y'];
const WILDCARD_PATHS = ['x[*]', 'x[*].y', 'x[*][*]', 'x[*].y[*]', 'x.y[*]'];

function conditionArb(grant: boolean): fc.Arbitrary<ConditionConfig> {
  const optional = grant ? fc.boolean() : fc.constant(false);
  return fc.oneof(
    {
      weight: 1,
      arbitrary: fc.record({
        path: fc.constantFrom(...PLAIN_PATHS),
        optional: fc.constant(false),
        allowEmpty: fc.constant(false),
        operator: existsOperator,
      }),
    },
    {
      weight: 4,
      arbitrary: fc.record({
        path: fc.constantFrom(...PLAIN_PATHS),
        optional,
        allowEmpty: fc.constant(false),
        operator: valueOperator,
      }),
    },
    {
      weight: 4,
      arbitrary: fc.record({
        path: fc.constantFrom(...WILDCARD_PATHS),
        optional,
        allowEmpty: fc.boolean(),
        operator: valueOperator,
      }),
    },
  );
}

const SELECTORS = ['srv.tool', 'srv.*', '*', 'srv.other', 'other.*'];
const SELECTING = new Set(['srv.tool', 'srv.*', '*']);

function ruleArb(effect: 'allow' | 'deny' | 'require' | 'confirm'): fc.Arbitrary<RuleConfig> {
  const grant = effect === 'allow' || effect === 'require';
  const common = {
    id: fc.stringMatching(/^[a-c][a-c0-1-]{0,3}$/),
    tools: fc.array(fc.constantFrom(...SELECTORS), { minLength: 1, maxLength: 2 }),
    when: fc.array(conditionArb(grant), { minLength: 1, maxLength: 3 }),
    reason: fc.constantFrom('one', 'two'),
  };
  const required = { requiredKeys: ['id', 'effect', 'tools'] as ('id' | 'effect' | 'tools')[] };
  if (effect !== 'confirm') return fc.record({ ...common, effect: fc.constant(effect) }, required);
  return fc.record(
    { ...common, effect: fc.constant(effect), remember: fc.constantFrom('none', 'session') },
    { requiredKeys: ['id', 'effect', 'tools', 'remember'] },
  );
}
const redactArb: fc.Arbitrary<RuleConfig> = fc.record({
  id: fc.stringMatching(/^[a-c][a-c0-1-]{0,3}$/),
  effect: fc.constant('redact'),
  tools: fc.array(fc.constantFrom(...SELECTORS), { minLength: 1, maxLength: 2 }),
  patterns: fc.constant([{ name: 'n', regex: 'x' }]),
});
const rulesArb = fc.uniqueArray(
  fc.oneof(ruleArb('allow'), ruleArb('deny'), ruleArb('require'), ruleArb('confirm'), redactArb),
  { selector: (r) => r.id, maxLength: 6 },
);
const policyArb: fc.Arbitrary<PolicyInput> = fc.record({
  defaults: fc.record({
    action: fc.constantFrom('allow', 'confirm', 'deny'),
    remember: fc.constantFrom('none', 'session'),
  }),
  rules: rulesArb,
});

/** A stub that gives all three answers, so url conditions take part. */
const URL_ANSWERS: Readonly<Record<string, Verdict>> = { dev: 'pass', main: 'fail' };
const validators: ConditionValidators = { url: (value) => URL_ANSWERS[value] ?? 'unclear' };

const evaluate = (input: PolicyInput, args: unknown): Promise<PolicyResult> =>
  createPolicyEngine(input, { validators }).evaluate(toolId(TOOL), hostile(args));

// The model. It shares no code with src/policy. It expands a path into all of its ends at once and
// uses lookup tables or plain comparisons for the operators.

type End = { value: unknown } | 'absent' | 'leaf' | 'empty' | 'unclear';

function ends(path: string, root: unknown): End[] {
  const steps = path.match(/[a-z]+|\d+|\*/g) ?? [];
  let states: { at: unknown; inside: boolean }[] = [{ at: root, inside: false }];
  const out: End[] = [];
  for (const step of steps) {
    const next: typeof states = [];
    for (const { at, inside } of states) {
      const wantsArray = step === '*' || /^\d/.test(step);
      if (typeof at !== 'object' || at === null || Array.isArray(at) !== wantsArray) {
        out.push('unclear');
      } else if (step === '*') {
        const items = at as unknown[];
        if (items.length === 0) out.push('empty');
        for (const item of items) next.push({ at: item, inside: true });
      } else if (Object.keys(at).includes(step)) {
        next.push({ at: (at as Record<string, unknown>)[step], inside });
      } else {
        out.push(inside ? 'leaf' : 'absent');
      }
    }
    states = next;
  }
  for (const { at } of states) out.push(at === undefined || Number.isNaN(at) ? 'unclear' : { value: at });
  return out;
}

const GLOB_TABLE: Readonly<Record<string, (text: string) => boolean>> = {
  dev: (t) => t === 'dev',
  'd*': (t) => t.startsWith('d') && !t.includes('/'),
  '*': (t) => !t.includes('/'),
  '**': () => true,
  'a/*': (t) => t.startsWith('a/') && t.split('/').length === 2,
  '???': (t) => t.length === 3 && !t.includes('/'),
};
const REGEX_TABLE: Readonly<Record<string, (text: string) => boolean>> = {
  dev: (t) => t === 'dev',
  '(?i)dev': (t) => t.toLowerCase() === 'dev',
  'd.*': (t) => t.startsWith('d'),
  'main|dev': (t) => t === 'main' || t === 'dev',
};

/** The positive form of the operator. Undefined means unclear. */
function positive(operator: Operator, value: unknown, fold: boolean): boolean | undefined {
  if (typeof value === 'string' && value.includes('\u200b')) return undefined;
  const texts = (text: string): string[] => (fold ? [text, text.toLowerCase()] : [text]);
  switch (operator.op) {
    case 'equals':
    case 'not_equals':
    case 'in':
    case 'not_in': {
      const list = 'values' in operator ? operator.values : [operator.value];
      const kind = (item: unknown): string => (item === null ? 'null' : typeof item);
      if (typeof value === 'object' && value !== null) return undefined;
      if (!list.some((item) => kind(item) === kind(value))) return undefined;
      return list.some(
        (item) =>
          item === value ||
          (fold && typeof item === 'string' && typeof value === 'string' && item.toLowerCase() === value.toLowerCase()),
      );
    }
    case 'glob':
    case 'not_glob':
      return typeof value === 'string' ? texts(value).some((t) => GLOB_TABLE[operator.pattern]?.(t)) : undefined;
    case 'regex':
    case 'not_regex':
      return typeof value === 'string' ? REGEX_TABLE[operator.pattern]?.(value) : undefined;
    case 'range':
      if (typeof value !== 'number') return undefined;
      return (
        !(operator.min !== undefined && value < operator.min) && !(operator.max !== undefined && value > operator.max)
      );
    case 'max_length':
      return typeof value === 'string' || Array.isArray(value) ? value.length <= operator.value : undefined;
    case 'url':
      return value === 'dev' ? true : value === 'main' ? false : undefined;
    default:
      throw new Error('not in the model');
  }
}

function modelHolds(condition: ConditionConfig, grant: boolean, args: unknown): boolean {
  const { operator } = condition;
  const found = ends(condition.path, args);
  if (operator.op === 'exists') {
    const [end] = found;
    return end === 'unclear' ? !grant : (end !== 'absent') === operator.value;
  }
  const negated = operator.op.startsWith('not_');
  const each = found.map((end): boolean => {
    if (end === 'unclear') return !grant;
    if (end === 'empty' && condition.allowEmpty) return grant;
    if (end === 'absent' && condition.optional) return true;
    if (typeof end === 'string') return !grant && negated;
    const answer = positive(operator, end.value, grant === negated);
    return answer === undefined ? !grant : answer !== negated;
  });
  return grant ? each.every(Boolean) : each.some(Boolean);
}

function model(input: PolicyInput, args: unknown): Omit<PolicyResult, 'trace' | 'decidedBy' | 'reason'> {
  const applicable = input.rules.filter((r) => r.tools.some((selector) => SELECTING.has(selector)));
  const ids = (list: readonly RuleConfig[]): string[] => list.map((r) => r.id).sort();
  const holding = applicable.filter(
    (r) =>
      r.effect === 'redact' ||
      (r.when ?? []).every((c) => modelHolds(c, r.effect === 'allow' || r.effect === 'require', args)),
  );
  const of = (effect: RuleConfig['effect']): RuleConfig[] => holding.filter((r) => r.effect === effect);
  const failed = applicable.filter((r) => r.effect === 'require' && !holding.includes(r));
  const matched = ids([...holding, ...failed]);
  const result = (decision: Decision, rules: readonly RuleConfig[]) => ({
    decision,
    decidingRules: ids(rules),
    matched,
    confirmRules: [],
  });
  if (of('deny').length > 0) return result('deny', of('deny'));
  if (failed.length > 0) return result('deny', failed);
  if (of('confirm').length > 0) {
    const confirmRules = ids(of('confirm')).map((id) => {
      const found = input.rules.find((r) => r.id === id);
      if (found?.effect !== 'confirm') throw new Error('not a confirm rule');
      return { id, remember: found.remember, ...(found.reason === undefined ? {} : { reason: found.reason }) };
    });
    return { ...result('confirm', of('confirm')), confirmRules };
  }
  if (of('allow').length > 0) return result('allow', of('allow'));
  const { action, remember } = input.defaults;
  return {
    decision: action,
    decidingRules: ['default'],
    matched,
    confirmRules: action === 'confirm' ? [{ id: 'default', remember }] : [],
  };
}

describe('properties', () => {
  it('agrees with the reference model', async () => {
    const seen = new Set<string>();
    await fc.assert(
      fc.asyncProperty(policyArb, argsArb, async (input, args) => {
        const { trace, decidedBy, reason, ...rest } = await evaluate(input, args);
        expect(rest).toEqual(model(input, args));
        expect(decidedBy).toBe(rest.decidingRules[0]);
        expect(reason).toBe(input.rules.find((r) => r.id === decidedBy)?.reason);
        expect(trace.map((t) => t.rule)).toEqual(trace.map((t) => t.rule).sort());
        seen.add(rest.decision);
      }),
      { numRuns: 5_000 },
    );
    expect([...seen].sort()).toEqual(['allow', 'confirm', 'deny']);
  });

  it('agrees with the reference model on single conditions', async () => {
    const cases = fc
      .constantFrom('allow', 'require', 'deny', 'confirm')
      .chain((effect) => fc.tuple(fc.constant(effect), conditionArb(effect === 'allow' || effect === 'require')));
    await fc.assert(
      fc.asyncProperty(cases, argsArb, async ([effect, condition], args) => {
        const grant = effect === 'allow' || effect === 'require';
        expect(await holds(effect, condition, args, validators)).toBe(modelHolds(condition, grant, args));
      }),
      { numRuns: 10_000 },
    );
  });

  it('gives the same result and hash for every rule order', async () => {
    const shuffled = policyArb.chain((input) =>
      fc.tuple(
        fc.constant(input),
        fc.shuffledSubarray([...input.rules], { minLength: input.rules.length, maxLength: input.rules.length }),
      ),
    );
    await fc.assert(
      fc.asyncProperty(shuffled, argsArb, async ([input, rules], args) => {
        const other = { ...input, rules };
        expect(await evaluate(other, args)).toEqual(await evaluate(input, args));
        expect(createPolicyEngine(other).hash).toBe(createPolicyEngine(input).hash);
      }),
      RUNS,
    );
  });

  it('treats an empty array as a missing path unless allow_empty is set', async () => {
    const cases = fc
      .constantFrom('allow', 'require', 'deny', 'confirm')
      .chain((effect) => fc.tuple(fc.constant(effect), valueOperator, fc.constantFrom('x[*]', 'x[*].y', 'x[*].y[*]')));
    await fc.assert(
      fc.asyncProperty(cases, async ([effect, operator, path]) => {
        const condition = { path, optional: false, allowEmpty: false, operator };
        expect(await holds(effect, condition, { x: [] }, validators)).toBe(
          await holds(effect, condition, {}, validators),
        );
        const allowEmpty = { ...condition, allowEmpty: true };
        const grant = effect === 'allow' || effect === 'require';
        expect(await holds(effect, allowEmpty, { x: [] }, validators)).toBe(grant);
      }),
      RUNS,
    );
  });

  it('never gets looser when a deny or require rule is added', async () => {
    await fc.assert(
      fc.asyncProperty(
        policyArb,
        fc.oneof(ruleArb('deny'), ruleArb('require')),
        argsArb,
        async (input, extra, args) => {
          const before = await evaluate(input, args);
          const added = { ...extra, id: 'zz-added' };
          const after = await evaluate({ ...input, rules: [...input.rules, added] }, args);
          expect(STRICTNESS[after.decision]).toBeGreaterThanOrEqual(STRICTNESS[before.decision]);
        },
      ),
      RUNS,
    );
  });

  it('never grants access on an unclear value', async () => {
    const unclear = fc.constantFrom<unknown>(undefined, NaN, {}, 'de\ud800v', Symbol('s'), 1n, () => 'dev');
    await fc.assert(
      fc.asyncProperty(valueOperator, unclear, fc.boolean(), async (operator, value, optional) => {
        const condition = { path: 'x', optional: false, allowEmpty: false, operator };
        for (const effect of ['allow', 'require'] as const) {
          expect(await holds(effect, { ...condition, optional }, { x: value }, validators)).toBe(false);
        }
        for (const effect of ['deny', 'confirm'] as const) {
          expect(await holds(effect, condition, { x: value }, validators)).toBe(true);
        }
      }),
      RUNS,
    );
  });

  it('never throws and always returns a complete result', async () => {
    const trap = (): never => {
      throw new Error('trap');
    };
    const odd = fc.oneof(
      fc.anything({ withBigInt: true, withDate: true, withMap: true, withNullPrototype: true, withSparseArray: true }),
      argsArb,
      fc.constant(new Proxy({}, { getOwnPropertyDescriptor: trap })),
      fc.constant({ x: new Proxy([1], { get: trap }) }),
      fc.constant({ x: new Proxy({}, { getPrototypeOf: trap }) }),
    );
    const failing: ConditionValidators = { url: trap };
    await fc.assert(
      fc.asyncProperty(policyArb, fc.oneof(fc.constant(TOOL), fc.string()), odd, async (input, tool, args) => {
        const e = createPolicyEngine(input, { validators: failing });
        const result = await e.evaluate(toolId(tool), hostile(args));
        expect(['allow', 'confirm', 'deny']).toContain(result.decision);
        expect(result.decidingRules.length).toBeGreaterThan(0);
        expect(result.decidedBy).toBe(result.decidingRules[0]);
        expect(result.confirmRules.length > 0).toBe(result.decision === 'confirm');
        e.outlook(toolId(tool));
      }),
      RUNS,
    );
  });

  it('gives a sound outlook', async () => {
    await fc.assert(
      fc.asyncProperty(policyArb, fc.array(argsArb, { minLength: 1, maxLength: 5 }), async (input, list) => {
        const e = createPolicyEngine(input, { validators });
        const outlook = e.outlook(toolId(TOOL));
        fc.pre(outlook !== 'conditional');
        for (const args of list) expect((await e.evaluate(toolId(TOOL), hostile(args))).decision).toBe(outlook);
      }),
      RUNS,
    );
  });

  it('accepts null-prototype and frozen arguments like plain ones', async () => {
    await fc.assert(
      fc.asyncProperty(policyArb, argsArb, async (input, args) => {
        const copy = Object.freeze(Object.assign(Object.create(null) as object, args));
        expect(await evaluate(input, copy)).toEqual(await evaluate(input, { ...args }));
      }),
      { numRuns: 200 },
    );
  });

  it('uses the default action when there are no rules', async () => {
    for (const action of ['allow', 'confirm', 'deny'] as const) {
      expect((await engine([], action).evaluate(toolId(TOOL), {})).decision).toBe(action);
      expect(createPolicyEngine(policy([], action)).outlook(toolId(TOOL))).toBe(action);
    }
  });
});
