/**
 * Rule evaluation (design 6.4, 6.5). Precedence is deny, failed require, confirm, allow, default.
 * The order of the rules in the file has no effect. Uncertainty never grants access.
 */
import type { PolicyEngine } from '../contracts/ports.js';
import type { ConfirmRequirement, Decision, PolicyResult, RuleTrace } from '../contracts/types.js';
import { compilePolicy } from './compile.js';
import type { CompiledCondition, CompiledPolicy, CompiledRule, PolicyInput } from './compile.js';
import { FoldCache } from './fold.js';
import type { ConditionValidators, Polarity } from './operators.js';
import { isPlainObject, visitPath } from './path.js';
import type { PathResult } from './path.js';
import { fullMatch } from './safe-regex.js';

const CANONICAL_TOOL_ID = /^[a-z][a-z0-9-]{0,23}\.[A-Za-z0-9_.-]{1,128}$/;

type TracedEffect = RuleTrace['effect'];

/** What one end of the path means for the condition. `excused`: optional or allow_empty covers it. */
type Finding = 'pass' | 'fail' | 'missing' | 'unclear' | 'excused';

interface ConditionOutcome {
  readonly holds: boolean;
  /** The finding that settled the condition. */
  readonly finding: Finding;
}

function polarityOf(effect: TracedEffect): Polarity {
  return effect === 'allow' || effect === 'require' ? 'grant' : 'restrict';
}

/** Undefined for a present value, which the operator must judge. */
function findingWithoutValue(condition: CompiledCondition, result: PathResult): Finding | undefined {
  switch (result.kind) {
    case 'value':
      return undefined;
    case 'absent':
      return condition.optional ? 'excused' : 'missing';
    case 'missing_in_element':
      return 'missing';
    case 'empty_array':
      return condition.allowEmpty ? 'excused' : 'missing';
    default:
      return 'unclear';
  }
}

/**
 * True if this finding alone settles the condition. In a grant, one bad element fails the
 * condition. In a restriction, one matching element is enough.
 */
function settles(finding: Finding, polarity: Polarity, negated: boolean): boolean {
  if (polarity === 'grant') return finding !== 'pass' && finding !== 'excused';
  return finding === 'pass' || finding === 'unclear' || (finding === 'missing' && negated);
}

async function evaluateCondition(
  condition: CompiledCondition,
  polarity: Polarity,
  args: unknown,
  validators: ConditionValidators,
  folds: FoldCache,
): Promise<ConditionOutcome> {
  const { operator, path } = condition;
  const settled = (finding: Finding): ConditionOutcome => ({ holds: polarity === 'restrict', finding });
  try {
    if (operator.kind === 'exists') {
      let present: boolean | undefined;
      visitPath(path, args, (result) => {
        if (result.kind === 'value') present = true;
        else if (result.kind === 'absent') present = false;
        return false;
      });
      if (present === undefined) return settled('unclear');
      const holds = present === operator.value;
      return { holds, finding: holds ? 'pass' : 'fail' };
    }

    const negated = operator.kind === 'value' && operator.negated;
    let last: Finding | undefined;
    let done = false;
    const add = (finding: Finding): boolean => {
      last = finding;
      done = settles(finding, polarity, negated);
      return !done;
    };

    if (operator.kind === 'value') {
      visitPath(path, args, (result) =>
        add(
          findingWithoutValue(condition, result) ??
            operator.test(result.kind === 'value' ? result.value : undefined, folds),
        ),
      );
    } else {
      const results: PathResult[] = [];
      let syncSettled: Finding | undefined;
      visitPath(path, args, (result) => {
        const finding = findingWithoutValue(condition, result);
        if (finding !== undefined && settles(finding, polarity, negated)) {
          syncSettled = finding;
          return false;
        }
        results.push(result);
        return true;
      });
      if (syncSettled !== undefined) return settled(syncSettled);
      for (const result of results) {
        const finding =
          findingWithoutValue(condition, result) ??
          (await operator.run(result.kind === 'value' ? result.value : undefined, validators));
        if (!add(finding)) break;
      }
    }
    // An array that lies about its length can give no result at all.
    if (last === undefined) return settled('unclear');
    return done ? settled(last) : { holds: polarity === 'grant', finding: last };
  } catch {
    // Arguments with throwing getters or proxy traps. The pipeline never passes these.
    return settled('unclear');
  }
}

/** Only path text and operator names from the config, and fixed words. Never argument values. */
function describe(condition: CompiledCondition, finding: Finding, polarity: Polarity): string {
  const words = finding === 'missing' ? 'missing' : finding === 'unclear' ? 'unclear value' : 'does not match';
  const suffix = polarity === 'restrict' && finding !== 'fail' ? ', counted as a match' : '';
  return `${condition.path.text} (${condition.op}): ${words}${suffix}`;
}

interface RuleOutcome {
  /** The conditions hold: the rule matches, or for require, it is satisfied. */
  readonly holds: boolean;
  readonly trace: RuleTrace;
}

async function evaluateRule(
  rule: CompiledRule,
  effect: TracedEffect,
  args: unknown,
  validators: ConditionValidators,
  folds: FoldCache,
): Promise<RuleOutcome> {
  const polarity = polarityOf(effect);
  const notes: string[] = [];
  for (const condition of rule.when ?? []) {
    const { holds, finding } = await evaluateCondition(condition, polarity, args, validators, folds);
    if (!holds) {
      if (polarity === 'restrict') return { holds: false, trace: { rule: rule.id, effect, outcome: 'not_matched' } };
      const failed = effect === 'require' ? 'failed' : 'not_matched';
      return {
        holds: false,
        trace: {
          rule: rule.id,
          effect,
          outcome: finding === 'unclear' ? 'unclear' : failed,
          detail: describe(condition, finding, polarity),
        },
      };
    }
    if (polarity === 'restrict' && finding !== 'pass') notes.push(describe(condition, finding, polarity));
  }
  return {
    holds: true,
    trace: {
      rule: rule.id,
      effect,
      outcome: effect === 'require' ? 'satisfied' : 'matched',
      ...(notes.length === 0 ? {} : { detail: notes.join('; ') }),
    },
  };
}

function selects(rule: CompiledRule, tool: string): boolean {
  let unclear = false;
  for (const selector of rule.selectors) {
    const result = fullMatch(selector, tool);
    if (result === 'match') return true;
    if (result === 'unclear') unclear = true;
  }
  return unclear && rule.effect !== 'allow';
}

function refuse(reason: string): PolicyResult {
  return {
    decision: 'deny',
    decidingRules: ['default'],
    decidedBy: 'default',
    matched: [],
    reason,
    confirmRules: [],
    trace: [],
  };
}

async function evaluate(
  policy: CompiledPolicy,
  validators: ConditionValidators,
  tool: string,
  args: unknown,
): Promise<PolicyResult> {
  if (typeof tool !== 'string' || !CANONICAL_TOOL_ID.test(tool)) return refuse('The tool ID is not valid.');
  if (!isPlainObject(args)) return refuse('The arguments are not a JSON object.');

  const folds = new FoldCache();
  const matched: string[] = [];
  const trace: RuleTrace[] = [];
  const denies: CompiledRule[] = [];
  const unsatisfied: CompiledRule[] = [];
  const confirms: CompiledRule[] = [];
  const allows: CompiledRule[] = [];

  // The rules are sorted by id, so every list below is sorted too.
  for (const rule of policy.rules) {
    if (!selects(rule, tool)) continue;
    const { effect } = rule;
    if (effect === 'redact') {
      matched.push(rule.id);
      continue;
    }
    const outcome = await evaluateRule(rule, effect, args, validators, folds);
    trace.push(outcome.trace);
    if (effect === 'require') {
      // A require rule applies whenever its selector matches, satisfied or not.
      matched.push(rule.id);
      if (!outcome.holds) unsatisfied.push(rule);
    } else if (outcome.holds) {
      matched.push(rule.id);
      if (effect === 'deny') denies.push(rule);
      else if (effect === 'confirm') confirms.push(rule);
      else allows.push(rule);
    }
  }

  const steps: readonly (readonly [Decision, readonly CompiledRule[]])[] = [
    ['deny', denies],
    ['deny', unsatisfied],
    ['confirm', confirms],
    ['allow', allows],
  ];
  for (const [decision, rules] of steps) {
    const [first] = rules;
    if (first === undefined) continue;
    return {
      decision,
      decidingRules: rules.map((rule) => rule.id),
      decidedBy: first.id,
      matched,
      ...(first.reason === undefined ? {} : { reason: first.reason }),
      confirmRules:
        decision === 'confirm'
          ? rules.map(({ id, remember, reason }): ConfirmRequirement => ({
              id,
              remember,
              ...(reason === undefined ? {} : { reason }),
            }))
          : [],
      trace,
    };
  }
  const { action, remember } = policy.defaults;
  return {
    decision: action,
    decidingRules: ['default'],
    decidedBy: 'default',
    matched,
    confirmRules: action === 'confirm' ? [{ id: 'default', remember }] : [],
    trace,
  };
}

/** Every decision that some arguments might lead to, if each condition can go either way. */
function outlook(policy: CompiledPolicy, tool: string): Decision | 'conditional' {
  if (typeof tool !== 'string' || !CANONICAL_TOOL_ID.test(tool)) return 'deny';
  const rules = policy.rules.filter((rule) => selects(rule, tool));
  const always = (effect: TracedEffect): boolean =>
    rules.some((rule) => rule.effect === effect && rule.when === undefined);
  const sometimes = (effect: TracedEffect): boolean =>
    rules.some((rule) => rule.effect === effect && rule.when !== undefined);

  if (always('deny')) return 'deny';
  const possible = new Set<Decision>();
  // A require rule without conditions is always satisfied.
  if (sometimes('deny') || sometimes('require')) possible.add('deny');
  if (sometimes('confirm') || always('confirm')) possible.add('confirm');
  if (!always('confirm')) {
    if (sometimes('allow') || always('allow')) possible.add('allow');
    if (!always('allow')) possible.add(policy.defaults.action);
  }
  const [only] = possible;
  return possible.size === 1 && only !== undefined ? only : 'conditional';
}

export interface PolicyEngineOptions {
  /** Without these, fs_path, url and sql conditions are always unclear. */
  readonly validators?: ConditionValidators;
}

/** Compiles the rules and returns the engine. Throws PolicyCompileError for an invalid policy. */
export function createPolicyEngine(input: PolicyInput, options: PolicyEngineOptions = {}): PolicyEngine {
  const policy = compilePolicy(input);
  const validators = options.validators ?? {};
  return Object.freeze<PolicyEngine>({
    hash: policy.hash,
    evaluate: async (tool, args) => {
      try {
        return await evaluate(policy, validators, tool, args);
      } catch {
        return refuse('The policy could not be evaluated.');
      }
    },
    outlook: (tool) => outlook(policy, tool),
  });
}
