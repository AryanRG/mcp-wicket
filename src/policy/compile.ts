/**
 * Turns the rules of a loaded config into a checked, frozen form (design 6.4, 6.5).
 *
 * The config loader reports the same mistakes with line and column. They are checked again here,
 * because a config object can be built without the loader.
 */
import { createHash } from 'node:crypto';

import type { ConditionConfig, Operator, RuleConfig, WicketConfig } from '../contracts/config.js';
import { compileOperator, copyOperator, isOperatorProblem } from './operators.js';
import type { CompiledOperator, Polarity } from './operators.js';
import { parsePath, PathSyntaxError } from './path.js';
import type { ParsedPath } from './path.js';
import { compileSearchPattern, compileToolSelector, search } from './safe-regex.js';
import type { PolicyPattern } from './safe-regex.js';

export type PolicyInput = Pick<WicketConfig, 'defaults' | 'rules'>;

export interface CompiledCondition {
  readonly path: ParsedPath;
  readonly optional: boolean;
  readonly allowEmpty: boolean;
  readonly op: Operator['op'];
  readonly operator: CompiledOperator;
}

export interface CompiledRule {
  readonly id: string;
  readonly effect: RuleConfig['effect'];
  readonly selectors: readonly PolicyPattern[];
  readonly reason?: string;
  /** Undefined for a rule without `when`. Never empty. Always undefined for redact rules. */
  readonly when: readonly CompiledCondition[] | undefined;
  /** Used by confirm rules only. */
  readonly remember: 'none' | 'session';
}

export interface CompiledPolicy {
  /** `sha256:<hex>`. The same for every order of the rules in the file. */
  readonly hash: string;
  readonly defaults: PolicyInput['defaults'];
  /** Sorted by the UTF-16 code units of the id. */
  readonly rules: readonly CompiledRule[];
}

/** The message has rule ids, positions and fixed words, never a configured value. */
export class PolicyCompileError extends Error {
  override readonly name = 'PolicyCompileError';
  /** Undefined if the id itself is invalid, or if the problem is not in a rule. */
  readonly rule: string | undefined;
  /** 0-based position in `when`. */
  readonly condition: number | undefined;

  constructor(problem: string, rule?: string, condition?: number) {
    const where = [
      ...(rule === undefined ? [] : [`rule ${rule}`]),
      ...(condition === undefined ? [] : [`condition ${String(condition + 1)}`]),
    ].join(', ');
    super(where === '' ? problem : `${where}: ${problem}`);
    this.rule = rule;
    this.condition = condition;
  }
}

/** Part of the hash. Raise it when the meaning of an unchanged rule changes. */
const FORMAT_VERSION = 1;
const RULE_ID = /^[a-z][a-z0-9-]{0,63}$/;
const RULE_KEYS = ['id', 'effect', 'tools', 'reason'];
const EFFECT_KEYS: Readonly<Record<RuleConfig['effect'], readonly string[]>> = {
  allow: ['when'],
  deny: ['when'],
  require: ['when'],
  confirm: ['when', 'remember'],
  redact: ['patterns'],
};
const CONDITION_KEYS = ['path', 'optional', 'allowEmpty', 'operator'];

function isObject(value: unknown): value is object {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Order of UTF-16 code units, for ids and keys. */
export function compareCodeUnits(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** JSON with sorted keys and without undefined members. */
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (typeof value !== 'object' || value === null) return JSON.stringify(value);
  const members = Object.entries(value)
    .filter(([, member]) => member !== undefined)
    .sort(([a], [b]) => compareCodeUnits(a, b))
    .map(([key, member]) => `${JSON.stringify(key)}:${canonicalJson(member)}`);
  return `{${members.join(',')}}`;
}

/** A compiled rule and the plain data that goes into the hash. */
interface Prepared {
  readonly rule: CompiledRule;
  readonly source: Readonly<Record<string, unknown>>;
}

function compileCondition(
  condition: ConditionConfig,
  polarity: Polarity,
  fail: (problem: string) => PolicyCompileError,
): { readonly compiled: CompiledCondition; readonly source: ConditionConfig } {
  if (!isObject(condition)) throw fail('a condition must be an object');
  if (Object.keys(condition).some((key) => !CONDITION_KEYS.includes(key))) throw fail('unknown key in the condition');
  const { path: pathText, optional, allowEmpty } = condition;
  if (typeof optional !== 'boolean') throw fail('optional must be true or false');
  if (typeof allowEmpty !== 'boolean') throw fail('allow_empty must be true or false');

  let path: ParsedPath;
  let operator: Operator;
  let compiled: CompiledOperator;
  try {
    path = parsePath(pathText);
    operator = copyOperator(condition.operator, polarity);
    compiled = compileOperator(operator, polarity);
  } catch (error) {
    if (error instanceof PathSyntaxError || isOperatorProblem(error)) throw fail(error.message);
    throw fail('the condition cannot be compiled');
  }
  if (optional && polarity === 'restrict') throw fail('optional cannot be used in deny or confirm rules');
  if (allowEmpty && !path.hasWildcard) throw fail('allow_empty needs a path with [*]');
  if (operator.op === 'exists' && path.hasWildcard) throw fail('exists cannot be used on a path with [*]');
  if (operator.op === 'exists' && optional) throw fail('exists cannot be combined with optional');
  return {
    compiled: Object.freeze({ path, optional, allowEmpty, op: operator.op, operator: Object.freeze(compiled) }),
    source: { path: path.text, optional, allowEmpty, operator },
  };
}

function compileRule(input: RuleConfig, seen: Set<string>): Prepared {
  if (!isObject(input)) throw new PolicyCompileError('a rule must be an object');
  const { id, effect, tools, reason } = input;
  if (typeof id !== 'string' || !RULE_ID.test(id)) {
    throw new PolicyCompileError('a rule id must match ^[a-z][a-z0-9-]{0,63}$');
  }
  const fail = (problem: string, condition?: number): PolicyCompileError =>
    new PolicyCompileError(problem, id, condition);
  if (id === 'default') throw fail('this id is reserved');
  if (seen.has(id)) throw fail('this id is used more than once');
  seen.add(id);

  if (typeof effect !== 'string' || !Object.hasOwn(EFFECT_KEYS, effect)) throw fail('unknown effect');
  const allowedKeys = [...RULE_KEYS, ...EFFECT_KEYS[effect]];
  if (Object.keys(input).some((key) => !allowedKeys.includes(key))) throw fail(`unknown key in a ${effect} rule`);
  if (reason !== undefined && typeof reason !== 'string') throw fail('reason must be a string');

  if (!Array.isArray(tools) || tools.length === 0) throw fail('tools must have at least one entry');
  const toolList: readonly string[] = [...(tools as readonly string[])];
  const selectors = toolList.map((selector) => {
    try {
      return compileToolSelector(selector);
    } catch (error) {
      throw fail(isOperatorProblem(error) ? error.message : 'a tool selector cannot be compiled');
    }
  });

  const common = { id, effect, selectors: Object.freeze(selectors), ...(reason === undefined ? {} : { reason }) };
  const source = { id, effect, tools: toolList, reason };

  if (input.effect === 'redact') {
    const { patterns } = input;
    if (!Array.isArray(patterns) || patterns.length === 0) throw fail('patterns must have at least one entry');
    const copied = (patterns as typeof input.patterns).map((entry) => {
      if (!isObject(entry) || typeof entry.name !== 'string' || entry.name === '') {
        throw fail('a redact pattern needs a name');
      }
      let matchesEmpty: boolean;
      try {
        matchesEmpty = search(compileSearchPattern(entry.regex), '');
      } catch (error) {
        throw fail(isOperatorProblem(error) ? error.message : 'a redact pattern cannot be compiled');
      }
      if (matchesEmpty) throw fail('a redact pattern must not match the empty string');
      return { name: entry.name, regex: entry.regex };
    });
    return {
      rule: Object.freeze({ ...common, when: undefined, remember: 'none' }),
      source: { ...source, patterns: copied },
    };
  }

  const remember = input.effect === 'confirm' ? input.remember : 'none';
  if (remember !== 'none' && remember !== 'session') throw fail('remember must be none or session');

  // An explicit undefined is an error too, so a mistake cannot turn into an unconditional rule.
  if (!Object.hasOwn(input, 'when')) {
    return { rule: Object.freeze({ ...common, when: undefined, remember }), source: { ...source, remember } };
  }
  const { when } = input;
  if (!Array.isArray(when) || when.length === 0) {
    throw fail('when must have at least one condition; leave it out for an unconditional rule');
  }
  const polarity: Polarity = effect === 'allow' || effect === 'require' ? 'grant' : 'restrict';
  const conditions = Array.from(when as readonly ConditionConfig[], (condition, index) =>
    compileCondition(condition, polarity, (problem) => fail(problem, index)),
  );
  return {
    rule: Object.freeze({
      ...common,
      when: Object.freeze(conditions.map((condition) => condition.compiled)),
      remember,
    }),
    source: { ...source, remember, when: conditions.map((condition) => condition.source) },
  };
}

/** Checks and compiles the rules. Throws PolicyCompileError for the first mistake. */
export function compilePolicy(input: PolicyInput): CompiledPolicy {
  if (!isObject(input) || !isObject(input.defaults)) throw new PolicyCompileError('the policy has no defaults');
  const { action, remember } = input.defaults;
  if (action !== 'deny' && action !== 'confirm' && action !== 'allow') {
    throw new PolicyCompileError('defaults.action must be deny, confirm or allow');
  }
  if (remember !== 'none' && remember !== 'session') {
    throw new PolicyCompileError('defaults.remember must be none or session');
  }
  if (!Array.isArray(input.rules)) throw new PolicyCompileError('rules must be a list');

  const seen = new Set<string>();
  const prepared = Array.from(input.rules as readonly RuleConfig[], (rule) => compileRule(rule, seen));
  prepared.sort((a, b) => compareCodeUnits(a.rule.id, b.rule.id));

  const defaults = Object.freeze({ action, remember });
  const canonical = canonicalJson({ format: FORMAT_VERSION, defaults, rules: prepared.map((entry) => entry.source) });
  return Object.freeze({
    hash: `sha256:${createHash('sha256').update(canonical, 'utf8').digest('hex')}`,
    defaults,
    rules: Object.freeze(prepared.map((entry) => entry.rule)),
  });
}
