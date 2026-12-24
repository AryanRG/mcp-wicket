/** Builders shared by the policy tests. */
import type { ConditionConfig, Operator, RuleConfig, Scalar } from '../../../src/contracts/config.ts';
import type { PolicyEngine } from '../../../src/contracts/ports.ts';
import type { CanonicalToolId, Decision, JsonObject, PolicyResult } from '../../../src/contracts/types.ts';
import { createPolicyEngine } from '../../../src/policy/index.ts';
import type { ConditionValidators, PolicyInput } from '../../../src/policy/index.ts';

export type Effect = 'allow' | 'deny' | 'require' | 'confirm';
export const EFFECTS: readonly Effect[] = ['allow', 'require', 'deny', 'confirm'];
export const TOOL = 'srv.tool';

export const toolId = (id: string): CanonicalToolId => id as CanonicalToolId;

/** Passes any value where JSON arguments are expected, to test hostile input. */
export const hostile = (value: unknown): JsonObject => value as JsonObject;

export const equals = (value: Scalar): Operator => ({ op: 'equals', value });
export const notEquals = (value: Scalar): Operator => ({ op: 'not_equals', value });
export const isIn = (...values: Scalar[]): Operator => ({ op: 'in', values });
export const notIn = (...values: Scalar[]): Operator => ({ op: 'not_in', values });
export const glob = (pattern: string): Operator => ({ op: 'glob', pattern });
export const notGlob = (pattern: string): Operator => ({ op: 'not_glob', pattern });
export const regex = (pattern: string): Operator => ({ op: 'regex', pattern });
export const notRegex = (pattern: string): Operator => ({ op: 'not_regex', pattern });
export const range = (bounds: { min?: number; max?: number }): Operator => ({ op: 'range', ...bounds });
export const maxLength = (value: number): Operator => ({ op: 'max_length', value });
export const exists = (value: boolean): Operator => ({ op: 'exists', value });
export const fsPath = (within = '/work/site', excludeGlobs: readonly string[] = []): Operator => ({
  op: 'fs_path',
  check: { within: [within], excludeGlobs, resolveSymlinks: true },
});
export const url = (...hosts: string[]): Operator => ({ op: 'url', check: { hosts } });
export const sql = (): Operator => ({
  op: 'sql',
  check: { dialect: 'postgres', mode: 'read_only', allowFunctions: [], allowShow: false, maxBytes: 65_536 },
});

export function when(
  path: string,
  operator: Operator,
  flags: Partial<Pick<ConditionConfig, 'optional' | 'allowEmpty'>> = {},
): ConditionConfig {
  return { path, optional: false, allowEmpty: false, ...flags, operator };
}

export function rule(
  effect: Effect,
  id: string,
  conditions: readonly ConditionConfig[] = [],
  extra: { tools?: readonly string[]; reason?: string; remember?: 'none' | 'session' } = {},
): RuleConfig {
  const { remember = 'none', tools = [TOOL], ...rest } = extra;
  const common = { id, tools, ...rest, ...(conditions.length === 0 ? {} : { when: conditions }) };
  return effect === 'confirm' ? { ...common, effect, remember } : { ...common, effect };
}

export function policy(
  rules: readonly RuleConfig[],
  action: Decision = 'confirm',
  remember: 'none' | 'session' = 'session',
): PolicyInput {
  return { defaults: { action, remember }, rules };
}

export function engine(
  rules: readonly RuleConfig[],
  action: Decision = 'confirm',
  validators?: ConditionValidators,
): PolicyEngine {
  return createPolicyEngine(policy(rules, action), validators === undefined ? {} : { validators });
}

/**
 * True if one rule with this condition takes effect: allow matches, require is satisfied, deny or
 * confirm matches. It is read from the decision, not from the trace.
 */
export async function holds(
  effect: Effect,
  condition: ConditionConfig,
  args: unknown,
  validators?: ConditionValidators,
): Promise<boolean> {
  const action: Decision = effect === 'allow' ? 'deny' : 'allow';
  const result: PolicyResult = await engine([rule(effect, 'r', [condition])], action, validators).evaluate(
    toolId(TOOL),
    hostile(args),
  );
  if (effect === 'allow') return result.decision === 'allow';
  if (effect === 'require') return result.decision !== 'deny';
  return result.decision === effect;
}
