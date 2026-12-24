/**
 * Shared by the policy bypass regressions. Each case goes through the real config loader and the
 * real engine. The gate stands in for the pipeline until B5, as in stdout-guard.test.ts.
 */
import { expect } from 'vitest';

import { ConfigError } from '../../../src/config/index.ts';
import type { ConfigIssue } from '../../../src/config/index.ts';
import type { PolicyEngine } from '../../../src/contracts/ports.ts';
import type { Decision, JsonObject, PolicyResult } from '../../../src/contracts/types.ts';
import { createPolicyEngine } from '../../../src/policy/index.ts';
import type { ConditionValidators } from '../../../src/policy/index.ts';
import { catalogTool, FakeUpstreamCaller } from '../../fakes/index.ts';
import { useFiles } from '../../unit/config/support.ts';
import type { Env } from '../../unit/config/support.ts';

export type Effect = 'allow' | 'require' | 'deny' | 'confirm';
export const GRANTS = ['allow', 'require'] as const;
export const RESTRICTIONS = ['deny', 'confirm'] as const;
export const TOOL = 'srv.tool';

/** Evaluates, then calls the upstream only on allow. */
async function gate(
  policy: PolicyEngine,
  upstream: FakeUpstreamCaller,
  id: string,
  args: JsonObject,
): Promise<PolicyResult> {
  const tool = catalogTool(id);
  const result = await policy.evaluate(tool.id, args);
  if (result.decision === 'allow') {
    const pin = { tool: tool.id, definitionHash: tool.definitionHash, generation: 1 };
    await upstream.call(tool, args, { pin, signal: new AbortController().signal });
  }
  return result;
}

export interface Subject {
  readonly engine: PolicyEngine;
  /** Sends one call. Checks the decision, and that only an allow reached the upstream. */
  expectDecision(decision: Decision, args: JsonObject, tool?: string): Promise<PolicyResult>;
}

function subject(engine: PolicyEngine): Subject {
  return {
    engine,
    async expectDecision(decision, args, tool = TOOL) {
      const upstream = new FakeUpstreamCaller();
      const result = await gate(engine, upstream, tool, args);
      expect(result.decision).toBe(decision);
      expect(upstream.calls).toHaveLength(decision === 'allow' ? 1 : 0);
      expect(upstream.refusedStale).toHaveLength(0);
      return result;
    },
  };
}

/**
 * A file with one rule that has the given conditions. Everything else lets the call through, or
 * for `allow` refuses it, so that the decision shows if the rule took effect.
 */
export function singleRule(effect: Effect, conditions: readonly string[]): string {
  return [
    'version: 1',
    'defaults: { action: deny }',
    'rules:',
    ...(effect === 'allow' ? [] : ['  - { id: base-allow, effect: allow, tools: ["srv.*"] }']),
    '  - id: subject',
    `    effect: ${effect}`,
    '    tools: ["srv.*"]',
    '    when:',
    ...conditions.map((condition) => `      - ${condition}`),
    '',
  ].join('\n');
}

/** The decision for singleRule if its conditions hold, or do not hold. */
export function decisionFor(effect: Effect, holds: boolean): Decision {
  if (effect === 'allow' || effect === 'require') return holds ? 'allow' : 'deny';
  return holds ? effect : 'allow';
}

export interface Policies {
  /** Loads YAML text and compiles it. */
  open(yaml: string, options?: { validators?: ConditionValidators; env?: Env }): Promise<Subject>;
  /** Loads singleRule and checks if its conditions hold for the arguments. */
  expectHolds(
    effect: Effect,
    condition: string,
    args: JsonObject,
    holds: boolean,
    validators?: ConditionValidators,
  ): Promise<void>;
  /** The file must be refused by the loader, so no call can reach an upstream. */
  expectInvalid(yaml: string, tool?: string, args?: JsonObject): Promise<readonly ConfigIssue[]>;
}

/** Call it once at the top of a test file. */
export function usePolicies(): Policies {
  const files = useFiles();
  const policies: Policies = {
    async open(yaml, { validators, env } = {}) {
      const { config } = await files.load(yaml, env);
      return subject(createPolicyEngine(config, validators === undefined ? {} : { validators }));
    },
    async expectHolds(effect, condition, args, holds, validators) {
      const opened = await policies.open(
        singleRule(effect, [condition]),
        validators === undefined ? {} : { validators },
      );
      await opened.expectDecision(decisionFor(effect, holds), args);
    },
    async expectInvalid(yaml, tool = TOOL, args = {}) {
      const upstream = new FakeUpstreamCaller();
      let failure: unknown;
      try {
        await gate((await policies.open(yaml)).engine, upstream, tool, args);
      } catch (error) {
        failure = error;
      }
      expect(upstream.calls).toHaveLength(0);
      expect(failure).toBeInstanceOf(ConfigError);
      const { issues } = failure as ConfigError;
      expect(issues.length).toBeGreaterThan(0);
      return issues;
    },
  };
  return policies;
}
