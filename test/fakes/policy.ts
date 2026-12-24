import type { PolicyEngine } from '../../src/contracts/ports.ts';
import type { CanonicalToolId, Decision, JsonObject, PolicyResult } from '../../src/contracts/types.ts';

export function policyResult(decision: Decision, overrides: Partial<PolicyResult> = {}): PolicyResult {
  const decidingRules = overrides.decidingRules ?? ['default'];
  return {
    decision,
    decidingRules,
    decidedBy: decidingRules[0] ?? 'default',
    matched: [],
    confirmRules: decision === 'confirm' ? [{ id: 'default', remember: 'none' }] : [],
    trace: [],
    ...overrides,
  };
}

export type PolicyScript = (tool: CanonicalToolId, args: JsonObject) => PolicyResult;

/** Scripted PolicyEngine. Defaults to deny, so a forgotten script never grants access. */
export class FakePolicyEngine implements PolicyEngine {
  readonly hash: string;
  readonly evaluations: { tool: CanonicalToolId; args: JsonObject }[] = [];
  private script: PolicyScript = () => policyResult('deny');
  private outlooks = new Map<string, Decision | 'conditional'>();

  constructor(hash = 'sha256:fake-policy') {
    this.hash = hash;
  }

  decideWith(script: PolicyScript): void {
    this.script = script;
  }

  setOutlook(tool: string, outlook: Decision | 'conditional'): void {
    this.outlooks.set(tool, outlook);
  }

  evaluate(tool: CanonicalToolId, args: JsonObject): Promise<PolicyResult> {
    this.evaluations.push({ tool, args });
    return Promise.resolve(this.script(tool, args));
  }

  outlook(tool: CanonicalToolId): Decision | 'conditional' {
    return this.outlooks.get(tool) ?? 'conditional';
  }
}
