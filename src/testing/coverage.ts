/**
 * Rule coverage tracking and lockfile selector checks for `mcp-wicket test` (design 4.6, 4.9).
 */
import type { RuleConfig } from '../contracts/config.js';
import { compareUtf16 } from '../integrity/canonical.js';
import { escapeForTerminal } from '../integrity/diff.js';
import { compileToolSelector, fullMatch } from '../policy/safe-regex.js';

export interface RuleCoverageEntry {
  readonly id: string;
  readonly effect: RuleConfig['effect'];
  readonly hitCount: number;
  readonly matchedBy: readonly string[];
  readonly covered: boolean;
}

export interface UnmatchedSelector {
  readonly ruleId: string;
  readonly selector: string;
}

export interface CoverageReport {
  readonly totalRules: number;
  readonly coveredRules: number;
  readonly uncoveredRules: readonly string[];
  readonly coveragePercent: number;
  readonly rules: readonly RuleCoverageEntry[];
  readonly unmatchedSelectors: readonly UnmatchedSelector[];
  /** True when every configured rule is covered and no lockfile selector is unmatched. */
  readonly passed: boolean;
}

export interface CoverageTracker {
  /** Records the rule IDs matched while evaluating one test case. */
  record(caseName: string, matchedRuleIds: readonly string[]): void;
  /** Produces a deterministic coverage report, optionally checking selectors against lockfile tools. */
  report(lockfileTools?: readonly string[]): CoverageReport;
}

/**
 * Finds rule tool selectors that match zero canonical tool IDs in the lockfile (design 4.9).
 * Uses the RE2JS tool-selector compiler; never constructs a native RegExp.
 */
export function findUnmatchedSelectors(
  rules: readonly RuleConfig[],
  lockfileTools: readonly string[],
): readonly UnmatchedSelector[] {
  const unmatched: UnmatchedSelector[] = [];
  const sortedRules = [...rules].sort((a, b) => compareUtf16(a.id, b.id));

  for (const rule of sortedRules) {
    for (const selector of rule.tools) {
      let matchedAny = false;
      try {
        const compiled = compileToolSelector(selector);
        for (const toolId of lockfileTools) {
          if (fullMatch(compiled, toolId) === 'match') {
            matchedAny = true;
            break;
          }
        }
      } catch {
        matchedAny = false;
      }
      if (!matchedAny) {
        unmatched.push(Object.freeze({ ruleId: rule.id, selector }));
      }
    }
  }

  return Object.freeze(unmatched);
}

/** Creates a rule coverage tracker for the given configured rules. */
export function createCoverageTracker(rules: readonly RuleConfig[]): CoverageTracker {
  const sortedRules = [...rules].sort((a, b) => compareUtf16(a.id, b.id));
  const hitsByRule = new Map<string, string[]>();
  for (const rule of sortedRules) {
    hitsByRule.set(rule.id, []);
  }

  return {
    record(caseName: string, matchedRuleIds: readonly string[]): void {
      const uniqueIds = new Set(matchedRuleIds);
      for (const ruleId of uniqueIds) {
        const list = hitsByRule.get(ruleId);
        if (list !== undefined) {
          list.push(caseName);
        }
      }
    },

    report(lockfileTools?: readonly string[]): CoverageReport {
      const entries: RuleCoverageEntry[] = [];
      const uncoveredRules: string[] = [];

      for (const rule of sortedRules) {
        const matchedBy = Object.freeze([...(hitsByRule.get(rule.id) ?? [])]);
        const hitCount = matchedBy.length;
        const covered = hitCount > 0;
        if (!covered) uncoveredRules.push(rule.id);
        entries.push(
          Object.freeze({
            id: rule.id,
            effect: rule.effect,
            hitCount,
            matchedBy,
            covered,
          }),
        );
      }

      const totalRules = sortedRules.length;
      const coveredRules = totalRules - uncoveredRules.length;
      const coveragePercent = totalRules === 0 ? 100 : Math.round((coveredRules / totalRules) * 1000) / 10;
      const unmatchedSelectors =
        lockfileTools !== undefined ? findUnmatchedSelectors(sortedRules, lockfileTools) : Object.freeze([]);
      const passed = uncoveredRules.length === 0 && unmatchedSelectors.length === 0;

      return Object.freeze({
        totalRules,
        coveredRules,
        uncoveredRules: Object.freeze(uncoveredRules),
        coveragePercent,
        rules: Object.freeze(entries),
        unmatchedSelectors,
        passed,
      });
    },
  };
}

/** Formats a CoverageReport for human-readable terminal output with control characters escaped. */
export function formatCoverageReport(report: CoverageReport): string {
  const lines: string[] = [];
  lines.push(
    `Coverage: ${String(report.coveredRules)}/${String(report.totalRules)} rules (${String(report.coveragePercent)}%)`,
  );

  if (report.uncoveredRules.length > 0) {
    lines.push('Uncovered rules:');
    for (const ruleId of report.uncoveredRules) {
      lines.push(`  - ${escapeForTerminal(ruleId)}`);
    }
  }

  if (report.unmatchedSelectors.length > 0) {
    lines.push('Tool selectors matching nothing in the lockfile:');
    for (const item of report.unmatchedSelectors) {
      lines.push(`  - ${escapeForTerminal(item.ruleId)}: ${escapeForTerminal(item.selector)}`);
    }
  }

  return `${lines.join('\n')}\n`;
}
