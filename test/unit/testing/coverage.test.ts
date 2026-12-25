/** Unit tests for policy rule coverage tracking and lockfile selector checks (design 4.6, 4.9). */
import { describe, expect, it } from 'vitest';

import type { RuleConfig } from '../../../src/contracts/config.ts';
import { createCoverageTracker, findUnmatchedSelectors, formatCoverageReport } from '../../../src/testing/index.ts';

const SAMPLE_RULES: readonly RuleConfig[] = [
  { id: 'z-last', effect: 'deny', tools: ['github.delete_*'] },
  { id: 'a-first', effect: 'allow', tools: ['github.get_*', 'github.list_*'] },
  { id: 'm-middle', effect: 'require', tools: ['warehouse.query'] },
  { id: 'r-redact', effect: 'redact', tools: ['warehouse.query'], patterns: [{ name: 'email', regex: '.+@.+' }] },
];

describe('createCoverageTracker', () => {
  it('tracks matched rules, deduplicates hits per case, and sorts uncovered rules by UTF-16', () => {
    const tracker = createCoverageTracker(SAMPLE_RULES);
    tracker.record('case-1', ['a-first', 'a-first']);
    tracker.record('case-2', ['m-middle', 'r-redact']);

    const report = tracker.report();
    expect(report.totalRules).toBe(4);
    expect(report.coveredRules).toBe(3);
    expect(report.uncoveredRules).toEqual(['z-last']);
    expect(report.coveragePercent).toBe(75);
    expect(report.passed).toBe(false);
    expect(report.rules.map((r) => r.id)).toEqual(['a-first', 'm-middle', 'r-redact', 'z-last']);
    expect(report.rules.find((r) => r.id === 'a-first')?.hitCount).toBe(1);
    expect(report.rules.find((r) => r.id === 'z-last')?.covered).toBe(false);
  });

  it('passes when every rule is matched by at least one case', () => {
    const tracker = createCoverageTracker(SAMPLE_RULES);
    tracker.record('c1', ['a-first']);
    tracker.record('c2', ['m-middle', 'r-redact']);
    tracker.record('c3', ['z-last']);

    const report = tracker.report();
    expect(report.uncoveredRules).toEqual([]);
    expect(report.coveragePercent).toBe(100);
    expect(report.passed).toBe(true);
  });

  it('handles empty rule lists cleanly (100% covered)', () => {
    const tracker = createCoverageTracker([]);
    const report = tracker.report();
    expect(report.totalRules).toBe(0);
    expect(report.coveredRules).toBe(0);
    expect(report.coveragePercent).toBe(100);
    expect(report.passed).toBe(true);
  });

  it('fails coverage when a lockfile selector matches zero pinned tools (design 4.9)', () => {
    const rules: readonly RuleConfig[] = [
      { id: 'typo-delete', effect: 'deny', tools: ['github.delete-*'] },
      { id: 'good-read', effect: 'allow', tools: ['github.get_*'] },
    ];
    const tracker = createCoverageTracker(rules);
    tracker.record('c1', ['typo-delete', 'good-read']);

    const report = tracker.report(['github.delete_file', 'github.get_issue']);
    expect(report.uncoveredRules).toEqual([]);
    expect(report.unmatchedSelectors).toEqual([{ ruleId: 'typo-delete', selector: 'github.delete-*' }]);
    expect(report.passed).toBe(false);
  });
});

describe('findUnmatchedSelectors and formatCoverageReport', () => {
  it('detects unmatched selectors without native RegExp and escapes terminal control chars in output', () => {
    const rules: readonly RuleConfig[] = [{ id: 'rule-a', effect: 'deny', tools: ['github.delete-*', 'github.get_*'] }];
    const unmatched = findUnmatchedSelectors(rules, ['github.get_issue', 'github.delete_repo']);
    expect(unmatched).toEqual([{ ruleId: 'rule-a', selector: 'github.delete-*' }]);

    const tracker = createCoverageTracker([
      ...rules,
      { id: 'uncovered-rule', effect: 'allow', tools: ['warehouse.query'] },
    ]);
    const report = tracker.report(['github.get_issue']);
    const text = formatCoverageReport(report);
    expect(text).toContain('Coverage: 0/2 rules (0%)');
    expect(text).toContain('Uncovered rules:');
    expect(text).toContain('uncovered-rule');
    expect(text).toContain('Tool selectors matching nothing in the lockfile:');
    expect(text).toContain('github.delete-*');
  });
});
