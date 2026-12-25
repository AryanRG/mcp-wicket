import { describe, expect, it } from 'vitest';

import { evaluateSearchQuality } from '../../search-quality/evaluate.ts';

describe('catalog/search quality gate', () => {
  it('passes Recall@5 >= 90% on both tuned (2/3) and held-out (1/3) sets across 150 tools', () => {
    const report = evaluateSearchQuality(5);

    expect(report.toolCount).toBe(150);
    expect(report.queryCount).toBeGreaterThanOrEqual(60);
    expect(report.tuned.total).toBe(44);
    expect(report.heldOut.total).toBe(22);

    expect(report.tuned.recall, `Tuned misses: ${JSON.stringify(report.tuned.misses)}`).toBeGreaterThanOrEqual(0.9);
    expect(report.heldOut.recall, `Held-out misses: ${JSON.stringify(report.heldOut.misses)}`).toBeGreaterThanOrEqual(
      0.9,
    );
  });
});
