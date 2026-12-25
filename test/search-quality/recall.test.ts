import { describe, expect, it } from 'vitest';

import { evaluateSearchQuality } from './evaluate.ts';
import { SEARCH_QUALITY_QUERIES } from './queries.ts';

describe('search quality gate (Recall@5 >= 90%)', () => {
  it('uses >= 60 realistic queries over >= 100 tools with a 2/3 tuned and 1/3 held-out split', () => {
    const report = evaluateSearchQuality(5);
    expect(report.toolCount).toBeGreaterThanOrEqual(100);
    expect(report.queryCount).toBeGreaterThanOrEqual(60);
    expect(report.tuned.total).toBe(Math.round((report.queryCount * 2) / 3));
    expect(report.heldOut.total).toBe(report.queryCount - report.tuned.total);
    expect(new Set(SEARCH_QUALITY_QUERIES.map((q) => q.id)).size).toBe(SEARCH_QUALITY_QUERIES.length);
  });

  it('achieves Recall@5 >= 90% on BOTH tuned and held-out query sets', () => {
    const report = evaluateSearchQuality(5);
    expect(report.tuned.recall, `Tuned misses: ${JSON.stringify(report.tuned.misses)}`).toBeGreaterThanOrEqual(0.9);
    expect(report.heldOut.recall, `Held-out misses: ${JSON.stringify(report.heldOut.misses)}`).toBeGreaterThanOrEqual(
      0.9,
    );
    expect(report.overall.recall).toBeGreaterThanOrEqual(0.9);
  });
});
