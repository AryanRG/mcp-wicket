/**
 * Reports the evaluation time for 100 rules. The design budget is a median under 1 ms. It is a
 * reported number for now (design 8.2), so a slow machine does not fail this test.
 */
import { expect, it } from 'vitest';

import type { RuleConfig } from '../../../src/contracts/config.ts';
import { engine, equals, glob, isIn, notRegex, range, rule, TOOL, toolId, when } from './support.ts';

const EFFECTS = ['allow', 'deny', 'require', 'confirm'] as const;

it('reports the median time for 100 rules', async () => {
  const rules: RuleConfig[] = Array.from({ length: 100 }, (_, i) => {
    const effect = EFFECTS[i % 4] ?? 'deny';
    const conditions =
      effect === 'require'
        ? [when('repo', notRegex(`secret-${String(i)}-.*`)), when('count', range({ min: 0, max: 100 }))]
        : [
            when('owner', equals('acme')),
            when('files[*].path', glob('src/**')),
            when('repo', isIn('api', `repo-${String(i)}`)),
          ];
    return rule(effect, `rule-${String(i)}`, conditions, { tools: ['other.*', 'srv.*'] });
  });
  const e = engine(rules);
  const args = {
    owner: 'acme',
    repo: 'web',
    count: 5,
    files: [{ path: 'src/a.ts' }, { path: 'src/b/c.ts' }, { path: 'docs/d.md' }],
  };
  const times: number[] = [];
  for (let i = 0; i < 600; i += 1) {
    const start = performance.now();
    const result = await e.evaluate(toolId(TOOL), args);
    times.push(performance.now() - start);
    expect(result.trace).toHaveLength(100);
  }
  const measured = times.slice(100).sort((a, b) => a - b);
  const at = (share: number): string => (measured[Math.floor(measured.length * share)] ?? NaN).toFixed(3);
  console.log(`policy evaluation, 100 rules: median ${at(0.5)} ms, p95 ${at(0.95)} ms (budget: median 1 ms)`);
});
