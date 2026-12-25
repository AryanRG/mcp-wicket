/**
 * End-to-end validation of committed examples/ and the README budget fixture.
 * Checks each policy offline with 100% rule coverage and no upstream secrets.
 * Keeps the README o200k_base budget figures reproducible.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

const ROOT = resolve(import.meta.dirname, '..', '..');
const BIN = resolve(ROOT, 'dist', 'bin.js');

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function runCli(args: readonly string[]) {
  const homeDir = mkdtempSync(join(tmpdir(), 'wicket-examples-e2e-'));
  tempDirs.push(homeDir);
  const env: Record<string, string | undefined> = {
    ...process.env,
    NO_COLOR: '1',
    HOME: homeDir,
    XDG_STATE_HOME: join(homeDir, 'state'),
  };
  delete env['GITHUB_TOKEN'];
  delete env['WAREHOUSE_READONLY_URL'];
  const result = spawnSync(process.execPath, [BIN, ...args], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
    timeout: 30_000,
  });
  if (result.error !== undefined) throw result.error;
  return result;
}

describe('committed examples and README budget fixture', () => {
  it.each<[string, number]>([
    ['basic', 20],
    ['postgres-readonly', 12],
    ['github-scoped', 14],
    ['filesystem-sandbox', 14],
  ])('examples/%s passes offline with --require-coverage and 100% rule coverage', (example, minimumCases) => {
    expect(existsSync(BIN), 'run npm run build before test:e2e').toBe(true);

    const res = runCli([
      'test',
      '--config',
      `examples/${example}/wicket.yaml`,
      '--suite',
      `examples/${example}/wicket.test.yaml`,
      '--require-coverage',
      '--json',
    ]);

    expect(res.status, res.stderr + res.stdout).toBe(0);
    const parsed = JSON.parse(res.stdout) as {
      schemaVersion: number;
      ok: boolean;
      summary: { total: number; passed: number; failed: number };
      coverage: { totalRules: number; coveredRules: number; coveragePercent: number; uncoveredRules: string[] };
    };
    expect(parsed.schemaVersion).toBe(1);
    expect(parsed.ok).toBe(true);
    expect(parsed.summary.failed).toBe(0);
    expect(parsed.summary.total).toBeGreaterThanOrEqual(minimumCases);
    expect(parsed.summary.passed).toBe(parsed.summary.total);
    expect(parsed.coverage.totalRules).toBeGreaterThan(0);
    expect(parsed.coverage.coveredRules).toBe(parsed.coverage.totalRules);
    expect(parsed.coverage.coveragePercent).toBe(100);
    expect(parsed.coverage.uncoveredRules).toEqual([]);
  });

  it('test/fixtures/budget-large-catalog.yaml reproduces the README o200k_base token budget table', () => {
    expect(existsSync(BIN), 'run npm run build before test:e2e').toBe(true);

    const res = runCli(['budget', '--config', 'test/fixtures/budget-large-catalog.yaml', '--calls', '3', '--json']);

    expect(res.status, res.stderr).toBe(0);
    const parsed = JSON.parse(res.stdout) as {
      schemaVersion: number;
      ok: boolean;
      tokenizer: string;
      totals: { tools: number; eagerTokens: number };
      surfaces: {
        eager: { atStart: number; afterCalls: number };
        nativeDeferral: { atStart: number; afterCalls: number };
        wicketSearch: { atStart: number; afterCalls: number };
        wicketDirect: { atStart: number; afterCalls: number };
      };
    };
    expect(parsed.schemaVersion).toBe(1);
    expect(parsed.ok).toBe(true);
    expect(parsed.tokenizer).toBe('o200k_base');
    expect(parsed.totals.tools).toBe(150);
    expect(parsed.totals.eagerTokens).toBe(8513);
    expect(parsed.surfaces.eager).toMatchObject({ atStart: 8513, afterCalls: 8513 });
    expect(parsed.surfaces.nativeDeferral).toMatchObject({ atStart: 784, afterCalls: 947 });
    expect(parsed.surfaces.wicketSearch).toMatchObject({ atStart: 439, afterCalls: 1599 });
    expect(parsed.surfaces.wicketDirect).toMatchObject({ atStart: 8934, afterCalls: 8934 });
  });
});
