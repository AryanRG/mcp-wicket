/**
 * Security checks for M0.
 *
 * 1. The built CLI writes zero bytes to stdout for `serve` (design 5.8).
 * 2. The zero-call pattern (design 8.1, AGENTS.md "Tests"). This is a
 *    pattern test for M0: it shows how a denial test asserts that the
 *    upstream received zero calls. The real pipeline (B5) gets its own
 *    denial tests in this suite.
 */
import { beforeAll, describe, expect, it } from 'vitest';

import type { PolicyEngine, UpstreamCaller } from '../../src/contracts/ports.ts';
import type { CatalogTool, JsonObject, UpstreamResult } from '../../src/contracts/types.ts';
import { catalogTool, FakePolicyEngine, FakeUpstreamCaller, policyResult } from '../fakes/index.ts';
import { ensureBuilt, runCli } from '../helpers/built-cli.ts';

beforeAll(() => {
  ensureBuilt();
}, 120_000);

describe('built CLI keeps stdout clean', () => {
  it.each([
    [['serve']],
    [['serve', '--transport', 'stdio']],
    [['serve', '--config', 'missing.yaml', '--log-level', 'debug']],
    [['serve', '--headless', '--surface', 'search']],
  ])('mcp-wicket %j writes zero bytes to stdout and exits 2 when config is missing', async (args) => {
    const result = await runCli(args);
    expect(result.stdout.length).toBe(0);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain('mcp-wicket serve:');
  });

  it.each([
    [['serve', '--transport', 'tcp']],
    [['serve', '--no-such-option']],
    // The option belongs to serve, so before the command it is unknown.
    [['--log-level', 'debug', 'serve']],
  ])('mcp-wicket %j is a usage error with zero bytes on stdout', async (args) => {
    const result = await runCli(args);
    expect(result.stdout.length).toBe(0);
    expect(result.code).toBe(2);
  });
});

/**
 * The smallest possible gate: evaluate, then call only on allow. It stands
 * in for the pipeline until B5, so the assertion style is in place.
 */
async function gate(
  policy: PolicyEngine,
  upstream: UpstreamCaller,
  tool: CatalogTool,
  args: JsonObject,
): Promise<UpstreamResult | 'refused'> {
  const result = await policy.evaluate(tool.id, args);
  if (result.decision !== 'allow') return 'refused';
  const pin = { tool: tool.id, definitionHash: tool.definitionHash, generation: 1 };
  return upstream.call(tool, args, { pin, signal: new AbortController().signal });
}

describe('zero-call pattern (M0 pattern test)', () => {
  const tool = catalogTool('basic.echo');

  it('a default deny reaches the upstream zero times', async () => {
    const policy = new FakePolicyEngine();
    const upstream = new FakeUpstreamCaller();
    expect(await gate(policy, upstream, tool, { text: 'hi' })).toBe('refused');
    expect(policy.evaluations).toHaveLength(1);
    expect(upstream.calls).toHaveLength(0);
    expect(upstream.refusedStale).toHaveLength(0);
  });

  it('a confirm decision without an answer reaches the upstream zero times', async () => {
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('confirm'));
    const upstream = new FakeUpstreamCaller();
    expect(await gate(policy, upstream, tool, { text: 'hi' })).toBe('refused');
    expect(upstream.calls).toHaveLength(0);
  });

  it('an allow reaches the upstream exactly once', async () => {
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow'));
    const upstream = new FakeUpstreamCaller();
    await gate(policy, upstream, tool, { text: 'hi' });
    expect(upstream.calls).toHaveLength(1);
  });
});
