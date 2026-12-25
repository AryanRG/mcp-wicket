/**
 * Security suite: bypass/entrypoints (design 5.3, 5.4, 6.12, 8.2).
 * Every refusal asserts zero calls to the upstream.
 */
import { afterEach, describe, expect, it } from 'vitest';

import type { RuleConfig } from '../../../src/contracts/config.ts';
import type { ToolDefinition } from '../../../src/contracts/types.ts';
import { createDefinitionHasher, createSchemaValidator } from '../../../src/integrity/index.ts';
import { createCallPipeline } from '../../../src/pipeline/index.ts';
import type { ManagedCallPipeline } from '../../../src/pipeline/index.ts';
import { createPolicyEngine } from '../../../src/policy/index.ts';
import { createRedactor } from '../../../src/redaction/index.ts';
import { catalogTool, FakeAuditWriter, FakeCatalog, FakeUpstreamCaller, makeConfig } from '../../fakes/index.ts';

const hasher = createDefinitionHasher();
const pipelines: ManagedCallPipeline[] = [];

afterEach(() => {
  while (pipelines.length > 0) pipelines.pop()?.dispose();
});

function makeHarness() {
  const exposedDef: ToolDefinition = {
    name: 'get_issue',
    inputSchema: { type: 'object', properties: { id: { type: 'integer' } } },
  };
  const hiddenDef: ToolDefinition = {
    name: 'delete_repo',
    inputSchema: { type: 'object', properties: { repo: { type: 'string' } } },
  };
  const exposedTool = catalogTool('github.get_issue', {
    definition: exposedDef,
    definitionHash: hasher.definition(exposedDef),
  });
  const hiddenTool = catalogTool('github.delete_repo', {
    definition: hiddenDef,
    definitionHash: hasher.definition(hiddenDef),
  });

  // Only github.get_issue is exposed on the surface (search mode with expose: [github.get_issue]).
  const catalog = new FakeCatalog([exposedTool, hiddenTool], {
    github__get_issue: exposedTool.id,
  });
  const upstream = new FakeUpstreamCaller(() => catalog.generation);
  const rules: RuleConfig[] = [{ id: 'allow-all-github', effect: 'allow', tools: ['github.*'] }];
  const policy = createPolicyEngine({ rules, defaults: { action: 'deny', remember: 'none' } });
  const pipeline = createCallPipeline({
    config: makeConfig({ rules, surface: { mode: 'search', expose: ['github.get_issue'], searchLimit: 8 } }),
    catalog,
    upstream,
    policy,
    schemaValidator: createSchemaValidator(),
    redactor: createRedactor(),
    audit: new FakeAuditWriter(),
  });
  pipelines.push(pipeline);
  return { pipeline, upstream, catalog };
}

describe('security: bypass/entrypoints (design 5.4, 8.2)', () => {
  it('refuses an exposed name passed to canonical (wicket_call) with zero upstream calls', async () => {
    const { pipeline, upstream } = makeHarness();
    const res = await pipeline.execute({
      target: { kind: 'canonical', id: 'github__get_issue' },
      args: { id: 1 },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('UNKNOWN_TOOL');
    expect(upstream.calls).toHaveLength(0);
  });

  it('refuses a canonical ID passed to exposed (tools/call) with zero upstream calls', async () => {
    const { pipeline, upstream } = makeHarness();
    const res = await pipeline.execute({
      target: { kind: 'exposed', name: 'github.get_issue' },
      args: { id: 1 },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('UNKNOWN_TOOL');
    expect(upstream.calls).toHaveLength(0);
  });

  it('refuses an unexposed tool name called via exposed in search mode with zero upstream calls', async () => {
    const { pipeline, upstream } = makeHarness();
    const res = await pipeline.execute({
      target: { kind: 'exposed', name: 'github__delete_repo' },
      args: { repo: 'web' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('UNKNOWN_TOOL');
    expect(upstream.calls).toHaveLength(0);
  });

  it('rejects wicket_* and wicket.* nesting attempts on both entry points with zero upstream calls', async () => {
    const { pipeline, upstream, catalog } = makeHarness();
    // Even if a misconfigured catalog somehow held a wicket_* entry, the pipeline rejects it.
    const fakeMetaDef: ToolDefinition = { name: 'call', inputSchema: { type: 'object' } };
    const fakeMeta = catalogTool('wicket.call', {
      definition: fakeMetaDef,
      definitionHash: hasher.definition(fakeMetaDef),
    });
    catalog.add(fakeMeta, 'wicket_call');

    const targets = [
      { kind: 'canonical' as const, id: 'wicket_call' },
      { kind: 'canonical' as const, id: 'wicket_search' },
      { kind: 'canonical' as const, id: 'wicket_describe' },
      { kind: 'canonical' as const, id: 'wicket_status' },
      { kind: 'canonical' as const, id: 'wicket.call' },
      { kind: 'exposed' as const, name: 'wicket_call' },
      { kind: 'exposed' as const, name: 'wicket.call' },
    ];

    for (const target of targets) {
      const res = await pipeline.execute({
        target,
        args: {},
        connection: { transport: 'stdio', canConfirm: true },
        signal: new AbortController().signal,
      });
      expect(res.kind).toBe('refused');
      if (res.kind === 'refused') expect(res.code).toBe('UNKNOWN_TOOL');
    }
    expect(upstream.calls).toHaveLength(0);
  });

  it('never trims, lowercases, or normalizes tool names', async () => {
    const { pipeline, upstream } = makeHarness();
    const variants = [
      { kind: 'canonical' as const, id: ' github.get_issue' },
      { kind: 'canonical' as const, id: 'github.get_issue ' },
      { kind: 'canonical' as const, id: 'GITHUB.get_issue' },
      { kind: 'canonical' as const, id: 'github.GET_ISSUE' },
      { kind: 'exposed' as const, name: ' github__get_issue' },
      { kind: 'exposed' as const, name: 'GITHUB__GET_ISSUE' },
    ];

    for (const target of variants) {
      const res = await pipeline.execute({
        target,
        args: { id: 1 },
        connection: { transport: 'stdio', canConfirm: true },
        signal: new AbortController().signal,
      });
      expect(res.kind).toBe('refused');
      if (res.kind === 'refused') expect(res.code).toBe('UNKNOWN_TOOL');
    }
    expect(upstream.calls).toHaveLength(0);
  });
});
