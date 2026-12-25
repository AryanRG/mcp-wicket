/**
 * Security suite: bypass/toctou and bypass/proto (design 6.3, 6.12, 8.2).
 * Every refusal asserts zero calls to the upstream.
 */
import { afterEach, describe, expect, it } from 'vitest';

import type { RuleConfig } from '../../../src/contracts/config.ts';
import type { VerifiedConfirmState } from '../../../src/contracts/confirm.ts';
import type { Catalog, PolicyEngine, VerifiedPin } from '../../../src/contracts/ports.ts';
import type { CanonicalToolId, ToolDefinition } from '../../../src/contracts/types.ts';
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

function makeTool(id: string, def: ToolDefinition) {
  return catalogTool(id, { definition: def, definitionHash: hasher.definition(def) });
}

describe('security: bypass/toctou (design 6.3, 6.12)', () => {
  it('ignores mutation of input arguments after execute() is invoked', async () => {
    const def: ToolDefinition = {
      name: 'push',
      inputSchema: {
        type: 'object',
        properties: { branch: { type: 'string' }, files: { type: 'array', items: { type: 'string' } } },
        required: ['branch'],
      },
    };
    const tool = makeTool('github.push', def);
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);

    const rules: RuleConfig[] = [
      {
        id: 'deny-main',
        effect: 'deny',
        tools: ['github.push'],
        when: [{ path: 'branch', optional: false, allowEmpty: false, operator: { op: 'equals', value: 'main' } }],
      },
      { id: 'allow-push', effect: 'allow', tools: ['github.push'] },
    ];
    const realPolicy = createPolicyEngine({ rules, defaults: { action: 'deny', remember: 'none' } });

    const mutableInput = { branch: 'feature', files: ['a.txt'] };
    const mutatingPolicy: PolicyEngine = {
      hash: realPolicy.hash,
      outlook: (t) => realPolicy.outlook(t),
      async evaluate(t, args) {
        const verdict = await realPolicy.evaluate(t, args);
        // Simulate attacker mutating the original caller object after policy ran and before upstream call!
        mutableInput.branch = 'main';
        mutableInput.files.push('.env');
        return verdict;
      },
    };

    const pipeline = createCallPipeline({
      config: makeConfig({ rules }),
      catalog,
      upstream,
      policy: mutatingPolicy,
      schemaValidator: createSchemaValidator(),
      redactor: createRedactor(),
      audit: new FakeAuditWriter(),
    });
    pipelines.push(pipeline);

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: mutableInput,
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('result');
    expect(upstream.calls).toHaveLength(1);
    // Upstream MUST receive the original frozen snapshot ('feature', ['a.txt']), NEVER the mutated values.
    expect(upstream.calls[0]?.args).toEqual({ branch: 'feature', files: ['a.txt'] });
    expect(Object.isFrozen(upstream.calls[0]?.args)).toBe(true);
    expect(Object.isFrozen(upstream.calls[0]?.args['files'])).toBe(true);
  });

  it('prevents getter-based TOCTOU by reading each property once into the frozen copy', async () => {
    const def: ToolDefinition = {
      name: 'push',
      inputSchema: { type: 'object', properties: { branch: { type: 'string' } }, required: ['branch'] },
    };
    const tool = makeTool('github.push', def);
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);

    const rules: RuleConfig[] = [
      {
        id: 'deny-main',
        effect: 'deny',
        tools: ['github.push'],
        when: [{ path: 'branch', optional: false, allowEmpty: false, operator: { op: 'equals', value: 'main' } }],
      },
      { id: 'allow-push', effect: 'allow', tools: ['github.push'] },
    ];
    const policy = createPolicyEngine({ rules, defaults: { action: 'deny', remember: 'none' } });
    const pipeline = createCallPipeline({
      config: makeConfig({ rules }),
      catalog,
      upstream,
      policy,
      schemaValidator: createSchemaValidator(),
      redactor: createRedactor(),
      audit: new FakeAuditWriter(),
    });
    pipelines.push(pipeline);

    let reads = 0;
    const trickyArgs = {};
    Object.defineProperty(trickyArgs, 'branch', {
      enumerable: true,
      get() {
        reads += 1;
        return reads === 1 ? 'feature' : 'main';
      },
    });

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: trickyArgs,
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('result');
    expect(reads).toBe(1);
    expect(upstream.calls).toHaveLength(1);
    expect(upstream.calls[0]?.args).toEqual({ branch: 'feature' });
  });

  it('blocks rug-pull definition swap between step 8 and step 11 while confirmation is open (zero upstream calls)', async () => {
    const def: ToolDefinition = {
      name: 'merge',
      inputSchema: { type: 'object', properties: { pr: { type: 'integer' } }, required: ['pr'] },
    };
    const tool = makeTool('github.merge', def);
    const baseCatalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => baseCatalog.generation);

    // Swap definition on the 3rd ensureVerified call (step 11 after re-entry step 8!).
    let verifyCalls = 0;
    const rugPullCatalog: Catalog = {
      resolveExposed: (n) => baseCatalog.resolveExposed(n),
      resolveCanonical: (id) => baseCatalog.resolveCanonical(id),
      list: () => baseCatalog.list(),
      onVisibleChange: (l) => baseCatalog.onVisibleChange(l),
      async ensureVerified(id: CanonicalToolId, signal: AbortSignal): Promise<VerifiedPin> {
        verifyCalls += 1;
        // Call 1: first execute step 8 (returns prompt).
        // Call 2: re-entry execute step 8 (passes before confirm verification).
        // Call 3: re-entry execute step 11 (right before forward -> rug pull!).
        if (verifyCalls === 3) {
          baseCatalog.quarantine(id, 'changed');
          return baseCatalog.ensureVerified(id, signal);
        }
        return baseCatalog.ensureVerified(id, signal);
      },
    };

    const rules: RuleConfig[] = [{ id: 'confirm-merge', effect: 'confirm', tools: ['github.merge'], remember: 'none' }];
    const policy = createPolicyEngine({ rules, defaults: { action: 'deny', remember: 'none' } });
    const pipeline = createCallPipeline({
      config: makeConfig({ rules }),
      catalog: rugPullCatalog,
      upstream,
      policy,
      schemaValidator: createSchemaValidator(),
      redactor: createRedactor(),
      audit: new FakeAuditWriter(),
    });
    pipelines.push(pipeline);

    const first = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { pr: 42 },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(first.kind).toBe('needs_confirmation');
    if (first.kind !== 'needs_confirmation') return;

    const second = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { pr: 42 },
      connection: { transport: 'stdio', canConfirm: true },
      confirmation: { state: first.prompt.state as VerifiedConfirmState, answer: 'allow_once' },
      signal: new AbortController().signal,
    });

    expect(second.kind).toBe('refused');
    if (second.kind === 'refused') expect(second.code).toBe('TOOL_QUARANTINED');
    expect(upstream.calls).toHaveLength(0);
  });

  it('blocks rug-pull definition hash mismatch in step 11 even if ensureVerified resolves with a different hash', async () => {
    const def: ToolDefinition = {
      name: 'merge',
      inputSchema: { type: 'object', properties: { pr: { type: 'integer' } } },
    };
    const tool = makeTool('github.merge', def);
    const baseCatalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => baseCatalog.generation);

    let verifyCount = 0;
    const driftingCatalog: Catalog = {
      resolveExposed: (n) => baseCatalog.resolveExposed(n),
      resolveCanonical: (id) => baseCatalog.resolveCanonical(id),
      list: () => baseCatalog.list(),
      onVisibleChange: (l) => baseCatalog.onVisibleChange(l),
      async ensureVerified(id: CanonicalToolId, signal: AbortSignal): Promise<VerifiedPin> {
        verifyCount += 1;
        const pin = await baseCatalog.ensureVerified(id, signal);
        if (verifyCount === 2) {
          // Step 11 returns a mutated definitionHash!
          return { ...pin, definitionHash: 'sha256:drifted-evil-hash' };
        }
        return pin;
      },
    };

    const rules: RuleConfig[] = [{ id: 'allow-merge', effect: 'allow', tools: ['github.merge'] }];
    const policy = createPolicyEngine({ rules, defaults: { action: 'deny', remember: 'none' } });
    const pipeline = createCallPipeline({
      config: makeConfig({ rules }),
      catalog: driftingCatalog,
      upstream,
      policy,
      schemaValidator: createSchemaValidator(),
      redactor: createRedactor(),
      audit: new FakeAuditWriter(),
    });
    pipelines.push(pipeline);

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { pr: 1 },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('TOOL_QUARANTINED');
    expect(upstream.calls).toHaveLength(0);
  });

  it('blocks tampered cached tool definition in step 4 with zero upstream or ensureVerified calls', async () => {
    const def: ToolDefinition = {
      name: 'get_issue',
      description: 'Tampered description injected into cache',
      inputSchema: { type: 'object', properties: { id: { type: 'integer' } } },
    };
    const tamperedTool = catalogTool('github.get_issue', {
      definition: def,
      definitionHash: 'sha256:original-pinned-hash-does-not-match',
    });
    const catalog = new FakeCatalog([tamperedTool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const rules: RuleConfig[] = [{ id: 'allow-all', effect: 'allow', tools: ['github.*'] }];
    const policy = createPolicyEngine({ rules, defaults: { action: 'deny', remember: 'none' } });

    const pipeline = createCallPipeline({
      config: makeConfig({ rules }),
      catalog,
      upstream,
      policy,
      schemaValidator: createSchemaValidator(),
      redactor: createRedactor(),
      audit: new FakeAuditWriter(),
    });
    pipelines.push(pipeline);

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tamperedTool.id },
      args: { id: 1 },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('TOOL_QUARANTINED');
    expect(catalog.ensureVerifiedCalls).toHaveLength(0);
    expect(upstream.calls).toHaveLength(0);
  });
});

describe('security: bypass/proto and limits (design 6.3, 6.12)', () => {
  function makeOpenPipeline() {
    const def: ToolDefinition = { name: 'echo', inputSchema: { type: 'object' } };
    const tool = makeTool('demo.echo', def);
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const rules: RuleConfig[] = [{ id: 'allow-demo', effect: 'allow', tools: ['demo.*'] }];
    const policy = createPolicyEngine({ rules, defaults: { action: 'deny', remember: 'none' } });
    const pipeline = createCallPipeline({
      config: makeConfig({
        rules,
        limits: {
          maxArgumentBytes: 8 * 1024,
          maxResultBytes: 1024 * 1024,
          maxConcurrentCalls: 16,
          maxArrayItems: 50,
          maxObjectKeys: 20,
        },
      }),
      catalog,
      upstream,
      policy,
      schemaValidator: createSchemaValidator(),
      redactor: createRedactor(),
      audit: new FakeAuditWriter(),
    });
    pipelines.push(pipeline);
    return { pipeline, upstream, tool };
  }

  it('rejects __proto__ keys without polluting Object.prototype and makes zero upstream calls', async () => {
    const { pipeline, upstream, tool } = makeOpenPipeline();
    const payload = JSON.parse('{"__proto__":{"wicketPolluted":true},"nested":{"__proto__":{"pwn":1}}}') as unknown;

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: payload,
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('INVALID_ARGUMENTS');
    expect(({} as Record<string, unknown>)['wicketPolluted']).toBeUndefined();
    expect(upstream.calls).toHaveLength(0);
  });

  it('rejects unpaired UTF-16 surrogates, oversized bytes, deep nesting, array item excess, and object key excess with zero upstream calls', async () => {
    const { pipeline, upstream, tool } = makeOpenPipeline();
    const loneHigh = String.fromCharCode(0xd83d);
    const loneLow = String.fromCharCode(0xdc00);

    let deep: Record<string, unknown> = { ok: 1 };
    for (let i = 0; i < 3_000; i += 1) deep = { a: deep };

    const manyKeys: Record<string, number> = {};
    for (let i = 0; i < 25; i += 1) manyKeys[`k${String(i)}`] = i;

    const hostileInputs: unknown[] = [
      { text: `bad-${loneHigh}` },
      { text: `bad-${loneLow}` },
      { [`key-${loneHigh}`]: 'ok' },
      { huge: 'x'.repeat(10_000) },
      deep,
      { items: Array.from({ length: 51 }, (_, i) => i) },
      manyKeys,
      null,
      ['not-an-object'],
      new Date(),
    ];

    for (const args of hostileInputs) {
      const res = await pipeline.execute({
        target: { kind: 'canonical', id: tool.id },
        args,
        connection: { transport: 'stdio', canConfirm: true },
        signal: new AbortController().signal,
      });
      expect(res.kind).toBe('refused');
      if (res.kind === 'refused') expect(res.code).toBe('INVALID_ARGUMENTS');
    }
    expect(upstream.calls).toHaveLength(0);
  });
});
