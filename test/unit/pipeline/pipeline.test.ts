import { afterEach, describe, expect, it } from 'vitest';

import type { RuleConfig } from '../../../src/contracts/config.ts';
import type { VerifiedConfirmState } from '../../../src/contracts/confirm.ts';
import { WicketError } from '../../../src/contracts/errors.ts';
import type { Catalog, PolicyEngine, Redactor, SchemaValidator, VerifiedPin } from '../../../src/contracts/ports.ts';
import type {
  CanonicalToolId,
  CatalogTool,
  JsonObject,
  ProgressUpdate,
  ToolDefinition,
  UpstreamResult,
} from '../../../src/contracts/types.ts';
import { createDefinitionHasher, createSchemaValidator } from '../../../src/integrity/index.ts';
import { createCallPipeline, createSessionApprovals } from '../../../src/pipeline/index.ts';
import type { ManagedCallPipeline } from '../../../src/pipeline/index.ts';
import { createPolicyEngine } from '../../../src/policy/index.ts';
import { createRedactor } from '../../../src/redaction/index.ts';
import {
  catalogTool,
  FakeAuditWriter,
  FakeCatalog,
  FakeLogger,
  FakePolicyEngine,
  FakeRedactor,
  FakeSchemaValidator,
  FakeUpstreamCaller,
  makeConfig,
  policyResult,
} from '../../fakes/index.ts';

const hasher = createDefinitionHasher();

function pinnedTool(
  id: string,
  defOverrides: Partial<ToolDefinition> = {},
  toolOverrides: Partial<Omit<CatalogTool, 'id' | 'definition' | 'definitionHash'>> = {},
): CatalogTool {
  const dot = id.indexOf('.');
  const name = dot === -1 ? id : id.slice(dot + 1);
  const definition: ToolDefinition = {
    name,
    inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
    ...defOverrides,
  };
  return catalogTool(id, {
    definition,
    definitionHash: hasher.definition(definition),
    ...toolOverrides,
  });
}

const pipelines: ManagedCallPipeline[] = [];
function track(p: ManagedCallPipeline): ManagedCallPipeline {
  pipelines.push(p);
  return p;
}

afterEach(() => {
  while (pipelines.length > 0) {
    pipelines.pop()?.dispose();
  }
});

describe('CallPipeline 13-step execution', () => {
  it('runs all 13 steps in order and passes the exact same frozen args object to schema, redactor, policy, and upstream', async () => {
    const tool = pinnedTool('github.get_issue', {
      inputSchema: {
        type: 'object',
        properties: { owner: { type: 'string' }, number: { type: 'integer' } },
        required: ['owner', 'number'],
      },
    });
    const catalog = new FakeCatalog([tool], { github__get_issue: tool.id });
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    upstream.respondWith(() => ({ content: [{ type: 'text', text: 'issue #7' }] }));

    const observedRefs: JsonObject[] = [];
    const realSchema = createSchemaValidator();
    const spySchema: SchemaValidator = {
      check: (s) => realSchema.check(s),
      validateInput: (t, a) => {
        observedRefs.push(a);
        return realSchema.validateInput(t, a);
      },
      validateOutput: (t, v) => realSchema.validateOutput(t, v),
    };

    const realRedactor = createRedactor();
    const spyRedactor: Redactor = {
      text: (v) => realRedactor.text(v),
      args: (v) => realRedactor.args(v),
      result: (t, v) => realRedactor.result(t, v),
      progress: (t, v) => realRedactor.progress(t, v),
      error: (t, v) => realRedactor.error(t, v),
      findInArgs: (v) => {
        observedRefs.push(v);
        return realRedactor.findInArgs(v);
      },
    };

    const rules: RuleConfig[] = [{ id: 'allow-reads', effect: 'allow', tools: ['github.get_*'] }];
    const realPolicy = createPolicyEngine({ rules, defaults: { action: 'deny', remember: 'none' } });
    const spyPolicy: PolicyEngine = {
      hash: realPolicy.hash,
      outlook: (t) => realPolicy.outlook(t),
      evaluate: (t, a) => {
        observedRefs.push(a);
        return realPolicy.evaluate(t, a);
      },
    };

    const audit = new FakeAuditWriter();
    const pipeline = track(
      createCallPipeline({
        config: makeConfig({ rules }),
        catalog,
        upstream,
        policy: spyPolicy,
        schemaValidator: spySchema,
        redactor: spyRedactor,
        audit,
      }),
    );

    const input = { owner: 'acme', number: 7 };
    const res = await pipeline.execute({
      target: { kind: 'exposed', name: 'github__get_issue' },
      args: input,
      connection: { transport: 'stdio', canConfirm: true, client: { name: 'test-client', version: '1.0' } },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('result');
    if (res.kind === 'result') {
      expect(res.result.content).toEqual([{ type: 'text', text: 'issue #7' }]);
      expect(res.receipt.length).toBeGreaterThan(0);
    }
    expect(upstream.calls).toHaveLength(1);
    const forwardedArgs = upstream.calls[0]?.args;
    expect(forwardedArgs).toBeDefined();
    expect(forwardedArgs).not.toBe(input);
    expect(Object.isFrozen(forwardedArgs)).toBe(true);
    // Schema, redactor.findInArgs, policy, and upstream all received the exact same frozen reference.
    expect(observedRefs).toHaveLength(3);
    for (const ref of observedRefs) {
      expect(ref).toBe(forwardedArgs);
    }
    // Step 8 and Step 11 both called ensureVerified.
    expect(catalog.ensureVerifiedCalls).toEqual([tool.id, tool.id]);
    // Both decision and outcome audit receipts were written with the same receipt ID.
    expect(audit.records).toHaveLength(2);
    expect(audit.records[0]?.event).toBe('decision');
    expect(audit.records[1]?.event).toBe('outcome');
    expect(audit.records[1]?.status).toBe('ok');
    expect(audit.records[0]?.receipt).toBe(audit.records[1]?.receipt);

    upstream.respondWith(() => ({ isError: true, content: [{ type: 'text', text: 'issue missing' }] }));
    const failed = await pipeline.execute({
      target: { kind: 'exposed', name: 'github__get_issue' },
      args: input,
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(failed).toMatchObject({ kind: 'result', result: { isError: true } });
    expect(audit.records.at(-1)).toMatchObject({ event: 'outcome', status: 'error' });
    expect(upstream.calls).toHaveLength(2);
  });

  it('does not start a lazy server when policy denies a cached tool (step 7 before step 8)', async () => {
    const tool = pinnedTool('github.delete_repo', {
      inputSchema: { type: 'object', properties: { repo: { type: 'string' } } },
    });
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() =>
      policyResult('deny', {
        decidingRules: ['no-delete'],
        matched: ['no-delete'],
        reason: 'Deletions are done by people.',
      }),
    );
    const audit = new FakeAuditWriter();

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit,
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: 'github.delete_repo' },
      args: { repo: 'web' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') {
      expect(res.code).toBe('POLICY_DENIED');
      expect(res.message).toContain('POLICY_DENIED');
      expect(res.message).toContain('no-delete');
      expect(res.message).toContain('Deletions are done by people.');
    }
    expect(catalog.ensureVerifiedCalls).toHaveLength(0);
    expect(upstream.calls).toHaveLength(0);
    expect(audit.records).toHaveLength(1);
    expect(audit.records[0]?.event).toBe('decision');
    expect(audit.records[0]?.['code']).toBe('POLICY_DENIED');
  });

  it('stops immediately in step 4 if tool is already quarantined without calling ensureVerified', async () => {
    const tool = pinnedTool('github.get_issue', {}, { state: 'quarantined', quarantineReason: 'changed' });
    const catalog = new FakeCatalog([tool], { github__get_issue: tool.id });
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow'));

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'exposed', name: 'github__get_issue' },
      args: { q: 'hi' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('TOOL_QUARANTINED');
    expect(catalog.ensureVerifiedCalls).toHaveLength(0);
    expect(policy.evaluations).toHaveLength(0);
    expect(upstream.calls).toHaveLength(0);
  });

  it('loads an uncached tool via ensureVerified in step 4 and then proceeds', async () => {
    const def: ToolDefinition = {
      name: 'ping',
      inputSchema: { type: 'object', properties: { msg: { type: 'string' } } },
    };
    const defHash = hasher.definition(def);
    const uncached: CatalogTool = {
      id: 'demo.ping' as CanonicalToolId,
      server: 'demo',
      definitionHash: defHash,
      state: 'available',
      allowUnknownArguments: false,
    };
    const baseCatalog = new FakeCatalog([uncached]);

    const loadingCatalog: Catalog = {
      resolveExposed: (name) => baseCatalog.resolveExposed(name),
      resolveCanonical: (id) => baseCatalog.resolveCanonical(id),
      list: () => baseCatalog.list(),
      onVisibleChange: (l) => baseCatalog.onVisibleChange(l),
      async ensureVerified(id: CanonicalToolId, signal: AbortSignal): Promise<VerifiedPin> {
        const pin = await baseCatalog.ensureVerified(id, signal);
        baseCatalog.add(catalogTool(id, { definition: def, definitionHash: defHash }));
        return pin;
      },
    };

    const upstream = new FakeUpstreamCaller(() => baseCatalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-demo'] }));

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog: loadingCatalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: 'demo.ping' },
      args: { msg: 'hello' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('result');
    expect(upstream.calls).toHaveLength(1);
    expect(baseCatalog.ensureVerifiedCalls).toHaveLength(3); // steps 4, 8, and 11
  });

  it('rejects schema violations and unknown top-level arguments in step 5 with zero upstream calls', async () => {
    const tool = pinnedTool('github.get_issue', {
      inputSchema: {
        type: 'object',
        properties: { number: { type: 'integer' } },
        required: ['number'],
      },
    });
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow'));

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );

    const badType = await pipeline.execute({
      target: { kind: 'canonical', id: 'github.get_issue' },
      args: { number: 'not-a-number' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(badType.kind).toBe('refused');
    if (badType.kind === 'refused') expect(badType.code).toBe('INVALID_ARGUMENTS');

    const unknownProp = await pipeline.execute({
      target: { kind: 'canonical', id: 'github.get_issue' },
      args: { number: 1, hiddenAlias: 'bypass' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(unknownProp.kind).toBe('refused');
    if (unknownProp.kind === 'refused') expect(unknownProp.code).toBe('INVALID_ARGUMENTS');

    expect(upstream.calls).toHaveLength(0);
    expect(policy.evaluations).toHaveLength(0);
  });

  it('maps step 8 ensureVerified failures BEFORE confirmation so users are never prompted for unrunnable calls', async () => {
    const tool = pinnedTool('github.push', {
      inputSchema: { type: 'object', properties: { branch: { type: 'string' } } },
    });
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() =>
      policyResult('confirm', {
        decidingRules: ['confirm-writes'],
        confirmRules: [{ id: 'confirm-writes', remember: 'session' }],
      }),
    );

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );

    for (const code of ['TOOL_QUARANTINED', 'UPSTREAM_UNAVAILABLE', 'UPSTREAM_AUTH_REQUIRED'] as const) {
      catalog.setEnsureVerified(tool.id, { kind: 'error', error: new WicketError(code, 'live check failed') });
      const res = await pipeline.execute({
        target: { kind: 'canonical', id: tool.id },
        args: { branch: 'dev' },
        connection: { transport: 'stdio', canConfirm: true },
        signal: new AbortController().signal,
      });
      expect(res.kind).toBe('refused');
      if (res.kind === 'refused') expect(res.code).toBe(code);
    }
    expect(upstream.calls).toHaveLength(0);
  });

  it('denies with AUDIT_UNAVAILABLE and zero upstream calls when decision receipt fails in step 10', async () => {
    const tool = pinnedTool('github.get_issue');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-read'] }));
    const audit = new FakeAuditWriter();
    audit.failNext(1);
    const logger = new FakeLogger();

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit,
        logger,
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'secret-free' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('AUDIT_UNAVAILABLE');
    expect(upstream.calls).toHaveLength(0);
    expect(logger.lines.some((l) => l.level === 'error')).toBe(true);
  });

  it('logs step 13 outcome audit failure to stderr without erasing a successful result', async () => {
    const tool = pinnedTool('github.get_issue');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-read'] }));
    const baseAudit = new FakeAuditWriter();
    const audit = {
      newReceiptId: () => baseAudit.newReceiptId(),
      write: (record: Parameters<FakeAuditWriter['write']>[0]) => {
        if (record.event === 'outcome') return Promise.reject(new Error('disk full'));
        return baseAudit.write(record);
      },
    };
    const logger = new FakeLogger();

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit,
        logger,
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'hi' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('result');
    expect(upstream.calls).toHaveLength(1);
    expect(logger.lines.some((l) => l.level === 'error')).toBe(true);
  });

  it('keeps argument limits separate from structured output limits and reports what failed', async () => {
    const tool = pinnedTool('warehouse.query', {
      outputSchema: { type: 'object', properties: { rows: { type: 'array', items: { type: 'integer' } } } },
    });
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow'));
    const limits = { ...makeConfig().limits, maxArrayItems: 1 };
    const pipeline = track(
      createCallPipeline({
        config: makeConfig({ limits }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator({ argumentLimits: limits }),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );
    const query = (rows: readonly (number | string)[]) => {
      upstream.respondWith(() => ({ content: [], structuredContent: { rows } }));
      return pipeline.execute({
        target: { kind: 'canonical', id: tool.id },
        args: {},
        connection: { transport: 'stdio', canConfirm: true },
        signal: new AbortController().signal,
      });
    };

    expect(await query([1, 2])).toMatchObject({ kind: 'result', result: { structuredContent: { rows: [1, 2] } } });
    expect(await query(['invalid'])).toMatchObject({
      code: 'RESULT_BLOCKED',
      message: expect.stringContaining('output schema validation'),
    });
    expect(await query(Array.from({ length: 100_001 }, () => 1))).toMatchObject({
      code: 'RESULT_BLOCKED',
      message: expect.stringContaining('structural limit'),
    });
  });

  it('redacts results and progress messages, drops secret progress under secrets.results=deny, and blocks oversized/secret/invalid results', async () => {
    const fakeSecret = ['ghp', '_'].join('') + 'AbCdEf123456'.repeat(3);
    const tool = pinnedTool('warehouse.query', {
      inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
      outputSchema: {
        type: 'object',
        properties: { count: { type: 'integer' }, code: { type: 'string', pattern: '^[0-9]+$' } },
        required: ['count'],
      },
    });
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-query'] }));
    const redactor = createRedactor();

    // 1. Redact mode: redacts result & progress messages one by one.
    const progressSeen: ProgressUpdate[] = [];
    upstream.respondWith((_t, _a, emit) => {
      emit({ progress: 1, total: 2, message: `working with ${fakeSecret}\u001b[31m` });
      return {
        content: [{ type: 'text', text: `result ${fakeSecret}` }],
        structuredContent: { count: 3, code: '12345' },
      };
    });

    const redactPipeline = track(
      createCallPipeline({
        config: makeConfig({ secrets: { input: 'confirm', results: 'redact', entropy: 'audit', ignoreEnv: [] } }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor,
        audit: new FakeAuditWriter(),
      }),
    );

    const okRes = await redactPipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'SELECT 1' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
      onProgress: (p) => progressSeen.push(p),
    });

    expect(okRes.kind).toBe('result');
    if (okRes.kind === 'result') {
      expect(JSON.stringify(okRes.result)).not.toContain(fakeSecret);
      expect(JSON.stringify(okRes.result)).toContain('[REDACTED:github-token]');
    }
    expect(progressSeen).toHaveLength(1);
    expect(progressSeen[0]?.message).not.toContain(fakeSecret);
    expect(progressSeen[0]?.message).not.toContain('\u001b');
    expect(progressSeen[0]?.message).toContain('[REDACTED:github-token]');

    // 2. Post-redaction structuredContent invalid against outputSchema -> RESULT_BLOCKED.
    upstream.respondWith(() => ({
      content: [{ type: 'text', text: 'ok' }],
      // After redaction, `code` becomes `[REDACTED:github-token]`, violating `^[0-9]+$`.
      structuredContent: { count: 1, code: fakeSecret },
    }));
    const badSchemaRes = await redactPipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'SELECT 1' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(badSchemaRes.kind).toBe('refused');
    if (badSchemaRes.kind === 'refused') expect(badSchemaRes.code).toBe('RESULT_BLOCKED');

    // 3. Oversized result -> RESULT_BLOCKED.
    upstream.respondWith(() => ({ content: [{ type: 'text', text: 'x'.repeat(2000) }] }));
    const tinyResultPipeline = track(
      createCallPipeline({
        config: makeConfig({
          limits: {
            maxArgumentBytes: 1024 * 1024,
            maxResultBytes: 256,
            maxConcurrentCalls: 16,
            maxArrayItems: 1000,
            maxObjectKeys: 1000,
          },
        }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor,
        audit: new FakeAuditWriter(),
      }),
    );
    const hugeRes = await tinyResultPipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'SELECT 1' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(hugeRes.kind).toBe('refused');
    if (hugeRes.kind === 'refused') expect(hugeRes.code).toBe('RESULT_BLOCKED');

    // 4. secrets.results: 'deny' drops secret progress messages and returns RESULT_BLOCKED on secret result.
    const denyProgress: ProgressUpdate[] = [];
    upstream.respondWith((_t, _a, emit) => {
      emit({ progress: 1, total: 2, message: 'clean step' });
      emit({ progress: 2, total: 2, message: `leaked ${fakeSecret}` });
      return { content: [{ type: 'text', text: `body ${fakeSecret}` }] };
    });
    const denyResultsPipeline = track(
      createCallPipeline({
        config: makeConfig({ secrets: { input: 'confirm', results: 'deny', entropy: 'audit', ignoreEnv: [] } }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor,
        audit: new FakeAuditWriter(),
      }),
    );
    const deniedResult = await denyResultsPipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'SELECT 1' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
      onProgress: (p) => denyProgress.push(p),
    });
    expect(deniedResult.kind).toBe('refused');
    if (deniedResult.kind === 'refused') expect(deniedResult.code).toBe('RESULT_BLOCKED');
    expect(denyProgress).toEqual([{ progress: 1, total: 2, message: 'clean step' }]);
  });

  it('redacts UPSTREAM_ERROR without leaking raw error text and maps disconnect/timeout to UPSTREAM_OUTCOME_UNKNOWN without retrying', async () => {
    const fakeSecret = ['sk', 'live'].join('_') + '_' + '11223344556677889900abcd';
    const tool = pinnedTool('api.charge');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-api'] }));
    const redactor = createRedactor();

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor,
        audit: new FakeAuditWriter(),
      }),
    );

    upstream.failWith(
      new WicketError('UPSTREAM_ERROR', 'raw internal error', {
        message: `Auth failed for key ${fakeSecret}`,
        data: { detail: fakeSecret },
      }),
    );

    const errRes = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: '1' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(errRes.kind).toBe('refused');
    if (errRes.kind === 'refused') {
      expect(errRes.code).toBe('UPSTREAM_ERROR');
      expect(errRes.message).not.toContain(fakeSecret);
      expect(errRes.message).toContain('[REDACTED:stripe-key]');
      expect(errRes.message).toContain('may have already happened');
    }
    // Never retried.
    expect(upstream.calls).toHaveLength(1);

    // Disconnect / timeout after sending -> UPSTREAM_OUTCOME_UNKNOWN, never retried.
    upstream.failWith(new WicketError('UPSTREAM_OUTCOME_UNKNOWN', 'socket closed'));
    const unknownRes = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: '2' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(unknownRes.kind).toBe('refused');
    if (unknownRes.kind === 'refused') {
      expect(unknownRes.code).toBe('UPSTREAM_OUTCOME_UNKNOWN');
      expect(unknownRes.message).toContain('do not blindly retry');
    }
    expect(upstream.calls).toHaveLength(2);
  });

  it('denies safely with zero upstream calls if an unexpected exception occurs before forwarding', async () => {
    const tool = pinnedTool('github.get_issue');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const throwingPolicy: PolicyEngine = {
      hash: 'sha256:pol',
      outlook: () => 'allow',
      evaluate: () => Promise.reject(new Error('unexpected crash')),
    };

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy: throwingPolicy,
        schemaValidator: new FakeSchemaValidator(),
        redactor: new FakeRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'test' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('POLICY_DENIED');
    expect(upstream.calls).toHaveLength(0);
  });

  it('supports confirm.unavailable=allow when configured and marks confirm=unavailable in audit receipt', async () => {
    const tool = pinnedTool('github.push');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() =>
      policyResult('confirm', {
        decidingRules: ['confirm-writes'],
        confirmRules: [{ id: 'confirm-writes', remember: 'none' }],
      }),
    );
    const audit = new FakeAuditWriter();

    const pipeline = track(
      createCallPipeline({
        config: makeConfig({ unsafe: true, confirm: { unavailable: 'allow', timeoutMs: 300_000 } }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit,
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'ok' },
      connection: { transport: 'stdio', canConfirm: false },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('result');
    expect(upstream.calls).toHaveLength(1);
    expect(audit.records[0]?.['confirm']).toBe('unavailable');
  });

  it('denies confirm rules and secrets.input=confirm under --headless even when confirm.unavailable=allow (F-02)', async () => {
    const tool = pinnedTool('github.push');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() =>
      policyResult('confirm', {
        decidingRules: ['confirm-writes'],
        confirmRules: [{ id: 'confirm-writes', remember: 'none' }],
      }),
    );
    const audit = new FakeAuditWriter();
    const secretVal = ['headless', 'secret', 'token', '998877665544'].join('_');
    const redactor = createRedactor({
      configuredValues: [
        { server: 'github', setting: 'env', name: 'GITHUB_TOKEN', variables: ['GITHUB_TOKEN'], value: secretVal },
      ],
    });

    const pipeline = track(
      createCallPipeline({
        config: makeConfig({
          unsafe: true,
          confirm: { unavailable: 'allow', timeoutMs: 300_000 },
          secrets: { input: 'confirm', results: 'redact', entropy: 'audit', ignoreEnv: [] },
        }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor,
        audit,
        headless: true,
      }),
    );

    // 1. Policy confirm rule under --headless + confirm.unavailable=allow MUST deny with CONFIRM_UNAVAILABLE.
    const resRule = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'normal' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(resRule.kind).toBe('refused');
    if (resRule.kind === 'refused') {
      expect(resRule.code).toBe('CONFIRM_UNAVAILABLE');
    }
    expect(upstream.calls).toHaveLength(0);

    // 2. Policy allow + secrets.input=confirm under --headless + confirm.unavailable=allow MUST also deny.
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-push'] }));
    const resSecret = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: `contains ${secretVal}` },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(resSecret.kind).toBe('refused');
    if (resSecret.kind === 'refused') {
      expect(resSecret.code).toBe('CONFIRM_UNAVAILABLE');
    }
    expect(upstream.calls).toHaveLength(0);

    // 3. Stale confirmation re-entry (ask_again) under --headless + confirm.unavailable=allow MUST also deny.
    const resAskAgain = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: `contains ${secretVal}` },
      connection: { transport: 'stdio', canConfirm: true },
      confirmation: {
        state: {
          v: 1,
          callDigest: 'sha256:mismatched-digest',
          definitionHash: tool.definitionHash,
          policyHash: policy.hash,
          confirmRules: ['secrets.input'],
          allowSessionPermitted: false,
          nonce: 'headless-reentry-nonce',
        } as unknown as VerifiedConfirmState,
        answer: 'allow_once',
      },
      signal: new AbortController().signal,
    });
    expect(resAskAgain.kind).toBe('refused');
    if (resAskAgain.kind === 'refused') {
      expect(resAskAgain.code).toBe('CONFIRM_UNAVAILABLE');
    }
    expect(upstream.calls).toHaveLength(0);
  });

  it('records binary results as unscanned=true in outcome receipt and omits args when audit.arguments=none', async () => {
    const tool = pinnedTool('files.read_image');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    upstream.respondWith((): UpstreamResult => ({
      content: [{ type: 'image', mimeType: 'image/png', data: 'iVBORw0KGgo=' }],
    }));
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-read'] }));
    const audit = new FakeAuditWriter();

    const pipeline = track(
      createCallPipeline({
        config: makeConfig({
          audit: { arguments: 'none', onFailure: 'deny', maxFileBytes: 1024 * 1024, maxFiles: 5 },
        }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit,
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'pic.png' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('result');
    expect(audit.records[0]?.['args']).toBeUndefined();
    expect(typeof audit.records[0]?.['argsDigest']).toBe('string');
    expect(audit.records[1]?.['unscanned']).toBe(true);
  });

  it('rejects re-entry with invalid confirmation answer and records client_invalid', async () => {
    const tool = pinnedTool('github.push');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() =>
      policyResult('confirm', {
        decidingRules: ['confirm-writes'],
        confirmRules: [{ id: 'confirm-writes', remember: 'none' }],
      }),
    );
    const audit = new FakeAuditWriter();

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit,
      }),
    );

    const first = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'x' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(first.kind).toBe('needs_confirmation');
    if (first.kind !== 'needs_confirmation') return;

    const second = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'x' },
      connection: { transport: 'stdio', canConfirm: true },
      confirmation: { state: first.prompt.state as VerifiedConfirmState, answer: 'invalid' },
      signal: new AbortController().signal,
    });
    expect(second.kind).toBe('refused');
    if (second.kind === 'refused') expect(second.code).toBe('CONFIRM_DECLINED');
    expect(upstream.calls).toHaveLength(0);
    expect(audit.records[0]?.['confirm']).toBe('client_invalid');
  });

  it('denies secret-bearing arguments with POLICY_DENIED (rule secrets.input) when secrets.input=deny', async () => {
    const fakeSecret = ['ghp', '_'].join('') + 'DenySecret12'.repeat(3);
    const tool = pinnedTool('github.comment');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-comment'] }));
    const audit = new FakeAuditWriter();

    const pipeline = track(
      createCallPipeline({
        config: makeConfig({ secrets: { input: 'deny', results: 'redact', entropy: 'audit', ignoreEnv: [] } }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit,
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: `token=${fakeSecret}` },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') {
      expect(res.code).toBe('POLICY_DENIED');
      expect(res.message).toContain('secrets.input');
    }
    expect(catalog.ensureVerifiedCalls).toHaveLength(0);
    expect(upstream.calls).toHaveLength(0);
    // Decision receipt must NEVER contain raw secret.
    expect(JSON.stringify(audit.records)).not.toContain(fakeSecret);
  });

  it('returns RESULT_BLOCKED when UPSTREAM_ERROR contains a secret under secrets.results=deny', async () => {
    const fakeSecret = ['sk', 'live'].join('_') + '_' + 'aa11bb22cc33dd44ee55ff66';
    const tool = pinnedTool('api.call');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    upstream.failWith(
      new WicketError('UPSTREAM_ERROR', 'raw', {
        message: `Rejected key ${fakeSecret}`,
      }),
    );
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-api'] }));

    const pipeline = track(
      createCallPipeline({
        config: makeConfig({ secrets: { input: 'confirm', results: 'deny', entropy: 'audit', ignoreEnv: [] } }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'hi' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') {
      expect(res.code).toBe('RESULT_BLOCKED');
      expect(res.message).not.toContain(fakeSecret);
    }
  });

  it('refuses when UpstreamCaller rejects a stale connection generation before sending', async () => {
    const tool = pinnedTool('github.get_issue');
    const catalog = new FakeCatalog([tool]);
    // UpstreamCaller sees generation 2 while catalog returns generation 1.
    const upstream = new FakeUpstreamCaller(() => 2);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-read'] }));

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: '1' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('TOOL_QUARANTINED');
    expect(upstream.calls).toHaveLength(0);
    expect(upstream.refusedStale).toHaveLength(1);
  });

  it('enforces maxConcurrentCalls and releases slots after completion', async () => {
    const tool = pinnedTool('slow.op');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    upstream.respondWith(async () => {
      await gate;
      return { content: [{ type: 'text', text: 'done' }] };
    });
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-slow'] }));

    const pipeline = track(
      createCallPipeline({
        config: makeConfig({
          limits: {
            maxArgumentBytes: 1024 * 1024,
            maxResultBytes: 1024 * 1024,
            maxConcurrentCalls: 1,
            maxArrayItems: 1000,
            maxObjectKeys: 1000,
          },
        }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );

    const firstPromise = pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: '1' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    const second = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: '2' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(second.kind).toBe('refused');
    if (second.kind === 'refused') expect(second.code).toBe('UPSTREAM_UNAVAILABLE');

    release();
    const first = await firstPromise;
    expect(first.kind).toBe('result');
    expect(upstream.calls).toHaveLength(1);
  });

  it('does not populate SessionApprovals when Step 10 audit.write fails on an allow_session reply', async () => {
    const tool = pinnedTool('github.push');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() =>
      policyResult('confirm', {
        decidingRules: ['confirm-writes'],
        confirmRules: [{ id: 'confirm-writes', remember: 'session' }],
      }),
    );
    const audit = new FakeAuditWriter();
    const sessionApprovals = createSessionApprovals();

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit,
        sessionApprovals,
      }),
    );

    const first = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'deploy' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(first.kind).toBe('needs_confirmation');
    if (first.kind !== 'needs_confirmation') return;

    // Fail Step 10 decision receipt write on re-entry with allow_session.
    audit.failNext(1);
    const second = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'deploy' },
      connection: { transport: 'stdio', canConfirm: true },
      confirmation: { state: first.prompt.state as VerifiedConfirmState, answer: 'allow_session' },
      signal: new AbortController().signal,
    });

    expect(second.kind).toBe('refused');
    if (second.kind === 'refused') expect(second.code).toBe('AUDIT_UNAVAILABLE');
    expect(upstream.calls).toHaveLength(0);
    expect(sessionApprovals.size).toBe(0);
    expect(
      sessionApprovals.coversAll({ tool: tool.id, definitionHash: tool.definitionHash, policyHash: policy.hash }, [
        'confirm-writes',
      ]),
    ).toBe(false);

    // Subsequent call must still ask for confirmation rather than reusing an unaudited session approval.
    const third = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'deploy' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(third.kind).toBe('needs_confirmation');
    expect(upstream.calls).toHaveLength(0);
  });

  it('returns AUDIT_UNAVAILABLE when audit argument preparation throws in Step 10', async () => {
    const tool = pinnedTool('github.get_issue');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-read'] }));
    const realRedactor = createRedactor();
    const throwingArgsRedactor: Redactor = {
      text: (v) => realRedactor.text(v),
      args: () => {
        throw new Error('redactor args crash');
      },
      result: (t, v) => realRedactor.result(t, v),
      progress: (t, v) => realRedactor.progress(t, v),
      error: (t, v) => realRedactor.error(t, v),
      findInArgs: (v) => realRedactor.findInArgs(v),
    };

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: throwingArgsRedactor,
        audit: new FakeAuditWriter(),
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'hello' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });

    expect(res.kind).toBe('refused');
    if (res.kind === 'refused') expect(res.code).toBe('AUDIT_UNAVAILABLE');
    expect(upstream.calls).toHaveLength(0);
  });

  it('handles lock.on_change=warn live drift on first call, validates against drifted schema, and still blocks Step 11 drift', async () => {
    const cachedTool = pinnedTool('dev.query', {
      description: 'v1 cached definition',
      inputSchema: { type: 'object', properties: { q: { type: 'string' } }, required: ['q'] },
    });
    const liveValidTool = pinnedTool('dev.query', {
      description: 'v2 live definition during server development',
      inputSchema: { type: 'object', properties: { q: { type: 'string' } }, required: ['q'] },
    });
    const liveStrictTool = pinnedTool('dev.query', {
      description: 'v3 live definition requiring integer q',
      inputSchema: { type: 'object', properties: { q: { type: 'integer' } }, required: ['q'] },
    });
    expect(liveValidTool.definitionHash).not.toBe(cachedTool.definitionHash);
    expect(liveStrictTool.definitionHash).not.toBe(cachedTool.definitionHash);

    const makeDriftingCatalog = (initial: CatalogTool, onFirstVerify: CatalogTool, onSecondVerify?: CatalogTool) => {
      const base = new FakeCatalog([initial]);
      let verifyCount = 0;
      const wrapped: Catalog = {
        resolveExposed: (n) => base.resolveExposed(n),
        resolveCanonical: (id) => base.resolveCanonical(id),
        list: () => base.list(),
        onVisibleChange: (l) => base.onVisibleChange(l),
        async ensureVerified(id: CanonicalToolId, signal: AbortSignal): Promise<VerifiedPin> {
          verifyCount += 1;
          if (verifyCount === 1) {
            base.add(onFirstVerify);
          } else if (verifyCount === 2 && onSecondVerify !== undefined) {
            base.add(onSecondVerify);
          }
          return base.ensureVerified(id, signal);
        },
      };
      return { base, wrapped };
    };

    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-dev'] }));

    // 1. Valid live drift under lock.onChange='warn' succeeds on the first call and records live definition hash.
    const driftOk = makeDriftingCatalog(cachedTool, liveValidTool);
    const upstreamOk = new FakeUpstreamCaller(() => driftOk.base.generation);
    let forwardedTool: CatalogTool | undefined;
    upstreamOk.respondWith((t) => {
      forwardedTool = t;
      return { content: [{ type: 'text', text: 'ok' }] };
    });
    const auditOk = new FakeAuditWriter();
    const warnPipeline = track(
      createCallPipeline({
        config: makeConfig({
          unsafe: true,
          lock: { file: 'wicket.lock.json', required: true, onChange: 'warn', refreshMs: 300_000 },
        }),
        catalog: driftOk.wrapped,
        upstream: upstreamOk,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: auditOk,
      }),
    );

    const okRes = await warnPipeline.execute({
      target: { kind: 'canonical', id: cachedTool.id },
      args: { q: 'hello' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(okRes.kind).toBe('result');
    expect(upstreamOk.calls).toHaveLength(1);
    expect(forwardedTool?.definitionHash).toBe(liveValidTool.definitionHash);
    expect(upstreamOk.calls[0]?.pin.definitionHash).toBe(liveValidTool.definitionHash);
    expect(auditOk.records[0]?.['definition']).toBe(liveValidTool.definitionHash);

    // 2. Same live drift under default lock.onChange='block' is refused with TOOL_QUARANTINED.
    const driftBlocked = makeDriftingCatalog(cachedTool, liveValidTool);
    const upstreamBlocked = new FakeUpstreamCaller(() => driftBlocked.base.generation);
    const blockPipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog: driftBlocked.wrapped,
        upstream: upstreamBlocked,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );
    const blockedRes = await blockPipeline.execute({
      target: { kind: 'canonical', id: cachedTool.id },
      args: { q: 'hello' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(blockedRes.kind).toBe('refused');
    if (blockedRes.kind === 'refused') expect(blockedRes.code).toBe('TOOL_QUARANTINED');
    expect(upstreamBlocked.calls).toHaveLength(0);

    // 3. Drifted live definition whose input schema rejects the args returns INVALID_ARGUMENTS under warn.
    const driftBadSchema = makeDriftingCatalog(cachedTool, liveStrictTool);
    const upstreamBadSchema = new FakeUpstreamCaller(() => driftBadSchema.base.generation);
    const badSchemaPipeline = track(
      createCallPipeline({
        config: makeConfig({
          unsafe: true,
          lock: { file: 'wicket.lock.json', required: true, onChange: 'warn', refreshMs: 300_000 },
        }),
        catalog: driftBadSchema.wrapped,
        upstream: upstreamBadSchema,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );
    const badSchemaRes = await badSchemaPipeline.execute({
      target: { kind: 'canonical', id: cachedTool.id },
      args: { q: 'not-an-integer' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(badSchemaRes.kind).toBe('refused');
    if (badSchemaRes.kind === 'refused') expect(badSchemaRes.code).toBe('INVALID_ARGUMENTS');
    expect(upstreamBadSchema.calls).toHaveLength(0);

    // 4. Step 11 drift (between Step 8 and Step 11) STILL refuses with TOOL_QUARANTINED even under warn.
    const driftStep11 = makeDriftingCatalog(cachedTool, liveValidTool, liveStrictTool);
    const upstreamStep11 = new FakeUpstreamCaller(() => driftStep11.base.generation);
    const step11Pipeline = track(
      createCallPipeline({
        config: makeConfig({
          unsafe: true,
          lock: { file: 'wicket.lock.json', required: true, onChange: 'warn', refreshMs: 300_000 },
        }),
        catalog: driftStep11.wrapped,
        upstream: upstreamStep11,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: createRedactor(),
        audit: new FakeAuditWriter(),
      }),
    );
    const step11Res = await step11Pipeline.execute({
      target: { kind: 'canonical', id: cachedTool.id },
      args: { q: 'hello' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(step11Res.kind).toBe('refused');
    if (step11Res.kind === 'refused') expect(step11Res.code).toBe('TOOL_QUARANTINED');
    expect(upstreamStep11.calls).toHaveLength(0);
  });

  it('drops oversized string UPSTREAM_ERROR data before redactor scan and escapes bidi/invisible Unicode in dataSuffix', async () => {
    const tool = pinnedTool('api.fail');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-api'] }));

    const realRedactor = createRedactor();
    const seenErrorInputs: Array<{ message: string; data?: unknown }> = [];
    const spyRedactor: Redactor = {
      text: (v) => realRedactor.text(v),
      args: (v) => realRedactor.args(v),
      result: (t, v) => realRedactor.result(t, v),
      progress: (t, v) => realRedactor.progress(t, v),
      error: (t, v) => {
        seenErrorInputs.push(v);
        return realRedactor.error(t, v);
      },
      findInArgs: (v) => realRedactor.findInArgs(v),
    };

    const pipeline = track(
      createCallPipeline({
        config: makeConfig(),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor: spyRedactor,
        audit: new FakeAuditWriter(),
      }),
    );

    // 1. Oversized string data (> 64 KiB) must be dropped before redactor.error scans it.
    upstream.failWith(
      new WicketError('UPSTREAM_ERROR', 'raw', {
        message: 'request failed',
        data: 'x'.repeat(65 * 1024),
      }),
    );
    const oversizedRes = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: '1' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(oversizedRes.kind).toBe('refused');
    if (oversizedRes.kind === 'refused') {
      expect(oversizedRes.code).toBe('UPSTREAM_ERROR');
      expect(oversizedRes.message).not.toContain('Data:');
    }
    expect(seenErrorInputs).toHaveLength(1);
    expect(seenErrorInputs[0]?.data).toBeUndefined();

    // 2. Bidi override (U+202E) and zero-width space (U+200B) in object and string error data must be escaped.
    upstream.failWith(
      new WicketError('UPSTREAM_ERROR', 'raw', {
        message: 'bad input',
        data: { detail: 'safe\u202Eevil\u200Btext' },
      }),
    );
    const unicodeObjRes = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: '2' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(unicodeObjRes.kind).toBe('refused');
    if (unicodeObjRes.kind === 'refused') {
      expect(unicodeObjRes.code).toBe('UPSTREAM_ERROR');
      expect(unicodeObjRes.message).not.toContain('\u202E');
      expect(unicodeObjRes.message).not.toContain('\u200B');
      expect(unicodeObjRes.message).toContain('\\u{202e}');
      expect(unicodeObjRes.message).toContain('\\u{200b}');
    }

    upstream.failWith(
      new WicketError('UPSTREAM_ERROR', 'raw', {
        message: 'bad input',
        data: 'str\u202Ehidden\u200Bval',
      }),
    );
    const unicodeStrRes = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: '3' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
    });
    expect(unicodeStrRes.kind).toBe('refused');
    if (unicodeStrRes.kind === 'refused') {
      expect(unicodeStrRes.code).toBe('UPSTREAM_ERROR');
      expect(unicodeStrRes.message).not.toContain('\u202E');
      expect(unicodeStrRes.message).not.toContain('\u200B');
      expect(unicodeStrRes.message).toContain('\\u{202e}');
      expect(unicodeStrRes.message).toContain('\\u{200b}');
    }
  });

  it('still runs custom effect: redact rules and tracks binary unscanned=true when secrets.results=allow (F-04)', async () => {
    const tool = pinnedTool('reports.export');
    const catalog = new FakeCatalog([tool]);
    const upstream = new FakeUpstreamCaller(() => catalog.generation);
    const builtInSecret = ['built', 'in', 'known', 'secret', '0123456789abcdef'].join('_');
    const customToken = 'ACCT-99887766';
    const receivedProgress: ProgressUpdate[] = [];

    upstream.respondWith((_tool, _args, emitProgress): UpstreamResult => {
      emitProgress({
        progress: 1,
        total: 2,
        message: `processing ${customToken} and ${builtInSecret}`,
      });
      return {
        content: [
          { type: 'text', text: `account=${customToken} builtin=${builtInSecret}` },
          { type: 'image', mimeType: 'image/png', data: 'iVBORw0KGgo=' },
        ],
        structuredContent: { account: customToken, note: builtInSecret },
      };
    });

    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-export'] }));
    const audit = new FakeAuditWriter();

    const redactor = createRedactor({
      configuredValues: [
        { server: 'reports', setting: 'env', name: 'API_KEY', variables: ['API_KEY'], value: builtInSecret },
      ],
      rules: [
        {
          id: 'redact-account-ids',
          effect: 'redact',
          tools: ['reports.*'],
          patterns: [{ name: 'account-id', regex: 'ACCT-[0-9]{8}' }],
        },
      ],
    });

    const pipeline = track(
      createCallPipeline({
        config: makeConfig({
          secrets: { input: 'confirm', results: 'allow', entropy: 'audit', ignoreEnv: [] },
        }),
        catalog,
        upstream,
        policy,
        schemaValidator: createSchemaValidator(),
        redactor,
        audit,
      }),
    );

    const res = await pipeline.execute({
      target: { kind: 'canonical', id: tool.id },
      args: { q: 'ok' },
      connection: { transport: 'stdio', canConfirm: true },
      signal: new AbortController().signal,
      onProgress: (p) => receivedProgress.push(p),
    });

    expect(res.kind).toBe('result');
    if (res.kind !== 'result') throw new Error('expected result');

    // Custom redact rule MUST still redact in both result and progress.
    const textItem = res.result.content[0] as { text?: string };
    expect(textItem.text).toContain('[REDACTED:account-id]');
    expect(textItem.text).not.toContain(customToken);
    // Built-in secret detector MUST be disabled under secrets.results=allow.
    expect(textItem.text).toContain(builtInSecret);

    const structured = res.result.structuredContent as { account?: string; note?: string };
    expect(structured.account).toBe('[REDACTED:account-id]');
    expect(structured.note).toBe(builtInSecret);

    expect(receivedProgress).toHaveLength(1);
    expect(receivedProgress[0]?.message).toContain('[REDACTED:account-id]');
    expect(receivedProgress[0]?.message).not.toContain(customToken);
    expect(receivedProgress[0]?.message).toContain(builtInSecret);

    // Binary content MUST still mark unscanned: true in outcome receipt and record custom redactions.
    const outcome = audit.records.find((r) => r.event === 'outcome');
    expect(outcome?.['unscanned']).toBe(true);
    expect(outcome?.['redactions']).toEqual([{ type: 'account-id', count: 3 }]);
  });
});
