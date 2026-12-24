/**
 * Every port in src/contracts/ has a fake that satisfies it (design 7.1),
 * plus a few behavior checks that later tests rely on.
 */
import { describe, expect, expectTypeOf, it } from 'vitest';

import type { CommandIo } from '../../src/contracts/cli.ts';
import type { ConfigLoader } from '../../src/contracts/config.ts';
import type { ConfirmStatePayload, ConfirmStateSigner, SessionApprovals } from '../../src/contracts/confirm.ts';
import { WicketError } from '../../src/contracts/errors.ts';
import type {
  AuditWriter,
  CallPipeline,
  Catalog,
  DefinitionHasher,
  Lockfile,
  Logger,
  PathInspector,
  PinStore,
  PolicyEngine,
  Redactor,
  RedactorFactory,
  SchemaValidator,
  SqlParser,
  UpstreamCaller,
} from '../../src/contracts/ports.ts';
import {
  catalogTool,
  FakeAuditWriter,
  FakeCallPipeline,
  FakeCatalog,
  FakeConfigLoader,
  FakeConfirmStateSigner,
  FakeDefinitionHasher,
  FakeLockfile,
  FakeLogger,
  FakePathInspector,
  FakePinStore,
  FakePolicyEngine,
  FakeRedactor,
  FakeSchemaValidator,
  FakeSessionApprovals,
  FakeSqlParser,
  FakeUpstreamCaller,
  fakeCommandIo,
  fakeRedactorFactory,
  type FakeContext,
  toolId,
} from '../fakes/index.ts';

/** A fake secret built at runtime, so scanners do not flag the repository. */
const FAKE_SECRET = ['fake', 'secret', 'value', String(Date.now() % 1000)].join('-');

describe('fakes satisfy every port', () => {
  it('assigns each fake to its port type', () => {
    const catalog: Catalog = new FakeCatalog();
    const upstream: UpstreamCaller = new FakeUpstreamCaller();
    const policy: PolicyEngine = new FakePolicyEngine();
    const hasher: DefinitionHasher = new FakeDefinitionHasher();
    const pins: PinStore = new FakePinStore();
    const lockfile: Lockfile = new FakeLockfile();
    const schemas: SchemaValidator = new FakeSchemaValidator();
    const redactor: Redactor = new FakeRedactor();
    const factory: RedactorFactory = fakeRedactorFactory;
    const audit: AuditWriter = new FakeAuditWriter();
    const pipeline: CallPipeline = new FakeCallPipeline();
    const sql: SqlParser = new FakeSqlParser();
    const paths: PathInspector = new FakePathInspector();
    const logger: Logger = new FakeLogger();
    const signer: ConfirmStateSigner<FakeContext> = new FakeConfirmStateSigner();
    const approvals: SessionApprovals = new FakeSessionApprovals();
    const loader: ConfigLoader = new FakeConfigLoader();
    const io: CommandIo = fakeCommandIo();
    const all = [
      catalog,
      upstream,
      policy,
      hasher,
      pins,
      lockfile,
      schemas,
      redactor,
      factory,
      audit,
      pipeline,
      sql,
      paths,
      logger,
      signer,
      approvals,
      loader,
      io,
    ];
    expect(all.every((fake) => fake !== undefined)).toBe(true);
    expectTypeOf<FakeCallPipeline>().toExtend<CallPipeline>();
    expectTypeOf<FakeUpstreamCaller>().toExtend<UpstreamCaller>();
    expectTypeOf<FakePolicyEngine>().toExtend<PolicyEngine>();
  });
});

describe('FakePolicyEngine', () => {
  it('denies by default, so a forgotten script never grants access', async () => {
    const policy = new FakePolicyEngine();
    const result = await policy.evaluate(toolId('github.create_issue'), { title: 'x' });
    expect(result.decision).toBe('deny');
    expect(result.decidingRules).toEqual(['default']);
    expect(policy.evaluations).toHaveLength(1);
  });
});

describe('FakeUpstreamCaller', () => {
  const tool = catalogTool('basic.echo');
  const signal = new AbortController().signal;

  it('records calls that reach the upstream', async () => {
    const upstream = new FakeUpstreamCaller(() => 1);
    const pin = { tool: tool.id, definitionHash: tool.definitionHash, generation: 1 };
    const result = await upstream.call(tool, { text: 'hi' }, { pin, signal });
    expect(result.content).toEqual([{ type: 'text', text: 'ok' }]);
    expect(upstream.calls).toEqual([{ tool: 'basic.echo', args: { text: 'hi' }, pin }]);
  });

  it('refuses a stale pin before sending', async () => {
    let generation = 1;
    const upstream = new FakeUpstreamCaller(() => generation);
    const pin = { tool: tool.id, definitionHash: tool.definitionHash, generation: 1 };
    generation = 2;
    await expect(upstream.call(tool, {}, { pin, signal })).rejects.toBeInstanceOf(WicketError);
    expect(upstream.calls).toHaveLength(0);
    expect(upstream.refusedStale).toHaveLength(1);
  });

  it('refuses a pin for a different tool', async () => {
    const upstream = new FakeUpstreamCaller();
    const pin = { tool: toolId('basic.add'), definitionHash: 'sha256:x', generation: 1 };
    await expect(upstream.call(tool, {}, { pin, signal })).rejects.toMatchObject({ code: 'TOOL_QUARANTINED' });
    expect(upstream.calls).toHaveLength(0);
  });

  it('does not send after the signal aborted', async () => {
    const upstream = new FakeUpstreamCaller();
    const controller = new AbortController();
    controller.abort();
    const pin = { tool: tool.id, definitionHash: tool.definitionHash, generation: 1 };
    await expect(upstream.call(tool, {}, { pin, signal: controller.signal })).rejects.toBeInstanceOf(WicketError);
    expect(upstream.calls).toHaveLength(0);
  });
});

describe('FakeConfirmStateSigner', () => {
  const payload: ConfirmStatePayload = {
    v: 1,
    callDigest: 'sha256:call',
    definitionHash: 'sha256:def',
    policyHash: 'sha256:policy',
    confirmRules: ['a', 'b'],
    allowSessionPermitted: false,
    nonce: 'n1',
  };
  const ctx: FakeContext = { method: 'tools/call' };

  it('round-trips a fresh state', async () => {
    const signer = new FakeConfirmStateSigner();
    const state = await signer.mint(payload, ctx);
    await expect(signer.verify(state, ctx)).resolves.toEqual(payload);
  });

  it('rejects a tampered body', async () => {
    const signer = new FakeConfirmStateSigner();
    const state = await signer.mint(payload, ctx);
    const [prefix, , mac] = state.split('.');
    const forged = Buffer.from(JSON.stringify({ p: { ...payload, confirmRules: ['a'] }, exp: 9e15 })).toString(
      'base64url',
    );
    await expect(signer.verify(`${prefix}.${forged}.${mac}`, ctx)).rejects.toThrow();
  });

  it('rejects a tampered signature', async () => {
    const signer = new FakeConfirmStateSigner();
    const state = await signer.mint(payload, ctx);
    const flipped = `${state.slice(0, -2)}${state.endsWith('AA') ? 'BB' : 'AA'}`;
    await expect(signer.verify(flipped, ctx)).rejects.toThrow();
  });

  it('rejects state minted by another signer', async () => {
    const state = await new FakeConfirmStateSigner().mint(payload, ctx);
    await expect(new FakeConfirmStateSigner().verify(state, ctx)).rejects.toThrow();
  });

  it('rejects expired state', async () => {
    let now = 1_000_000;
    const signer = new FakeConfirmStateSigner(1000, () => now);
    const state = await signer.mint(payload, ctx);
    now += 1001;
    await expect(signer.verify(state, ctx)).rejects.toThrow('expired');
  });

  it('rejects state presented for another method', async () => {
    const signer = new FakeConfirmStateSigner();
    const state = await signer.mint(payload, ctx);
    await expect(signer.verify(state, { method: 'tools/list' })).rejects.toThrow();
  });

  it('rejects malformed state', async () => {
    const signer = new FakeConfirmStateSigner();
    await expect(signer.verify('not-a-state', ctx)).rejects.toThrow();
  });
});

describe('FakeSessionApprovals', () => {
  it('needs an approval for every rule', () => {
    const approvals = new FakeSessionApprovals();
    const key = { tool: 'basic.echo', definitionHash: 'sha256:d', policyHash: 'sha256:p' };
    approvals.remember(key, ['a']);
    expect(approvals.coversAll(key, ['a'])).toBe(true);
    expect(approvals.coversAll(key, ['a', 'b'])).toBe(false);
    expect(approvals.coversAll(key, [])).toBe(false);
    expect(approvals.coversAll({ ...key, policyHash: 'sha256:other' }, ['a'])).toBe(false);
  });
});

describe('FakeRedactor', () => {
  it('redacts known values in text, keys, results, progress and errors', () => {
    const redactor = new FakeRedactor([FAKE_SECRET]);
    const tool = toolId('basic.echo');

    const text = redactor.text(`token=${FAKE_SECRET}`);
    expect(text.value).not.toContain(FAKE_SECRET);
    expect(text.found).toEqual([{ type: 'known-value', count: 1 }]);

    const args = redactor.args({ [FAKE_SECRET]: [FAKE_SECRET, 'plain'] });
    expect(JSON.stringify(args.value)).not.toContain(FAKE_SECRET);
    expect(args.found).toEqual([{ type: 'known-value', count: 2 }]);

    const result = redactor.result(tool, { content: [{ type: 'text', text: FAKE_SECRET }] });
    expect(JSON.stringify(result.value)).not.toContain(FAKE_SECRET);

    const progress = redactor.progress(tool, { progress: 1, message: FAKE_SECRET });
    expect(progress.value.message).not.toContain(FAKE_SECRET);

    const error = redactor.error(tool, { message: FAKE_SECRET, data: { detail: FAKE_SECRET } });
    expect(JSON.stringify(error.value)).not.toContain(FAKE_SECRET);

    expect(redactor.findInArgs({ a: FAKE_SECRET })).toEqual([{ type: 'known-value', count: 1 }]);
  });

  it('leaves clean text unchanged', () => {
    const redactor = new FakeRedactor([FAKE_SECRET]);
    const clean = redactor.text('NODE_ENV: production');
    expect(clean.value).toBe('NODE_ENV: production');
    expect(clean.found).toEqual([]);
  });

  it('is built by the factory from configured values', () => {
    const redactor = fakeRedactorFactory([
      { server: 'basic', setting: 'env', name: 'TOKEN', variables: ['TOKEN'], value: FAKE_SECRET },
    ]);
    expect(redactor.text(FAKE_SECRET).value).not.toContain(FAKE_SECRET);
  });
});

describe('FakeCallPipeline', () => {
  it('refuses unless scripted', async () => {
    const pipeline = new FakeCallPipeline();
    const result = await pipeline.execute({
      target: { kind: 'canonical', id: 'basic.echo' },
      args: {},
      connection: { transport: 'stdio', canConfirm: false },
      signal: new AbortController().signal,
    });
    expect(result.kind).toBe('refused');
  });
});
