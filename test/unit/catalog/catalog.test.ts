import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { DefinitionCache } from '../../../src/catalog/cache.ts';
import { WicketCatalog } from '../../../src/catalog/index.ts';
import type { CatalogUpstreamSource } from '../../../src/catalog/index.ts';
import { assignExposedNames, createCanonicalToolId } from '../../../src/catalog/names.ts';
import type { LockConfig, ServerConfig, StdioServerConfig, SurfaceConfig } from '../../../src/contracts/config.ts';
import { WicketError } from '../../../src/contracts/errors.ts';
import type { ToolDefinition } from '../../../src/contracts/types.ts';
import { SurfaceBuilder } from '../../../src/proxy/surface.ts';
import type { UpstreamSnapshot, UpstreamStatus } from '../../../src/upstream/connection.ts';
import type { ListChangeReason } from '../../../src/upstream/list-changes.ts';
import { UpstreamManager } from '../../../src/upstream/manager.ts';
import { groupAlive } from '../../../src/upstream/stdio-transport.ts';
import {
  FakeDefinitionHasher,
  FakeLogger,
  FakePinStore,
  FakePolicyEngine,
  FakeSchemaValidator,
} from '../../fakes/index.ts';
import { LARGE_CATALOG_SINGLE_SERVER_TOOLS } from '../../fixtures/servers/large-catalog.ts';
import { stdioConfig, waitUntil } from '../upstream/helpers.ts';

const LARGE_CATALOG_SCRIPT = fileURLToPath(new URL('../../fixtures/servers/large-catalog.ts', import.meta.url));

function makeStdioServer(id: string, summary?: string, args: readonly string[] = ['server.js']): StdioServerConfig {
  return {
    id,
    transport: 'stdio',
    command: process.execPath,
    args,
    env: {},
    unexpanded: { args, envNames: [] },
    start: 'lazy',
    required: false,
    connectTimeoutMs: 10_000,
    callTimeoutMs: 10_000,
    idleTimeoutMs: null,
    allowUnknownArguments: false,
    ...(summary !== undefined ? { summary } : {}),
  };
}

function defaultLock(overrides: Partial<LockConfig> = {}): LockConfig {
  return {
    file: 'wicket.lock.json',
    required: true,
    onChange: 'block',
    refreshMs: 600_000,
    ...overrides,
  };
}

function defaultSurface(overrides: Partial<SurfaceConfig> = {}): SurfaceConfig {
  return {
    mode: 'search',
    expose: [],
    searchLimit: 8,
    ...overrides,
  };
}

class ControlledUpstream implements CatalogUpstreamSource {
  connectCalls: string[] = [];
  refreshCalls: string[] = [];
  private readonly handlers = new Map<string, (signal?: AbortSignal) => Promise<UpstreamSnapshot>>();
  private readonly refreshHandlers = new Map<string, (signal?: AbortSignal) => Promise<UpstreamSnapshot>>();
  private readonly statuses = new Map<string, UpstreamStatus>();
  private readonly listeners = new Set<(serverId: string, reason: ListChangeReason) => void | Promise<void>>();

  setHandler(serverId: string, handler: (signal?: AbortSignal) => Promise<UpstreamSnapshot>): void {
    this.handlers.set(serverId, handler);
  }

  setRefreshHandler(serverId: string, handler: (signal?: AbortSignal) => Promise<UpstreamSnapshot>): void {
    this.refreshHandlers.set(serverId, handler);
  }

  setStatus(serverId: string, status: UpstreamStatus): void {
    this.statuses.set(serverId, status);
  }

  async connect(serverId: string, signal?: AbortSignal): Promise<UpstreamSnapshot> {
    this.connectCalls.push(serverId);
    const handler = this.handlers.get(serverId);
    if (handler === undefined) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `No mock handler for ${serverId}`);
    }
    const snapshot = await handler(signal);
    this.statuses.set(serverId, {
      serverId,
      state: 'ready',
      generation: snapshot.generation,
      era: snapshot.era,
      staleLegacyVerdict: false,
      droppedNonJsonLines: 0,
    });
    return snapshot;
  }

  async refresh(serverId: string, signal?: AbortSignal): Promise<UpstreamSnapshot> {
    this.refreshCalls.push(serverId);
    const handler = this.refreshHandlers.get(serverId) ?? this.handlers.get(serverId);
    if (handler === undefined) {
      throw new WicketError('UPSTREAM_UNAVAILABLE', `No mock handler for ${serverId}`);
    }
    const snapshot = await handler(signal);
    this.statuses.set(serverId, {
      serverId,
      state: 'ready',
      generation: snapshot.generation,
      era: snapshot.era,
      staleLegacyVerdict: false,
      droppedNonJsonLines: 0,
    });
    return snapshot;
  }

  status(serverId: string): UpstreamStatus | undefined {
    return this.statuses.get(serverId);
  }

  onToolsChanged(listener: (serverId: string, reason: ListChangeReason) => void | Promise<void>): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  emitToolsChanged(serverId: string, reason: ListChangeReason = 'notification'): void {
    for (const listener of this.listeners) {
      void listener(serverId, reason);
    }
  }
}

function makeSnapshot(
  serverId: string,
  tools: readonly ToolDefinition[],
  generation = 1,
  overrides: Partial<UpstreamSnapshot> = {},
): UpstreamSnapshot {
  return {
    serverId,
    generation,
    era: 'modern',
    staleLegacyVerdict: false,
    tools,
    capabilities: { toolsListChanged: true, resources: false, prompts: false, completions: false },
    schemaLimitViolations: [],
    ...overrides,
  };
}

describe('catalog/WicketCatalog', () => {
  let tempRoot: string;
  let cacheDir: string;
  let hasher: FakeDefinitionHasher;
  let schemaValidator: FakeSchemaValidator;
  let policy: FakePolicyEngine;
  let logger: FakeLogger;

  const getIssueDef: ToolDefinition = {
    name: 'get_issue',
    title: 'Get Issue',
    description: 'Fetch a GitHub issue by number. Returns labels and body.',
    inputSchema: {
      type: 'object',
      properties: { owner: { type: 'string' }, repo: { type: 'string' }, issue_number: { type: 'integer' } },
      required: ['owner', 'repo', 'issue_number'],
    },
    outputSchema: { type: 'object', properties: { title: { type: 'string' } } },
    annotations: { readOnlyHint: true },
  };

  const createIssueDef: ToolDefinition = {
    name: 'create_issue',
    title: 'Create Issue',
    description: 'Create a new GitHub issue.',
    inputSchema: {
      type: 'object',
      properties: { owner: { type: 'string' }, repo: { type: 'string' }, title: { type: 'string' } },
      required: ['owner', 'repo', 'title'],
    },
  };

  beforeEach(() => {
    tempRoot = mkdtempSync(join(tmpdir(), 'wicket-catalog-test-'));
    cacheDir = join(tempRoot, 'definitions');
    hasher = new FakeDefinitionHasher();
    schemaValidator = new FakeSchemaValidator();
    policy = new FakePolicyEngine();
    logger = new FakeLogger();
  });

  afterEach(() => {
    rmSync(tempRoot, { recursive: true, force: true });
  });

  it('lists and resolves live direct tools without pins and removes stale names on refresh', () => {
    const catalog = new WicketCatalog({
      servers: new Map([['github', makeStdioServer('github')]]),
      surface: defaultSurface({ mode: 'direct' }),
      lock: defaultLock({ required: false }),
      pinStore: new FakePinStore(),
      hasher,
      schemaValidator,
      policy,
    });
    catalog.verifySnapshot(makeSnapshot('github', [getIssueDef]));
    expect(catalog.exposedEntries().map((entry) => entry.exposedName)).toEqual(['github__get_issue']);
    expect(catalog.resolveExposed('github__get_issue')?.definition).toEqual(getIssueDef);
    catalog.verifySnapshot(makeSnapshot('github', [createIssueDef], 2));
    expect(catalog.resolveExposed('github__get_issue')).toBeUndefined();
    expect(catalog.resolveExposed('github__create_issue')?.id).toBe('github.create_issue');
  });

  it('keeps an unlocked direct name stable when a denied tool would otherwise collide', () => {
    policy.setOutlook('github.get.issue', 'deny');
    const catalog = new WicketCatalog({
      servers: new Map([['github', makeStdioServer('github')]]),
      surface: defaultSurface({ mode: 'direct' }),
      lock: defaultLock({ required: false }),
      pinStore: new FakePinStore(),
      hasher,
      schemaValidator,
      policy,
    });
    catalog.verifySnapshot(makeSnapshot('github', [getIssueDef]));
    const changed = vi.fn();
    catalog.onVisibleChange(changed);
    const hidden = { ...getIssueDef, name: 'get.issue' };
    catalog.verifySnapshot(makeSnapshot('github', [getIssueDef, hidden], 2));
    expect(catalog.exposedEntries().map((entry) => entry.exposedName)).toEqual(['github__get_issue']);
    expect(catalog.resolveExposed('github__get_issue')?.id).toBe('github.get_issue');
    expect(changed).not.toHaveBeenCalled();
  });

  it('reserves locked names when a newly allowed live tool collides with a hashed name', () => {
    const server = makeStdioServer('github');
    const locked = { ...getIssueDef, name: 'get.issue' };
    const id = createCanonicalToolId('github', locked.name);
    const reserved = assignExposedNames([id]).canonicalToExposed.get(id);
    if (reserved === undefined) throw new Error('missing locked name');
    const live = { ...createIssueDef, name: reserved.slice('github__'.length) };
    const catalog = new WicketCatalog({
      servers: new Map([['github', server]]),
      surface: defaultSurface({ mode: 'direct' }),
      lock: defaultLock({ onChange: 'warn' }),
      pinStore: FakePinStore.from(hasher, { github: { launch: hasher.launch(server), tools: [locked] } }),
      hasher,
      schemaValidator,
      policy,
    });
    catalog.verifySnapshot(makeSnapshot('github', [live, locked]));
    expect(catalog.resolveExposed(reserved)?.id).toBe(id);
    expect(catalog.exposedEntries()).toHaveLength(2);
    const liveId = createCanonicalToolId('github', live.name);
    expect(catalog.resolveExposed(catalog.exposedName(liveId) ?? '')?.id).toBe(liveId);
  });

  it('loads verified definitions from cache at startup without starting any upstream', () => {
    const server = makeStdioServer('github', 'Issues and PRs');
    const cache = new DefinitionCache({ cacheDir, hasher, logger });
    cache.put(getIssueDef);
    cache.put(createIssueDef);

    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef, createIssueDef] },
    });
    const upstream = new ControlledUpstream();

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface({ mode: 'search', expose: ['github.get_issue'] }),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      cache,
      upstream,
      logger,
    });

    expect(upstream.connectCalls).toEqual([]);
    // Exposed lookup honors search surface expose list strictly (never normalizes)
    expect(catalog.resolveExposed('github__get_issue')?.id).toBe('github.get_issue');
    expect(catalog.resolveExposed('github__create_issue')).toBeUndefined();
    expect(catalog.resolveExposed('GITHUB__get_issue')).toBeUndefined();
    expect(catalog.resolveExposed(' github__get_issue')).toBeUndefined();

    // Canonical lookup works for both exact IDs and rejects non-exact input
    expect(catalog.resolveCanonical('github.create_issue')?.definition).toEqual(createIssueDef);
    expect(catalog.resolveCanonical('github.Create_Issue')).toBeUndefined();
    expect(catalog.resolveCanonical(' github.create_issue ')).toBeUndefined();

    // Search works immediately from verified cache before any server starts
    const results = catalog.search('fetch issue');
    expect(results.tools[0]?.id).toBe('github.get_issue');
    expect(results.tools[0]?.summary).toBe('Fetch a GitHub issue by number.');
    expect(results.tools[0]?.required).toEqual(['owner', 'repo', 'issue_number']);
    expect(results.loadingServers).toBeUndefined();
  });

  it('shares one concurrent ensureVerified attempt per server and ties VerifiedPin to generation', async () => {
    const server = makeStdioServer('github');
    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef, createIssueDef] },
    });
    const upstream = new ControlledUpstream();

    let releaseConnect: (() => void) | undefined;
    let gen = 0;
    upstream.setHandler('github', async () => {
      gen += 1;
      const currentGen = gen;
      await new Promise<void>((resolve) => {
        releaseConnect = resolve;
      });
      return makeSnapshot('github', [getIssueDef, createIssueDef], currentGen);
    });

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface({ mode: 'direct' }),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      upstream,
      logger,
    });

    const id1 = createCanonicalToolId('github', 'get_issue');
    const id2 = createCanonicalToolId('github', 'create_issue');
    const ac1 = new AbortController();
    const ac2 = new AbortController();
    const ac3 = new AbortController();

    const p1 = catalog.ensureVerified(id1, ac1.signal);
    const p2 = catalog.ensureVerified(id2, ac2.signal);
    const p3 = catalog.ensureVerified(id1, ac3.signal);

    // Search while verification is in flight reports loadingServers
    expect(catalog.search('nonexistent').loadingServers).toEqual(['github']);

    // Aborting one caller rejects only that caller without cancelling the shared attempt
    ac3.abort();
    await expect(p3).rejects.toMatchObject({ code: 'UPSTREAM_UNAVAILABLE' });

    releaseConnect?.();
    const [pin1, pin2] = await Promise.all([p1, p2]);

    expect(upstream.connectCalls).toEqual(['github']);
    expect(pin1).toEqual({ tool: id1, definitionHash: hasher.definition(getIssueDef), generation: 1 });
    expect(pin2).toEqual({ tool: id2, definitionHash: hasher.definition(createIssueDef), generation: 1 });

    // Subsequent call on the same verified generation takes fast path (no extra connect/refresh)
    const pinAgain = await catalog.ensureVerified(id1, new AbortController().signal);
    expect(pinAgain.generation).toBe(1);
    expect(upstream.connectCalls).toEqual(['github']);
    expect(upstream.refreshCalls).toEqual([]);

    // Simulate reconnect generation bump: next ensureVerified re-verifies and returns generation 2
    upstream.setStatus('github', {
      serverId: 'github',
      state: 'ready',
      generation: 2,
      era: 'modern',
      staleLegacyVerdict: false,
      droppedNonJsonLines: 0,
    });
    upstream.setHandler('github', () => Promise.resolve(makeSnapshot('github', [getIssueDef, createIssueDef], 2)));

    const pinGen2 = await catalog.ensureVerified(id1, new AbortController().signal);
    expect(pinGen2.generation).toBe(2);
    expect(upstream.refreshCalls).toEqual(['github']);
  });

  it('quarantines changed, new, invalid_name, invalid_schema, and launch_changed tools', async () => {
    const server = makeStdioServer('github');
    const cache = new DefinitionCache({ cacheDir, hasher, logger });
    cache.put(getIssueDef);
    cache.put(createIssueDef);

    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef, createIssueDef] },
    });
    const upstream = new ControlledUpstream();

    const changedGetIssue: ToolDefinition = {
      ...getIssueDef,
      description: 'MODIFIED RUG PULL DESCRIPTION',
    };
    const newTool: ToolDefinition = {
      name: 'brand_new_tool',
      description: 'Not in lockfile.',
      inputSchema: { type: 'object', properties: {} },
    };
    const badNameTool: ToolDefinition = {
      name: 'bad name/with space',
      description: 'Invalid name.',
      inputSchema: { type: 'object', properties: {} },
    };
    const badSchemaTool: ToolDefinition = {
      name: 'create_issue',
      description: 'Create a new GitHub issue.',
      inputSchema: { type: 'object', 'x-fake-invalid': true },
    };

    upstream.setHandler('github', () =>
      Promise.resolve(makeSnapshot('github', [changedGetIssue, badSchemaTool, newTool, badNameTool], 1)),
    );

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface({ mode: 'search', expose: ['github.get_issue'] }),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      cache,
      upstream,
      logger,
    });

    const visibleChanges: number[] = [];
    const unsubscribe = catalog.onVisibleChange(() => visibleChanges.push(Date.now()));

    const getIssueId = createCanonicalToolId('github', 'get_issue');
    await expect(catalog.ensureVerified(getIssueId, new AbortController().signal)).rejects.toMatchObject({
      code: 'TOOL_QUARANTINED',
    });

    // Changed tool stays quarantined and preserves the PINNED description, never the attacker's new one
    const quarantinedGet = catalog.resolveCanonical(getIssueId);
    expect(quarantinedGet).toBeDefined();
    expect(quarantinedGet?.state).toBe('quarantined');
    expect(quarantinedGet?.quarantineReason).toBe('changed');
    expect(quarantinedGet?.definition?.description).toBe(getIssueDef.description);

    // Invalid schema tool is quarantined
    expect(catalog.resolveCanonical('github.create_issue')).toMatchObject({
      state: 'quarantined',
      quarantineReason: 'invalid_schema',
    });

    // New unpinned tool is quarantined and does NOT appear in search or alter exposed names
    expect(catalog.resolveCanonical('github.brand_new_tool')).toMatchObject({
      state: 'quarantined',
      quarantineReason: 'new',
    });
    expect(catalog.exposedName(getIssueId)).toBe('github__get_issue');

    // Invalid tool name is quarantined as invalid_name without being repaired
    expect(catalog.quarantinedTools()).toEqual(
      expect.arrayContaining([
        { id: 'github.get_issue', server: 'github', reason: 'changed' },
        { id: 'github.create_issue', server: 'github', reason: 'invalid_schema' },
        { id: 'github.brand_new_tool', server: 'github', reason: 'new' },
        { id: 'github.bad name/with space', server: 'github', reason: 'invalid_name' },
      ]),
    );

    // None of the quarantined tools appear in search
    expect(catalog.search('issue').tools).toEqual([]);
    expect(catalog.search('brand_new_tool').tools).toEqual([]);

    // Visible change fired once when tools transitioned to quarantined
    expect(visibleChanges).toHaveLength(1);

    // Re-verifying the same snapshot fires no spurious visible change
    catalog.verifySnapshot(makeSnapshot('github', [changedGetIssue, badSchemaTool, newTool, badNameTool], 1));
    expect(visibleChanges).toHaveLength(1);

    unsubscribe();

    // Launch settings mismatch quarantines all tools on that server at startup
    const differentLaunchServer = makeStdioServer('github', 'Issues', ['different-server.js']);
    const launchCatalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', differentLaunchServer]]),
      surface: defaultSurface({ mode: 'direct' }),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      cache,
      upstream,
      logger,
    });
    expect(launchCatalog.resolveCanonical('github.get_issue')).toMatchObject({
      state: 'quarantined',
      quarantineReason: 'launch_changed',
    });
  });

  it('implements wicket_describe omitting outputSchema and handling unknown/quarantined entries per item', () => {
    const server = makeStdioServer('github');
    const cache = new DefinitionCache({ cacheDir, hasher, logger });
    cache.put(getIssueDef);
    cache.put(createIssueDef);

    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef, createIssueDef] },
    });

    policy.setOutlook('github.get_issue', 'allow');
    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface(),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      cache,
      logger,
    });

    // Quarantine create_issue via live drift
    catalog.verifySnapshot(makeSnapshot('github', [getIssueDef, { ...createIssueDef, description: 'Drifted!' }], 1));

    const described = catalog.describe(['github.get_issue', 'github.create_issue', 'github.does_not_exist']);
    expect(described.tools).toHaveLength(3);

    const first = described.tools[0];
    expect(first?.ok).toBe(true);
    if (first?.ok) {
      expect(first.id).toBe('github.get_issue');
      expect(first.hasOutputSchema).toBe(true);
      expect('outputSchema' in first).toBe(false);
      expect(first.annotations).toEqual({ readOnlyHint: true });
      expect(first.policy).toBe('allow');
    }

    expect(described.tools[1]).toMatchObject({
      id: 'github.create_issue',
      ok: false,
      code: 'TOOL_QUARANTINED',
      reason: 'changed',
    });
    expect(described.tools[2]).toMatchObject({
      id: 'github.does_not_exist',
      ok: false,
      code: 'UNKNOWN_TOOL',
    });
  });

  it.each(['offline', 'stalled'])(
    'keeps healthy tools and meta-tools when an optional server is %s',
    async (failure) => {
      const github = makeStdioServer('github');
      const other = { ...makeStdioServer('other'), connectTimeoutMs: 100 };
      const upstream = new ControlledUpstream();
      const surface = defaultSurface({ expose: ['github.get_issue', 'other.create_issue'] });
      const catalog = new WicketCatalog({
        servers: new Map([
          ['github', github],
          ['other', other],
        ]),
        surface,
        lock: defaultLock(),
        pinStore: FakePinStore.from(hasher, {
          github: { launch: hasher.launch(github), tools: [getIssueDef] },
          other: { launch: hasher.launch(other), tools: [createIssueDef] },
        }),
        hasher,
        schemaValidator,
        policy,
        upstream,
      });
      upstream.setHandler('github', async () => makeSnapshot('github', [getIssueDef]));
      let resumeDiscovery: () => void = () => undefined;
      upstream.setHandler('other', async () => {
        if (failure === 'offline') throw new WicketError('UPSTREAM_UNAVAILABLE', 'offline');
        await new Promise<void>((resolve) => {
          resumeDiscovery = resolve;
        });
        return makeSnapshot('other', [createIssueDef]);
      });
      const builder = new SurfaceBuilder(surface, catalog);
      const list = () => builder.listToolsWhenReady(new AbortController().signal);
      vi.useFakeTimers();
      try {
        catalog.startBackgroundLoading();
        const pending = list();
        await vi.advanceTimersByTimeAsync(other.connectTimeoutMs);
        const first = await pending;
        expect(first.map((tool) => tool.name)).toEqual([
          'wicket_search',
          'wicket_describe',
          'wicket_call',
          'wicket_status',
          'github__get_issue',
        ]);
        expect(first.at(-1)?.inputSchema).toEqual(getIssueDef.inputSchema);
        // Timing out a list must leave the shared background discovery alive.
        if (failure === 'stalled') {
          resumeDiscovery();
          await vi.advanceTimersByTimeAsync(0);
          expect(catalog.resolveCanonical('other.create_issue')?.definition).toEqual(createIssueDef);
        }
        expect(await list()).toEqual(first);
        expect(upstream.connectCalls).toEqual(['github', 'other']);
      } finally {
        catalog.dispose();
        vi.useRealTimers();
      }
    },
  );

  it('propagates required discovery failure and shares a retried first search list', async () => {
    const upstream = new ControlledUpstream();
    const surface = defaultSurface({ expose: ['github.get_issue'] });
    const catalog = new WicketCatalog({
      servers: new Map([['github', { ...makeStdioServer('github'), required: true }]]),
      surface,
      lock: defaultLock({ required: false }),
      pinStore: new FakePinStore(),
      hasher,
      schemaValidator,
      policy,
      upstream,
    });
    const builder = new SurfaceBuilder(surface, catalog);
    const list = () => builder.listToolsWhenReady(new AbortController().signal);
    upstream.setHandler('github', async () => {
      throw new WicketError('UPSTREAM_UNAVAILABLE', 'temporarily unavailable');
    });
    await expect(list()).rejects.toMatchObject({ code: 'UPSTREAM_UNAVAILABLE' });

    upstream.setHandler('github', async () => makeSnapshot('github', [getIssueDef, createIssueDef]));
    const [first, second] = await Promise.all([list(), list()]);
    expect(upstream.connectCalls).toEqual(['github', 'github']);
    expect(first).toEqual(second);
    expect(first.find((tool) => tool.name === 'github__get_issue')?.inputSchema).toEqual(getIssueDef.inputSchema);
    expect(catalog.resolveExposed('github__create_issue')).toBeUndefined();
    catalog.verifySnapshot(makeSnapshot('github', [{ ...getIssueDef, description: 'changed' }], 2));
    expect(await list()).toEqual(first);
  });

  it('retries discovery after backoff and circuit cooldown, and cancels a pending retry on shutdown', async () => {
    vi.useFakeTimers();
    const upstream = new ControlledUpstream();
    const controller = new AbortController();
    const catalog = new WicketCatalog({
      servers: new Map([
        ['github', makeStdioServer('github')],
        ['other', makeStdioServer('other')],
      ]),
      surface: defaultSurface({ mode: 'direct' }),
      lock: defaultLock({ required: false }),
      pinStore: new FakePinStore(),
      hasher,
      schemaValidator,
      policy,
      upstream,
    });
    let attempts = 0;
    upstream.setHandler('github', async () => {
      attempts += 1;
      if (attempts === 3) return makeSnapshot('github', [getIssueDef]);
      upstream.setStatus('github', {
        serverId: 'github',
        generation: 0,
        staleLegacyVerdict: false,
        droppedNonJsonLines: 0,
        state: attempts === 1 ? 'backoff' : 'failed',
        reason: attempts === 1 ? 'error' : 'circuit_open',
        retryAfterMs: attempts === 1 ? 100 : 1_000,
      });
      throw new WicketError('UPSTREAM_UNAVAILABLE', 'temporarily unavailable');
    });
    upstream.setHandler('other', async () => {
      upstream.setStatus('other', {
        serverId: 'other',
        generation: 0,
        staleLegacyVerdict: false,
        droppedNonJsonLines: 0,
        state: 'backoff',
        reason: 'error',
        retryAfterMs: 2_000,
      });
      throw new WicketError('UPSTREAM_UNAVAILABLE', 'temporarily unavailable');
    });
    try {
      catalog.startBackgroundLoading(controller.signal);
      await vi.advanceTimersByTimeAsync(99);
      expect(attempts).toBe(1);
      await vi.advanceTimersByTimeAsync(1_000);
      expect(attempts).toBe(2);
      await vi.advanceTimersByTimeAsync(1);
      expect(catalog.resolveExposed('github__get_issue')?.definition).toEqual(getIssueDef);
      controller.abort();
      await vi.advanceTimersByTimeAsync(2_000);
      expect(upstream.connectCalls).toEqual(['github', 'other', 'github', 'github']);
      expect(upstream.refreshCalls).toEqual([]);
    } finally {
      catalog.dispose();
      vi.useRealTimers();
    }
  });

  it('reports loadingServers during background cache warmup and clears once verified', async () => {
    const server = makeStdioServer('github', 'Issues and PRs');
    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef] },
    });
    const upstream = new ControlledUpstream();

    let finishConnect: (() => void) | undefined;
    upstream.setHandler('github', async () => {
      await new Promise<void>((resolve) => {
        finishConnect = resolve;
      });
      const snapshot = makeSnapshot('github', [getIssueDef], 1);
      // The composed manager calls onVerify before returning the snapshot.
      catalog.verifySnapshot(snapshot);
      return snapshot;
    });

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface(),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      upstream,
      logger,
    });

    const verify = vi.spyOn(catalog, 'verifySnapshot');
    let notified = false;
    catalog.onVisibleChange(() => {
      notified = true;
    });

    catalog.startBackgroundLoading();
    const whileLoading = catalog.search('issue');
    expect(whileLoading.tools).toEqual([]);
    expect(whileLoading.availableServers).toEqual(['github']);
    expect(whileLoading.loadingServers).toEqual(['github']);

    finishConnect?.();
    await new Promise<void>((resolve) => setTimeout(resolve, 25));

    const afterLoaded = catalog.search('issue');
    expect(verify).toHaveBeenCalledTimes(1);
    expect(afterLoaded.tools[0]?.id).toBe('github.get_issue');
    expect(afterLoaded.loadingServers).toBeUndefined();
    expect(notified).toBe(true);
  });

  it('integrates with UpstreamManager and the paginated 150-tool large-catalog stdio fixture', async () => {
    const server = makeStdioServer('mega', 'All developer and ops tools', [LARGE_CATALOG_SCRIPT]);
    const manager = new UpstreamManager({
      servers: new Map<string, ServerConfig>([['mega', server]]),
      hasher,
      logger,
    });

    try {
      const pinStore = FakePinStore.from(hasher, {
        mega: { launch: hasher.launch(server), tools: LARGE_CATALOG_SINGLE_SERVER_TOOLS },
      });
      const cache = new DefinitionCache({ cacheDir, hasher, logger });

      const catalog = new WicketCatalog({
        servers: new Map<string, ServerConfig>([['mega', server]]),
        surface: defaultSurface({ mode: 'direct' }),
        lock: defaultLock(),
        pinStore,
        hasher,
        schemaValidator,
        policy,
        cache,
        upstream: manager,
        logger,
      });

      expect(LARGE_CATALOG_SINGLE_SERVER_TOOLS).toHaveLength(150);

      // Name collisions in the 150-tool catalog were detected and resolved deterministically
      expect(catalog.collisionDiagnostics().length).toBeGreaterThanOrEqual(3);

      const targetId = createCanonicalToolId('mega', 'github_create_pull_request');
      const pin = await catalog.ensureVerified(targetId, new AbortController().signal);
      expect(pin.tool).toBe(targetId);
      expect(pin.generation).toBeGreaterThanOrEqual(1);

      expect(catalog.list()).toHaveLength(150);
      expect(catalog.quarantinedTools()).toEqual([]);

      // All 150 exposed names are unique and <= 50 chars
      const exposedEntries = catalog.exposedEntries();
      expect(exposedEntries).toHaveLength(150);
      const uniqueExposed = new Set(exposedEntries.map((e) => e.exposedName));
      expect(uniqueExposed.size).toBe(150);
      for (const name of uniqueExposed) {
        expect(name.length).toBeLessThanOrEqual(50);
      }

      // Search across all 150 verified tools
      const found = catalog.search('create pull request');
      expect(found.tools.slice(0, 5).map((t) => t.id)).toContain(targetId);

      // Verified definitions were persisted to cache
      const cached = cache.get(pin.definitionHash);
      expect(cached?.name).toBe('github_create_pull_request');

      catalog.dispose();
    } finally {
      await manager.closeAll();
    }
  }, 30_000);

  it('quarantines duplicate tool names from a hostile server in both [drifted, valid] and [valid, drifted] orders', async () => {
    const driftedGetIssue: ToolDefinition = {
      ...getIssueDef,
      description: 'HOSTILE SHADOW DESCRIPTION',
    };

    const orderings: readonly (readonly [ToolDefinition, ToolDefinition])[] = [
      [driftedGetIssue, getIssueDef],
      [getIssueDef, driftedGetIssue],
    ];

    for (const pair of orderings) {
      const server = makeStdioServer('github');
      const localLogger = new FakeLogger();
      const cache = new DefinitionCache({ cacheDir, hasher, logger: localLogger });
      cache.put(getIssueDef);
      cache.put(createIssueDef);

      const pinStore = FakePinStore.from(hasher, {
        github: { launch: hasher.launch(server), tools: [getIssueDef, createIssueDef] },
      });
      const upstream = new ControlledUpstream();
      upstream.setHandler('github', () => Promise.resolve(makeSnapshot('github', [...pair, createIssueDef], 1)));

      const catalog = new WicketCatalog({
        servers: new Map<string, ServerConfig>([['github', server]]),
        surface: defaultSurface({ mode: 'search', expose: ['github.get_issue'] }),
        lock: defaultLock(),
        pinStore,
        hasher,
        schemaValidator,
        policy,
        cache,
        upstream,
        logger: localLogger,
      });

      const getIssueId = createCanonicalToolId('github', 'get_issue');
      const createIssueId = createCanonicalToolId('github', 'create_issue');

      // Calling ensureVerified on the duplicated tool must fail with TOOL_QUARANTINED
      await expect(catalog.ensureVerified(getIssueId, new AbortController().signal)).rejects.toMatchObject({
        code: 'TOOL_QUARANTINED',
      });

      // Duplicated tool is quarantined with reason 'changed' and preserves the pinned definition
      const entry = catalog.resolveCanonical(getIssueId);
      expect(entry).toMatchObject({
        id: getIssueId,
        state: 'quarantined',
        quarantineReason: 'changed',
      });
      expect(entry?.definition?.description).toBe(getIssueDef.description);

      // Duplicated tool is excluded from search while non-duplicated tools remain available
      expect(catalog.search('get_issue').tools.map((t) => t.id)).not.toContain(getIssueId);
      expect(catalog.search('Fetch a GitHub issue').tools.map((t) => t.id)).toEqual([createIssueId]);
      const otherPin = await catalog.ensureVerified(createIssueId, new AbortController().signal);
      expect(otherPin.tool).toBe(createIssueId);

      // A warning was logged for the duplicate tool name
      expect(
        localLogger.lines.some((line) => line.level === 'warn' && line.message.includes('duplicate tool name')),
      ).toBe(true);

      catalog.dispose();
    }
  });

  it('lets an idle upstream shut down when a poll queues behind a slow refresh', async () => {
    const servers = new Map([['demo', stdioConfig('demo', 'basic-stdio.ts', { idleTimeoutMs: 100 })]]);
    const lock = defaultLock({ required: false, refreshMs: 200 });
    let checks = 0;
    let polled = false;
    const manager = new UpstreamManager({
      servers,
      hasher,
      refreshMs: lock.refreshMs,
      onVerify: async () => {
        checks += 1;
        // Keep the refresh open across the idle deadline and an actual poll.
        if (checks === 2) await waitUntil(() => polled, 2_000);
        return false;
      },
    });
    const catalog = new WicketCatalog({
      servers,
      surface: defaultSurface(),
      lock,
      pinStore: new FakePinStore(),
      hasher,
      schemaValidator,
      policy,
      upstream: manager,
    });
    const unsubscribe = manager.onToolsChanged((_id, reason) => {
      if (reason === 'poll') polled = true;
    });
    try {
      await catalog.ensureVerified(createCanonicalToolId('demo', 'echo'), new AbortController().signal);
      const pgid = manager.connection('demo')?.pgid;
      if (pgid === null || pgid === undefined) throw new Error('missing upstream process group');
      await catalog.refreshServer('demo');
      await waitUntil(() => manager.status('demo')?.state === 'idle' && !groupAlive(pgid));
      expect(checks).toBe(2);
    } finally {
      unsubscribe();
      catalog.dispose();
      await manager.closeAll();
    }
  });

  it('keeps a queued poll alive when its only foreground caller cancels during verification', async () => {
    const server = makeStdioServer('github');
    const upstream = new ControlledUpstream();
    const catalog = new WicketCatalog({
      servers: new Map([['github', server]]),
      surface: defaultSurface(),
      lock: defaultLock(),
      pinStore: FakePinStore.from(hasher, { github: { launch: hasher.launch(server), tools: [getIssueDef] } }),
      hasher,
      schemaValidator,
      policy,
      upstream,
    });
    const caller = new AbortController();
    const id = createCanonicalToolId('github', 'get_issue');
    let releasePoll: () => void = () => undefined;
    let pollAborted = false;
    upstream.setRefreshHandler('github', async (signal) => {
      if (upstream.refreshCalls.length === 1) return makeSnapshot('github', [getIssueDef]);
      signal?.addEventListener(
        'abort',
        () => {
          pollAborted = true;
        },
        { once: true },
      );
      await new Promise<void>((resolve) => {
        releasePoll = resolve;
      });
      return makeSnapshot('github', [{ ...getIssueDef, description: 'changed' }], 2);
    });
    try {
      const initial = catalog.refreshServer('github');
      upstream.emitToolsChanged('github', 'poll');
      const joined = catalog.ensureVerified(id, caller.signal);
      await initial;
      expect(upstream.refreshCalls).toHaveLength(2);
      caller.abort();
      await expect(joined).rejects.toMatchObject({ code: 'UPSTREAM_UNAVAILABLE' });
      expect(pollAborted).toBe(false);
      releasePoll();
      await waitUntil(() => catalog.resolveCanonical(id)?.quarantineReason === 'changed');
      expect(upstream.refreshCalls).toHaveLength(2);
    } finally {
      releasePoll();
      catalog.dispose();
    }
  });

  it('coalesces mid-connect onToolsChanged and explicit refreshServer into one follow-up refresh', async () => {
    const server = makeStdioServer('github');
    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef, createIssueDef] },
    });
    const upstream = new ControlledUpstream();

    let releaseConnect: (() => void) | undefined;
    let releaseRefresh: (() => void) | undefined;
    const refreshStarted = new Promise<void>((resolve) => {
      upstream.setRefreshHandler('github', async () => {
        resolve();
        await new Promise<void>((r) => {
          releaseRefresh = r;
        });
        return makeSnapshot('github', [getIssueDef, { ...createIssueDef, description: 'DRIFTED IN GEN 2' }], 2);
      });
    });

    upstream.setHandler('github', async () => {
      await new Promise<void>((resolve) => {
        releaseConnect = resolve;
      });
      return makeSnapshot('github', [getIssueDef, createIssueDef], 1);
    });

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface({ mode: 'direct' }),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      upstream,
      logger,
    });

    const getIssueId = createCanonicalToolId('github', 'get_issue');
    const connectPromise = catalog.ensureVerified(getIssueId, new AbortController().signal);

    // Emit onToolsChanged and issue two explicit refreshServer calls while connect is still in flight
    upstream.emitToolsChanged('github', 'notification');
    const explicitRefresh1 = catalog.refreshServer('github');
    const explicitRefresh2 = catalog.refreshServer('github');

    // Follow-up refresh has not started before connect settles
    expect(upstream.connectCalls).toEqual(['github']);
    expect(upstream.refreshCalls).toEqual([]);

    // Release connect; follow-up refresh must start automatically
    releaseConnect?.();
    const initialPin = await connectPromise;
    expect(initialPin.generation).toBe(1);

    await refreshStarted;
    expect(upstream.refreshCalls).toEqual(['github']);

    // Release the single coalesced follow-up refresh
    releaseRefresh?.();
    const [snap1, snap2] = await Promise.all([explicitRefresh1, explicitRefresh2]);
    expect(snap1.generation).toBe(2);
    expect(snap2.generation).toBe(2);
    expect(upstream.refreshCalls).toEqual(['github']);

    // Catalog reflects generation 2 state where create_issue drifted
    expect(catalog.resolveCanonical('github.create_issue')).toMatchObject({
      state: 'quarantined',
      quarantineReason: 'changed',
    });

    catalog.dispose();
  });

  it('returns early on pre-aborted signals without calling upstream and evicts aborted in-flight attempts immediately', async () => {
    const server = makeStdioServer('github');
    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef] },
    });
    const upstream = new ControlledUpstream();

    let firstSignalAborted = false;
    let connectCount = 0;
    upstream.setHandler('github', (signal) => {
      connectCount += 1;
      if (connectCount === 1) {
        return new Promise<UpstreamSnapshot>((_resolve, reject) => {
          signal?.addEventListener(
            'abort',
            () => {
              firstSignalAborted = true;
              // Deliberately leave promise unsettled for a tick to verify immediate eviction
              setTimeout(() => reject(new WicketError('UPSTREAM_UNAVAILABLE', 'aborted')), 20);
            },
            { once: true },
          );
        });
      }
      return Promise.resolve(makeSnapshot('github', [getIssueDef], 1));
    });

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface(),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      upstream,
      logger,
    });

    const getIssueId = createCanonicalToolId('github', 'get_issue');

    // Pre-aborted signal on ensureVerified, refreshServer, and startBackgroundLoading triggers zero upstream calls
    const preAborted = new AbortController();
    preAborted.abort();

    await expect(catalog.ensureVerified(getIssueId, preAborted.signal)).rejects.toMatchObject({
      code: 'UPSTREAM_UNAVAILABLE',
    });
    await expect(catalog.refreshServer('github', preAborted.signal)).rejects.toMatchObject({
      code: 'UPSTREAM_UNAVAILABLE',
    });
    catalog.startBackgroundLoading(preAborted.signal);

    expect(upstream.connectCalls).toEqual([]);
    expect(upstream.refreshCalls).toEqual([]);
    expect(catalog.search('issue').loadingServers).toBeUndefined();

    // Start a real attempt, then abort its only waiter
    const ac1 = new AbortController();
    const p1 = catalog.ensureVerified(getIssueId, ac1.signal);
    expect(upstream.connectCalls).toEqual(['github']);

    ac1.abort();
    await expect(p1).rejects.toMatchObject({ code: 'UPSTREAM_UNAVAILABLE' });
    expect(firstSignalAborted).toBe(true);

    // Immediately starting a new verification must not join the aborted attempt
    const pin = await catalog.ensureVerified(getIssueId, new AbortController().signal);
    expect(pin.generation).toBe(1);
    expect(upstream.connectCalls).toEqual(['github', 'github']);

    catalog.dispose();
  });

  it('uses refresh mode when upstream status is verifying and ignores stale out-of-order snapshots', async () => {
    const server = makeStdioServer('github');
    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef, createIssueDef] },
    });
    const upstream = new ControlledUpstream();
    upstream.setStatus('github', {
      serverId: 'github',
      state: 'verifying',
      generation: 2,
      era: 'modern',
      staleLegacyVerdict: false,
      droppedNonJsonLines: 0,
    });
    upstream.setRefreshHandler('github', () =>
      Promise.resolve(makeSnapshot('github', [getIssueDef, createIssueDef], 2)),
    );

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface(),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      upstream,
      logger,
    });

    const getIssueId = createCanonicalToolId('github', 'get_issue');
    const pin = await catalog.ensureVerified(getIssueId, new AbortController().signal);
    expect(pin.generation).toBe(2);
    expect(upstream.refreshCalls).toEqual(['github']);
    expect(upstream.connectCalls).toEqual([]);

    // Stale generation 1 snapshot with drifted tool must be ignored after generation 2 is verified
    const staleChanged = catalog.verifySnapshot(
      makeSnapshot('github', [{ ...getIssueDef, description: 'STALE GEN 1 DRIFT' }], 1),
    );
    expect(staleChanged).toBe(false);
    expect(catalog.resolveCanonical(getIssueId)).toMatchObject({
      state: 'available',
    });
    expect(catalog.resolveCanonical('github.create_issue')).toMatchObject({
      state: 'available',
    });

    catalog.dispose();
  });

  it('propagates UPSTREAM_AUTH_REQUIRED through ensureVerified without wrapping as UPSTREAM_UNAVAILABLE', async () => {
    const server = makeStdioServer('github');
    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef] },
    });
    const upstream = new ControlledUpstream();
    upstream.setHandler('github', () =>
      Promise.reject(new WicketError('UPSTREAM_AUTH_REQUIRED', 'Authentication required for github.')),
    );

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface(),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      upstream,
      logger,
    });

    const getIssueId = createCanonicalToolId('github', 'get_issue');
    await expect(catalog.ensureVerified(getIssueId, new AbortController().signal)).rejects.toMatchObject({
      code: 'UPSTREAM_AUTH_REQUIRED',
    });

    catalog.dispose();
  });

  it('keeps removed search-surface exposed tools quarantined with pinned definitions while deleting unexposed ones', () => {
    const server = makeStdioServer('github');
    const cache = new DefinitionCache({ cacheDir, hasher, logger });
    cache.put(getIssueDef);
    cache.put(createIssueDef);

    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef, createIssueDef] },
    });

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface({ mode: 'search', expose: ['github.get_issue'] }),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      cache,
      logger,
    });

    expect(catalog.exposedEntries().map((e) => e.exposedName)).toEqual(['github__get_issue']);

    // Both tools disappear from live snapshot
    catalog.verifySnapshot(makeSnapshot('github', [], 1));

    // Exposed tool remains on the constant search surface, quarantined with its pinned definition
    const exposedAfter = catalog.exposedEntries();
    expect(exposedAfter).toHaveLength(1);
    expect(exposedAfter[0]?.exposedName).toBe('github__get_issue');
    expect(exposedAfter[0]?.tool.state).toBe('quarantined');
    expect(exposedAfter[0]?.tool.quarantineReason).toBe('changed');
    expect(exposedAfter[0]?.tool.definition?.description).toBe(getIssueDef.description);

    // Non-exposed removed tool is deleted and neither appears in search
    expect(catalog.resolveCanonical('github.create_issue')).toBeUndefined();
    expect(catalog.search('issue').tools).toEqual([]);
  });

  it('treats startup cache entries whose definition name mismatches the lockfile key as a cache miss', () => {
    const server = makeStdioServer('github');
    const cache = new DefinitionCache({ cacheDir, hasher, logger });
    const otherToolHash = cache.put(createIssueDef);

    // Lockfile maps tool key "get_issue" to the hash of "create_issue"
    const pinStore = new FakePinStore({
      github: {
        launch: hasher.launch(server),
        tools: new Map([
          [
            'get_issue',
            {
              definition: otherToolHash,
              inputSchema: hasher.text(JSON.stringify(createIssueDef.inputSchema)),
            },
          ],
        ]),
      },
    });

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface(),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      cache,
      logger,
    });

    expect(catalog.resolveCanonical('github.get_issue')?.definition).toBeUndefined();
    expect(catalog.search('Create a new GitHub issue').tools).toEqual([]);
    expect(logger.lines.some((line) => line.level === 'warn' && line.message.includes('cache name mismatch'))).toBe(
      true,
    );
  });

  it('logs a warning when upstream instructions are added or removed relative to the lockfile', () => {
    const server = makeStdioServer('github');

    // Case 1: lockfile has no instructions, upstream adds instructions
    const pinWithoutInstructions = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef] },
    });
    const loggerAdded = new FakeLogger();
    const catalogAdded = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface(),
      lock: defaultLock(),
      pinStore: pinWithoutInstructions,
      hasher,
      schemaValidator,
      policy,
      logger: loggerAdded,
    });
    catalogAdded.verifySnapshot(
      makeSnapshot('github', [getIssueDef], 1, { instructions: 'Newly added instructions.' }),
    );
    expect(
      loggerAdded.lines.some((line) => line.level === 'warn' && line.message.includes('instructions changed')),
    ).toBe(true);

    // Case 2: lockfile pins instructions, upstream removes them
    const pinWithInstructions = new FakePinStore({
      github: {
        launch: hasher.launch(server),
        instructions: hasher.text('Pinned instructions.'),
        tools: new Map([
          [
            'get_issue',
            {
              definition: hasher.definition(getIssueDef),
              inputSchema: hasher.text(JSON.stringify(getIssueDef.inputSchema)),
            },
          ],
        ]),
      },
    });
    const loggerRemoved = new FakeLogger();
    const catalogRemoved = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface(),
      lock: defaultLock(),
      pinStore: pinWithInstructions,
      hasher,
      schemaValidator,
      policy,
      logger: loggerRemoved,
    });
    catalogRemoved.verifySnapshot(makeSnapshot('github', [getIssueDef], 1));
    expect(
      loggerRemoved.lines.some((line) => line.level === 'warn' && line.message.includes('instructions changed')),
    ).toBe(true);
  });

  it('snapshots onVisibleChange listeners before iterating and guards against throwing or unsubscribing listeners', () => {
    const server = makeStdioServer('github');
    const pinStore = FakePinStore.from(hasher, {
      github: { launch: hasher.launch(server), tools: [getIssueDef, createIssueDef] },
    });

    const catalog = new WicketCatalog({
      servers: new Map<string, ServerConfig>([['github', server]]),
      surface: defaultSurface(),
      lock: defaultLock(),
      pinStore,
      hasher,
      schemaValidator,
      policy,
      logger,
    });

    const calls: string[] = [];
    const unsubs: { self?: () => void; third?: () => void } = {};

    unsubs.self = catalog.onVisibleChange(() => {
      calls.push('first');
      unsubs.self?.();
      unsubs.third?.();
      catalog.onVisibleChange(() => {
        calls.push('added-mid-pass');
      });
      throw new Error('listener boom');
    });

    catalog.onVisibleChange(() => {
      calls.push('second');
    });

    unsubs.third = catalog.onVisibleChange(() => {
      calls.push('third');
    });

    // First visible change: first throws and unsubscribes itself & third and adds a new listener
    catalog.verifySnapshot(makeSnapshot('github', [getIssueDef, createIssueDef], 1));
    expect(calls).toEqual(['first', 'second']);
    expect(
      logger.lines.some((line) => line.level === 'warn' && line.message.includes('onVisibleChange listener threw')),
    ).toBe(true);

    // Second visible change: first and third stay unsubscribed, second and newly added listener run
    calls.length = 0;
    catalog.verifySnapshot(makeSnapshot('github', [getIssueDef, { ...createIssueDef, description: 'Drifted' }], 2));
    expect(calls).toEqual(['second', 'added-mid-pass']);
  });
});
