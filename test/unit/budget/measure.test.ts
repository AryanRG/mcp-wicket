/**
 * Unit and fixture token-budget tests for src/budget/measure.ts (Milestone A6).
 *
 * Covers:
 * - Small 2-tool server proving negative savings (extra cost) are reported plainly.
 * - Large 150-tool catalog fixture (LARGE_CATALOG_SERVERS) proving stable exact token
 *   counts, meaningful eager savings, and honest search + describe lookup overhead.
 * - Eager payload strictly excludes outputSchema and extra fields.
 * - --calls 0, empty servers, --by-tool ordering, --fail-over boundaries on search & direct,
 *   surface.expose, policy-hidden denied tools, native deferral estimate, and control-char escaping.
 */
import { describe, expect, it } from 'vitest';

import {
  NATIVE_DEFERRAL_ADVICE,
  PROVIDER_WRAPPER_NOTE,
  formatBudgetReport,
  formatTokenCount,
  loadTokenizer,
  measureBudget,
  toCompactEagerTool,
} from '../../../src/budget/index.ts';
import type { ServerConfig, SurfaceConfig } from '../../../src/contracts/config.ts';
import type { LiveServer } from '../../../src/contracts/ports.ts';
import type { ToolDefinition } from '../../../src/contracts/types.ts';
import { MAX_META_TOOLS_TOKEN_BUDGET, getSearchMetaTools } from '../../../src/proxy/index.ts';
import { FakePolicyEngine, stdioServer } from '../../fakes/index.ts';
import { LARGE_CATALOG_SERVERS } from '../../fixtures/servers/large-catalog.ts';

function buildSmallFixture(): {
  servers: Map<string, ServerConfig>;
  liveServers: Map<string, LiveServer>;
  tools: readonly ToolDefinition[];
} {
  const cfg = stdioServer('tiny', { summary: 'Two tiny utility tools' });
  const tools: readonly ToolDefinition[] = [
    {
      name: 'ping',
      description: 'Return pong.',
      inputSchema: { type: 'object', properties: {} },
    },
    {
      name: 'echo',
      description: 'Echo text back.',
      inputSchema: {
        type: 'object',
        properties: { text: { type: 'string' } },
        required: ['text'],
      },
      outputSchema: {
        type: 'object',
        properties: {
          text: { type: 'string' },
          metadata: { type: 'object', properties: { length: { type: 'integer' }, echoedAt: { type: 'string' } } },
        },
      },
      annotations: { readOnlyHint: true },
    },
  ];

  const servers = new Map<string, ServerConfig>([['tiny', cfg]]);
  const liveServers = new Map<string, LiveServer>([
    ['tiny', { config: cfg, instructions: 'Tiny server instructions.', tools }],
  ]);
  return { servers, liveServers, tools };
}

function buildLargeCatalogFixture(): {
  servers: Map<string, ServerConfig>;
  liveServers: Map<string, LiveServer>;
} {
  const servers = new Map<string, ServerConfig>();
  const liveServers = new Map<string, LiveServer>();
  for (const spec of LARGE_CATALOG_SERVERS) {
    const cfg = stdioServer(spec.id, { summary: spec.summary });
    servers.set(spec.id, cfg);
    liveServers.set(spec.id, {
      config: cfg,
      instructions: `${spec.id} server: ${spec.summary}.`,
      tools: spec.tools,
    });
  }
  return { servers, liveServers };
}

describe('measureBudget on small server (honest negative savings / extra cost)', () => {
  it('plainly reports that wicket search costs MORE than eager loading and native deferral on a 2-tool server', async () => {
    const tokenizer = await loadTokenizer();
    const { servers, liveServers } = buildSmallFixture();
    const surface: SurfaceConfig = { mode: 'search', expose: [], searchLimit: 8 };

    const report = measureBudget({ surface, servers, liveServers, tokenizer, calls: 3, byTool: true });

    expect(report.schemaVersion).toBe(1);
    expect(report.ok).toBe(true);
    expect(report.tokenizer).toBe('o200k_base');
    expect(report.configuredSurface).toBe('search');
    expect(report.totals).toEqual({
      servers: 1,
      tools: 2,
      eagerTokens: report.servers[0]?.eagerTokens,
    });

    // On a 2-tool server, 4 meta-tools + instructions cost strictly more than eager loading.
    expect(report.surfaces.wicketSearch.atStart).toBeGreaterThan(report.surfaces.eager.atStart);
    expect(report.surfaces.wicketSearch.afterCalls).toBeGreaterThan(report.surfaces.wicketSearch.atStart);
    expect(report.surfaces.wicketSearch.modeledLookups).toBe(2);

    // Honest negative savings vs eager loading.
    expect(report.comparisons.vsEager.atStart.costsMore).toBe(true);
    expect(report.comparisons.vsEager.atStart.savedTokens).toBeLessThan(0);
    expect(report.comparisons.vsEager.atStart.savedPercent).toBeLessThan(0);
    expect(report.comparisons.vsEager.afterCalls.costsMore).toBe(true);
    expect(report.comparisons.vsEager.afterCalls.savedTokens).toBeLessThan(0);

    // Honest negative savings vs client-native deferral estimate.
    expect(report.comparisons.vsNativeDeferral.atStart.costsMore).toBe(true);
    expect(report.comparisons.vsNativeDeferral.afterCalls.costsMore).toBe(true);
    expect(report.surfaces.nativeDeferral.estimated).toBe(true);
    expect(report.surfaces.nativeDeferral.label).toContain('est.');

    // Notes always include wrapper disclosure, extra-cost disclosure, and direct-surface advice.
    expect(report.notes).toContain(PROVIDER_WRAPPER_NOTE);
    expect(report.notes).toContain(NATIVE_DEFERRAL_ADVICE);
    expect(report.notes.some((note) => note.includes('costs more than eager loading'))).toBe(true);

    // Human-readable output states extra cost plainly and includes §4.7 advice.
    const text = formatBudgetReport(report);
    expect(text).toContain('Tool-definition cost, o200k_base tokens');
    expect(text).toContain('Client-native deferral (est.)');
    expect(text).toContain('costs ');
    expect(text).toContain('more tokens');
    expect(text).toContain(NATIVE_DEFERRAL_ADVICE);
    expect(text).toContain('BY TOOL (EAGER TOKENS)');
  });

  it('strictly omits outputSchema and extra fields from eager cost', async () => {
    const tokenizer = await loadTokenizer();
    const { servers, liveServers, tools } = buildSmallFixture();
    const surface: SurfaceConfig = { mode: 'search', expose: [], searchLimit: 8 };

    const withOutputSchema = measureBudget({ surface, servers, liveServers, tokenizer, calls: 0 });

    const strippedTools = tools.map((tool) => ({
      name: tool.name,
      ...(tool.description !== undefined ? { description: tool.description } : {}),
      inputSchema: tool.inputSchema,
    }));
    const cfg = servers.get('tiny');
    expect(cfg).toBeDefined();
    const withoutOutputSchema = measureBudget({
      surface,
      servers,
      liveServers: new Map([
        ['tiny', { config: cfg as ServerConfig, instructions: 'Tiny server instructions.', tools: strippedTools }],
      ]),
      tokenizer,
      calls: 0,
    });

    expect(withOutputSchema.totals.eagerTokens).toBe(withoutOutputSchema.totals.eagerTokens);
    expect(withOutputSchema.surfaces.wicketDirect.atStart).toBe(withoutOutputSchema.surfaces.wicketDirect.atStart);
    expect(toCompactEagerTool(tools[1] as ToolDefinition)).not.toHaveProperty('outputSchema');
    expect(toCompactEagerTool(tools[1] as ToolDefinition)).not.toHaveProperty('annotations');
  });
});

describe('measureBudget on large-catalog fixture (150 tools across 6 servers)', () => {
  it('produces stable, deterministic token counts with large eager savings and honest lookup overhead', async () => {
    const tokenizer = await loadTokenizer();
    const { servers, liveServers } = buildLargeCatalogFixture();
    const surface: SurfaceConfig = { mode: 'search', expose: [], searchLimit: 8 };

    const report1 = measureBudget({ surface, servers, liveServers, tokenizer, calls: 3, byTool: true });
    const report2 = measureBudget({ surface, servers, liveServers, tokenizer, calls: 3, byTool: true });

    // Strictly deterministic across repeated runs.
    expect(report1).toEqual(report2);

    expect(report1.totals.servers).toBe(6);
    expect(report1.totals.tools).toBe(150);
    expect(report1.servers.map((s) => s.id)).toEqual(['files', 'github', 'k8s', 'postgres', 'slack', 'stripe']);

    // Meta-tool budget invariant from design 5.5 (< 900 o200k_base tokens).
    expect(tokenizer.countJson(getSearchMetaTools())).toBeLessThan(MAX_META_TOOLS_TOKEN_BUDGET);

    // Meaningful eager savings at start and after 3 lookups.
    expect(report1.surfaces.eager.atStart).toBeGreaterThan(8_000);
    expect(report1.surfaces.wicketSearch.atStart).toBeLessThan(1_000);
    expect(report1.comparisons.vsEager.atStart.costsMore).toBe(false);
    expect(report1.comparisons.vsEager.atStart.savedPercent).toBeGreaterThan(85);
    expect(report1.comparisons.vsEager.afterCalls.costsMore).toBe(false);
    expect(report1.comparisons.vsEager.afterCalls.savedPercent).toBeGreaterThan(70);

    // Discovery overhead is explicitly modeled (both search responses and describe responses).
    expect(report1.surfaces.wicketSearch.modeledLookups).toBe(3);
    expect(report1.surfaces.wicketSearch.searchResponseTokens).toBeGreaterThan(0);
    expect(report1.surfaces.wicketSearch.describeResponseTokens).toBeGreaterThan(0);
    expect(report1.surfaces.wicketSearch.lookupOverhead).toBe(
      report1.surfaces.wicketSearch.searchResponseTokens + report1.surfaces.wicketSearch.describeResponseTokens,
    );
    expect(report1.surfaces.wicketSearch.afterCalls).toBe(
      report1.surfaces.wicketSearch.atStart + report1.surfaces.wicketSearch.lookupOverhead,
    );

    // Native deferral estimate grows after 3 median-size tool lookups.
    expect(report1.surfaces.nativeDeferral.atStart).toBeGreaterThan(0);
    expect(report1.surfaces.nativeDeferral.lookupOverhead).toBeGreaterThan(0);
    expect(report1.surfaces.nativeDeferral.afterCalls).toBe(
      report1.surfaces.nativeDeferral.atStart + report1.surfaces.nativeDeferral.lookupOverhead,
    );

    // Direct surface loads all 150 tools + wicket_status + instructions up front with 0 lookup overhead.
    expect(report1.surfaces.wicketDirect.exposedToolCount).toBe(150);
    expect(report1.surfaces.wicketDirect.lookupOverhead).toBe(0);
    expect(report1.surfaces.wicketDirect.afterCalls).toBe(report1.surfaces.wicketDirect.atStart);
    expect(report1.surfaces.wicketDirect.atStart).toBeGreaterThan(report1.surfaces.eager.atStart);

    // --by-tool sums to exact eager total and is sorted descending by tokens, then ascending by id.
    expect(report1.byTool).toHaveLength(150);
    const sumByTool = (report1.byTool ?? []).reduce((sum, item) => sum + item.eagerTokens, 0);
    expect(sumByTool).toBe(report1.totals.eagerTokens);
    for (let i = 1; i < (report1.byTool ?? []).length; i += 1) {
      const prev = report1.byTool?.[i - 1];
      const curr = report1.byTool?.[i];
      expect(prev).toBeDefined();
      expect(curr).toBeDefined();
      if (prev !== undefined && curr !== undefined) {
        if (prev.eagerTokens === curr.eagerTokens) {
          expect(prev.id < curr.id).toBe(true);
        } else {
          expect(prev.eagerTokens).toBeGreaterThan(curr.eagerTokens);
        }
      }
    }

    // Exact stable fixture regression snapshot for large-catalog (150 tools, 6 servers).
    // If these numbers change, verify whether meta-tools, projection, or fixture definitions changed.
    expect({
      eagerTokens: report1.totals.eagerTokens,
      searchAtStart: report1.surfaces.wicketSearch.atStart,
      searchAfterCalls: report1.surfaces.wicketSearch.afterCalls,
      searchResp: report1.surfaces.wicketSearch.searchResponseTokens,
      describeResp: report1.surfaces.wicketSearch.describeResponseTokens,
      nativeAtStart: report1.surfaces.nativeDeferral.atStart,
      nativeAfterCalls: report1.surfaces.nativeDeferral.afterCalls,
      directAtStart: report1.surfaces.wicketDirect.atStart,
    }).toEqual({
      eagerTokens: 8280,
      searchAtStart: 525,
      searchAfterCalls: 1637,
      searchResp: 839,
      describeResp: 273,
      nativeAtStart: 662,
      nativeAfterCalls: 821,
      directAtStart: 8861,
    });

    // After 3 lookups on large-catalog, wicket search saves vs eager but costs more than native deferral.
    expect(report1.comparisons.vsNativeDeferral.afterCalls.costsMore).toBe(true);
    expect(report1.notes.some((note) => note.includes('costs more than estimated client-native deferral'))).toBe(true);
  });
});

describe('measureBudget edge cases, modes, policy hiding, fail-over, and escaping', () => {
  it('models zero lookup overhead when calls is 0 or server has 0 tools', async () => {
    const tokenizer = await loadTokenizer();
    const { servers, liveServers } = buildLargeCatalogFixture();
    const surface: SurfaceConfig = { mode: 'search', expose: [], searchLimit: 8 };

    const zeroCalls = measureBudget({ surface, servers, liveServers, tokenizer, calls: 0 });
    expect(zeroCalls.surfaces.wicketSearch.lookupOverhead).toBe(0);
    expect(zeroCalls.surfaces.wicketSearch.afterCalls).toBe(zeroCalls.surfaces.wicketSearch.atStart);
    expect(zeroCalls.surfaces.nativeDeferral.lookupOverhead).toBe(0);
    expect(zeroCalls.surfaces.nativeDeferral.afterCalls).toBe(zeroCalls.surfaces.nativeDeferral.atStart);

    const emptyServer = stdioServer('empty');
    const zeroTools = measureBudget({
      surface,
      servers: new Map([['empty', emptyServer]]),
      liveServers: new Map([['empty', { config: emptyServer, tools: [] }]]),
      tokenizer,
      calls: 3,
      byTool: true,
    });
    expect(zeroTools.totals.tools).toBe(0);
    expect(zeroTools.totals.eagerTokens).toBe(0);
    expect(zeroTools.surfaces.wicketSearch.lookupOverhead).toBe(0);
    expect(zeroTools.surfaces.nativeDeferral.atStart).toBe(0);
    expect(zeroTools.surfaces.nativeDeferral.lookupOverhead).toBe(0);
    expect(zeroTools.comparisons.vsEager.atStart.savedPercent).toBeNull();
    expect(formatBudgetReport(zeroTools)).toContain('(no tools)');
  });

  it('accounts for surface.expose entries in search mode and policy-denied tools in direct mode', async () => {
    const tokenizer = await loadTokenizer();
    const { servers, liveServers } = buildLargeCatalogFixture();

    const plainSearch = measureBudget({
      surface: { mode: 'search', expose: [], searchLimit: 8 },
      servers,
      liveServers,
      tokenizer,
      calls: 0,
    });
    const exposedSearch = measureBudget({
      surface: { mode: 'search', expose: ['github.get_issue', 'github.create_pull_request'], searchLimit: 8 },
      servers,
      liveServers,
      tokenizer,
      calls: 0,
    });
    expect(exposedSearch.surfaces.wicketSearch.exposedToolCount).toBe(2);
    expect(exposedSearch.surfaces.wicketSearch.atStart).toBeGreaterThan(plainSearch.surfaces.wicketSearch.atStart);

    const policy = new FakePolicyEngine();
    policy.setOutlook('github.delete_branch', 'deny');
    policy.setOutlook('github.create_pull_request', 'conditional');
    policy.setOutlook('github.get_issue', 'allow');

    const directNoDeny = measureBudget({
      surface: { mode: 'direct', expose: [], searchLimit: 8 },
      servers,
      liveServers,
      tokenizer,
      calls: 3,
    });
    const directWithDeny = measureBudget({
      surface: { mode: 'direct', expose: [], searchLimit: 8 },
      servers,
      liveServers,
      tokenizer,
      policy,
      calls: 3,
    });

    expect(directWithDeny.surfaces.wicketDirect.configured).toBe(true);
    expect(directWithDeny.surfaces.wicketSearch.configured).toBe(false);
    expect(directWithDeny.surfaces.wicketDirect.hiddenDeniedToolCount).toBe(1);
    expect(directWithDeny.surfaces.wicketDirect.exposedToolCount).toBe(149);
    expect(directWithDeny.surfaces.wicketDirect.atStart).toBeLessThan(directNoDeny.surfaces.wicketDirect.atStart);
  });

  it('applies --fail-over strictly to the start cost of the configured surface', async () => {
    const tokenizer = await loadTokenizer();
    const { servers, liveServers } = buildLargeCatalogFixture();

    const searchBaseline = measureBudget({
      surface: { mode: 'search', expose: [], searchLimit: 8 },
      servers,
      liveServers,
      tokenizer,
      calls: 3,
    });
    const searchStart = searchBaseline.surfaces.wicketSearch.atStart;

    // Equal to start cost passes (even though afterCalls is larger than searchStart).
    const passAtExact = measureBudget({
      surface: { mode: 'search', expose: [], searchLimit: 8 },
      servers,
      liveServers,
      tokenizer,
      calls: 3,
      failOver: searchStart,
    });
    expect(passAtExact.ok).toBe(true);
    expect(passAtExact.failOver).toEqual({
      limit: searchStart,
      actual: searchStart,
      surface: 'search',
      exceeded: false,
    });

    // One token under start cost fails.
    const failOneUnder = measureBudget({
      surface: { mode: 'search', expose: [], searchLimit: 8 },
      servers,
      liveServers,
      tokenizer,
      calls: 3,
      failOver: searchStart - 1,
    });
    expect(failOneUnder.ok).toBe(false);
    expect(failOneUnder.failOver?.exceeded).toBe(true);

    // Same threshold passes for search mode but FAILS for direct mode!
    const threshold = searchStart + 100;
    const directFail = measureBudget({
      surface: { mode: 'direct', expose: [], searchLimit: 8 },
      servers,
      liveServers,
      tokenizer,
      calls: 3,
      failOver: threshold,
    });
    expect(directFail.ok).toBe(false);
    expect(directFail.failOver?.surface).toBe('direct');
    expect(directFail.failOver?.actual).toBe(directFail.surfaces.wicketDirect.atStart);
    expect(directFail.failOver?.exceeded).toBe(true);
  });

  it('escapes terminal control characters in formatted output and formats integers deterministically', async () => {
    const tokenizer = await loadTokenizer();
    const cfg = stdioServer('evil');
    const liveServers = new Map<string, LiveServer>([
      [
        'evil',
        {
          config: cfg,
          tools: [
            {
              name: 'bad\u001b[31mtool\u0007',
              description: 'Tool with ANSI escape in name.',
              inputSchema: { type: 'object', properties: {} },
            },
          ],
        },
      ],
    ]);

    const report = measureBudget({
      surface: { mode: 'search', expose: [], searchLimit: 8 },
      servers: new Map([['evil', cfg]]),
      liveServers,
      tokenizer,
      byTool: true,
    });
    const output = formatBudgetReport(report);
    expect(output).not.toContain('\u001b');
    expect(output).not.toContain('\u0007');
    expect(output).toContain('\\u001b[31mtool\\u0007');

    expect(formatTokenCount(0)).toBe('0');
    expect(formatTokenCount(999)).toBe('999');
    expect(formatTokenCount(1000)).toBe('1,000');
    expect(formatTokenCount(15200)).toBe('15,200');
    expect(formatTokenCount(-1234567)).toBe('-1,234,567');
  });
});
