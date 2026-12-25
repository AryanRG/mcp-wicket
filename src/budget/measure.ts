/**
 * Token budget measurement and honest reporting (docs/design.md 1.3, 4.7, 5.4, 5.5).
 *
 * Measures exact o200k_base token costs for:
 * - Eager schema loading: compact JSON of { name, description, inputSchema } per tool
 *   (strictly omitting outputSchema and extra fields).
 * - Client-native deferral (estimated): tool names + upstream server instructions at
 *   start, plus N median-size tool definitions after N lookups.
 * - mcp-wicket search surface: exact serialized tool list produced by SurfaceBuilder
 *   (4 meta-tools + any surface.expose entries) + wicket server instructions at start,
 *   plus realistic wicket_search and wicket_describe responses for N median-size tools.
 * - mcp-wicket direct surface: exact serialized direct surface (wicket_status + every
 *   policy-permitted exposed tool as { name, description, inputSchema }) + wicket
 *   server instructions at start.
 *
 * Always reports negative savings (extra token cost) plainly without hiding or spinning.
 */
import type { Tool } from '@modelcontextprotocol/server';

import {
  assignExposedNames,
  buildSurfaceExposedMap,
  compareCodeUnits,
  extractFirstSentenceSummary,
  extractRequiredParameters,
  isValidToolName,
  projectToolDefinition,
} from '../catalog/index.js';
import type { DescribeResult, ExposedToolEntry, SearchHit, SearchPolicyHint, SearchResult } from '../catalog/index.js';
import type { ServerConfig, SurfaceConfig } from '../contracts/config.js';
import type { LiveServer, PolicyEngine } from '../contracts/ports.js';
import type { CanonicalToolId, CatalogTool, Decision, JsonObject, ToolDefinition } from '../contracts/types.js';
import { SurfaceBuilder, buildWicketInstructions, escapeControlText } from '../proxy/index.js';
import type { SurfaceCatalogView } from '../proxy/index.js';
import type { BudgetTokenizer } from './tokenizer.js';
import { TOKENIZER_NAME } from './tokenizer.js';

export const DEFAULT_BUDGET_CALLS = 3;

export const NATIVE_DEFERRAL_ADVICE = 'If your client already defers tools, prefer "surface: direct".';

export const PROVIDER_WRAPPER_NOTE =
  'Eager cost counts compact JSON of name, description, and inputSchema only; provider-specific wrappers are not visible to a proxy.';

export interface EagerToolPayload {
  readonly name: string;
  readonly description?: string;
  readonly inputSchema: JsonObject;
}

export interface ToolBudgetEntry {
  readonly id: string;
  readonly server: string;
  readonly name: string;
  readonly eagerTokens: number;
}

export interface ServerBudgetEntry {
  readonly id: string;
  readonly tools: number;
  readonly eagerTokens: number;
  readonly instructionsTokens: number;
}

export interface SurfaceCostRow {
  readonly label: string;
  readonly estimated: boolean;
  readonly atStart: number;
  readonly afterCalls: number;
  readonly lookupOverhead: number;
}

export interface WicketSearchSurfaceCostRow extends SurfaceCostRow {
  readonly configured: boolean;
  readonly searchResponseTokens: number;
  readonly describeResponseTokens: number;
  readonly instructionsTokens: number;
  readonly exposedToolCount: number;
  readonly modeledLookups: number;
}

export interface WicketDirectSurfaceCostRow extends SurfaceCostRow {
  readonly configured: boolean;
  readonly instructionsTokens: number;
  readonly exposedToolCount: number;
  readonly hiddenDeniedToolCount: number;
}

export interface CostDelta {
  /** baselineTokens - wicketTokens. Positive = wicket saves tokens; negative = wicket costs MORE tokens. */
  readonly savedTokens: number;
  /** Percentage saved vs baseline, rounded to 1 decimal place; null when baseline is 0. */
  readonly savedPercent: number | null;
  /** True when wicket costs strictly more tokens than the baseline. */
  readonly costsMore: boolean;
}

export interface SurfaceComparison {
  readonly atStart: CostDelta;
  readonly afterCalls: CostDelta;
}

export interface FailOverResult {
  readonly limit: number;
  readonly actual: number;
  readonly surface: SurfaceConfig['mode'];
  readonly exceeded: boolean;
}

export interface BudgetReport {
  readonly schemaVersion: 1;
  readonly ok: boolean;
  readonly tokenizer: typeof TOKENIZER_NAME;
  readonly configuredSurface: SurfaceConfig['mode'];
  readonly calls: number;
  readonly servers: readonly ServerBudgetEntry[];
  readonly totals: {
    readonly servers: number;
    readonly tools: number;
    readonly eagerTokens: number;
  };
  readonly surfaces: {
    readonly eager: SurfaceCostRow;
    readonly nativeDeferral: SurfaceCostRow;
    readonly wicketSearch: WicketSearchSurfaceCostRow;
    readonly wicketDirect: WicketDirectSurfaceCostRow;
  };
  readonly comparisons: {
    readonly vsEager: SurfaceComparison;
    readonly vsNativeDeferral: SurfaceComparison;
  };
  readonly byTool?: readonly ToolBudgetEntry[];
  readonly failOver?: FailOverResult;
  readonly notes: readonly string[];
}

export interface MeasureBudgetInput {
  readonly surface: SurfaceConfig;
  readonly servers: ReadonlyMap<string, ServerConfig>;
  readonly liveServers: ReadonlyMap<string, LiveServer>;
  readonly tokenizer: BudgetTokenizer;
  readonly policy?: PolicyEngine;
  readonly calls?: number;
  readonly byTool?: boolean;
  readonly failOver?: number;
}

export interface FormatBudgetOptions {
  readonly escapeText?: (value: string) => string;
}

interface InternalMeasuredTool {
  readonly id: string;
  readonly canonicalId?: CanonicalToolId;
  readonly server: string;
  readonly name: string;
  readonly definition: ToolDefinition;
  readonly eagerTokens: number;
  readonly outlook: Decision | 'conditional';
}

const META_TOOL_NAMES = new Set<string>(['wicket_search', 'wicket_describe', 'wicket_call', 'wicket_status']);

/** Projects any tool definition or SDK Tool to compact { name, description?, inputSchema } (design 4.7). */
export function toCompactEagerTool(tool: {
  readonly name: string;
  readonly description?: string | undefined;
  readonly inputSchema: JsonObject | Tool['inputSchema'];
}): EagerToolPayload {
  return {
    name: tool.name,
    ...(tool.description !== undefined ? { description: tool.description } : {}),
    inputSchema: tool.inputSchema as JsonObject,
  };
}

/** Deterministic integer formatting with ASCII commas (independent of system locale). */
export function formatTokenCount(value: number): string {
  const negative = value < 0;
  const digits = String(Math.trunc(Math.abs(value)));
  let out = '';
  for (let i = 0; i < digits.length; i += 1) {
    if (i > 0 && (digits.length - i) % 3 === 0) {
      out += ',';
    }
    out += digits[i] ?? '';
  }
  return negative ? `-${out}` : out;
}

function roundOneDecimal(value: number): number {
  const rounded = Math.round(value * 10) / 10;
  return Object.is(rounded, -0) ? 0 : rounded;
}

function computeCostDelta(baselineTokens: number, wicketTokens: number): CostDelta {
  const savedTokens = baselineTokens - wicketTokens;
  const savedPercent = baselineTokens > 0 ? roundOneDecimal((savedTokens / baselineTokens) * 100) : null;
  return {
    savedTokens,
    savedPercent,
    costsMore: savedTokens < 0,
  };
}

/**
 * Selects up to `count` median-size items from an array already sorted ascending by
 * (eagerTokens, id), centered around the median index.
 */
function selectMedianWindow<T>(sortedAsc: readonly T[], count: number): readonly T[] {
  if (count <= 0 || sortedAsc.length === 0) return [];
  const k = Math.min(count, sortedAsc.length);
  const start = Math.floor((sortedAsc.length - k) / 2);
  return sortedAsc.slice(start, start + k);
}

/**
 * Selects a deterministic window of up to `limit` hits centered around `centerIndex`
 * to model a realistic `wicket_search` response payload.
 */
function selectSearchHitWindow<T>(sortedAsc: readonly T[], centerIndex: number, limit: number): readonly T[] {
  if (limit <= 0 || sortedAsc.length === 0) return [];
  const size = Math.min(limit, sortedAsc.length);
  let start = centerIndex - Math.floor(size / 2);
  if (start < 0) start = 0;
  if (start + size > sortedAsc.length) start = sortedAsc.length - size;
  return sortedAsc.slice(start, start + size);
}

function buildSearchHit(tool: InternalMeasuredTool): SearchHit {
  const policyHint: SearchPolicyHint = tool.outlook === 'deny' ? 'conditional' : tool.outlook;
  return {
    id: (tool.canonicalId ?? tool.id) as CanonicalToolId,
    summary: extractFirstSentenceSummary(tool.definition.description),
    required: extractRequiredParameters(tool.definition.inputSchema),
    policy: policyHint,
  };
}

function buildDescribePayload(tool: InternalMeasuredTool): DescribeResult {
  const def = tool.definition;
  return {
    tools: [
      {
        id: (tool.canonicalId ?? tool.id) as CanonicalToolId,
        ok: true,
        name: def.name,
        ...(def.title !== undefined ? { title: def.title } : {}),
        ...(def.description !== undefined ? { description: def.description } : {}),
        inputSchema: def.inputSchema,
        ...(def.annotations !== undefined ? { annotations: def.annotations } : {}),
        hasOutputSchema: def.outputSchema !== undefined,
        policy: tool.outlook,
      },
    ],
  };
}

function toCatalogTool(tool: InternalMeasuredTool): CatalogTool {
  return {
    id: (tool.canonicalId ?? tool.id) as CanonicalToolId,
    server: tool.server,
    definition: tool.definition,
    definitionHash: 'sha256:budget',
    state: 'available',
    allowUnknownArguments: false,
  };
}

function buildSurfaceCatalogView(entries: readonly ExposedToolEntry[]): SurfaceCatalogView {
  return {
    exposedEntries: () => entries,
  };
}

/** Computes exact o200k_base token measurements across eager, native deferral, search, and direct surfaces. */
export function measureBudget(input: MeasureBudgetInput): BudgetReport {
  const calls = Math.max(0, Math.floor(input.calls ?? DEFAULT_BUDGET_CALLS));
  const { tokenizer, surface, servers, liveServers, policy } = input;

  const sortedServerIds = [...servers.keys()].sort(compareCodeUnits);
  const serverEntries: ServerBudgetEntry[] = [];
  const allTools: InternalMeasuredTool[] = [];
  let totalUpstreamInstructionsTokens = 0;

  for (const serverId of sortedServerIds) {
    const live = liveServers.get(serverId);
    const rawTools = live?.tools ?? [];
    const seenNames = new Set<string>();
    const serverTools: InternalMeasuredTool[] = [];

    for (const rawTool of rawTools) {
      if (seenNames.has(rawTool.name)) continue;
      seenNames.add(rawTool.name);

      const projected = projectToolDefinition(rawTool) ?? {
        name: rawTool.name,
        ...(rawTool.description !== undefined ? { description: rawTool.description } : {}),
        inputSchema: rawTool.inputSchema,
      };
      const eagerTokens = tokenizer.countJson(toCompactEagerTool(projected));
      const validName = isValidToolName(projected.name);
      const id = `${serverId}.${projected.name}`;
      const canonicalId = validName ? (id as CanonicalToolId) : undefined;
      const outlook: Decision | 'conditional' =
        canonicalId !== undefined && policy !== undefined ? policy.outlook(canonicalId) : 'confirm';

      serverTools.push({
        id,
        ...(canonicalId !== undefined ? { canonicalId } : {}),
        server: serverId,
        name: projected.name,
        definition: projected,
        eagerTokens,
        outlook,
      });
    }

    serverTools.sort((a, b) => compareCodeUnits(a.name, b.name));
    const serverEagerTokens = serverTools.reduce((sum, item) => sum + item.eagerTokens, 0);
    const instructionsTokens =
      live?.instructions !== undefined && live.instructions.length > 0 ? tokenizer.countText(live.instructions) : 0;
    totalUpstreamInstructionsTokens += instructionsTokens;

    serverEntries.push({
      id: serverId,
      tools: serverTools.length,
      eagerTokens: serverEagerTokens,
      instructionsTokens,
    });
    allTools.push(...serverTools);
  }

  const totalTools = allTools.length;
  const totalEagerTokens = serverEntries.reduce((sum, entry) => sum + entry.eagerTokens, 0);

  // Assign deterministic exposed names for all valid canonical tool IDs, matching WicketCatalog (design 5.3).
  const validTools = allTools.filter((tool): tool is InternalMeasuredTool & { readonly canonicalId: CanonicalToolId } =>
    Boolean(tool.canonicalId),
  );
  const nameAssignment = assignExposedNames(validTools.map((tool) => tool.canonicalId));
  const validToolByCanonical = new Map<CanonicalToolId, InternalMeasuredTool>(
    validTools.map((tool) => [tool.canonicalId, tool]),
  );

  const permittedTools = validTools.filter((tool) => tool.outlook !== 'deny');
  const hiddenDeniedToolCount = validTools.length - permittedTools.length;

  // 1. Search surface via SurfaceBuilder (4 meta-tools + configured surface.expose entries) + wicket instructions.
  const searchExposedMap = buildSurfaceExposedMap(nameAssignment, { mode: 'search', expose: surface.expose });
  const searchExposedEntries: ExposedToolEntry[] = [];
  const searchExposedCanonicalIds = new Set<string>();
  for (const [exposedName, canonicalId] of [...searchExposedMap.entries()].sort(([a], [b]) => compareCodeUnits(a, b))) {
    const tool = validToolByCanonical.get(canonicalId);
    if (tool === undefined || tool.outlook === 'deny') continue;
    searchExposedCanonicalIds.add(canonicalId);
    searchExposedEntries.push({ exposedName, tool: toCatalogTool(tool) });
  }

  const searchSurfaceBuilder = new SurfaceBuilder({ mode: 'search' }, buildSurfaceCatalogView(searchExposedEntries));
  const searchSurfaceTools = searchSurfaceBuilder.listTools().map((tool) => {
    // Keep exact meta-tool payload from meta-tools.ts (never underestimate wicket overhead);
    // strip outputSchema / extra fields from exposed upstream tools to match eager comparison.
    return META_TOOL_NAMES.has(tool.name) ? tool : toCompactEagerTool(tool);
  });
  const searchInstructions = buildWicketInstructions('search', servers);
  const searchInstructionsTokens = tokenizer.countText(searchInstructions);
  const searchStartTokens = tokenizer.countJson(searchSurfaceTools) + searchInstructionsTokens;

  // 2. Direct surface via SurfaceBuilder (wicket_status + every policy-permitted exposed tool as {name, description, inputSchema}) + wicket instructions.
  const directExposedMap = buildSurfaceExposedMap(nameAssignment, { mode: 'direct', expose: [] });
  const directExposedEntries: ExposedToolEntry[] = [];
  for (const [exposedName, canonicalId] of [...directExposedMap.entries()].sort(([a], [b]) => compareCodeUnits(a, b))) {
    const tool = validToolByCanonical.get(canonicalId);
    if (tool === undefined || tool.outlook === 'deny') continue;
    directExposedEntries.push({ exposedName, tool: toCatalogTool(tool) });
  }

  const directSurfaceBuilder = new SurfaceBuilder({ mode: 'direct' }, buildSurfaceCatalogView(directExposedEntries));
  const directSurfaceTools = directSurfaceBuilder.listTools().map((tool) => toCompactEagerTool(tool));
  const directInstructions = buildWicketInstructions('direct', servers);
  const directInstructionsTokens = tokenizer.countText(directInstructions);
  const directStartTokens = tokenizer.countJson(directSurfaceTools) + directInstructionsTokens;

  // 3. After N tool lookups: sort tools by eagerTokens asc then id asc for deterministic median selection.
  const byEagerAsc = [...allTools].sort((a, b) => {
    if (a.eagerTokens !== b.eagerTokens) return a.eagerTokens - b.eagerTokens;
    return compareCodeUnits(a.id, b.id);
  });

  // Search lookups only apply to permitted tools not already exposed at start via surface.expose.
  const searchableAsc = permittedTools.slice().sort((a, b) => {
    if (a.eagerTokens !== b.eagerTokens) return a.eagerTokens - b.eagerTokens;
    return compareCodeUnits(a.id, b.id);
  });
  const unexposedSearchableAsc = searchableAsc.filter((tool) => !searchExposedCanonicalIds.has(tool.canonicalId));

  const medianSearchTargets = selectMedianWindow(unexposedSearchableAsc, calls);
  let searchResponseTokens = 0;
  let describeResponseTokens = 0;

  if (calls > 0 && medianSearchTargets.length > 0) {
    const indexById = new Map<string, number>(searchableAsc.map((tool, index) => [tool.id, index]));
    const searchLimit = Math.max(1, surface.searchLimit);

    for (const target of medianSearchTargets) {
      const centerIndex = indexById.get(target.id) ?? 0;
      const hitWindow = selectSearchHitWindow(searchableAsc, centerIndex, searchLimit);
      const searchResult: SearchResult = {
        tools: hitWindow.map(buildSearchHit),
        total: Math.min(searchableAsc.length, Math.max(hitWindow.length, searchLimit)),
      };
      searchResponseTokens += tokenizer.countJson(searchResult);
      describeResponseTokens += tokenizer.countJson(buildDescribePayload(target));
    }
  }

  const searchLookupOverhead = searchResponseTokens + describeResponseTokens;
  const searchAfterCallsTokens = searchStartTokens + searchLookupOverhead;

  // 4. Client-native deferral (estimated): tool names + upstream server instructions at start,
  // plus N median-size tool definitions after N lookups.
  const nativeToolNamesTokens = totalTools > 0 ? tokenizer.countJson(allTools.map((tool) => tool.name)) : 0;
  const nativeStartTokens = nativeToolNamesTokens + totalUpstreamInstructionsTokens;
  const medianNativeTargets = selectMedianWindow(byEagerAsc, calls);
  const nativeLookupOverhead =
    calls > 0 && totalTools > 0 ? medianNativeTargets.reduce((sum, tool) => sum + tool.eagerTokens, 0) : 0;
  const nativeAfterCallsTokens = nativeStartTokens + nativeLookupOverhead;

  // 5. Comparisons against configured surface (honest savings and losses).
  const configuredAtStart = surface.mode === 'search' ? searchStartTokens : directStartTokens;
  const configuredAfterCalls = surface.mode === 'search' ? searchAfterCallsTokens : directStartTokens;

  const vsEager: SurfaceComparison = {
    atStart: computeCostDelta(totalEagerTokens, configuredAtStart),
    afterCalls: computeCostDelta(totalEagerTokens, configuredAfterCalls),
  };

  const vsNativeDeferral: SurfaceComparison = {
    atStart: computeCostDelta(nativeStartTokens, configuredAtStart),
    afterCalls: computeCostDelta(nativeAfterCallsTokens, configuredAfterCalls),
  };

  // 6. Optional --by-tool breakdown sorted deterministically (descending by eager tokens, then canonical ID).
  const byToolEntries: ToolBudgetEntry[] | undefined =
    input.byTool === true
      ? [...allTools]
          .sort((a, b) => {
            if (a.eagerTokens !== b.eagerTokens) return b.eagerTokens - a.eagerTokens;
            return compareCodeUnits(a.id, b.id);
          })
          .map((tool) => ({
            id: tool.id,
            server: tool.server,
            name: tool.name,
            eagerTokens: tool.eagerTokens,
          }))
      : undefined;

  // 7. Optional --fail-over check against the START cost of the configured surface (design 4.7).
  const failOverResult: FailOverResult | undefined =
    input.failOver !== undefined
      ? {
          limit: input.failOver,
          actual: configuredAtStart,
          surface: surface.mode,
          exceeded: configuredAtStart > input.failOver,
        }
      : undefined;

  // 8. Honest notes (always transparent about wrappers, estimates, extra cost, and direct surface).
  const notes: string[] = [
    PROVIDER_WRAPPER_NOTE,
    `Client-native deferral is an estimate from tool names and server instructions, plus ${String(calls)} median-size tool definition(s) after ${String(calls)} lookup(s).`,
  ];

  if (vsEager.atStart.costsMore || vsEager.afterCalls.costsMore) {
    const startPart = vsEager.atStart.costsMore
      ? `+${formatTokenCount(-vsEager.atStart.savedTokens)} tokens at start`
      : `saves ${formatTokenCount(vsEager.atStart.savedTokens)} tokens at start`;
    const afterPart = vsEager.afterCalls.costsMore
      ? `+${formatTokenCount(-vsEager.afterCalls.savedTokens)} tokens after ${String(calls)} lookup(s)`
      : `saves ${formatTokenCount(vsEager.afterCalls.savedTokens)} tokens after ${String(calls)} lookup(s)`;
    notes.push(`Configured "${surface.mode}" surface costs more than eager loading (${startPart}; ${afterPart}).`);
  }

  if (vsNativeDeferral.atStart.costsMore || vsNativeDeferral.afterCalls.costsMore) {
    const startPart = vsNativeDeferral.atStart.costsMore
      ? `+${formatTokenCount(-vsNativeDeferral.atStart.savedTokens)} tokens at start`
      : `saves ${formatTokenCount(vsNativeDeferral.atStart.savedTokens)} tokens at start`;
    const afterPart = vsNativeDeferral.afterCalls.costsMore
      ? `+${formatTokenCount(-vsNativeDeferral.afterCalls.savedTokens)} tokens after ${String(calls)} lookup(s)`
      : `saves ${formatTokenCount(vsNativeDeferral.afterCalls.savedTokens)} tokens after ${String(calls)} lookup(s)`;
    notes.push(
      `Configured "${surface.mode}" surface costs more than estimated client-native deferral (${startPart}; ${afterPart}).`,
    );
  }

  notes.push(NATIVE_DEFERRAL_ADVICE);

  return {
    schemaVersion: 1,
    ok: failOverResult === undefined ? true : !failOverResult.exceeded,
    tokenizer: TOKENIZER_NAME,
    configuredSurface: surface.mode,
    calls,
    servers: serverEntries,
    totals: {
      servers: serverEntries.length,
      tools: totalTools,
      eagerTokens: totalEagerTokens,
    },
    surfaces: {
      eager: {
        label: 'All schemas up front',
        estimated: false,
        atStart: totalEagerTokens,
        afterCalls: totalEagerTokens,
        lookupOverhead: 0,
      },
      nativeDeferral: {
        label: 'Client-native deferral (est.)',
        estimated: true,
        atStart: nativeStartTokens,
        afterCalls: nativeAfterCallsTokens,
        lookupOverhead: nativeLookupOverhead,
      },
      wicketSearch: {
        label: 'mcp-wicket, search surface',
        estimated: false,
        configured: surface.mode === 'search',
        atStart: searchStartTokens,
        afterCalls: searchAfterCallsTokens,
        lookupOverhead: searchLookupOverhead,
        searchResponseTokens,
        describeResponseTokens,
        instructionsTokens: searchInstructionsTokens,
        exposedToolCount: searchExposedEntries.length,
        modeledLookups: medianSearchTargets.length,
      },
      wicketDirect: {
        label: 'mcp-wicket, direct surface',
        estimated: false,
        configured: surface.mode === 'direct',
        atStart: directStartTokens,
        afterCalls: directStartTokens,
        lookupOverhead: 0,
        instructionsTokens: directInstructionsTokens,
        exposedToolCount: directExposedEntries.length,
        hiddenDeniedToolCount,
      },
    },
    comparisons: {
      vsEager,
      vsNativeDeferral,
    },
    ...(byToolEntries !== undefined ? { byTool: byToolEntries } : {}),
    ...(failOverResult !== undefined ? { failOver: failOverResult } : {}),
    notes,
  };
}

function formatDeltaPhrase(delta: CostDelta): string {
  const pct =
    delta.savedPercent === null
      ? ''
      : delta.costsMore
        ? ` (+${Math.abs(delta.savedPercent).toFixed(1)}%)`
        : ` (${delta.savedPercent.toFixed(1)}%)`;

  if (delta.savedTokens > 0) {
    return `saves ${formatTokenCount(delta.savedTokens)} tokens${pct}`;
  }
  if (delta.savedTokens < 0) {
    return `costs ${formatTokenCount(-delta.savedTokens)} more tokens${pct}`;
  }
  return `0 tokens difference${pct}`;
}

/** Formats a BudgetReport for human terminal output with control-character escaping (design 4.7). */
export function formatBudgetReport(report: BudgetReport, options: FormatBudgetOptions = {}): string {
  const escape = options.escapeText ?? escapeControlText;
  const lines: string[] = [];

  lines.push(`Tool-definition cost, ${report.tokenizer} tokens (other models tokenize differently)`);
  lines.push('');

  // Server table
  const serverRows = report.servers.map((entry) => ({
    name: escape(entry.id),
    tools: formatTokenCount(entry.tools),
    eager: formatTokenCount(entry.eagerTokens),
  }));
  const totalToolsText = formatTokenCount(report.totals.tools);
  const totalEagerText = formatTokenCount(report.totals.eagerTokens);

  const serverColWidth = Math.max('SERVER'.length, 'TOTAL'.length, ...serverRows.map((r) => r.name.length));
  const toolsColWidth = Math.max('TOOLS'.length, totalToolsText.length, ...serverRows.map((r) => r.tools.length));
  const eagerColWidth = Math.max('EAGER'.length, totalEagerText.length, ...serverRows.map((r) => r.eager.length));

  lines.push(
    `${'SERVER'.padEnd(serverColWidth)}  ${'TOOLS'.padStart(toolsColWidth)}  ${'EAGER'.padStart(eagerColWidth)}`,
  );
  for (const row of serverRows) {
    lines.push(
      `${row.name.padEnd(serverColWidth)}  ${row.tools.padStart(toolsColWidth)}  ${row.eager.padStart(eagerColWidth)}`,
    );
  }
  lines.push(
    `${'TOTAL'.padEnd(serverColWidth)}  ${totalToolsText.padStart(toolsColWidth)}  ${totalEagerText.padStart(eagerColWidth)}`,
  );
  lines.push('');

  // Comparison table
  const lookupHeader = `AFTER ${String(report.calls)} TOOL ${report.calls === 1 ? 'LOOKUP' : 'LOOKUPS'}`;
  const comparisonRows = [
    {
      label: report.surfaces.eager.label,
      start: formatTokenCount(report.surfaces.eager.atStart),
      after: formatTokenCount(report.surfaces.eager.afterCalls),
    },
    {
      label: report.surfaces.nativeDeferral.label,
      start: formatTokenCount(report.surfaces.nativeDeferral.atStart),
      after: formatTokenCount(report.surfaces.nativeDeferral.afterCalls),
    },
    {
      label: report.surfaces.wicketSearch.configured
        ? `${report.surfaces.wicketSearch.label} (configured)`
        : report.surfaces.wicketSearch.label,
      start: formatTokenCount(report.surfaces.wicketSearch.atStart),
      after: formatTokenCount(report.surfaces.wicketSearch.afterCalls),
    },
    {
      label: report.surfaces.wicketDirect.configured
        ? `${report.surfaces.wicketDirect.label} (configured)`
        : report.surfaces.wicketDirect.label,
      start: formatTokenCount(report.surfaces.wicketDirect.atStart),
      after: formatTokenCount(report.surfaces.wicketDirect.afterCalls),
    },
  ];

  const labelColWidth = Math.max('HOW TOOLS LOAD'.length, ...comparisonRows.map((r) => r.label.length));
  const startColWidth = Math.max('AT START'.length, ...comparisonRows.map((r) => r.start.length));
  const afterColWidth = Math.max(lookupHeader.length, ...comparisonRows.map((r) => r.after.length));

  lines.push(
    `${'HOW TOOLS LOAD'.padEnd(labelColWidth)}  ${'AT START'.padStart(startColWidth)}  ${lookupHeader.padStart(afterColWidth)}`,
  );
  for (const row of comparisonRows) {
    lines.push(
      `${row.label.padEnd(labelColWidth)}  ${row.start.padStart(startColWidth)}  ${row.after.padStart(afterColWidth)}`,
    );
  }
  lines.push('');

  // Honest deltas for the configured surface
  const lookupLabel = `${String(report.calls)} ${report.calls === 1 ? 'lookup' : 'lookups'}`;
  lines.push(
    `Configured "${report.configuredSurface}" surface vs eager: ${formatDeltaPhrase(report.comparisons.vsEager.atStart)} at start; ${formatDeltaPhrase(report.comparisons.vsEager.afterCalls)} after ${lookupLabel}.`,
  );
  lines.push(
    `Configured "${report.configuredSurface}" surface vs native deferral (est.): ${formatDeltaPhrase(report.comparisons.vsNativeDeferral.atStart)} at start; ${formatDeltaPhrase(report.comparisons.vsNativeDeferral.afterCalls)} after ${lookupLabel}.`,
  );

  // Optional per-tool breakdown
  if (report.byTool !== undefined) {
    lines.push('');
    lines.push('BY TOOL (EAGER TOKENS)');
    if (report.byTool.length === 0) {
      lines.push('(no tools)');
    } else {
      const toolRows = report.byTool.map((entry) => ({
        id: escape(entry.id),
        server: escape(entry.server),
        tokens: formatTokenCount(entry.eagerTokens),
      }));
      const idColWidth = Math.max('TOOL'.length, ...toolRows.map((r) => r.id.length));
      const srvColWidth = Math.max('SERVER'.length, ...toolRows.map((r) => r.server.length));
      const tokColWidth = Math.max('TOKENS'.length, ...toolRows.map((r) => r.tokens.length));
      lines.push(`${'TOOL'.padEnd(idColWidth)}  ${'SERVER'.padEnd(srvColWidth)}  ${'TOKENS'.padStart(tokColWidth)}`);
      for (const row of toolRows) {
        lines.push(
          `${row.id.padEnd(idColWidth)}  ${row.server.padEnd(srvColWidth)}  ${row.tokens.padStart(tokColWidth)}`,
        );
      }
    }
  }

  // Optional threshold status
  if (report.failOver !== undefined) {
    lines.push('');
    const verdict = report.failOver.exceeded ? 'FAIL' : 'PASS';
    lines.push(
      `Threshold (--fail-over ${formatTokenCount(report.failOver.limit)}): ${verdict} (configured "${report.failOver.surface}" start cost is ${formatTokenCount(report.failOver.actual)} tokens).`,
    );
  }

  lines.push('');
  for (const note of report.notes) {
    lines.push(escape(note));
  }

  return `${lines.join('\n')}\n`;
}
