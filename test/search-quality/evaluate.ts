/**
 * Recall@5 search quality evaluator (docs/design.md section 5.6).
 */
import { createCanonicalToolId } from '../../src/catalog/names.ts';
import { ToolSearchIndex } from '../../src/catalog/search.ts';
import type { CatalogTool } from '../../src/contracts/types.ts';
import { FakePolicyEngine } from '../fakes/policy.ts';
import { LARGE_CATALOG_SERVERS } from '../fixtures/servers/large-catalog.ts';
import { SEARCH_QUALITY_QUERIES } from './queries.ts';
import type { SearchQualityQuery } from './queries.ts';

export interface MissedQuery {
  readonly id: string;
  readonly query: string;
  readonly expectedTool: string;
  readonly topResults: readonly string[];
}

export interface SplitMetrics {
  readonly hits: number;
  readonly total: number;
  readonly recall: number;
  readonly misses: readonly MissedQuery[];
}

export interface SearchQualityReport {
  readonly toolCount: number;
  readonly queryCount: number;
  readonly k: number;
  readonly tuned: SplitMetrics;
  readonly heldOut: SplitMetrics;
  readonly overall: SplitMetrics;
}

export function buildLargeCatalogSearchIndex(): { readonly index: ToolSearchIndex; readonly toolCount: number } {
  const policy = new FakePolicyEngine();
  const summaries = new Map<string, string | undefined>();
  const tools: CatalogTool[] = [];

  for (const server of LARGE_CATALOG_SERVERS) {
    summaries.set(server.id, server.summary);
    for (const def of server.tools) {
      const id = createCanonicalToolId(server.id, def.name);
      policy.setOutlook(id, 'allow');
      tools.push({
        id,
        server: server.id,
        definition: def,
        definitionHash: `sha256:fixture-${id}`,
        state: 'available',
        allowUnknownArguments: false,
      });
    }
  }

  const index = new ToolSearchIndex();
  index.rebuild(tools, summaries, policy);
  return { index, toolCount: tools.length };
}

function evaluateSplit(index: ToolSearchIndex, queries: readonly SearchQualityQuery[], k: number): SplitMetrics {
  let hits = 0;
  const misses: MissedQuery[] = [];

  for (const item of queries) {
    const result = index.search(item.query, {
      limit: k,
      ...(item.server !== undefined ? { server: item.server } : {}),
    });
    const topIds = result.tools.map((t) => t.id);
    if (topIds.includes(item.expectedTool as never)) {
      hits += 1;
    } else {
      misses.push({
        id: item.id,
        query: item.query,
        expectedTool: item.expectedTool,
        topResults: topIds,
      });
    }
  }

  return {
    hits,
    total: queries.length,
    recall: queries.length === 0 ? 0 : hits / queries.length,
    misses,
  };
}

export function evaluateSearchQuality(k = 5): SearchQualityReport {
  const { index, toolCount } = buildLargeCatalogSearchIndex();
  const tunedQueries = SEARCH_QUALITY_QUERIES.filter((q) => q.split === 'tuned');
  const heldOutQueries = SEARCH_QUALITY_QUERIES.filter((q) => q.split === 'held_out');

  const tuned = evaluateSplit(index, tunedQueries, k);
  const heldOut = evaluateSplit(index, heldOutQueries, k);
  const overallHits = tuned.hits + heldOut.hits;
  const overallTotal = tuned.total + heldOut.total;

  return {
    toolCount,
    queryCount: overallTotal,
    k,
    tuned,
    heldOut,
    overall: {
      hits: overallHits,
      total: overallTotal,
      recall: overallTotal === 0 ? 0 : overallHits / overallTotal,
      misses: [...tuned.misses, ...heldOut.misses],
    },
  };
}
