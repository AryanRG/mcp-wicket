/**
 * In-memory MiniSearch BM25 tool search index (docs/design.md section 5.5 and 5.6).
 *
 * Boosts:
 * - toolName (split on _, -, ., and camelCase): 4
 * - title: 2
 * - serverContext (server ID and user-written summary): 2
 * - description (truncated to 4,096 chars): 1
 * - params (top-level parameter names): 1
 *
 * Ranking and matching rules:
 * - Exact canonical ID or tool name matches come first.
 * - Prefix matching applies to terms of 3 or more characters.
 * - Fuzzy matching allows 1 edit for terms of 5 or more characters.
 * - Ties break deterministically by canonical ID (UTF-16 code units).
 * - Quarantined and fully denied tools are never indexed.
 */
import MiniSearch from 'minisearch';

import type { PolicyEngine } from '../contracts/ports.js';
import type { CanonicalToolId, CatalogTool } from '../contracts/types.js';
import { compareCodeUnits } from './names.js';
import {
  extractFirstSentenceSummary,
  extractRequiredParameters,
  extractTopLevelParameterNames,
  truncateDescriptionForIndex,
} from './project.js';

export const DEFAULT_SEARCH_LIMIT = 8;
export const MIN_SEARCH_LIMIT = 1;
export const MAX_SEARCH_LIMIT = 20;
export const MIN_PREFIX_TERM_LENGTH = 3;
export const MIN_FUZZY_TERM_LENGTH = 5;

export const FIELD_BOOSTS = {
  toolName: 4,
  title: 2,
  serverContext: 2,
  description: 1,
  params: 1,
} as const;

export type SearchPolicyHint = 'allow' | 'confirm' | 'conditional';

export interface SearchHit {
  readonly id: CanonicalToolId;
  readonly summary: string;
  readonly required: readonly string[];
  readonly policy: SearchPolicyHint;
}

export interface SearchResult {
  readonly tools: readonly SearchHit[];
  readonly total: number;
  readonly availableServers?: readonly string[];
  readonly loadingServers?: readonly string[];
}

export interface SearchQueryOptions {
  readonly server?: string;
  readonly limit?: number;
  readonly availableServers?: readonly string[];
  readonly loadingServers?: readonly string[];
}

interface IndexedDocument {
  readonly id: CanonicalToolId;
  readonly server: string;
  readonly rawToolName: string;
  readonly toolName: string;
  readonly title: string;
  readonly serverContext: string;
  readonly description: string;
  readonly params: string;
  readonly summary: string;
  readonly required: readonly string[];
  readonly policy: SearchPolicyHint;
}

/**
 * Splits text on _, -, ., whitespace, punctuation, and camelCase / acronym boundaries.
 */
export function splitIdentifierTokens(text: string): string[] {
  const expanded = text.replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2').replace(/([a-z0-9])([A-Z])/g, '$1 $2');
  return expanded.split(/[^A-Za-z0-9]+/).filter((token) => token.length > 0);
}

function clampLimit(limit: number | undefined, defaultLimit: number): number {
  const raw = limit ?? defaultLimit;
  if (!Number.isFinite(raw)) return defaultLimit;
  const floored = Math.floor(raw);
  if (floored < MIN_SEARCH_LIMIT) return MIN_SEARCH_LIMIT;
  if (floored > MAX_SEARCH_LIMIT) return MAX_SEARCH_LIMIT;
  return floored;
}

function sortedUniqueStrings(values: readonly string[]): readonly string[] {
  return [...new Set(values)].sort(compareCodeUnits);
}

export class ToolSearchIndex {
  private readonly defaultLimit: number;
  private index: MiniSearch<IndexedDocument>;
  private readonly docs = new Map<CanonicalToolId, IndexedDocument>();

  constructor(defaultLimit = DEFAULT_SEARCH_LIMIT) {
    this.defaultLimit = clampLimit(defaultLimit, DEFAULT_SEARCH_LIMIT);
    this.index = this.createMiniSearch();
  }

  /** Number of currently indexed searchable tools. */
  get size(): number {
    return this.docs.size;
  }

  /** Rebuilds the in-memory index from the current catalog tools and server summaries. */
  rebuild(
    tools: readonly CatalogTool[],
    serverSummaries: ReadonlyMap<string, string | undefined>,
    policy: PolicyEngine,
  ): void {
    const nextIndex = this.createMiniSearch();
    this.docs.clear();

    const batch: IndexedDocument[] = [];
    for (const tool of tools) {
      if (tool.state !== 'available' || tool.definition === undefined) continue;
      const outlook = policy.outlook(tool.id);
      if (outlook === 'deny') continue;

      const def = tool.definition;
      const serverSummary = serverSummaries.get(tool.server);
      const serverContext =
        serverSummary !== undefined && serverSummary.trim() !== '' ? `${tool.server} ${serverSummary}` : tool.server;

      const doc: IndexedDocument = {
        id: tool.id,
        server: tool.server,
        rawToolName: def.name,
        toolName: def.name,
        title: def.title ?? '',
        serverContext,
        description: truncateDescriptionForIndex(def.description),
        params: extractTopLevelParameterNames(def.inputSchema).join(' '),
        summary: extractFirstSentenceSummary(def.description),
        required: extractRequiredParameters(def.inputSchema),
        policy: outlook,
      };

      this.docs.set(doc.id, doc);
      batch.push(doc);
    }

    batch.sort((a, b) => compareCodeUnits(a.id, b.id));
    if (batch.length > 0) {
      nextIndex.addAll(batch);
    }
    this.index = nextIndex;
  }

  /** Searches indexed tools according to docs/design.md section 5.5 and 5.6. */
  search(query: string, options: SearchQueryOptions = {}): SearchResult {
    const limit = clampLimit(options.limit, this.defaultLimit);
    const serverFilter = options.server;
    const loadingServers =
      options.loadingServers !== undefined && options.loadingServers.length > 0
        ? sortedUniqueStrings(options.loadingServers)
        : undefined;

    const availableServers =
      options.availableServers !== undefined
        ? sortedUniqueStrings(options.availableServers)
        : sortedUniqueStrings([...this.docs.values()].map((doc) => doc.server));

    const trimmedQuery = query.trim();
    if (trimmedQuery.length === 0) {
      return {
        tools: [],
        total: 0,
        availableServers,
        ...(loadingServers !== undefined ? { loadingServers } : {}),
      };
    }

    // Ranked candidate map: tier 0 = exact canonical ID, tier 1 = exact tool name, tier 2 = BM25.
    const ranked = new Map<CanonicalToolId, { readonly tier: 0 | 1 | 2; readonly score: number }>();

    // Check exact canonical ID and exact tool name matches first (design 5.6).
    for (const doc of this.docs.values()) {
      if (serverFilter !== undefined && doc.server !== serverFilter) continue;
      if (doc.id === query || doc.id === trimmedQuery) {
        ranked.set(doc.id, { tier: 0, score: Number.POSITIVE_INFINITY });
      } else if (doc.rawToolName === query || doc.rawToolName === trimmedQuery) {
        ranked.set(doc.id, { tier: 1, score: Number.POSITIVE_INFINITY });
      }
    }

    const rawMatches = this.index.search(trimmedQuery, {
      boost: { ...FIELD_BOOSTS },
      prefix: (term) => term.length >= MIN_PREFIX_TERM_LENGTH,
      fuzzy: (term) => (term.length >= MIN_FUZZY_TERM_LENGTH ? 1 : false),
      combineWith: 'OR',
      ...(serverFilter !== undefined
        ? {
            filter: (result) => {
              const doc = this.docs.get(result.id as CanonicalToolId);
              return doc !== undefined && doc.server === serverFilter;
            },
          }
        : {}),
    });

    for (const match of rawMatches) {
      const id = match.id as CanonicalToolId;
      if (!this.docs.has(id)) continue;
      if (!ranked.has(id)) {
        ranked.set(id, { tier: 2, score: match.score });
      }
    }

    const orderedIds = [...ranked.entries()]
      .sort(([idA, a], [idB, b]) => {
        if (a.tier !== b.tier) return a.tier - b.tier;
        if (a.score !== b.score) return b.score - a.score;
        return compareCodeUnits(idA, idB);
      })
      .map(([id]) => id);

    const hits: SearchHit[] = [];
    for (const id of orderedIds.slice(0, limit)) {
      const doc = this.docs.get(id);
      if (doc === undefined) continue;
      hits.push({
        id: doc.id,
        summary: doc.summary,
        required: doc.required,
        policy: doc.policy,
      });
    }

    if (hits.length === 0) {
      return {
        tools: [],
        total: 0,
        availableServers,
        ...(loadingServers !== undefined ? { loadingServers } : {}),
      };
    }

    return {
      tools: hits,
      total: orderedIds.length,
      ...(loadingServers !== undefined ? { loadingServers } : {}),
    };
  }

  private createMiniSearch(): MiniSearch<IndexedDocument> {
    return new MiniSearch<IndexedDocument>({
      idField: 'id',
      fields: ['toolName', 'title', 'serverContext', 'description', 'params'],
      tokenize: (text) => splitIdentifierTokens(text),
      processTerm: (term) => {
        const lower = term.toLowerCase();
        return lower.length > 0 ? lower : false;
      },
    });
  }
}
