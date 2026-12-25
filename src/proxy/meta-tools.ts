/**
 * Meta-tool definitions and handlers: wicket_search, wicket_describe,
 * wicket_call, and wicket_status (docs/design.md sections 5.4, 5.5, 5.7, 5.9).
 *
 * Security invariants:
 * - Only CallPipeline calls an upstream tool. wicket_call routes strictly
 *   through CallPipeline.execute with a canonical target and rejects wicket_*.
 * - Tool names are matched strictly and never trimmed, lowercased, or normalized.
 * - wicket_status never reveals command lines, URLs, environment variable names,
 *   header names, file paths, rule contents, or raw upstream error text.
 * - Serialized 4-tool surface stays strictly under 900 o200k_base tokens.
 */
import type { CallToolResult, Tool } from '@modelcontextprotocol/server';

import { MAX_DESCRIBE_TOOLS } from '../catalog/index.js';
import type { DescribeResult, QuarantinedToolInfo } from '../catalog/index.js';
import { compareCodeUnits } from '../catalog/names.js';
import { MAX_SEARCH_LIMIT, MIN_SEARCH_LIMIT } from '../catalog/search.js';
import type { SearchQueryOptions, SearchResult } from '../catalog/search.js';
import type { ConfirmConfig, ServerConfig, SurfaceConfig } from '../contracts/config.js';
import type { CatalogTool, JsonObject } from '../contracts/types.js';
import type { UpstreamFailureReason, UpstreamState, UpstreamStatus } from '../upstream/connection.js';
import { VERSION } from '../version.js';
import { escapeControlText, formatRefusalResult } from './surface.js';

export const META_TOOL_SEARCH = 'wicket_search';
export const META_TOOL_DESCRIBE = 'wicket_describe';
export const META_TOOL_CALL = 'wicket_call';
export const META_TOOL_STATUS = 'wicket_status';

export const ANTHROPIC_ALWAYS_LOAD_KEY = 'anthropic/alwaysLoad';
export const MAX_META_TOOLS_TOKEN_BUDGET = 900;

const MAX_SEARCH_QUERY_CHARS = 200;

const WICKET_SEARCH_BASE: Tool = Object.freeze<Tool>({
  name: META_TOOL_SEARCH,
  description: 'Find tools on connected servers. Search by task, then call wicket_describe before using a tool.',
  inputSchema: {
    type: 'object',
    properties: {
      query: { type: 'string', minLength: 1, maxLength: MAX_SEARCH_QUERY_CHARS },
      server: { type: 'string' },
      limit: { type: 'integer', minimum: MIN_SEARCH_LIMIT, maximum: MAX_SEARCH_LIMIT },
    },
    required: ['query'],
    additionalProperties: false,
  },
  annotations: { readOnlyHint: true, openWorldHint: false },
});

const WICKET_DESCRIBE_BASE: Tool = Object.freeze<Tool>({
  name: META_TOOL_DESCRIBE,
  description: 'Get full descriptions and input schemas for up to 5 tools.',
  inputSchema: {
    type: 'object',
    properties: {
      tools: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: MAX_DESCRIBE_TOOLS },
    },
    required: ['tools'],
    additionalProperties: false,
  },
  annotations: { readOnlyHint: true, openWorldHint: false },
});

const WICKET_CALL_BASE: Tool = Object.freeze<Tool>({
  name: META_TOOL_CALL,
  description:
    "Call a tool by the exact id returned from wicket_search. Arguments must match its schema. Calls are checked against the user's policy.",
  inputSchema: {
    type: 'object',
    properties: {
      tool: { type: 'string' },
      arguments: { type: 'object' },
    },
    required: ['tool', 'arguments'],
    additionalProperties: false,
  },
  annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
});

const WICKET_STATUS_BASE: Tool = Object.freeze<Tool>({
  name: META_TOOL_STATUS,
  description: 'Get wicket status, server states, tool counts, quarantined tools, and approval support.',
  inputSchema: {
    type: 'object',
    properties: {},
    additionalProperties: false,
  },
  annotations: { readOnlyHint: true, openWorldHint: false },
});

function withAlwaysLoad(tool: Tool): Tool {
  return Object.freeze({
    ...tool,
    _meta: Object.freeze({ [ANTHROPIC_ALWAYS_LOAD_KEY]: true }),
  });
}

const SEARCH_META_TOOLS: readonly Tool[] = Object.freeze([
  withAlwaysLoad(WICKET_SEARCH_BASE),
  withAlwaysLoad(WICKET_DESCRIBE_BASE),
  withAlwaysLoad(WICKET_CALL_BASE),
  withAlwaysLoad(WICKET_STATUS_BASE),
]);

const DIRECT_META_TOOLS: readonly Tool[] = Object.freeze([WICKET_STATUS_BASE]);

/** Returns the 4 meta-tools for search mode with _meta["anthropic/alwaysLoad"]: true. */
export function getSearchMetaTools(): readonly Tool[] {
  return SEARCH_META_TOOLS;
}

/** Returns the single meta-tool (wicket_status) exposed in direct mode. */
export function getDirectMetaTools(): readonly Tool[] {
  return DIRECT_META_TOOLS;
}

export interface MetaToolCatalog {
  list(): readonly CatalogTool[];
  search(query: string, options?: Pick<SearchQueryOptions, 'server' | 'limit'>): SearchResult;
  describe(ids: readonly string[]): DescribeResult;
  quarantinedTools(): readonly QuarantinedToolInfo[];
}

export interface UpstreamStatusProvider {
  statuses(): readonly UpstreamStatus[];
}

export type ApprovalAvailabilityMode = 'supported' | 'headless' | 'stateless_http' | 'no_client_capability';

export interface WicketStatusServerEntry {
  readonly id: string;
  readonly transport: 'stdio' | 'http';
  readonly state: UpstreamState;
  readonly era?: 'modern' | 'legacy';
  readonly staleLegacyVerdict?: boolean;
  readonly reason?: UpstreamFailureReason;
  readonly tools: {
    readonly total: number;
    readonly available: number;
    readonly quarantined: number;
  };
  readonly offeredFeatures?: {
    readonly resources: boolean;
    readonly prompts: boolean;
    readonly completions: boolean;
  };
}

export interface WicketStatusPayload {
  readonly version: string;
  readonly surface: SurfaceConfig['mode'];
  readonly approvals: {
    readonly available: boolean;
    readonly mode: ApprovalAvailabilityMode;
    readonly unavailablePolicy: ConfirmConfig['unavailable'];
  };
  readonly servers: readonly WicketStatusServerEntry[];
  readonly tools: {
    readonly total: number;
    readonly available: number;
    readonly quarantined: number;
  };
  readonly quarantined: readonly {
    readonly id: string;
    readonly server: string;
    readonly reason: string;
  }[];
  readonly audit?: {
    readonly outcomeWriteFailures: number;
  };
}

export interface WicketStatusInput {
  readonly version?: string;
  readonly surfaceMode: SurfaceConfig['mode'];
  readonly servers: ReadonlyMap<string, ServerConfig>;
  readonly confirm: ConfirmConfig;
  readonly catalog: MetaToolCatalog;
  readonly upstreamStatus?: UpstreamStatusProvider;
  readonly approvalsAvailable: boolean;
  readonly approvalMode: ApprovalAvailabilityMode;
  readonly outcomeWriteFailures?: number;
}

export type ParsedWicketCall =
  | { readonly ok: true; readonly tool: string; readonly args: Record<string, unknown> }
  | { readonly ok: false; readonly result: CallToolResult };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasOnlyKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

function jsonTextResult(payload: unknown): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload) }],
  };
}

const SEARCH_ALLOWED_KEYS = new Set(['query', 'server', 'limit']);
const DESCRIBE_ALLOWED_KEYS = new Set(['tools']);
const CALL_ALLOWED_KEYS = new Set(['tool', 'arguments']);

/** Validates arguments and executes wicket_search against the catalog index. */
export function handleWicketSearch(rawArgs: unknown, catalog: MetaToolCatalog): CallToolResult {
  if (!isPlainObject(rawArgs) || !hasOnlyKeys(rawArgs, SEARCH_ALLOWED_KEYS)) {
    return formatRefusalResult(
      'INVALID_ARGUMENTS',
      'Blocked by mcp-wicket (INVALID_ARGUMENTS): wicket_search expects an object with query and optional server and limit.',
    );
  }

  const query = rawArgs['query'];
  if (typeof query !== 'string' || query.length < 1 || query.length > MAX_SEARCH_QUERY_CHARS) {
    return formatRefusalResult(
      'INVALID_ARGUMENTS',
      `Blocked by mcp-wicket (INVALID_ARGUMENTS): query must be a string between 1 and ${String(MAX_SEARCH_QUERY_CHARS)} characters.`,
    );
  }

  const server = rawArgs['server'];
  if (server !== undefined && typeof server !== 'string') {
    return formatRefusalResult(
      'INVALID_ARGUMENTS',
      'Blocked by mcp-wicket (INVALID_ARGUMENTS): server must be a string.',
    );
  }

  const limit = rawArgs['limit'];
  if (
    limit !== undefined &&
    (typeof limit !== 'number' || !Number.isInteger(limit) || limit < MIN_SEARCH_LIMIT || limit > MAX_SEARCH_LIMIT)
  ) {
    return formatRefusalResult(
      'INVALID_ARGUMENTS',
      `Blocked by mcp-wicket (INVALID_ARGUMENTS): limit must be an integer between ${String(MIN_SEARCH_LIMIT)} and ${String(MAX_SEARCH_LIMIT)}.`,
    );
  }

  const result = catalog.search(query, {
    ...(server !== undefined ? { server } : {}),
    ...(limit !== undefined ? { limit } : {}),
  });
  return jsonTextResult(result);
}

/** Validates arguments and executes wicket_describe against the catalog. */
export function handleWicketDescribe(rawArgs: unknown, catalog: MetaToolCatalog): CallToolResult {
  if (!isPlainObject(rawArgs) || !hasOnlyKeys(rawArgs, DESCRIBE_ALLOWED_KEYS)) {
    return formatRefusalResult(
      'INVALID_ARGUMENTS',
      'Blocked by mcp-wicket (INVALID_ARGUMENTS): wicket_describe expects an object with a tools array.',
    );
  }

  const tools = rawArgs['tools'];
  if (
    !Array.isArray(tools) ||
    tools.length < 1 ||
    tools.length > MAX_DESCRIBE_TOOLS ||
    !tools.every((item): item is string => typeof item === 'string')
  ) {
    return formatRefusalResult(
      'INVALID_ARGUMENTS',
      `Blocked by mcp-wicket (INVALID_ARGUMENTS): tools must be an array of 1 to ${String(MAX_DESCRIBE_TOOLS)} tool ID strings.`,
    );
  }

  const result: DescribeResult = catalog.describe(tools);
  return jsonTextResult(result);
}

/**
 * Parses and validates wicket_call wrapper arguments before handing the target
 * to CallPipeline.execute({ target: { kind: 'canonical', id } }).
 * Rejects any wicket_* or wicket.* target so meta-tool nesting is impossible.
 */
export function parseWicketCallArgs(rawArgs: unknown): ParsedWicketCall {
  if (!isPlainObject(rawArgs) || !hasOnlyKeys(rawArgs, CALL_ALLOWED_KEYS)) {
    return {
      ok: false,
      result: formatRefusalResult(
        'INVALID_ARGUMENTS',
        'Blocked by mcp-wicket (INVALID_ARGUMENTS): wicket_call expects an object with tool and arguments.',
      ),
    };
  }

  const tool = rawArgs['tool'];
  if (typeof tool !== 'string' || tool.length === 0) {
    return {
      ok: false,
      result: formatRefusalResult(
        'INVALID_ARGUMENTS',
        'Blocked by mcp-wicket (INVALID_ARGUMENTS): tool must be a non-empty string.',
      ),
    };
  }

  // Reject meta-tools and reserved wicket namespace without normalizing tool input.
  if (tool.startsWith('wicket_') || tool.startsWith('wicket.') || tool === 'wicket') {
    return {
      ok: false,
      result: formatRefusalResult(
        'UNKNOWN_TOOL',
        'Blocked by mcp-wicket (UNKNOWN_TOOL): Meta-tools cannot be called through wicket_call.',
      ),
    };
  }

  const args = rawArgs['arguments'];
  if (!isPlainObject(args)) {
    return {
      ok: false,
      result: formatRefusalResult(
        'INVALID_ARGUMENTS',
        'Blocked by mcp-wicket (INVALID_ARGUMENTS): arguments must be a JSON object.',
      ),
    };
  }

  return { ok: true, tool, args };
}

/**
 * Validates arguments (must be empty) and builds the safe wicket_status response.
 * Never returns commands, URLs, env names, header names, file paths, rule
 * contents, or upstream error text (design 5.5).
 */
export function handleWicketStatus(rawArgs: unknown, input: WicketStatusInput): CallToolResult {
  if (rawArgs !== undefined) {
    if (!isPlainObject(rawArgs) || Object.keys(rawArgs).length > 0) {
      return formatRefusalResult(
        'INVALID_ARGUMENTS',
        'Blocked by mcp-wicket (INVALID_ARGUMENTS): wicket_status takes no arguments.',
      );
    }
  }

  const statusByServer = new Map<string, UpstreamStatus>();
  if (input.upstreamStatus !== undefined) {
    for (const status of input.upstreamStatus.statuses()) {
      statusByServer.set(status.serverId, status);
    }
  }

  const allTools = input.catalog.list();
  const countsByServer = new Map<string, { total: number; available: number; quarantined: number }>();
  let totalAvailable = 0;
  let totalQuarantined = 0;

  for (const tool of allTools) {
    let counts = countsByServer.get(tool.server);
    if (counts === undefined) {
      counts = { total: 0, available: 0, quarantined: 0 };
      countsByServer.set(tool.server, counts);
    }
    counts.total += 1;
    if (tool.state === 'available') {
      counts.available += 1;
      totalAvailable += 1;
    } else {
      counts.quarantined += 1;
      totalQuarantined += 1;
    }
  }

  const serverIds = [...input.servers.keys()].sort(compareCodeUnits);
  const servers: WicketStatusServerEntry[] = [];

  for (const id of serverIds) {
    const cfg = input.servers.get(id);
    if (cfg === undefined) continue;
    const live = statusByServer.get(id);
    const counts = countsByServer.get(id) ?? { total: 0, available: 0, quarantined: 0 };
    const caps = live?.capabilities;

    servers.push({
      id,
      transport: cfg.transport,
      state: live?.state ?? 'idle',
      ...(live?.era !== undefined ? { era: live.era } : {}),
      ...(live?.staleLegacyVerdict === true ? { staleLegacyVerdict: true } : {}),
      ...(live?.reason !== undefined ? { reason: live.reason } : {}),
      tools: counts,
      ...(caps !== undefined
        ? {
            offeredFeatures: {
              resources: caps.resources,
              prompts: caps.prompts,
              completions: caps.completions,
            },
          }
        : {}),
    });
  }

  const quarantined = [...input.catalog.quarantinedTools()]
    .sort((a, b) => compareCodeUnits(a.id, b.id))
    .map((entry) => ({
      id: escapeControlText(entry.id),
      server: entry.server,
      reason: entry.reason,
    }));

  const payload: WicketStatusPayload = {
    version: input.version ?? VERSION,
    surface: input.surfaceMode,
    approvals: {
      available: input.approvalsAvailable,
      mode: input.approvalMode,
      unavailablePolicy: input.confirm.unavailable,
    },
    servers,
    tools: {
      total: allTools.length,
      available: totalAvailable,
      quarantined: totalQuarantined,
    },
    quarantined,
    ...(input.outcomeWriteFailures !== undefined
      ? { audit: { outcomeWriteFailures: input.outcomeWriteFailures } }
      : {}),
  };

  return jsonTextResult(payload as unknown as JsonObject);
}
