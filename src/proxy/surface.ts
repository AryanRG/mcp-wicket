/**
 * Client-facing surface builder, server instructions, capability rules, and
 * tool result formatters (docs/design.md sections 5.4, 5.5, 5.9).
 *
 * Surfaces:
 * - "search": constant tool list for the life of the process (4 meta-tools with
 *   _meta["anthropic/alwaysLoad"]: true + tools named in surface.expose).
 *   Quarantined expose tools remain listed with their pinned definitions.
 *   Always advertises tools.listChanged: false.
 * - "direct": wicket_status + every permitted, non-quarantined tool under its
 *   exposed name with real pinned descriptions and schemas.
 *   tools.listChanged follows design section 5.9: true on legacy stdio, modern
 *   stdio, and modern HTTP; false on legacy stateless HTTP.
 */
import type { CallToolResult, ContentBlock, Tool, ToolAnnotations } from '@modelcontextprotocol/server';

import { compareCodeUnits } from '../catalog/names.js';
import type { ExposedToolEntry } from '../catalog/index.js';
import type { ServerConfig, SurfaceConfig } from '../contracts/config.js';
import type { WicketErrorCode } from '../contracts/errors.js';
import type { Json, JsonObject, ToolDefinition, UpstreamResult } from '../contracts/types.js';
import { getDirectMetaTools, getSearchMetaTools } from './meta-tools.js';

export const WICKET_META_KEY = 'io.github.aryanrg/mcp-wicket';
export const MAX_WICKET_INSTRUCTIONS_CHARS = 999;

export interface SurfaceCatalogView {
  exposedEntries(): readonly ExposedToolEntry[];
  loadExposedDefinitions?(signal: AbortSignal): Promise<void>;
}

/**
 * Escapes ASCII/C1 control characters in user-supplied or diagnostic strings
 * before inserting them into server instructions or text fields.
 */
export function escapeControlText(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
      out += `\\u${code.toString(16).padStart(4, '0')}`;
    } else {
      out += text[i] ?? '';
    }
  }
  return out;
}

/**
 * Implements the tools.listChanged delivery table from design section 5.9:
 * - search, any: false
 * - direct, legacy stdio: true
 * - direct, modern stdio: true
 * - direct, modern HTTP: true
 * - direct, legacy HTTP (stateless): false
 */
export function supportsToolListChanged(
  surfaceMode: SurfaceConfig['mode'],
  transport: 'stdio' | 'http',
  era: 'modern' | 'legacy',
): boolean {
  if (surfaceMode === 'search') return false;
  if (transport === 'http' && era === 'legacy') return false;
  return true;
}

/**
 * Builds wicket's own server instructions (design 5.9).
 * Uses only fixed text, configured server IDs, and user-written summaries.
 * Never includes upstream instructions, commands, URLs, paths, or secrets.
 * Always stays strictly under 1,000 characters.
 */
export function buildWicketInstructions(
  surfaceMode: SurfaceConfig['mode'],
  servers: ReadonlyMap<string, ServerConfig>,
): string {
  const intro =
    surfaceMode === 'search'
      ? 'mcp-wicket proxies tools from connected MCP servers and enforces user policy on every call. Use wicket_search to find tools, wicket_describe to inspect schemas, and wicket_call to run them.'
      : 'mcp-wicket proxies tools from connected MCP servers and enforces user policy on every call. Use wicket_status to inspect server states and quarantined tools.';

  const serverIds = [...servers.keys()].sort(compareCodeUnits);
  if (serverIds.length === 0) {
    return intro;
  }

  const lines: string[] = [intro, '', 'Connected servers:'];
  for (const serverId of serverIds) {
    const cfg = servers.get(serverId);
    const summary = cfg?.summary?.trim();
    const line =
      summary !== undefined && summary.length > 0 ? `- ${serverId}: ${escapeControlText(summary)}` : `- ${serverId}`;
    lines.push(line);
  }

  const full = lines.join('\n');
  if (full.length <= MAX_WICKET_INSTRUCTIONS_CHARS) {
    return full;
  }
  return `${full.slice(0, MAX_WICKET_INSTRUCTIONS_CHARS - 3)}...`;
}

/**
 * Formats a wicket refusal as a normal MCP tool result with isError: true
 * (design 5.5).
 */
export function formatRefusalResult(code: WicketErrorCode, message: string, receipt?: string): CallToolResult {
  const metaPayload: Record<string, string> = receipt !== undefined ? { code, receipt } : { code };
  return {
    isError: true,
    content: [{ type: 'text', text: message }],
    _meta: {
      [WICKET_META_KEY]: metaPayload,
    },
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Adapts a redacted UpstreamResult from CallPipeline into an MCP CallToolResult,
 * preserving content, structuredContent, isError, and _meta (design 5.5).
 */
export function formatUpstreamResult(result: UpstreamResult): CallToolResult {
  const content: ContentBlock[] = result.content.map((item) => ({ ...item }) as unknown as ContentBlock);
  const out: CallToolResult = {
    content,
    ...(result.isError !== undefined ? { isError: result.isError } : {}),
    ...(result._meta !== undefined ? { _meta: { ...result._meta } } : {}),
  };

  if (result.structuredContent !== undefined) {
    if (isPlainRecord(result.structuredContent)) {
      out.structuredContent = { ...result.structuredContent };
    } else {
      // Non-object structuredContent is valid in 2026-07-28; preserve through Record cast for SDK CallToolResult typing.
      (out as { structuredContent?: Json }).structuredContent = result.structuredContent;
    }
  }

  return out;
}

function toSdkInputSchema(schema: JsonObject): Tool['inputSchema'] {
  const copy: Record<string, unknown> = { ...schema, type: 'object' };
  return copy as Tool['inputSchema'];
}

function toSdkOutputSchema(schema: JsonObject): Tool['outputSchema'] {
  if (schema['type'] === 'object') {
    return { ...schema, type: 'object' } as Tool['outputSchema'];
  }
  return undefined;
}

function toSdkAnnotations(annotations: JsonObject): ToolAnnotations {
  const out: ToolAnnotations = {};
  if (typeof annotations['title'] === 'string') out.title = annotations['title'];
  if (typeof annotations['readOnlyHint'] === 'boolean') out.readOnlyHint = annotations['readOnlyHint'];
  if (typeof annotations['destructiveHint'] === 'boolean') out.destructiveHint = annotations['destructiveHint'];
  if (typeof annotations['idempotentHint'] === 'boolean') out.idempotentHint = annotations['idempotentHint'];
  if (typeof annotations['openWorldHint'] === 'boolean') out.openWorldHint = annotations['openWorldHint'];
  return out;
}

function toExposedSdkTool(exposedName: string, definition: ToolDefinition): Tool {
  const outputSchema = definition.outputSchema !== undefined ? toSdkOutputSchema(definition.outputSchema) : undefined;
  return {
    name: exposedName,
    ...(definition.title !== undefined ? { title: definition.title } : {}),
    ...(definition.description !== undefined ? { description: definition.description } : {}),
    inputSchema: toSdkInputSchema(definition.inputSchema),
    ...(outputSchema !== undefined ? { outputSchema } : {}),
    ...(definition.annotations !== undefined ? { annotations: toSdkAnnotations(definition.annotations) } : {}),
  };
}

/**
 * Produces the client-facing tools/list array for either surface mode.
 *
 * In search mode, the tool array is captured on the first successful list and frozen
 * for the life of the process so provider prompt caches stay stable and
 * quarantined expose entries retain their pinned definitions (design 5.4).
 */
export class SurfaceBuilder {
  private readonly mode: SurfaceConfig['mode'];
  private readonly catalog: SurfaceCatalogView;
  private constantSearchTools: readonly Tool[] | undefined;

  constructor(surface: Pick<SurfaceConfig, 'mode'>, catalog: SurfaceCatalogView) {
    this.mode = surface.mode;
    this.catalog = catalog;
  }

  /** Keep initialization fast and coalesce first-list requests with background discovery. */
  async listToolsWhenReady(signal: AbortSignal): Promise<Tool[]> {
    if (this.mode === 'search' && this.constantSearchTools === undefined) {
      await this.catalog.loadExposedDefinitions?.(signal);
      signal.throwIfAborted();
    }
    return this.listTools();
  }

  /** Synchronous projection for a prepared catalog or offline budget measurement. */
  listTools(): Tool[] {
    if (this.mode === 'search') {
      if (this.constantSearchTools === undefined) {
        const tools: Tool[] = [...getSearchMetaTools()];
        for (const entry of this.catalog.exposedEntries()) {
          if (entry.tool.definition === undefined) continue;
          tools.push(Object.freeze(toExposedSdkTool(entry.exposedName, entry.tool.definition)));
        }
        this.constantSearchTools = Object.freeze(tools);
      }
      return [...this.constantSearchTools];
    }

    const tools: Tool[] = [...getDirectMetaTools()];
    for (const entry of this.catalog.exposedEntries()) {
      if (entry.tool.state === 'quarantined') continue;
      if (entry.tool.definition === undefined) continue;
      tools.push(toExposedSdkTool(entry.exposedName, entry.tool.definition));
    }
    return tools;
  }
}
