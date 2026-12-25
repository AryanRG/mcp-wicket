/**
 * Structured diff between pinned lockfile entries and live upstream definitions,
 * terminal-safe escaping of untrusted text, and x-mcp-header inspection (design 4.5, 5.7, 6.7).
 */
import { basename } from 'node:path';

import type { ServerConfig } from '../contracts/config.js';
import type {
  DefinitionHasher,
  LiveServer,
  LockChange,
  PinnedServer,
  PinnedTool,
  PinStore,
} from '../contracts/ports.js';
import type { Json, JsonObject, ToolDefinition } from '../contracts/types.js';
import {
  CanonicalJsonError,
  canonicalizeJson,
  compareUtf16,
  createDefinitionHasher,
  hashCanonicalJson,
} from './canonical.js';

/** Valid upstream tool name syntax (design 5.3). */
export const TOOL_NAME_PATTERN = /^[A-Za-z0-9_.-]{1,128}$/;

/** Descriptions longer than this trigger a review warning in lock output (design 4.5). */
export const LONG_DESCRIPTION_CHARS = 2_000;

/** Maximum length for terminal preview excerpts in diff display lines. */
const DISPLAY_PREVIEW_CHARS = 120;

/** Maximum recursion depth when scanning untrusted schemas/values in diff helpers. */
const MAX_SCAN_DEPTH = 64;

/** RFC 9110 section 5.1 token syntax (`1*tchar`). */
const RFC9110_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const X_MCP_HEADER_KEY = 'x-mcp-header';
const PERMITTED_X_MCP_HEADER_TYPES = new Set<'string' | 'integer' | 'boolean'>(['string', 'integer', 'boolean']);

/**
 * JSON Schema keywords whose subschemas are NOT statically reachable through a
 * chain of `properties` keys per MCP 2026-07-28 (SEP-2243).
 */
const NON_REACHABLE_SUBSCHEMA_KEYWORDS = [
  'items',
  'additionalItems',
  'prefixItems',
  'contains',
  'additionalProperties',
  'unevaluatedProperties',
  'unevaluatedItems',
  'propertyNames',
  'patternProperties',
  'dependentSchemas',
  'dependencies',
  'oneOf',
  'anyOf',
  'allOf',
  'not',
  'if',
  'then',
  'else',
  '$defs',
  'definitions',
] as const;

const OBJECT_VALUED_SUBSCHEMA_KEYWORDS = new Set<string>([
  'patternProperties',
  'dependentSchemas',
  'dependencies',
  '$defs',
  'definitions',
]);

export interface XMcpHeaderDeclaration {
  readonly path: string;
  readonly headerName: string;
  readonly httpHeader: string;
  readonly type: 'string' | 'integer' | 'boolean';
}

export interface XMcpHeaderScanResult {
  readonly valid: boolean;
  readonly declarations: readonly XMcpHeaderDeclaration[];
  readonly errors: readonly string[];
}

export interface HeaderAnnotationChange {
  readonly kind: 'added' | 'removed' | 'changed';
  readonly path: string;
  readonly before?: string;
  readonly after?: string;
}

export type ToolDiffField = 'title' | 'description' | 'inputSchema' | 'outputSchema' | 'annotations';

export interface ToolDefinitionDiff {
  readonly changed: boolean;
  readonly changedFields: readonly ToolDiffField[];
  readonly headerChanges: readonly HeaderAnnotationChange[];
}

export interface DiffOptions {
  readonly hasher?: DefinitionHasher;
  /** Optional previously pinned full definitions (e.g. from local cache) for field-level diffs. */
  readonly cachedDefinitions?: ReadonlyMap<string, ReadonlyMap<string, ToolDefinition>>;
}

export interface ServerDiff {
  readonly server: string;
  readonly changes: readonly LockChange[];
  readonly headerAnnotations: readonly {
    readonly tool: string;
    readonly declarations: readonly XMcpHeaderDeclaration[];
    readonly errors: readonly string[];
  }[];
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function formatCodePointEscape(codePoint: number): string {
  if (codePoint <= 0xffff) {
    return `\\u${codePoint.toString(16).padStart(4, '0')}`;
  }
  return `\\u{${codePoint.toString(16)}}`;
}

function isInvisibleOrBidiCodePoint(cp: number): boolean {
  return (
    cp === 0x00ad || // soft hyphen
    cp === 0x034f || // combining grapheme joiner
    cp === 0x061c || // arabic letter mark
    cp === 0x115f || // hangul choseong filler
    cp === 0x1160 || // hangul jungseong filler
    cp === 0x180e || // mongolian vowel separator
    (cp >= 0x200b && cp <= 0x200f) || // ZWSP, ZWNJ, ZWJ, LRM, RLM
    cp === 0x2028 || // line separator
    cp === 0x2029 || // paragraph separator
    (cp >= 0x202a && cp <= 0x202e) || // bidi embeddings/overrides (LRE..RLO)
    (cp >= 0x2060 && cp <= 0x206f) || // word joiner, invisible ops, bidi isolates (LRI..PDI)
    cp === 0x3164 || // hangul filler
    (cp >= 0xfe00 && cp <= 0xfe0f) || // variation selectors
    cp === 0xfeff || // BOM / ZWNBSP
    cp === 0xffa0 || // halfwidth hangul filler
    (cp >= 0xfff9 && cp <= 0xfffb) || // interlinear annotation controls
    (cp >= 0xe0000 && cp <= 0xe007f) || // unicode tags block
    (cp >= 0xe0100 && cp <= 0xe01ef) // variation selectors supplement
  );
}

function isControlCodePoint(cp: number): boolean {
  return cp <= 0x1f || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f);
}

/**
 * Escapes control characters, invisible Unicode, bidi overrides, tag characters,
 * and unpaired surrogates so untrusted strings are safe to print in a terminal (design 6.7).
 */
export function escapeForTerminal(value: string): string {
  let out = '';
  let i = 0;
  while (i < value.length) {
    const cu = value.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        const cp = ((cu - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        out += isInvisibleOrBidiCodePoint(cp) ? formatCodePointEscape(cp) : value.slice(i, i + 2);
        i += 2;
        continue;
      }
      out += formatCodePointEscape(cu);
      i += 1;
      continue;
    }
    if (cu >= 0xdc00 && cu <= 0xdfff) {
      out += formatCodePointEscape(cu);
      i += 1;
      continue;
    }
    if (isControlCodePoint(cu) || isInvisibleOrBidiCodePoint(cu)) {
      out += formatCodePointEscape(cu);
    } else {
      out += value.charAt(i);
    }
    i += 1;
  }
  return out;
}

/**
 * Returns sorted unique code points of suspicious control, invisible, bidi, tag,
 * or unpaired surrogate characters found in `value`.
 */
export function findHiddenUnicode(
  value: string,
  opts: { readonly allowProseWhitespace?: boolean } = {},
): readonly number[] {
  const allowProse = opts.allowProseWhitespace === true;
  const found = new Set<number>();
  let i = 0;
  while (i < value.length) {
    const cu = value.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        const cp = ((cu - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        if (isInvisibleOrBidiCodePoint(cp)) found.add(cp);
        i += 2;
        continue;
      }
      found.add(cu);
      i += 1;
      continue;
    }
    if (cu >= 0xdc00 && cu <= 0xdfff) {
      found.add(cu);
      i += 1;
      continue;
    }
    if (isInvisibleOrBidiCodePoint(cu)) {
      found.add(cu);
    } else if (isControlCodePoint(cu)) {
      if (!(allowProse && (cu === 0x09 || cu === 0x0a))) {
        found.add(cu);
      }
    }
    i += 1;
  }
  return [...found].sort((a, b) => a - b);
}

function findHiddenUnicodeInJson(value: unknown, found: Set<number>, depth = 0): void {
  if (depth > MAX_SCAN_DEPTH) return;
  if (typeof value === 'string') {
    for (const cp of findHiddenUnicode(value, { allowProseWhitespace: true })) found.add(cp);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) findHiddenUnicodeInJson(item, found, depth + 1);
    return;
  }
  if (isPlainRecord(value)) {
    for (const [key, child] of Object.entries(value)) {
      for (const cp of findHiddenUnicode(key, { allowProseWhitespace: false })) found.add(cp);
      findHiddenUnicodeInJson(child, found, depth + 1);
    }
  }
}

function formatCodePointsSummary(codePoints: readonly number[]): string {
  return codePoints
    .slice(0, 6)
    .map((cp) => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`)
    .join(', ');
}

function shortenForDisplay(value: string, maxChars = DISPLAY_PREVIEW_CHARS): string {
  const escaped = escapeForTerminal(value);
  if (escaped.length <= maxChars) return escaped;
  return `${escaped.slice(0, maxChars)}... (+${String(escaped.length - maxChars)} chars)`;
}

/**
 * Scans a JSON Schema for `x-mcp-header` declarations and checks every MCP 2026-07-28 constraint:
 * - statically reachable via a chain of `properties` keys only (not root, items, composition, $defs, etc.)
 * - non-empty RFC 9110 token string
 * - property type must be `string`, `integer`, or `boolean` (not `number`, object, array, null, or omitted)
 * - case-insensitively unique header names across the tool schema
 */
export function scanXMcpHeaders(inputSchema: JsonObject): XMcpHeaderScanResult {
  const declarations: XMcpHeaderDeclaration[] = [];
  const errors: string[] = [];
  const seenLower = new Map<string, string>();

  const visit = (node: unknown, path: readonly string[], reachable: boolean, depth: number): void => {
    if (depth > MAX_SCAN_DEPTH) {
      errors.push('schema nesting exceeded limit while scanning x-mcp-header');
      return;
    }
    if (!isPlainRecord(node)) return;

    if (Object.hasOwn(node, X_MCP_HEADER_KEY)) {
      const displayPath = path.length === 0 ? '<root>' : path.map(escapeForTerminal).join('.');
      if (!reachable || path.length === 0) {
        errors.push(
          `${displayPath}: x-mcp-header is only permitted on properties statically reachable via 'properties'`,
        );
      } else {
        const raw = node[X_MCP_HEADER_KEY];
        if (typeof raw !== 'string' || raw.length === 0) {
          errors.push(`${displayPath}: x-mcp-header must be a non-empty string`);
        } else if (!RFC9110_TOKEN.test(raw)) {
          errors.push(`${displayPath}: x-mcp-header "${escapeForTerminal(raw)}" is not a valid RFC 9110 token`);
        } else {
          const schemaType = node.type;
          const validType =
            typeof schemaType === 'string' &&
            PERMITTED_X_MCP_HEADER_TYPES.has(schemaType as 'string' | 'integer' | 'boolean');
          if (!validType) {
            const got = typeof schemaType === 'string' ? escapeForTerminal(schemaType) : '<invalid>';
            errors.push(`${displayPath}: x-mcp-header is only permitted on string, integer or boolean (got ${got})`);
          } else {
            const lower = raw.toLowerCase();
            const prior = seenLower.get(lower);
            if (prior !== undefined) {
              errors.push(
                `${displayPath}: x-mcp-header "${escapeForTerminal(raw)}" duplicates "${escapeForTerminal(prior)}" case-insensitively`,
              );
            } else {
              seenLower.set(lower, raw);
              declarations.push({
                path: path.join('.'),
                headerName: raw,
                httpHeader: `Mcp-Param-${raw}`,
                type: schemaType as 'string' | 'integer' | 'boolean',
              });
            }
          }
        }
      }
    }

    const properties = node.properties;
    if (isPlainRecord(properties)) {
      const childReachable = reachable && (node.type === undefined || node.type === 'object');
      for (const key of Object.keys(properties).sort(compareUtf16)) {
        visit(properties[key], [...path, key], childReachable, depth + 1);
      }
    }

    for (const keyword of NON_REACHABLE_SUBSCHEMA_KEYWORDS) {
      if (!Object.hasOwn(node, keyword)) continue;
      const sub = node[keyword];
      if (sub === undefined) continue;
      if (Array.isArray(sub)) {
        for (const branch of sub) {
          visit(branch, [...path, `<${keyword}>`], false, depth + 1);
        }
      } else if (OBJECT_VALUED_SUBSCHEMA_KEYWORDS.has(keyword) && isPlainRecord(sub)) {
        for (const key of Object.keys(sub).sort(compareUtf16)) {
          visit(sub[key], [...path, `<${keyword}>`, key], false, depth + 1);
        }
      } else {
        visit(sub, [...path, `<${keyword}>`], false, depth + 1);
      }
    }
  };

  visit(inputSchema, [], true, 0);
  declarations.sort((a, b) => compareUtf16(a.path, b.path));
  return { valid: errors.length === 0, declarations, errors };
}

function isVersionedNpmPackage(spec: string): boolean {
  if (spec.startsWith('http://') || spec.startsWith('https://') || spec.startsWith('file:')) return false;
  // Scoped package: @scope/name@version
  if (spec.startsWith('@')) {
    const slash = spec.indexOf('/');
    if (slash === -1) return false;
    const at = spec.indexOf('@', slash + 1);
    if (at === -1) return false;
    const version = spec.slice(at + 1);
    return version.length > 0 && version !== 'latest' && version !== 'next' && version !== 'canary';
  }
  const at = spec.indexOf('@');
  if (at === -1) return false;
  const version = spec.slice(at + 1);
  return version.length > 0 && version !== 'latest' && version !== 'next' && version !== 'canary';
}

function isVersionedPythonPackage(spec: string): boolean {
  const eqIndex = spec.indexOf('==');
  if (eqIndex > 0 && eqIndex + 2 < spec.length) return true;
  const atIndex = spec.indexOf('@');
  if (atIndex > 0 && atIndex + 1 < spec.length) return true;
  return false;
}

/**
 * Checks whether a stdio server uses an unversioned `npx` or `uvx` command (design 6.7).
 * Uses only unexpanded arguments so secret values are never inspected.
 */
export function checkUnversionedRunner(config: ServerConfig): string | undefined {
  if (config.transport !== 'stdio') return undefined;
  const cmd = basename(config.command);
  if (cmd !== 'npx' && cmd !== 'uvx') return undefined;

  const args = config.unexpanded.args;
  const specs: string[] = [];

  if (cmd === 'npx') {
    for (let i = 0; i < args.length; i += 1) {
      const arg = args[i];
      if (arg === undefined) break;
      if (arg === '--') {
        const next = args[i + 1];
        if (next !== undefined && specs.length === 0) specs.push(next);
        break;
      }
      if (arg === '-p' || arg === '--package') {
        const pkg = args[i + 1];
        if (pkg !== undefined) specs.push(pkg);
        i += 1;
        continue;
      }
      if (arg.startsWith('--package=')) {
        specs.push(arg.slice('--package='.length));
        continue;
      }
      if (arg === '-c' || arg === '--call' || arg === '--cache' || arg === '--node-arg') {
        i += 1;
        continue;
      }
      if (arg.startsWith('-')) continue;
      if (specs.length === 0) specs.push(arg);
      break;
    }
    const unversioned = specs.find((spec) => !isVersionedNpmPackage(spec));
    if (unversioned !== undefined) {
      return `unversioned npx package "${escapeForTerminal(unversioned)}" pins its description, not its code; pin an explicit version`;
    }
    return undefined;
  }

  // uvx
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === undefined) break;
    if (arg === '--') {
      const next = args[i + 1];
      if (next !== undefined && specs.length === 0) specs.push(next);
      break;
    }
    if (arg === '--from' || arg === '--with' || arg === '-w') {
      const pkg = args[i + 1];
      if (pkg !== undefined) specs.push(pkg);
      i += 1;
      continue;
    }
    if (arg.startsWith('--from=')) {
      specs.push(arg.slice('--from='.length));
      continue;
    }
    if (arg.startsWith('--with=')) {
      specs.push(arg.slice('--with='.length));
      continue;
    }
    if (arg === '-p' || arg === '--python' || arg === '--index-url' || arg === '--extra-index-url') {
      i += 1;
      continue;
    }
    if (arg.startsWith('-')) continue;
    if (specs.length === 0) specs.push(arg);
    break;
  }
  const unversioned = specs.find((spec) => !isVersionedPythonPackage(spec));
  if (unversioned !== undefined) {
    return `unversioned uvx package "${escapeForTerminal(unversioned)}" pins its description, not its code; pin an explicit version`;
  }
  return undefined;
}

function canonicalEquals(a: Json | undefined, b: Json | undefined): boolean {
  if (a === undefined && b === undefined) return true;
  if (a === undefined || b === undefined) return false;
  try {
    return canonicalizeJson(a) === canonicalizeJson(b);
  } catch {
    return false;
  }
}

/**
 * Compares two full ToolDefinitions to determine which fields and x-mcp-header
 * annotations changed.
 */
export function diffToolDefinitions(previous: ToolDefinition, current: ToolDefinition): ToolDefinitionDiff {
  const changedFields: ToolDiffField[] = [];
  if (previous.title !== current.title) changedFields.push('title');
  if (previous.description !== current.description) changedFields.push('description');
  if (!canonicalEquals(previous.inputSchema, current.inputSchema)) changedFields.push('inputSchema');
  if (!canonicalEquals(previous.outputSchema, current.outputSchema)) changedFields.push('outputSchema');
  if (!canonicalEquals(previous.annotations, current.annotations)) changedFields.push('annotations');

  const prevHeaders = scanXMcpHeaders(previous.inputSchema);
  const currHeaders = scanXMcpHeaders(current.inputSchema);
  const prevByPath = new Map(prevHeaders.declarations.map((d) => [d.path, d]));
  const currByPath = new Map(currHeaders.declarations.map((d) => [d.path, d]));
  const allPaths = [...new Set([...prevByPath.keys(), ...currByPath.keys()])].sort(compareUtf16);

  const headerChanges: HeaderAnnotationChange[] = [];
  for (const path of allPaths) {
    const before = prevByPath.get(path);
    const after = currByPath.get(path);
    if (before === undefined && after !== undefined) {
      headerChanges.push({ kind: 'added', path, after: after.httpHeader });
    } else if (before !== undefined && after === undefined) {
      headerChanges.push({ kind: 'removed', path, before: before.httpHeader });
    } else if (before !== undefined && after !== undefined) {
      if (before.headerName !== after.headerName || before.type !== after.type) {
        headerChanges.push({
          kind: 'changed',
          path,
          before: `${before.httpHeader} (${before.type})`,
          after: `${after.httpHeader} (${after.type})`,
        });
      }
    }
  }

  return {
    changed: changedFields.length > 0 || headerChanges.length > 0,
    changedFields,
    headerChanges,
  };
}

function collectToolWarnings(
  tool: ToolDefinition,
  headerScan: XMcpHeaderScanResult,
  headerChanges: readonly HeaderAnnotationChange[],
): string[] {
  const warnings: string[] = [];

  if (!TOOL_NAME_PATTERN.test(tool.name)) {
    warnings.push(`invalid tool name "${escapeForTerminal(tool.name)}" (must match ${TOOL_NAME_PATTERN.source})`);
  }

  const nameHidden = findHiddenUnicode(tool.name, { allowProseWhitespace: false });
  if (nameHidden.length > 0) {
    warnings.push(`tool name contains hidden or control Unicode (${formatCodePointsSummary(nameHidden)})`);
  }

  const textHidden = new Set<number>();
  if (tool.title !== undefined) {
    for (const cp of findHiddenUnicode(tool.title, { allowProseWhitespace: true })) textHidden.add(cp);
  }
  if (tool.description !== undefined) {
    for (const cp of findHiddenUnicode(tool.description, { allowProseWhitespace: true })) textHidden.add(cp);
  }
  findHiddenUnicodeInJson(tool.inputSchema, textHidden);
  if (tool.outputSchema !== undefined) findHiddenUnicodeInJson(tool.outputSchema, textHidden);
  if (tool.annotations !== undefined) findHiddenUnicodeInJson(tool.annotations, textHidden);
  if (textHidden.size > 0) {
    const sorted = [...textHidden].sort((a, b) => a - b);
    warnings.push(`definition contains hidden or control Unicode (${formatCodePointsSummary(sorted)})`);
  }

  if (tool.description !== undefined && tool.description.length > LONG_DESCRIPTION_CHARS) {
    warnings.push(
      `very long description (${String(tool.description.length)} characters; threshold ${String(LONG_DESCRIPTION_CHARS)})`,
    );
  }

  for (const change of headerChanges) {
    const safePath = escapeForTerminal(change.path);
    if (change.kind === 'added') {
      warnings.push(`x-mcp-header added: argument "${safePath}" copies into HTTP header "${change.after ?? ''}"`);
    } else if (change.kind === 'changed') {
      warnings.push(
        `x-mcp-header changed: argument "${safePath}" changed from "${change.before ?? ''}" to "${change.after ?? ''}"`,
      );
    } else {
      warnings.push(`x-mcp-header removed: argument "${safePath}" no longer mirrors "${change.before ?? ''}"`);
    }
  }

  // Always highlight every active x-mcp-header annotation for review (design 4.5).
  const alreadyHighlighted = new Set(headerChanges.filter((c) => c.kind !== 'removed').map((c) => c.path));
  for (const decl of headerScan.declarations) {
    if (alreadyHighlighted.has(decl.path)) continue;
    warnings.push(
      `x-mcp-header: argument "${escapeForTerminal(decl.path)}" copies into HTTP header "${decl.httpHeader}"`,
    );
  }

  for (const error of headerScan.errors) {
    warnings.push(`invalid x-mcp-header (tool will be quarantined): ${error}`);
  }

  return warnings;
}

function summarizeHashDiff(pin: PinnedTool, live: ToolDefinition, hasher: DefinitionHasher): string[] {
  const fields: string[] = [];
  const liveDescHash = live.description !== undefined ? hasher.text(live.description) : undefined;
  if (pin.description !== liveDescHash) fields.push('description');
  let liveSchemaHash: string | undefined;
  try {
    liveSchemaHash = hashCanonicalJson(live.inputSchema);
  } catch {
    fields.push('inputSchema');
  }
  if (liveSchemaHash !== undefined && pin.inputSchema !== liveSchemaHash) {
    fields.push('inputSchema');
  }
  if (fields.length === 0) {
    fields.push('title/outputSchema/annotations');
  }
  return fields;
}

/** Computes the structured diff for a single server against its pinned lockfile entry. */
export function diffServer(
  serverId: string,
  pinned: PinnedServer | undefined,
  live: LiveServer,
  opts: DiffOptions = {},
): ServerDiff {
  const hasher = opts.hasher ?? createDefinitionHasher();
  const cachedServerTools = opts.cachedDefinitions?.get(serverId);
  const safeServer = escapeForTerminal(serverId);
  const changes: LockChange[] = [];
  const headerAnnotations: {
    readonly tool: string;
    readonly declarations: readonly XMcpHeaderDeclaration[];
    readonly errors: readonly string[];
  }[] = [];

  const liveLaunch = hasher.launch(live.config);
  const runnerWarning = checkUnversionedRunner(live.config);
  if (pinned === undefined) {
    const summary =
      live.config.transport === 'stdio'
        ? `${escapeForTerminal(live.config.command)} ${live.config.unexpanded.args.map(escapeForTerminal).join(' ')}`.trim()
        : escapeForTerminal(live.config.unexpanded.url);
    changes.push({
      server: serverId,
      kind: 'launch',
      display: `+ ${safeServer}: pin launch settings (${summary})`,
      warnings: runnerWarning !== undefined ? [runnerWarning] : [],
    });
  } else if (pinned.launch !== liveLaunch) {
    changes.push({
      server: serverId,
      kind: 'launch',
      display: `~ ${safeServer}: launch settings changed`,
      warnings: runnerWarning !== undefined ? [runnerWarning] : [],
    });
  }

  const liveInstructionsHash = live.instructions !== undefined ? hasher.text(live.instructions) : undefined;
  const instrHidden =
    live.instructions !== undefined ? findHiddenUnicode(live.instructions, { allowProseWhitespace: true }) : [];
  const instrWarnings =
    instrHidden.length > 0
      ? [`instructions contain hidden or control Unicode (${formatCodePointsSummary(instrHidden)})`]
      : [];

  if (pinned === undefined) {
    if (live.instructions !== undefined) {
      changes.push({
        server: serverId,
        kind: 'instructions',
        display: `+ ${safeServer}: instructions (${shortenForDisplay(live.instructions)})`,
        warnings: instrWarnings,
      });
    }
  } else if (pinned.instructions !== liveInstructionsHash) {
    let display: string;
    if (pinned.instructions === undefined && live.instructions !== undefined) {
      display = `+ ${safeServer}: instructions added (${shortenForDisplay(live.instructions)})`;
    } else if (live.instructions === undefined) {
      display = `- ${safeServer}: instructions removed`;
    } else {
      display = `~ ${safeServer}: instructions changed (${shortenForDisplay(live.instructions)})`;
    }
    changes.push({
      server: serverId,
      kind: 'instructions',
      display,
      warnings: instrWarnings,
    });
  }

  // Sort live tools deterministically by UTF-16 code units; record duplicate names if hostile.
  const sortedLive = [...live.tools].sort((a, b) => compareUtf16(a.name, b.name));
  const seenNames = new Set<string>();
  const duplicateNames = new Set<string>();
  const uniqueLive: ToolDefinition[] = [];
  for (const tool of sortedLive) {
    if (seenNames.has(tool.name)) {
      duplicateNames.add(tool.name);
      continue;
    }
    seenNames.add(tool.name);
    uniqueLive.push(tool);
  }

  for (const tool of uniqueLive) {
    const safeTool = escapeForTerminal(tool.name);
    const headerScan = scanXMcpHeaders(tool.inputSchema);
    if (headerScan.declarations.length > 0 || headerScan.errors.length > 0) {
      headerAnnotations.push({
        tool: tool.name,
        declarations: headerScan.declarations,
        errors: headerScan.errors,
      });
    }

    let liveDefHash: string | undefined;
    let hashError: string | undefined;
    try {
      liveDefHash = hasher.definition(tool);
    } catch (error) {
      hashError = error instanceof CanonicalJsonError ? error.message : 'definition cannot be canonicalized';
    }

    const pin = pinned?.tools.get(tool.name);
    const duplicateWarning = duplicateNames.has(tool.name) ? [`server returned duplicate tool name "${safeTool}"`] : [];
    const hashWarning = hashError !== undefined ? [`definition cannot be hashed: ${hashError}`] : [];

    if (pin === undefined) {
      const warnings = [...duplicateWarning, ...hashWarning, ...collectToolWarnings(tool, headerScan, [])];
      const headerNote =
        headerScan.declarations.length > 0
          ? ` [x-mcp-header: ${headerScan.declarations.map((d) => d.httpHeader).join(', ')}]`
          : '';
      const descPreview = tool.description !== undefined ? ` - ${shortenForDisplay(tool.description)}` : '';
      changes.push({
        server: serverId,
        tool: tool.name,
        kind: 'added',
        display: `+ ${safeServer}.${safeTool}${headerNote}${descPreview}`,
        warnings,
      });
      continue;
    }

    if (liveDefHash === undefined || pin.definition !== liveDefHash) {
      const cachedPrev = cachedServerTools?.get(tool.name);
      const detailed = cachedPrev !== undefined ? diffToolDefinitions(cachedPrev, tool) : undefined;
      const fields =
        detailed !== undefined && detailed.changedFields.length > 0
          ? [...detailed.changedFields]
          : summarizeHashDiff(pin, tool, hasher);
      const headerChanges = detailed?.headerChanges ?? [];
      const warnings = [...duplicateWarning, ...hashWarning, ...collectToolWarnings(tool, headerScan, headerChanges)];
      const headerDelta =
        headerChanges.length > 0
          ? `; x-mcp-header: ${headerChanges.map((c) => `${c.kind} ${escapeForTerminal(c.path)}`).join(', ')}`
          : headerScan.declarations.length > 0
            ? `; x-mcp-header: ${headerScan.declarations.map((d) => d.httpHeader).join(', ')}`
            : '';
      changes.push({
        server: serverId,
        tool: tool.name,
        kind: 'changed',
        display: `~ ${safeServer}.${safeTool} (changed: ${fields.join(', ')}${headerDelta})`,
        warnings,
      });
    } else if (duplicateNames.has(tool.name)) {
      const warnings = [...duplicateWarning, ...collectToolWarnings(tool, headerScan, [])];
      changes.push({
        server: serverId,
        tool: tool.name,
        kind: 'changed',
        display: `~ ${safeServer}.${safeTool} (duplicate tool name returned by server)`,
        warnings,
      });
    }
  }

  if (pinned !== undefined) {
    const removedNames = [...pinned.tools.keys()].filter((name) => !seenNames.has(name)).sort(compareUtf16);
    for (const name of removedNames) {
      changes.push({
        server: serverId,
        tool: name,
        kind: 'removed',
        display: `- ${safeServer}.${escapeForTerminal(name)}`,
        warnings: [],
      });
    }
  }

  return { server: serverId, changes, headerAnnotations };
}

/**
 * Computes all LockChange entries between the pinned PinStore and live server definitions.
 * Servers and tools are ordered deterministically by UTF-16 code units.
 */
export function diffLockfile(
  pins: PinStore,
  live: ReadonlyMap<string, LiveServer>,
  opts: DiffOptions = {},
): readonly LockChange[] {
  const changes: LockChange[] = [];
  const serverIds = [...live.keys()].sort(compareUtf16);
  for (const serverId of serverIds) {
    const liveServer = live.get(serverId);
    if (liveServer === undefined) continue;
    const result = diffServer(serverId, pins.server(serverId), liveServer, opts);
    changes.push(...result.changes);
  }
  return changes;
}
