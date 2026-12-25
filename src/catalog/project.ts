/**
 * Tool definition projection, summary extraction, and index truncation
 * (docs/design.md section 5.5 and 5.6).
 *
 * Invariants:
 * - Only the six pinned fields (name, title, description, inputSchema,
 *   outputSchema, annotations) survive projection. Extra fields are dropped
 *   so they never reach the model, cache, or hash.
 * - First-sentence summaries are capped at 160 characters without splitting
 *   UTF-16 surrogate pairs.
 * - Descriptions in the search index are capped at 4,096 characters.
 */
import type { Json, JsonObject, ToolDefinition } from '../contracts/types.js';

export const MAX_SUMMARY_CHARS = 160;
export const MAX_INDEX_DESCRIPTION_CHARS = 4_096;
export const MAX_PROJECTION_DEPTH = 32;

const ALLOWED_TOOL_KEYS = new Set<string>([
  'name',
  'title',
  'description',
  'inputSchema',
  'outputSchema',
  'annotations',
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasUnpairedSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Deeply clones an arbitrary value into a frozen strict plain JSON value while
 * enforcing a maximum nesting depth and rejecting non-JSON primitives, __proto__
 * keys, and unpaired UTF-16 surrogates.
 */
function cloneStrictJson(
  value: unknown,
  depth: number,
): { readonly ok: true; readonly value: Json } | { readonly ok: false } {
  if (depth > MAX_PROJECTION_DEPTH) return { ok: false };
  if (value === null || typeof value === 'boolean') {
    return { ok: true, value };
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return { ok: false };
    return { ok: true, value: Object.is(value, -0) ? 0 : value };
  }
  if (typeof value === 'string') {
    if (hasUnpairedSurrogate(value)) return { ok: false };
    return { ok: true, value };
  }
  if (Array.isArray(value)) {
    const out: Json[] = [];
    for (let i = 0; i < value.length; i += 1) {
      const child = cloneStrictJson(value[i], depth + 1);
      if (!child.ok) return { ok: false };
      out.push(child.value);
    }
    return { ok: true, value: Object.freeze(out) };
  }
  if (isPlainRecord(value)) {
    const out: Record<string, Json> = {};
    for (const [key, childVal] of Object.entries(value)) {
      if (childVal === undefined) continue;
      if (key === '__proto__' || hasUnpairedSurrogate(key)) return { ok: false };
      const child = cloneStrictJson(childVal, depth + 1);
      if (!child.ok) return { ok: false };
      Object.defineProperty(out, key, {
        value: child.value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return { ok: true, value: Object.freeze(out) };
  }
  return { ok: false };
}

function cloneJsonObject(value: unknown): JsonObject | undefined {
  if (!isPlainRecord(value)) return undefined;
  const cloned = cloneStrictJson(value, 0);
  if (!cloned.ok || !isPlainRecord(cloned.value)) return undefined;
  return cloned.value as JsonObject;
}

/**
 * Projects a raw upstream or cached tool object onto the exact six pinned fields:
 * `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`.
 *
 * Returns a deeply frozen ToolDefinition, or undefined if required fields
 * (`name`, `inputSchema`) are missing or invalid, or if nested JSON values fail
 * strict JSON validation or depth limits.
 */
export function projectToolDefinition(raw: unknown): ToolDefinition | undefined {
  if (!isPlainRecord(raw)) return undefined;
  const name = raw['name'];
  if (typeof name !== 'string' || hasUnpairedSurrogate(name)) return undefined;

  const inputSchema = cloneJsonObject(raw['inputSchema']);
  if (inputSchema === undefined) return undefined;

  const title = raw['title'];
  if (title !== undefined && (typeof title !== 'string' || hasUnpairedSurrogate(title))) {
    return undefined;
  }

  const description = raw['description'];
  if (description !== undefined && (typeof description !== 'string' || hasUnpairedSurrogate(description))) {
    return undefined;
  }

  let outputSchema: JsonObject | undefined;
  if (raw['outputSchema'] !== undefined) {
    outputSchema = cloneJsonObject(raw['outputSchema']);
    if (outputSchema === undefined) return undefined;
  }

  let annotations: JsonObject | undefined;
  if (raw['annotations'] !== undefined) {
    annotations = cloneJsonObject(raw['annotations']);
    if (annotations === undefined) return undefined;
  }

  return Object.freeze({
    name,
    ...(title !== undefined ? { title } : {}),
    ...(description !== undefined ? { description } : {}),
    inputSchema,
    ...(outputSchema !== undefined ? { outputSchema } : {}),
    ...(annotations !== undefined ? { annotations } : {}),
  });
}

/** Returns true if an object contains any own enumerable property outside the six pinned fields. */
export function hasUnprojectedFields(raw: unknown): boolean {
  if (!isPlainRecord(raw)) return false;
  return Object.keys(raw).some((key) => !ALLOWED_TOOL_KEYS.has(key));
}

/** Truncates a string to at most `maxChars` UTF-16 code units without splitting a surrogate pair. */
export function safeTruncate(text: string, maxChars: number): string {
  if (maxChars <= 0) return '';
  if (text.length <= maxChars) return text;
  let end = maxChars;
  const last = text.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) {
    end -= 1;
  }
  return text.slice(0, end);
}

/** Truncates a tool description to 4,096 characters for search indexing (design 5.6). */
export function truncateDescriptionForIndex(
  description: string | undefined,
  maxChars = MAX_INDEX_DESCRIPTION_CHARS,
): string {
  if (description === undefined || description.length === 0) return '';
  return safeTruncate(description, maxChars);
}

/**
 * Extracts the first sentence of a pinned tool description, capped at 160 characters
 * (design 5.5). Normalizes internal whitespace into single spaces.
 */
export function extractFirstSentenceSummary(description: string | undefined, maxChars = MAX_SUMMARY_CHARS): string {
  if (description === undefined) return '';
  const trimmed = description.trim();
  if (trimmed.length === 0) return '';

  // Treat blank lines as an explicit first-paragraph boundary.
  const firstParagraph = trimmed.split(/\r?\n\s*\r?\n/, 1)[0] ?? trimmed;
  const collapsed = firstParagraph.replace(/\s+/g, ' ').trim();
  if (collapsed.length === 0) return '';

  // Find the first sentence terminator (., !, ?) followed by whitespace or end of string.
  let sentenceEnd = -1;
  for (let i = 0; i < collapsed.length; i += 1) {
    const ch = collapsed[i];
    if (ch !== '.' && ch !== '!' && ch !== '?') continue;
    const next = i + 1 < collapsed.length ? collapsed[i + 1] : undefined;
    if (next === undefined || next === ' ') {
      sentenceEnd = i + 1;
      break;
    }
  }

  const sentence = sentenceEnd !== -1 ? collapsed.slice(0, sentenceEnd) : collapsed;
  if (sentence.length <= maxChars) return sentence;
  if (maxChars <= 3) return safeTruncate(sentence, maxChars);

  const prefix = safeTruncate(sentence, maxChars - 3).trimEnd();
  return `${prefix}...`;
}

/** Extracts top-level parameter names from a projected tool's inputSchema. */
export function extractTopLevelParameterNames(inputSchema: JsonObject): readonly string[] {
  const properties = inputSchema['properties'];
  if (!isPlainRecord(properties)) return [];
  return Object.keys(properties);
}

/** Extracts top-level required parameter names from a projected tool's inputSchema. */
export function extractRequiredParameters(inputSchema: JsonObject): readonly string[] {
  const required = inputSchema['required'];
  if (!Array.isArray(required)) return [];
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of required) {
    if (typeof item === 'string' && !seen.has(item)) {
      seen.add(item);
      result.push(item);
    }
  }
  return result;
}
