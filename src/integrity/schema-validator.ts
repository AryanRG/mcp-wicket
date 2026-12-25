/**
 * Untrusted JSON Schema validator backed by Ajv 2020-12 and RE2JS (design 6.3, spike 5).
 *
 * Security invariants:
 * - Never uses native JS RegExp on untrusted schema patterns; uses safe-regex.ts (RE2JS search).
 * - Never fetches remote $ref or $schema values; rejects non-local $ref before compile.
 * - Enforces the 10,000 expanded local $ref node cap BEFORE ajv.compile().
 * - Enforces schema byte-size (64 KiB) and nesting-depth (32) limits.
 * - Rejects invalid x-mcp-header annotations (quarantines the tool).
 * - Rejects unknown top-level arguments on plain object schemas unless allowUnknownArguments is true.
 * - Enforces argument array-item, object-key and depth limits before running Ajv (uniqueItems DoS defense).
 */
import { createRequire } from 'node:module';

import { Ajv2020 } from 'ajv/dist/2020.js';
import type { ErrorObject, ValidateFunction } from 'ajv/dist/core.js';
import type { RegExpEngine, RegExpLike } from 'ajv/dist/types/index.js';

import type { LimitsConfig } from '../contracts/config.js';
import type { SchemaValidator } from '../contracts/ports.js';
import type { CatalogTool, Json, JsonObject } from '../contracts/types.js';
import { compileSearchPattern, PatternError, search } from '../policy/safe-regex.js';
import { CanonicalJsonError, canonicalizeJson } from './canonical.js';
import { escapeForTerminal, scanXMcpHeaders } from './diff.js';

/** Maximum serialized byte size of an upstream tool schema (design 5.7). */
export const MAX_SCHEMA_BYTES = 65_536;

/** Maximum JSON nesting depth of an upstream tool schema (design 5.7). */
export const MAX_SCHEMA_DEPTH = 32;

/** Maximum schema nodes after expanding local $ref pointers (design 6.3, spike 5). */
export const MAX_EXPANDED_SCHEMA_NODES = 10_000;

/** Default argument structural limits matching config defaults (design 4.9, 6.3). */
export const DEFAULT_MAX_ARRAY_ITEMS = 10_000;
export const DEFAULT_MAX_OBJECT_KEYS = 1_000;
export const DEFAULT_MAX_ARGUMENT_DEPTH = 32;

// Results have a separate byte budget. Keep a finite ceiling on the work of
// validating wide results, with tighter bounds for quadratic uniqueItems.
const MAX_OUTPUT_COLLECTION_SIZE = 100_000;
const MAX_OUTPUT_DEPTH = 32;

const SUPPORTED_META_SCHEMAS = new Set([
  'https://json-schema.org/draft/2020-12/schema',
  'http://json-schema.org/draft/2020-12/schema',
  'http://json-schema.org/draft-07/schema#',
  'http://json-schema.org/draft-07/schema',
  'https://json-schema.org/draft-07/schema#',
  'https://json-schema.org/draft-07/schema',
]);

/** Keywords whose values are maps of `<name>: <subschema>` rather than direct subschemas. */
const SCHEMA_MAP_KEYWORDS = new Set([
  'properties',
  'patternProperties',
  '$defs',
  'definitions',
  'dependentSchemas',
  'dependencies',
]);

/** Keywords whose values are JSON data literals rather than subschemas. */
const DATA_KEYWORDS = new Set(['const', 'enum', 'default', 'examples', 'required', 'dependentRequired']);

/** Keywords that disable automatic unknown top-level property rejection (design 6.3). */
const STRICT_OPT_OUT_KEYWORDS = [
  'additionalProperties',
  'unevaluatedProperties',
  'patternProperties',
  'allOf',
  'anyOf',
  'oneOf',
  'not',
  'if',
  'then',
  'else',
  '$ref',
  '$dynamicRef',
  'dependentSchemas',
  'dependencies',
] as const;

const require = createRequire(import.meta.url);
const DRAFT_07_META_SCHEMA = require('ajv/dist/refs/json-schema-draft-07.json') as Record<string, unknown>;

export interface SchemaValidatorOptions {
  readonly maxSchemaBytes?: number;
  readonly maxSchemaDepth?: number;
  readonly maxExpandedNodes?: number;
  /** Configuration limits apply to arguments only. */
  readonly argumentLimits?: Pick<LimitsConfig, 'maxArrayItems' | 'maxObjectKeys'>;
  /** Programmatic validation bounds, including the quadratic uniqueItems guard. */
  readonly maxArrayItems?: number;
  readonly maxObjectKeys?: number;
  readonly maxArgumentDepth?: number;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Builds an Ajv RegExpEngine backed by RE2JS via `policy/safe-regex.ts` (search semantics).
 * Never constructs a native JS RegExp.
 */
export function createRe2RegExpEngine(): RegExpEngine {
  const build = (pattern: string, flags: string): RegExpLike => {
    if (flags !== '' && flags !== 'u') {
      throw new PatternError(`unsupported regex flags "${escapeForTerminal(flags)}"`);
    }
    const compiled = compileSearchPattern(pattern);
    const like = {
      test(input: string): boolean {
        try {
          return search(compiled, input);
        } catch {
          return false;
        }
      },
      // Ajv uses toString() as the cache key for compiled regex objects.
      toString(): string {
        return `re2:${flags}:${pattern}`;
      },
    };
    return like;
  };
  return Object.assign(build, { code: 'wicketRe2Search' });
}

/**
 * Creates a hardened Ajv 2020-12 instance using the RE2JS search engine.
 * Safe to share with `@modelcontextprotocol/client`'s AjvJsonSchemaValidator (design 6.3, spike 5g).
 */
export function createRe2Ajv(): Ajv2020 {
  const ajv = new Ajv2020({
    strict: false,
    allErrors: false,
    $data: false,
    validateFormats: false,
    removeAdditional: false,
    useDefaults: false,
    coerceTypes: false,
    code: { regExp: createRe2RegExpEngine() },
  });
  ajv.addMetaSchema(DRAFT_07_META_SCHEMA);
  return ajv;
}

/** Resolves a local JSON Pointer (`#` or `#/...`) within `root` without touching prototype properties. */
function resolveLocalPointer(root: JsonObject, ref: string): unknown {
  if (ref === '#') return root;
  if (!ref.startsWith('#/')) return undefined;
  let current: unknown = root;
  for (const rawSegment of ref.slice(2).split('/')) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(rawSegment);
    } catch {
      return undefined;
    }
    const key = decoded.replace(/~1/g, '/').replace(/~0/g, '~');
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return undefined;
    }
    if (current === null || typeof current !== 'object') return undefined;
    if (Array.isArray(current)) {
      if (!/^(0|[1-9][0-9]*)$/.test(key)) return undefined;
      current = current[Number(key)];
    } else if (isPlainRecord(current)) {
      current = Object.hasOwn(current, key) ? current[key] : undefined;
    } else {
      return undefined;
    }
    if (current === undefined) return undefined;
  }
  return current;
}

interface PreCheckLimits {
  readonly maxSchemaBytes: number;
  readonly maxSchemaDepth: number;
  readonly maxExpandedNodes: number;
}

type CheckResult = { readonly ok: true } | { readonly ok: false; readonly reason: string };

/**
 * Validates raw schema depth, prototype keys, JSON types, and serialized byte size
 * BEFORE any expansion or Ajv compilation.
 */
function checkRawSchemaStructure(schema: unknown, limits: PreCheckLimits): CheckResult {
  if (!isPlainRecord(schema)) {
    return { ok: false, reason: 'schema must be a JSON object' };
  }

  type Frame =
    | { readonly kind: 'enter'; readonly value: unknown; readonly depth: number }
    | { readonly kind: 'exit'; readonly obj: object };
  const stack: Frame[] = [{ kind: 'enter', value: schema, depth: 0 }];
  const active = new Set<object>();
  let rawNodes = 0;

  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) break;
    if (frame.kind === 'exit') {
      active.delete(frame.obj);
      continue;
    }

    rawNodes += 1;
    if (rawNodes > limits.maxExpandedNodes) {
      return { ok: false, reason: `schema exceeds maximum of ${String(limits.maxExpandedNodes)} nodes` };
    }

    const val = frame.value;
    if (val === null || typeof val === 'boolean' || typeof val === 'string') continue;
    if (typeof val === 'number') {
      if (!Number.isFinite(val)) return { ok: false, reason: 'schema contains a non-finite number' };
      continue;
    }
    if (typeof val !== 'object') {
      return { ok: false, reason: `schema contains unsupported type "${typeof val}"` };
    }
    if (frame.depth >= limits.maxSchemaDepth) {
      return { ok: false, reason: `schema nesting exceeds ${String(limits.maxSchemaDepth)} levels` };
    }
    if (active.has(val)) {
      return { ok: false, reason: 'schema contains a circular reference' };
    }

    active.add(val);
    stack.push({ kind: 'exit', obj: val });

    if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i += 1) {
        if (!(i in val)) return { ok: false, reason: 'schema contains a sparse array' };
        stack.push({ kind: 'enter', value: val[i], depth: frame.depth + 1 });
      }
      continue;
    }

    if (!isPlainRecord(val)) {
      return { ok: false, reason: 'schema contains a non-plain object' };
    }
    for (const key of Object.keys(val)) {
      if (key === '__proto__') {
        return { ok: false, reason: 'schema contains forbidden "__proto__" key' };
      }
      stack.push({ kind: 'enter', value: val[key], depth: frame.depth + 1 });
    }
  }

  let canonical: string;
  try {
    canonical = canonicalizeJson(schema);
  } catch (error) {
    const msg = error instanceof CanonicalJsonError ? error.message : 'schema is not valid canonical JSON';
    return { ok: false, reason: msg };
  }
  if (Buffer.byteLength(canonical, 'utf8') > limits.maxSchemaBytes) {
    return { ok: false, reason: `schema exceeds maximum size of ${String(limits.maxSchemaBytes)} bytes` };
  }

  if (Object.hasOwn(schema, '$schema')) {
    const dialect = schema.$schema;
    if (typeof dialect !== 'string' || !SUPPORTED_META_SCHEMAS.has(dialect)) {
      return { ok: false, reason: 'unsupported or remote $schema dialect' };
    }
  }

  return { ok: true };
}

type NodeRole = 'schema' | 'schema-map' | 'data';

type InternalExpansionResult =
  | { readonly ok: true; readonly nodes: number; readonly usesUniqueItems: boolean }
  | { readonly ok: false; readonly reason: string };

function inspectSchemaExpansionInternal(root: JsonObject, maxExpandedNodes: number): InternalExpansionResult {
  type Frame =
    | { readonly kind: 'enter'; readonly value: unknown; readonly role: NodeRole; readonly isRoot: boolean }
    | { readonly kind: 'exit'; readonly ref: string };

  const stack: Frame[] = [{ kind: 'enter', value: root, role: 'schema', isRoot: true }];
  const activeRefs = new Set<string>();
  let nodes = 0;
  let usesUniqueItems = false;

  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) break;

    if (frame.kind === 'exit') {
      activeRefs.delete(frame.ref);
      continue;
    }

    nodes += 1;
    if (nodes > maxExpandedNodes) {
      return {
        ok: false,
        reason: `schema exceeds maximum of ${String(maxExpandedNodes)} expanded $ref nodes`,
      };
    }

    const value = frame.value;
    if (value === null || typeof value !== 'object') continue;

    if (Array.isArray(value)) {
      const childRole: NodeRole = frame.role === 'data' ? 'data' : 'schema';
      for (const item of value) {
        stack.push({ kind: 'enter', value: item, role: childRole, isRoot: false });
      }
      continue;
    }

    if (!isPlainRecord(value)) {
      return { ok: false, reason: 'schema contains a non-plain object' };
    }

    if (frame.role === 'data') {
      for (const child of Object.values(value)) {
        stack.push({ kind: 'enter', value: child, role: 'data', isRoot: false });
      }
      continue;
    }

    if (frame.role === 'schema-map') {
      for (const child of Object.values(value)) {
        stack.push({ kind: 'enter', value: child, role: 'schema', isRoot: false });
      }
      continue;
    }

    // frame.role === 'schema'
    for (const [key, child] of Object.entries(value)) {
      if (key === 'uniqueItems' && child === true) {
        usesUniqueItems = true;
      }
      if (key === '$dynamicRef' || key === '$dynamicAnchor' || key === '$anchor') {
        return { ok: false, reason: `unsupported schema keyword "${key}"` };
      }
      if (key === '$id' && !frame.isRoot) {
        return { ok: false, reason: 'nested $id in subschema is not permitted' };
      }
      if (key === '$ref') {
        if (typeof child !== 'string') {
          return { ok: false, reason: '$ref must be a string' };
        }
        if (child !== '#' && !child.startsWith('#/')) {
          return { ok: false, reason: `non-local or non-pointer $ref is not permitted` };
        }
        if (activeRefs.has(child)) {
          continue;
        }
        const target = resolveLocalPointer(root, child);
        if (target === undefined) {
          return { ok: false, reason: 'unresolvable local $ref pointer' };
        }
        activeRefs.add(child);
        stack.push({ kind: 'exit', ref: child });
        stack.push({ kind: 'enter', value: target, role: 'schema', isRoot: target === root });
        continue;
      }
      if (key === 'pattern') {
        if (typeof child !== 'string') {
          return { ok: false, reason: 'pattern keyword must be a string' };
        }
        try {
          compileSearchPattern(child);
        } catch (error) {
          const msg = error instanceof PatternError ? error.message : 'unsupported regex pattern';
          return { ok: false, reason: `unsupported schema pattern: ${msg}` };
        }
        stack.push({ kind: 'enter', value: child, role: 'data', isRoot: false });
        continue;
      }
      if (key === 'patternProperties') {
        if (!isPlainRecord(child)) {
          return { ok: false, reason: 'patternProperties must be an object' };
        }
        for (const patternKey of Object.keys(child)) {
          try {
            compileSearchPattern(patternKey);
          } catch (error) {
            const msg = error instanceof PatternError ? error.message : 'unsupported regex pattern';
            return { ok: false, reason: `unsupported patternProperties key: ${msg}` };
          }
        }
        stack.push({ kind: 'enter', value: child, role: 'schema-map', isRoot: false });
        continue;
      }
      if (SCHEMA_MAP_KEYWORDS.has(key)) {
        stack.push({ kind: 'enter', value: child, role: 'schema-map', isRoot: false });
        continue;
      }
      if (DATA_KEYWORDS.has(key)) {
        stack.push({ kind: 'enter', value: child, role: 'data', isRoot: false });
        continue;
      }
      stack.push({ kind: 'enter', value: child, role: 'schema', isRoot: false });
    }
  }

  return { ok: true, nodes, usesUniqueItems };
}

/**
 * Counts expanded nodes after resolving local JSON Pointer `$ref`s (up to `maxExpandedNodes`),
 * rejects remote/anchor/dynamic refs, subschema `$id`s, and pre-validates every `pattern`
 * and `patternProperties` regex via RE2JS.
 *
 * Cycles on the active DFS path are counted once and not expanded (Ajv compiles recursive
 * refs as function calls). Non-cyclic DAGs ("billion laughs") are expanded fully and caught.
 */
export function inspectSchemaExpansion(
  root: JsonObject,
  maxExpandedNodes = MAX_EXPANDED_SCHEMA_NODES,
): { readonly ok: true; readonly nodes: number } | { readonly ok: false; readonly reason: string } {
  const result = inspectSchemaExpansionInternal(root, maxExpandedNodes);
  return result.ok ? { ok: true, nodes: result.nodes } : result;
}

/**
 * True when an input schema is a plain object schema with `properties`, no composition or
 * pattern keywords, and no explicit `additionalProperties` / `unevaluatedProperties` (design 6.3).
 */
export function requiresStrictTopLevelKeys(schema: JsonObject): boolean {
  if (schema.type !== undefined && schema.type !== 'object') return false;
  if (!isPlainRecord(schema.properties)) return false;
  for (const keyword of STRICT_OPT_OUT_KEYWORDS) {
    if (Object.hasOwn(schema, keyword)) return false;
  }
  return true;
}

interface ValueLimits {
  readonly maxArrayItems: number;
  readonly maxObjectKeys: number;
  readonly maxDepth: number;
}

/**
 * Checks JSON value structural limits before invoking Ajv to prevent quadratic `uniqueItems`
 * and deep-nesting attacks on untrusted inputs and structured outputs.
 */
function checkValueLimits(value: unknown, limits: ValueLimits): string | undefined {
  type Frame = { readonly value: unknown; readonly depth: number };
  const stack: Frame[] = [{ value, depth: 0 }];

  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) break;
    const current = frame.value;
    if (current === null || typeof current !== 'object') continue;
    if (frame.depth >= limits.maxDepth) {
      return `arguments exceed maximum nesting depth of ${String(limits.maxDepth)}`;
    }
    if (Array.isArray(current)) {
      if (current.length > limits.maxArrayItems) {
        return `array exceeds maximum of ${String(limits.maxArrayItems)} items`;
      }
      for (const item of current) {
        stack.push({ value: item, depth: frame.depth + 1 });
      }
      continue;
    }
    if (!isPlainRecord(current)) {
      return 'arguments must contain plain JSON values only';
    }
    const keys = Object.keys(current);
    if (keys.length > limits.maxObjectKeys) {
      return `object exceeds maximum of ${String(limits.maxObjectKeys)} keys`;
    }
    for (const key of keys) {
      if (key === '__proto__') {
        return 'arguments contain forbidden "__proto__" key';
      }
      stack.push({ value: current[key], depth: frame.depth + 1 });
    }
  }
  return undefined;
}

function isRegisteredSchema(ajv: Ajv2020, id: string): boolean {
  try {
    return ajv.getSchema(id) !== undefined;
  } catch {
    return true;
  }
}

/** Formats an Ajv error concisely without ever including raw argument values. */
function formatAjvError(errors: readonly ErrorObject[] | null | undefined): string {
  const first = errors?.[0];
  if (first === undefined) return 'arguments failed schema validation';
  const loc = first.instancePath !== '' ? `${escapeForTerminal(first.instancePath)}: ` : '';
  const msg = first.message !== undefined ? escapeForTerminal(first.message) : `failed "${first.keyword}" constraint`;
  return `${loc}${msg}`;
}

interface CompiledSchemaEntry {
  readonly ok: true;
  readonly validate: ValidateFunction;
  readonly strictTopLevel: boolean;
  readonly allowedTopLevelKeys: ReadonlySet<string> | undefined;
  readonly usesUniqueItems: boolean;
}

type CacheEntry = CompiledSchemaEntry | { readonly ok: false; readonly reason: string };

type OutputValidation = 'ok' | 'limit' | 'invalid';

/** The pipeline accepts boolean-only validators from the frozen port as well. */
export interface SchemaValidatorWithDiagnostics extends SchemaValidator {
  validateOutputDetailed?(tool: CatalogTool, value: Json): OutputValidation;
}

/**
 * Creates the production SchemaValidator implementing `src/contracts/ports.ts`.
 */
export function createSchemaValidator(options: SchemaValidatorOptions = {}): SchemaValidatorWithDiagnostics {
  const preLimits: PreCheckLimits = {
    maxSchemaBytes: options.maxSchemaBytes ?? MAX_SCHEMA_BYTES,
    maxSchemaDepth: options.maxSchemaDepth ?? MAX_SCHEMA_DEPTH,
    maxExpandedNodes: options.maxExpandedNodes ?? MAX_EXPANDED_SCHEMA_NODES,
  };
  const argLimits = {
    maxArrayItems: options.argumentLimits?.maxArrayItems ?? options.maxArrayItems ?? DEFAULT_MAX_ARRAY_ITEMS,
    maxObjectKeys: options.argumentLimits?.maxObjectKeys ?? options.maxObjectKeys ?? DEFAULT_MAX_OBJECT_KEYS,
    maxDepth: options.maxArgumentDepth ?? DEFAULT_MAX_ARGUMENT_DEPTH,
  };
  const outputLimits: ValueLimits = {
    maxArrayItems: MAX_OUTPUT_COLLECTION_SIZE,
    maxObjectKeys: MAX_OUTPUT_COLLECTION_SIZE,
    maxDepth: MAX_OUTPUT_DEPTH,
  };
  const uniqueOutputLimits: ValueLimits = {
    maxArrayItems: Math.min(options.maxArrayItems ?? DEFAULT_MAX_ARRAY_ITEMS, DEFAULT_MAX_ARRAY_ITEMS),
    maxObjectKeys: Math.min(options.maxObjectKeys ?? DEFAULT_MAX_OBJECT_KEYS, DEFAULT_MAX_OBJECT_KEYS),
    maxDepth: Math.min(options.maxArgumentDepth ?? MAX_OUTPUT_DEPTH, MAX_OUTPUT_DEPTH),
  };

  const ajv = createRe2Ajv();
  const inputCache = new WeakMap<JsonObject, CacheEntry>();
  const outputCache = new WeakMap<JsonObject, CacheEntry>();

  function compileSchema(schema: JsonObject, checkXMcpHeader: boolean): CacheEntry {
    const rawCheck = checkRawSchemaStructure(schema, preLimits);
    if (!rawCheck.ok) return rawCheck;

    const expansion = inspectSchemaExpansionInternal(schema, preLimits.maxExpandedNodes);
    if (!expansion.ok) return expansion;

    if (checkXMcpHeader) {
      const headerScan = scanXMcpHeaders(schema);
      if (!headerScan.valid) {
        return { ok: false, reason: headerScan.errors[0] ?? 'invalid x-mcp-header annotation' };
      }
    }

    if (Object.hasOwn(schema, '$id') && typeof schema.$id !== 'string') {
      return { ok: false, reason: 'invalid or reserved root $id' };
    }
    const topId = typeof schema.$id === 'string' ? schema.$id : undefined;
    if (topId !== undefined) {
      const baseId = topId.split('#')[0] ?? '';
      if (
        topId.length === 0 ||
        baseId.length === 0 ||
        isRegisteredSchema(ajv, topId) ||
        isRegisteredSchema(ajv, baseId)
      ) {
        return { ok: false, reason: 'invalid or reserved root $id' };
      }
    }

    let validate: ValidateFunction;
    try {
      validate = ajv.compile(schema);
    } catch (error) {
      const reason =
        error instanceof PatternError
          ? `unsupported schema pattern: ${error.message}`
          : error instanceof Error
            ? `schema compile failed: ${escapeForTerminal(error.message)}`
            : 'schema compile failed';
      return { ok: false, reason };
    } finally {
      // Remove schema from Ajv's registry so schemas from different tools never share or collide on $id.
      // Safe because empty and already-registered $ids were rejected before entering try.
      if (topId !== undefined) {
        ajv.removeSchema(topId);
      }
      ajv.removeSchema(schema);
    }

    const strictTopLevel = checkXMcpHeader && requiresStrictTopLevelKeys(schema);
    const allowedTopLevelKeys =
      strictTopLevel && isPlainRecord(schema.properties) ? new Set(Object.keys(schema.properties)) : undefined;

    return {
      ok: true,
      validate,
      strictTopLevel,
      allowedTopLevelKeys,
      usesUniqueItems: expansion.usesUniqueItems,
    };
  }

  function getOrCompile(schema: JsonObject, checkXMcpHeader: boolean): CacheEntry {
    const cache = checkXMcpHeader ? inputCache : outputCache;
    const cached = cache.get(schema);
    if (cached !== undefined) return cached;
    const compiled = compileSchema(schema, checkXMcpHeader);
    cache.set(schema, compiled);
    return compiled;
  }

  function validateOutputDetailed(tool: CatalogTool, value: Json): OutputValidation {
    if (tool.state === 'quarantined' || tool.definition === undefined) return 'invalid';
    const outputSchema = tool.definition.outputSchema;
    if (outputSchema === undefined) return 'ok';
    const compiled = getOrCompile(outputSchema, false);
    if (!compiled.ok) return 'invalid';
    const limits = compiled.usesUniqueItems ? uniqueOutputLimits : outputLimits;
    if (checkValueLimits(value, limits) !== undefined) return 'limit';
    try {
      return compiled.validate(value) ? 'ok' : 'invalid';
    } catch {
      return 'invalid';
    }
  }

  return {
    check(schema: JsonObject): CheckResult {
      const result = compileSchema(schema, true);
      if (result.ok) {
        inputCache.set(schema, result);
        return { ok: true };
      }
      return { ok: false, reason: result.reason };
    },

    validateInput(
      tool: CatalogTool,
      args: JsonObject,
    ): { readonly ok: true } | { readonly ok: false; readonly message: string } {
      if (tool.state === 'quarantined') {
        return { ok: false, message: 'tool is quarantined' };
      }
      if (tool.definition === undefined) {
        return { ok: false, message: 'tool definition is not loaded' };
      }
      if (!isPlainRecord(args)) {
        return { ok: false, message: 'arguments must be a JSON object' };
      }

      const limitError = checkValueLimits(args, argLimits);
      if (limitError !== undefined) {
        return { ok: false, message: limitError };
      }

      const compiled = getOrCompile(tool.definition.inputSchema, true);
      if (!compiled.ok) {
        return { ok: false, message: compiled.reason };
      }

      if (!tool.allowUnknownArguments && compiled.strictTopLevel && compiled.allowedTopLevelKeys !== undefined) {
        for (const key of Object.keys(args)) {
          if (!compiled.allowedTopLevelKeys.has(key)) {
            return { ok: false, message: `unknown argument "${escapeForTerminal(key)}"` };
          }
        }
      }

      try {
        const valid = compiled.validate(args);
        if (valid) return { ok: true };
        return { ok: false, message: formatAjvError(compiled.validate.errors) };
      } catch {
        return { ok: false, message: 'arguments failed schema validation' };
      }
    },

    validateOutputDetailed,
    validateOutput(tool: CatalogTool, value: Json): boolean {
      return validateOutputDetailed(tool, value) === 'ok';
    },
  };
}
