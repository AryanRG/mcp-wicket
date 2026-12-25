/**
 * RFC 8785 (JSON Canonicalization Scheme, JCS) serialization and SHA-256 hashing
 * for MCP tool definitions and server launch settings (design 6.7).
 */
import { createHash } from 'node:crypto';

import type { ServerConfig } from '../contracts/config.js';
import type { DefinitionHasher } from '../contracts/ports.js';
import type { Json, JsonObject, ToolDefinition } from '../contracts/types.js';

/** Maximum object/array nesting depth accepted during canonical serialization. */
export const MAX_CANONICAL_DEPTH = 256;

/** Error thrown when a value cannot be serialized as RFC 8785 canonical JSON. */
export class CanonicalJsonError extends Error {
  override readonly name = 'CanonicalJsonError';
}

/**
 * Compares two strings by UTF-16 code units (RFC 8785 section 3.2.3, design 6.7).
 * Never uses localeCompare.
 */
export function compareUtf16(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Verifies that a string contains no unpaired UTF-16 surrogates.
 * Throws CanonicalJsonError on any lone high or low surrogate.
 */
export function assertNoUnpairedSurrogates(value: string): void {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
        continue;
      }
      throw new CanonicalJsonError('unpaired high surrogate in string');
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new CanonicalJsonError('unpaired low surrogate in string');
    }
  }
}

/**
 * Serializes a string according to RFC 8785 section 3.2.2.2:
 * rejects unpaired surrogates, escapes control characters U+0000..U+001F,
 * quote and backslash (lowercase hex for \u00xx), and emits all other characters verbatim.
 */
function serializeString(value: string): string {
  let out = '"';
  let chunkStart = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
        continue;
      }
      throw new CanonicalJsonError('unpaired high surrogate in string');
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new CanonicalJsonError('unpaired low surrogate in string');
    }
    if (code === 0x22 || code === 0x5c || code < 0x20) {
      if (i > chunkStart) out += value.slice(chunkStart, i);
      switch (code) {
        case 0x08:
          out += '\\b';
          break;
        case 0x09:
          out += '\\t';
          break;
        case 0x0a:
          out += '\\n';
          break;
        case 0x0c:
          out += '\\f';
          break;
        case 0x0d:
          out += '\\r';
          break;
        case 0x22:
          out += '\\"';
          break;
        case 0x5c:
          out += '\\\\';
          break;
        default:
          out += `\\u${code.toString(16).padStart(4, '0')}`;
          break;
      }
      chunkStart = i + 1;
    }
  }
  if (chunkStart < value.length) out += value.slice(chunkStart);
  out += '"';
  return out;
}

/**
 * Serializes a number according to RFC 8785 section 3.2.2.3 (ECMAScript Number::toString).
 * Rejects NaN, Infinity and -Infinity; writes -0 as "0".
 */
function serializeNumber(value: number): string {
  if (!Number.isFinite(value)) {
    throw new CanonicalJsonError('non-finite number cannot be serialized in canonical JSON');
  }
  if (Object.is(value, -0) || value === 0) return '0';
  return JSON.stringify(value);
}

function isPlainObject(value: object): value is Record<string, unknown> {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function serializeValue(value: unknown, seen: Set<object>, depth: number): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      return serializeNumber(value);
    case 'string':
      return serializeString(value);
    case 'object':
      break;
    default:
      throw new CanonicalJsonError(`unsupported value type "${typeof value}" in canonical JSON`);
  }

  if (depth >= MAX_CANONICAL_DEPTH) {
    throw new CanonicalJsonError(`canonical JSON nesting exceeds ${String(MAX_CANONICAL_DEPTH)} levels`);
  }
  if (seen.has(value)) {
    throw new CanonicalJsonError('circular reference in canonical JSON');
  }

  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const parts: string[] = [];
      for (let i = 0; i < value.length; i += 1) {
        if (!(i in value)) {
          throw new CanonicalJsonError('sparse array hole cannot be serialized in canonical JSON');
        }
        const element: unknown = value[i];
        if (element === undefined) {
          throw new CanonicalJsonError('undefined array element cannot be serialized in canonical JSON');
        }
        parts.push(serializeValue(element, seen, depth + 1));
      }
      return `[${parts.join(',')}]`;
    }

    if (!isPlainObject(value)) {
      throw new CanonicalJsonError('non-plain object cannot be serialized in canonical JSON');
    }

    const keys = Object.keys(value).sort(compareUtf16);
    const parts: string[] = [];
    for (const key of keys) {
      const prop = value[key];
      if (prop === undefined) continue;
      parts.push(`${serializeString(key)}:${serializeValue(prop, seen, depth + 1)}`);
    }
    return `{${parts.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

/**
 * Serializes a JSON value according to RFC 8785 (JCS).
 * Omits object properties whose value is `undefined`, writes `-0` as `0`,
 * sorts object keys by UTF-16 code units, and rejects non-finite numbers,
 * unpaired surrogates, circular references, and non-JSON types.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === undefined) {
    throw new CanonicalJsonError('undefined cannot be serialized as canonical JSON');
  }
  return serializeValue(value, new Set<object>(), 0);
}

/** Returns "sha256:<lowercase-hex>" for the UTF-8 encoding of text. */
export function sha256Text(value: string): string {
  return `sha256:${createHash('sha256').update(value, 'utf8').digest('hex')}`;
}

/** Returns "sha256:<lowercase-hex>" for the RFC 8785 canonical form of a JSON value. */
export function hashCanonicalJson(value: Json | JsonObject): string {
  return sha256Text(canonicalizeJson(value));
}

/**
 * Projects a ToolDefinition to its exact contract fields (design 6.7),
 * omitting undefined optional properties and ignoring any stray runtime fields.
 */
export function projectToolDefinition(def: ToolDefinition): ToolDefinition {
  return {
    name: def.name,
    ...(def.title !== undefined ? { title: def.title } : {}),
    ...(def.description !== undefined ? { description: def.description } : {}),
    inputSchema: def.inputSchema,
    ...(def.outputSchema !== undefined ? { outputSchema: def.outputSchema } : {}),
    ...(def.annotations !== undefined ? { annotations: def.annotations } : {}),
  };
}

/**
 * Projects a ServerConfig to the unexpanded launch settings hashed in wicket.lock.json (design 6.7).
 * Secret values (expanded env, headers, args, url) are never included.
 */
export function projectLaunchSettings(server: ServerConfig): JsonObject {
  if (server.transport === 'stdio') {
    return {
      transport: 'stdio',
      command: server.command,
      args: [...server.unexpanded.args],
      envNames: [...server.unexpanded.envNames].sort(compareUtf16),
    };
  }
  return {
    transport: 'http',
    url: server.unexpanded.url,
    headerNames: [...server.unexpanded.headerNames].sort(compareUtf16),
  };
}

/** Creates the production RFC 8785 + SHA-256 DefinitionHasher. */
export function createDefinitionHasher(): DefinitionHasher {
  return {
    definition(def: ToolDefinition): string {
      return sha256Text(canonicalizeJson(projectToolDefinition(def)));
    },
    launch(server: ServerConfig): string {
      return sha256Text(canonicalizeJson(projectLaunchSettings(server)));
    },
    text(value: string): string {
      return sha256Text(value);
    },
  };
}
