/**
 * Argument paths (design 6.5): `owner`, `options.force`, `files[0].path`, `files[*].path` and
 * `["odd.key"]`. No filters, no recursive descent, no scripts. Lookups use own properties only.
 */

export const MAX_PATH_CHARS = 1024;
export const MAX_PATH_SEGMENTS = 32;
/** Wildcard elements visited for one condition before the result is 'limit'. */
export const MAX_WILDCARD_ELEMENTS = 100_000;

export type PathSegment =
  | { readonly kind: 'key'; readonly key: string }
  | { readonly kind: 'index'; readonly index: number }
  | { readonly kind: 'wildcard' };

export interface ParsedPath {
  /** The path as written. */
  readonly text: string;
  /** Never empty. The first segment is always a key. */
  readonly segments: readonly PathSegment[];
  readonly hasWildcard: boolean;
}

/** The message holds a position and fixed words, never the path text. */
export class PathSyntaxError extends Error {
  override readonly name = 'PathSyntaxError';
  /** 0-based offset in the path. */
  readonly position: number;

  constructor(problem: string, position: number) {
    super(`invalid path: ${problem} at character ${String(position + 1)}`);
    this.position = position;
  }
}

const IDENTIFIER = /[A-Za-z_][A-Za-z0-9_-]*/y;
const INDEX = /(?:0|[1-9][0-9]*)(?=\])/y;
/** A JSON string. JSON.parse checks the escapes. */
const QUOTED = /"(?:[^"\\]|\\.)*"(?=\])/y;

function matchAt(pattern: RegExp, text: string, position: number): string | undefined {
  pattern.lastIndex = position;
  return pattern.exec(text)?.[0];
}

function parseQuotedKey(token: string, position: number): string {
  let key: unknown;
  try {
    key = JSON.parse(token);
  } catch {
    throw new PathSyntaxError('the quoted key is not a valid JSON string', position);
  }
  if (typeof key !== 'string') throw new PathSyntaxError('the quoted key is not a string', position);
  // Arguments with a lone surrogate are rejected earlier, so such a key could never match.
  if (/\p{Surrogate}/u.test(key)) throw new PathSyntaxError('the quoted key has a lone surrogate', position);
  return key;
}

/** Parses a path. Throws PathSyntaxError and nothing else. */
export function parsePath(text: string): ParsedPath {
  if (typeof text !== 'string') throw new PathSyntaxError('not a string', 0);
  if (text.length === 0) throw new PathSyntaxError('empty path', 0);
  if (text.length > MAX_PATH_CHARS) {
    throw new PathSyntaxError(`longer than ${String(MAX_PATH_CHARS)} characters`, MAX_PATH_CHARS);
  }
  const segments: PathSegment[] = [];
  let i = 0;
  while (i < text.length) {
    const start = i;
    if (segments.length === MAX_PATH_SEGMENTS) {
      throw new PathSyntaxError(`more than ${String(MAX_PATH_SEGMENTS)} segments`, start);
    }
    if (text[i] === '[') {
      i += 1;
      const quoted = matchAt(QUOTED, text, i);
      const index = matchAt(INDEX, text, i);
      if (quoted !== undefined) {
        segments.push(Object.freeze({ kind: 'key', key: parseQuotedKey(quoted, i) }));
        i += quoted.length + 1;
      } else if (segments.length === 0) {
        throw new PathSyntaxError('a path must start with a name or a quoted key', start);
      } else if (index !== undefined) {
        const value = Number(index);
        if (!Number.isSafeInteger(value)) throw new PathSyntaxError('the index is too large', i);
        segments.push(Object.freeze({ kind: 'index', index: value }));
        i += index.length + 1;
      } else if (text.startsWith('*]', i)) {
        segments.push(Object.freeze({ kind: 'wildcard' }));
        i += 2;
      } else {
        throw new PathSyntaxError('expected a quoted key, an index or * and a closing bracket', i);
      }
      continue;
    }
    if (segments.length > 0) {
      if (text[i] !== '.') throw new PathSyntaxError('expected a dot or an opening bracket', i);
      i += 1;
    }
    const name = matchAt(IDENTIFIER, text, i);
    if (name === undefined) throw new PathSyntaxError('expected a name', i);
    segments.push(Object.freeze({ kind: 'key', key: name }));
    i += name.length;
  }
  return Object.freeze({
    text,
    segments: Object.freeze(segments),
    hasWildcard: segments.some((segment) => segment.kind === 'wildcard'),
  });
}

/**
 * What the traversal found at one end of the path.
 *
 * - `value`: a present JSON value, which includes null, objects and arrays.
 * - `absent`: the path is missing before any wildcard was entered. This is the only outcome that
 *   `optional: true` excuses.
 * - `missing_in_element`: the path is missing inside a wildcard element. It counts as a missing
 *   path for that element.
 * - `empty_array`: a `[*]` met an empty array. It counts as a missing path, unless `allow_empty`.
 * - `wrong_type`: a value on the way is not the needed plain object or array (null included), or
 *   the value found is not JSON (undefined, function, symbol, bigint, NaN, infinity). Unclear.
 * - `limit`: too many wildcard elements. Unclear, and always the last result.
 */
export type PathResult =
  | { readonly kind: 'value'; readonly value: unknown }
  | { readonly kind: 'absent' }
  | { readonly kind: 'missing_in_element' }
  | { readonly kind: 'empty_array' }
  | { readonly kind: 'wrong_type' }
  | { readonly kind: 'limit' };

const ABSENT: PathResult = Object.freeze({ kind: 'absent' });
const MISSING_IN_ELEMENT: PathResult = Object.freeze({ kind: 'missing_in_element' });
const EMPTY_ARRAY: PathResult = Object.freeze({ kind: 'empty_array' });
const WRONG_TYPE: PathResult = Object.freeze({ kind: 'wrong_type' });
const LIMIT: PathResult = Object.freeze({ kind: 'limit' });

/** True for an object literal or an object without a prototype. A hostile proxy can make it throw. */
export function isPlainObject(value: unknown): value is Readonly<Record<string, unknown>> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === null || prototype === Object.prototype;
}

function isJsonValue(value: unknown): boolean {
  switch (typeof value) {
    case 'string':
    case 'boolean':
    case 'object':
      return true;
    case 'number':
      return Number.isFinite(value);
    default:
      return false;
  }
}

/**
 * Walks the path and calls `visit` for each result, in array order. `visit` returns false to stop
 * early. It is called at least once. A path without a wildcard gives exactly one result.
 *
 * Exceptions from hostile objects (proxies, getters) are not caught. The caller must treat them
 * as unclear.
 */
export function visitPath(
  path: ParsedPath,
  root: unknown,
  visit: (result: PathResult) => boolean,
  maxElements: number = MAX_WILDCARD_ELEMENTS,
): void {
  const { segments } = path;
  let visited = 0;

  /** Returns false to stop the whole walk. */
  const walk = (start: unknown, from: number, inElement: boolean): boolean => {
    let current = start;
    for (let i = from; i < segments.length; i += 1) {
      const segment = segments[i];
      if (segment === undefined) return visit(WRONG_TYPE);
      if (segment.kind === 'key') {
        if (!isPlainObject(current)) return visit(WRONG_TYPE);
        if (!Object.hasOwn(current, segment.key)) return visit(inElement ? MISSING_IN_ELEMENT : ABSENT);
        current = current[segment.key];
        continue;
      }
      if (!Array.isArray(current)) return visit(WRONG_TYPE);
      const items: readonly unknown[] = current;
      if (segment.kind === 'index') {
        if (segment.index >= items.length) return visit(inElement ? MISSING_IN_ELEMENT : ABSENT);
        // A hole in a sparse array reads as undefined, which ends as a wrong type.
        current = Object.hasOwn(items, segment.index) ? items[segment.index] : undefined;
        continue;
      }
      if (items.length === 0) return visit(EMPTY_ARRAY);
      for (let n = 0; n < items.length; n += 1) {
        if (visited >= maxElements) {
          visit(LIMIT);
          return false;
        }
        visited += 1;
        if (!walk(Object.hasOwn(items, n) ? items[n] : undefined, i + 1, true)) return false;
      }
      return true;
    }
    return visit(isJsonValue(current) ? { kind: 'value', value: current } : WRONG_TYPE);
  };

  walk(root, 0, false);
}
