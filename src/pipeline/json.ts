/**
 * Iterative, stack-safe JSON limits checker and deep-freezing plain JSON copier (design 6.3).
 *
 * Steps 1 and 2 of the call pipeline:
 * - Enforces UTF-8 byte size, nesting depth, string length, array item, and object key limits.
 * - Deep-copies arguments into a deeply frozen plain JSON object.
 * - Rejects `__proto__` keys, non-plain objects, non-finite numbers, cycles, sparse arrays,
 *   unsupported JS types, and unpaired UTF-16 surrogates.
 * - Also provides iterative JSON byte-size measurement for upstream results (step 12).
 */
import type { Json, JsonObject } from '../contracts/types.js';

export const DEFAULT_MAX_ARGUMENT_BYTES = 1024 * 1024;
export const DEFAULT_MAX_ARGUMENT_DEPTH = 32;
export const DEFAULT_MAX_ARRAY_ITEMS = 10_000;
export const DEFAULT_MAX_OBJECT_KEYS = 1_000;

export type JsonLimitReason =
  | 'not_object'
  | 'max_bytes'
  | 'max_depth'
  | 'max_string_length'
  | 'max_array_items'
  | 'max_object_keys'
  | 'forbidden_key'
  | 'unpaired_surrogate'
  | 'non_finite_number'
  | 'non_plain_object'
  | 'circular_reference'
  | 'unsupported_type'
  | 'sparse_array'
  | 'read_error';

export class JsonLimitError extends Error {
  override readonly name = 'JsonLimitError';
  readonly reason: JsonLimitReason;

  constructor(reason: JsonLimitReason, message: string) {
    super(message);
    this.reason = reason;
  }
}

export interface ArgumentLimits {
  readonly maxArgumentBytes: number;
  readonly maxDepth: number;
  readonly maxStringLength: number;
  readonly maxArrayItems: number;
  readonly maxObjectKeys: number;
}

function isPlainObject(value: object): value is Record<string, unknown> {
  try {
    const proto: unknown = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
  } catch {
    throw new JsonLimitError('read_error', 'arguments could not be inspected');
  }
}

function safeKeys(obj: Record<string, unknown>): string[] {
  try {
    if (Object.hasOwn(obj, '__proto__')) {
      throw new JsonLimitError('forbidden_key', 'arguments contain forbidden "__proto__" key');
    }
    return Object.keys(obj);
  } catch (error) {
    if (error instanceof JsonLimitError) throw error;
    throw new JsonLimitError('read_error', 'arguments keys could not be read');
  }
}

function safeReadProperty(obj: Record<string, unknown>, key: string): unknown {
  try {
    return obj[key];
  } catch {
    throw new JsonLimitError('read_error', 'argument property could not be read');
  }
}

function safeHasIndex(arr: readonly unknown[], index: number): boolean {
  try {
    return Object.hasOwn(arr, index);
  } catch {
    throw new JsonLimitError('read_error', 'argument array element could not be inspected');
  }
}

function safeReadIndex(arr: readonly unknown[], index: number): unknown {
  try {
    return arr[index];
  } catch {
    throw new JsonLimitError('read_error', 'argument array element could not be read');
  }
}

/**
 * Computes the exact JSON-serialized UTF-8 byte length of a string (including quotes)
 * while enforcing `maxStringLength`, rejecting unpaired UTF-16 surrogates, and aborting
 * early if `currentBytes + bytes > maxBytes`.
 */
function validateAndMeasureJsonString(
  value: string,
  maxStringLength: number,
  currentBytes: number,
  maxBytes: number,
): number {
  if (value.length > maxStringLength) {
    throw new JsonLimitError(
      'max_string_length',
      `string exceeds maximum length of ${String(maxStringLength)} characters`,
    );
  }
  let bytes = 2; // opening and closing double quotes
  if (currentBytes + bytes > maxBytes) {
    throw new JsonLimitError('max_bytes', `arguments exceed maximum size of ${String(maxBytes)} bytes`);
  }

  for (let i = 0; i < value.length; i += 1) {
    const cu = value.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i += 1;
      } else {
        throw new JsonLimitError('unpaired_surrogate', 'arguments contain an unpaired UTF-16 high surrogate');
      }
    } else if (cu >= 0xdc00 && cu <= 0xdfff) {
      throw new JsonLimitError('unpaired_surrogate', 'arguments contain an unpaired UTF-16 low surrogate');
    } else if (cu === 0x22 || cu === 0x5c || cu === 0x08 || cu === 0x09 || cu === 0x0a || cu === 0x0c || cu === 0x0d) {
      bytes += 2;
    } else if (cu < 0x20) {
      bytes += 6; // \u00xx
    } else if (cu <= 0x7f) {
      bytes += 1;
    } else if (cu <= 0x7ff) {
      bytes += 2;
    } else {
      bytes += 3;
    }

    if (currentBytes + bytes > maxBytes) {
      throw new JsonLimitError('max_bytes', `arguments exceed maximum size of ${String(maxBytes)} bytes`);
    }
  }
  return bytes;
}

function defineOwnFrozenSlot(target: Record<string, Json>, key: string, value: Json): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: false,
    configurable: false,
  });
}

/**
 * Iteratively checks all structural and byte-size limits and deep-copies `input` into a
 * deeply frozen plain JSON object (`JsonObject`).
 *
 * Throws `JsonLimitError` on any violation. Never recurses on the JS call stack.
 */
export function sanitizeAndFreezeArgs(input: unknown, limits: Partial<ArgumentLimits> = {}): JsonObject {
  const maxArgumentBytes = limits.maxArgumentBytes ?? DEFAULT_MAX_ARGUMENT_BYTES;
  const maxDepth = limits.maxDepth ?? DEFAULT_MAX_ARGUMENT_DEPTH;
  const maxStringLength = limits.maxStringLength ?? maxArgumentBytes;
  const maxArrayItems = limits.maxArrayItems ?? DEFAULT_MAX_ARRAY_ITEMS;
  const maxObjectKeys = limits.maxObjectKeys ?? DEFAULT_MAX_OBJECT_KEYS;

  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new JsonLimitError('not_object', 'arguments must be a JSON object');
  }
  if (!isPlainObject(input)) {
    throw new JsonLimitError('non_plain_object', 'arguments must be a plain JSON object');
  }
  if (maxDepth <= 0) {
    throw new JsonLimitError('max_depth', `arguments exceed maximum nesting depth of ${String(maxDepth)}`);
  }

  let totalBytes = 0;
  const addBytes = (delta: number): void => {
    totalBytes += delta;
    if (totalBytes > maxArgumentBytes) {
      throw new JsonLimitError('max_bytes', `arguments exceed maximum size of ${String(maxArgumentBytes)} bytes`);
    }
  };

  type CopyFrame =
    | {
        readonly kind: 'object';
        readonly source: Record<string, unknown>;
        readonly keys: readonly string[];
        readonly target: Record<string, Json>;
        readonly depth: number;
        index: number;
      }
    | {
        readonly kind: 'array';
        readonly source: readonly unknown[];
        readonly length: number;
        readonly target: Json[];
        readonly depth: number;
        index: number;
      };

  const rootKeys = safeKeys(input);
  if (rootKeys.length > maxObjectKeys) {
    throw new JsonLimitError('max_object_keys', `object exceeds maximum of ${String(maxObjectKeys)} keys`);
  }
  addBytes(2); // {}

  const rootTarget: Record<string, Json> = {};
  const active = new Set<object>([input]);
  const stack: CopyFrame[] = [
    { kind: 'object', source: input, keys: rootKeys, target: rootTarget, depth: 0, index: 0 },
  ];

  const convertValue = (
    val: unknown,
    nextDepth: number,
  ):
    | { readonly done: true; readonly value: Json }
    | { readonly done: false; readonly value: Json; readonly frame: CopyFrame } => {
    if (val === null) {
      addBytes(4);
      return { done: true, value: null };
    }
    switch (typeof val) {
      case 'boolean':
        addBytes(val ? 4 : 5);
        return { done: true, value: val };
      case 'number': {
        if (!Number.isFinite(val)) {
          throw new JsonLimitError('non_finite_number', 'arguments contain a non-finite number');
        }
        const normalized = Object.is(val, -0) ? 0 : val;
        addBytes(String(normalized).length);
        return { done: true, value: normalized };
      }
      case 'string':
        addBytes(validateAndMeasureJsonString(val, maxStringLength, totalBytes, maxArgumentBytes));
        return { done: true, value: val };
      case 'object':
        break;
      default:
        throw new JsonLimitError('unsupported_type', `arguments contain unsupported value type "${typeof val}"`);
    }

    if (nextDepth >= maxDepth) {
      throw new JsonLimitError('max_depth', `arguments exceed maximum nesting depth of ${String(maxDepth)}`);
    }
    if (active.has(val)) {
      throw new JsonLimitError('circular_reference', 'arguments contain a circular reference');
    }

    if (Array.isArray(val)) {
      const length = val.length;
      if (length > maxArrayItems) {
        throw new JsonLimitError('max_array_items', `array exceeds maximum of ${String(maxArrayItems)} items`);
      }
      addBytes(2); // []
      const childTarget: Json[] = new Array<Json>(length);
      active.add(val);
      return {
        done: false,
        value: childTarget,
        frame: { kind: 'array', source: val, length, target: childTarget, depth: nextDepth, index: 0 },
      };
    }

    if (!isPlainObject(val)) {
      throw new JsonLimitError('non_plain_object', 'arguments must contain plain JSON objects only');
    }
    const childKeys = safeKeys(val);
    if (childKeys.length > maxObjectKeys) {
      throw new JsonLimitError('max_object_keys', `object exceeds maximum of ${String(maxObjectKeys)} keys`);
    }
    addBytes(2); // {}
    const childTarget: Record<string, Json> = {};
    active.add(val);
    return {
      done: false,
      value: childTarget,
      frame: { kind: 'object', source: val, keys: childKeys, target: childTarget, depth: nextDepth, index: 0 },
    };
  };

  while (stack.length > 0) {
    const frame = stack[stack.length - 1];
    if (frame === undefined) break;

    if (frame.kind === 'object') {
      if (frame.index >= frame.keys.length) {
        Object.freeze(frame.target);
        active.delete(frame.source);
        stack.pop();
        continue;
      }
      const key = frame.keys[frame.index];
      const isFirst = frame.index === 0;
      frame.index += 1;
      if (key === undefined) continue;
      if (key === '__proto__') {
        throw new JsonLimitError('forbidden_key', 'arguments contain forbidden "__proto__" key');
      }
      if (!isFirst) addBytes(1); // ,
      addBytes(validateAndMeasureJsonString(key, maxStringLength, totalBytes, maxArgumentBytes) + 1); // "key":

      const rawVal = safeReadProperty(frame.source, key);
      const converted = convertValue(rawVal, frame.depth + 1);
      defineOwnFrozenSlot(frame.target, key, converted.value);
      if (!converted.done) {
        stack.push(converted.frame);
      }
    } else {
      if (frame.index >= frame.length) {
        Object.freeze(frame.target);
        active.delete(frame.source);
        stack.pop();
        continue;
      }
      const idx = frame.index;
      frame.index += 1;
      if (!safeHasIndex(frame.source, idx)) {
        throw new JsonLimitError('sparse_array', 'arguments contain a sparse array');
      }
      if (idx > 0) addBytes(1); // ,

      const rawVal = safeReadIndex(frame.source, idx);
      const converted = convertValue(rawVal, frame.depth + 1);
      frame.target[idx] = converted.value;
      if (!converted.done) {
        stack.push(converted.frame);
      }
    }
  }

  return rootTarget;
}

/**
 * Measures the serialized UTF-8 byte length of a string as JSON (including quotes),
 * short-circuiting as soon as `currentBytes + bytes > maxBytes`.
 * Unlike argument validation, lone surrogates are counted as 6-byte `\udxxx` escapes
 * so untrusted upstream results can be sized and then sanitized by the redactor.
 */
function measureJsonStringLenient(value: string, currentBytes: number, maxBytes: number): number | undefined {
  let bytes = 2;
  if (currentBytes + bytes > maxBytes) return undefined;
  for (let i = 0; i < value.length; i += 1) {
    const cu = value.charCodeAt(i);
    if (cu >= 0xd800 && cu <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i += 1;
      } else {
        bytes += 6; // \udxxx
      }
    } else if (cu >= 0xdc00 && cu <= 0xdfff) {
      bytes += 6; // \udxxx
    } else if (cu === 0x22 || cu === 0x5c || cu === 0x08 || cu === 0x09 || cu === 0x0a || cu === 0x0c || cu === 0x0d) {
      bytes += 2;
    } else if (cu < 0x20) {
      bytes += 6;
    } else if (cu <= 0x7f) {
      bytes += 1;
    } else if (cu <= 0x7ff) {
      bytes += 2;
    } else {
      bytes += 3;
    }
    if (currentBytes + bytes > maxBytes) return undefined;
  }
  return bytes;
}

export type MeasureJsonResult =
  { readonly ok: true; readonly bytes: number } | { readonly ok: false; readonly reason: 'max_bytes' | 'invalid' };

/**
 * Iteratively measures the UTF-8 serialized JSON byte size of `value` up to `maxBytes`.
 * Short-circuits immediately if the limit is exceeded, avoiding huge string allocations.
 * Omits `undefined` object properties (matching `JSON.stringify`).
 */
export function measureJsonBytes(value: unknown, maxBytes: number): MeasureJsonResult {
  if (maxBytes < 0) return { ok: false, reason: 'max_bytes' };

  let totalBytes = 0;
  const addBytes = (delta: number): boolean => {
    totalBytes += delta;
    return totalBytes <= maxBytes;
  };

  type MeasureFrame =
    | {
        readonly kind: 'object';
        readonly source: Record<string, unknown>;
        readonly keys: readonly string[];
        index: number;
        emitted: number;
      }
    | {
        readonly kind: 'array';
        readonly source: readonly unknown[];
        index: number;
      };

  const active = new Set<object>();
  const stack: MeasureFrame[] = [];

  const pushOrMeasure = (val: unknown): 'ok' | 'max_bytes' | 'invalid' => {
    if (val === null) return addBytes(4) ? 'ok' : 'max_bytes';
    switch (typeof val) {
      case 'boolean':
        return addBytes(val ? 4 : 5) ? 'ok' : 'max_bytes';
      case 'number':
        return addBytes(Number.isFinite(val) ? String(Object.is(val, -0) ? 0 : val).length : 4) ? 'ok' : 'max_bytes';
      case 'string': {
        const len = measureJsonStringLenient(val, totalBytes, maxBytes);
        if (len === undefined) return 'max_bytes';
        totalBytes += len;
        return 'ok';
      }
      case 'object':
        break;
      default:
        return 'invalid';
    }
    if (active.has(val)) return 'invalid';
    if (Array.isArray(val)) {
      if (!addBytes(2)) return 'max_bytes';
      active.add(val);
      stack.push({ kind: 'array', source: val, index: 0 });
      return 'ok';
    }
    try {
      const keys = Object.keys(val as Record<string, unknown>);
      if (!addBytes(2)) return 'max_bytes';
      active.add(val);
      stack.push({ kind: 'object', source: val as Record<string, unknown>, keys, index: 0, emitted: 0 });
      return 'ok';
    } catch {
      return 'invalid';
    }
  };

  const rootStatus = pushOrMeasure(value);
  if (rootStatus !== 'ok') return { ok: false, reason: rootStatus };

  while (stack.length > 0) {
    const frame = stack[stack.length - 1];
    if (frame === undefined) break;

    if (frame.kind === 'object') {
      if (frame.index >= frame.keys.length) {
        active.delete(frame.source);
        stack.pop();
        continue;
      }
      const key = frame.keys[frame.index];
      frame.index += 1;
      if (key === undefined) continue;
      let prop: unknown;
      try {
        prop = frame.source[key];
      } catch {
        return { ok: false, reason: 'invalid' };
      }
      if (prop === undefined || typeof prop === 'function' || typeof prop === 'symbol') {
        continue;
      }
      if (frame.emitted > 0 && !addBytes(1)) return { ok: false, reason: 'max_bytes' };
      frame.emitted += 1;

      const keyLen = measureJsonStringLenient(key, totalBytes, maxBytes);
      if (keyLen === undefined) return { ok: false, reason: 'max_bytes' };
      if (!addBytes(keyLen + 1)) return { ok: false, reason: 'max_bytes' }; // "key":

      const childStatus = pushOrMeasure(prop);
      if (childStatus !== 'ok') return { ok: false, reason: childStatus };
    } else {
      if (frame.index >= frame.source.length) {
        active.delete(frame.source);
        stack.pop();
        continue;
      }
      const idx = frame.index;
      frame.index += 1;
      if (idx > 0 && !addBytes(1)) return { ok: false, reason: 'max_bytes' };
      let item: unknown;
      try {
        item = frame.source[idx];
      } catch {
        return { ok: false, reason: 'invalid' };
      }
      if (item === undefined || typeof item === 'function' || typeof item === 'symbol') {
        if (!addBytes(4)) return { ok: false, reason: 'max_bytes' };
        continue;
      }
      const childStatus = pushOrMeasure(item);
      if (childStatus !== 'ok') return { ok: false, reason: childStatus };
    }
  }

  return { ok: true, bytes: totalBytes };
}
