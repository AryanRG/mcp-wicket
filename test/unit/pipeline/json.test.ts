import { describe, expect, it } from 'vitest';

import {
  DEFAULT_MAX_ARGUMENT_DEPTH,
  JsonLimitError,
  measureJsonBytes,
  sanitizeAndFreezeArgs,
} from '../../../src/pipeline/json.ts';

describe('sanitizeAndFreezeArgs (steps 1 and 2)', () => {
  it('deep-copies and deeply freezes plain JSON arguments', () => {
    const nested = { b: [1, { c: 'ok' }, null, true, false] };
    const input = { a: 42, nested };

    const frozen = sanitizeAndFreezeArgs(input);

    expect(frozen).toEqual({ a: 42, nested: { b: [1, { c: 'ok' }, null, true, false] } });
    expect(frozen).not.toBe(input);
    expect(Object.isFrozen(frozen)).toBe(true);
    expect(Object.isFrozen(frozen['nested'])).toBe(true);
    const arr = (frozen['nested'] as Record<string, unknown>)['b'] as unknown[];
    expect(Object.isFrozen(arr)).toBe(true);
    expect(Object.isFrozen(arr[1])).toBe(true);

    // Mutating original input after copy does not affect frozen copy.
    input.a = 999;
    nested.b.push(999);
    expect(frozen['a']).toBe(42);
    expect(arr).toHaveLength(5);
  });

  it('normalizes -0 to 0 and preserves valid surrogate pairs', () => {
    const emoji = '\uD83D\uDE80';
    const frozen = sanitizeAndFreezeArgs({ zero: -0, icon: emoji, [emoji]: 'rocket' });
    expect(Object.is(frozen['zero'], 0)).toBe(true);
    expect(frozen['icon']).toBe(emoji);
    expect(frozen[emoji]).toBe('rocket');
  });

  it('accepts null-prototype plain objects and produces frozen copies', () => {
    const obj = Object.create(null) as Record<string, unknown>;
    obj['key'] = 'value';
    const frozen = sanitizeAndFreezeArgs(obj);
    expect(frozen).toEqual({ key: 'value' });
    expect(Object.isFrozen(frozen)).toBe(true);
  });

  it('rejects non-object top-level arguments', () => {
    for (const bad of [null, undefined, [], 'str', 123, true, () => 1]) {
      expect(() => sanitizeAndFreezeArgs(bad)).toThrow(JsonLimitError);
    }
  });

  it('rejects non-plain objects at root or nested', () => {
    class Custom {
      x = 1;
    }
    for (const bad of [new Date(), new Map(), new Set(), new Custom()]) {
      expect(() => sanitizeAndFreezeArgs(bad)).toThrow(JsonLimitError);
      expect(() => sanitizeAndFreezeArgs({ nested: bad })).toThrow(JsonLimitError);
    }
  });

  it('rejects __proto__ keys at root, nested, and non-enumerable', () => {
    const parsed = JSON.parse('{"__proto__":{"admin":true}}') as unknown;
    expect(() => sanitizeAndFreezeArgs(parsed)).toThrow(/__proto__/);

    const nested = JSON.parse('{"a":{"__proto__":{"polluted":1}}}') as unknown;
    expect(() => sanitizeAndFreezeArgs(nested)).toThrow(/__proto__/);

    const hidden: Record<string, unknown> = { ok: 1 };
    Object.defineProperty(hidden, '__proto__', { value: { evil: true }, enumerable: false });
    expect(() => sanitizeAndFreezeArgs(hidden)).toThrow(/__proto__/);
  });

  it('rejects unpaired UTF-16 high and low surrogates in keys and values', () => {
    const high = String.fromCharCode(0xd800);
    const low = String.fromCharCode(0xdc00);
    expect(() => sanitizeAndFreezeArgs({ s: `bad${high}` })).toThrow(/surrogate/);
    expect(() => sanitizeAndFreezeArgs({ s: `${high}a` })).toThrow(/surrogate/);
    expect(() => sanitizeAndFreezeArgs({ s: `bad${low}` })).toThrow(/surrogate/);
    expect(() => sanitizeAndFreezeArgs({ [`k${high}`]: 'ok' })).toThrow(/surrogate/);
    expect(() => sanitizeAndFreezeArgs({ [`k${low}`]: 'ok' })).toThrow(/surrogate/);
  });

  it('rejects non-finite numbers, unsupported types, sparse arrays, and cycles', () => {
    expect(() => sanitizeAndFreezeArgs({ n: Number.NaN })).toThrow(/non-finite/);
    expect(() => sanitizeAndFreezeArgs({ n: Number.POSITIVE_INFINITY })).toThrow(/non-finite/);
    expect(() => sanitizeAndFreezeArgs({ n: Number.NEGATIVE_INFINITY })).toThrow(/non-finite/);
    expect(() => sanitizeAndFreezeArgs({ u: undefined })).toThrow(/unsupported/);
    expect(() => sanitizeAndFreezeArgs({ f: () => 1 })).toThrow(/unsupported/);
    expect(() => sanitizeAndFreezeArgs({ b: 1n })).toThrow(/unsupported/);

    const sparse = new Array<unknown>(3);
    sparse[0] = 1;
    sparse[2] = 3;
    expect(() => sanitizeAndFreezeArgs({ a: sparse })).toThrow(/sparse/);

    Object.defineProperty(Array.prototype, 1, {
      value: 'polluted',
      configurable: true,
      writable: true,
      enumerable: false,
    });
    try {
      expect(() => sanitizeAndFreezeArgs({ a: sparse })).toThrow(/sparse/);
    } finally {
      delete (Array.prototype as unknown as Record<number, unknown>)[1];
    }

    const cyclic: Record<string, unknown> = {};
    cyclic['self'] = cyclic;
    expect(() => sanitizeAndFreezeArgs(cyclic)).toThrow(/circular/);

    const arrCycle: unknown[] = [];
    arrCycle.push(arrCycle);
    expect(() => sanitizeAndFreezeArgs({ a: arrCycle })).toThrow(/circular/);
  });

  it('handles shared non-cyclic DAG references safely and enforces byte budget', () => {
    const shared = { text: 'hello' };
    const frozen = sanitizeAndFreezeArgs({ a: shared, b: shared });
    expect(frozen).toEqual({ a: { text: 'hello' }, b: { text: 'hello' } });
    expect(frozen['a']).not.toBe(frozen['b']);

    // Exponential DAG bomb must hit max_bytes immediately without OOM.
    let node: Record<string, unknown> = { leaf: 'x'.repeat(200) };
    for (let i = 0; i < 20; i += 1) {
      node = { left: node, right: node };
    }
    expect(() => sanitizeAndFreezeArgs(node, { maxArgumentBytes: 4096 })).toThrow(JsonLimitError);
  });

  it('enforces maxArgumentBytes accurately including UTF-8 multi-byte and JSON escapes', () => {
    // '{"a":"€"}' -> {"a":"€"} is 11 bytes (UTF-8 € is 3 bytes).
    expect(() => sanitizeAndFreezeArgs({ a: '€' }, { maxArgumentBytes: 11 })).not.toThrow();
    expect(() => sanitizeAndFreezeArgs({ a: '€' }, { maxArgumentBytes: 10 })).toThrow(/maximum size/);

    // Control char \u0001 serializes as 6 bytes (\u0001): '{"a":"\u0001"}' = 14 bytes.
    expect(() => sanitizeAndFreezeArgs({ a: '\u0001' }, { maxArgumentBytes: 14 })).not.toThrow();
    expect(() => sanitizeAndFreezeArgs({ a: '\u0001' }, { maxArgumentBytes: 13 })).toThrow(/maximum size/);
  });

  it('enforces maxDepth iteratively without stack overflow on deeply nested input', () => {
    // Build a 5,000-level deep object iteratively.
    let deep: Record<string, unknown> = { leaf: true };
    for (let i = 0; i < 5_000; i += 1) {
      deep = { next: deep };
    }
    let caught: unknown;
    try {
      sanitizeAndFreezeArgs(deep);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(JsonLimitError);
    expect((caught as JsonLimitError).reason).toBe('max_depth');

    // Exact boundary for DEFAULT_MAX_ARGUMENT_DEPTH (32).
    let atLimit: Record<string, unknown> = {};
    for (let i = 0; i < DEFAULT_MAX_ARGUMENT_DEPTH - 1; i += 1) {
      atLimit = { a: atLimit };
    }
    expect(() => sanitizeAndFreezeArgs(atLimit)).not.toThrow();
    const overLimit = { a: atLimit };
    expect(() => sanitizeAndFreezeArgs(overLimit)).toThrow(/nesting depth/);
  });

  it('enforces maxStringLength, maxArrayItems, and maxObjectKeys', () => {
    expect(() => sanitizeAndFreezeArgs({ s: 'a'.repeat(10) }, { maxStringLength: 10 })).not.toThrow();
    expect(() => sanitizeAndFreezeArgs({ s: 'a'.repeat(11) }, { maxStringLength: 10 })).toThrow(/maximum length/);

    expect(() => sanitizeAndFreezeArgs({ a: [1, 2, 3] }, { maxArrayItems: 3 })).not.toThrow();
    expect(() => sanitizeAndFreezeArgs({ a: [1, 2, 3, 4] }, { maxArrayItems: 3 })).toThrow(/items/);

    expect(() => sanitizeAndFreezeArgs({ a: 1, b: 2 }, { maxObjectKeys: 2 })).not.toThrow();
    expect(() => sanitizeAndFreezeArgs({ a: 1, b: 2, c: 3 }, { maxObjectKeys: 2 })).toThrow(/keys/);
  });

  it('handles throwing getters safely as JsonLimitError', () => {
    const hostile = {};
    Object.defineProperty(hostile, 'boom', {
      enumerable: true,
      get() {
        throw new Error('kaboom');
      },
    });
    expect(() => sanitizeAndFreezeArgs(hostile)).toThrow(JsonLimitError);
  });
});

describe('measureJsonBytes (step 12)', () => {
  it('matches Buffer.byteLength(JSON.stringify(v)) for representative JSON values', () => {
    const sample = {
      content: [{ type: 'text', text: 'hello € \uD83D\uDE80 \n \u0007' }],
      structuredContent: { ok: true, count: 123, negZero: -0, empty: null, nested: [1, 2, 3] },
      optionalUndefined: undefined,
    };
    const expected = Buffer.byteLength(JSON.stringify(sample), 'utf8');
    const measured = measureJsonBytes(sample, expected);
    expect(measured).toEqual({ ok: true, bytes: expected });
    expect(measureJsonBytes(sample, expected - 1)).toEqual({ ok: false, reason: 'max_bytes' });
  });

  it('rejects cycles cleanly', () => {
    const cyclic: Record<string, unknown> = {};
    cyclic['self'] = cyclic;
    expect(measureJsonBytes(cyclic, 10_000)).toEqual({ ok: false, reason: 'invalid' });
  });
});
