// M0 spike 5 (docs/design.md 6.3 and 8.5): Ajv 2020-12 with RE2JS for `pattern` and
// `patternProperties`, search semantics, no remote $ref, and a cap on expanded $ref nodes.
// This is a spike. The prototype code here is not production code.
import { Ajv2020 } from 'ajv/dist/2020.js';
import type { Options } from 'ajv/dist/core.js';
import type { RegExpEngine, RegExpLike } from 'ajv/dist/types/index.js';
import { RE2JS, RE2JSSyntaxException } from 're2js';
import { Client } from '@modelcontextprotocol/client';
import { AjvJsonSchemaValidator } from '@modelcontextprotocol/client/validators/ajv';
import { afterEach, describe, expect, it, vi } from 'vitest';

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

interface EngineStats {
  compiled: string[];
  tests: number;
}

/** Builds an Ajv RegExpEngine backed by RE2JS with search semantics (`find()`). */
function re2SearchEngine(stats: EngineStats, translate = true): RegExpEngine {
  const build = (pattern: string, _flags: string): RegExpLike => {
    const source = translate ? RE2JS.translateRegExp(pattern) : pattern;
    // No LOOKBEHINDS flag: lookbehind stays disabled (design 6.5).
    const re = RE2JS.compile(source);
    stats.compiled.push(pattern);
    const like = {
      test(input: string): boolean {
        stats.tests += 1;
        return re.matcher(input).find();
      },
      // Ajv uses toString() as the cache key of a compiled pattern.
      toString(): string {
        return `re2:${pattern}`;
      },
    };
    return like;
  };
  // `code` is only used by Ajv standalone code generation, which wicket does not use.
  return Object.assign(build, { code: 'wicketRe2Search' });
}

function makeAjv(stats: EngineStats, extra: Partial<Options> = {}): Ajv2020 {
  return new Ajv2020({
    strict: false,
    allErrors: false,
    code: { regExp: re2SearchEngine(stats) },
    ...extra,
  });
}

function newStats(): EngineStats {
  return { compiled: [], tests: 0 };
}

// Ajv compiles the patterns of the 2020-12 meta-schema through the same engine when it first
// validates a schema. They are RE2-compatible. own() removes them so tests see schema patterns.
const META_PATTERNS = new Set(['^[^#]*#?$', '^[A-Za-z_][-A-Za-z0-9._]*$']);

function own(stats: EngineStats): string[] {
  return stats.compiled.filter((pattern) => !META_PATTERNS.has(pattern));
}

function time<T>(fn: () => T): { value: T; ms: number } {
  const start = performance.now();
  const value = fn();
  return { value, ms: performance.now() - start };
}

describe('spike 5a: search semantics through RE2JS', () => {
  it('pattern searches anywhere and anchors still work', () => {
    const stats = newStats();
    const ajv = makeAjv(stats);
    const unanchored = ajv.compile({ type: 'string', pattern: 'b' });
    expect(unanchored('abc')).toBe(true);
    expect(unanchored('xyz')).toBe(false);
    const anchored = ajv.compile({ type: 'string', pattern: '^b+$' });
    expect(anchored('bbb')).toBe(true);
    expect(anchored('abbb')).toBe(false);
    expect(anchored('bbba')).toBe(false);
    expect(own(stats)).toEqual(['b', '^b+$']);
    expect(stats.compiled).toEqual(expect.arrayContaining([...META_PATTERNS]));
    expect(stats.tests).toBeGreaterThanOrEqual(5);
  });

  it('patternProperties searches property names', () => {
    const stats = newStats();
    const ajv = makeAjv(stats);
    const validate = ajv.compile({
      type: 'object',
      patternProperties: { id: { type: 'number' } },
      additionalProperties: false,
    });
    expect(validate({ user_id_x: 1 })).toBe(true);
    expect(validate({ user_id_x: 'no' })).toBe(false);
    expect(validate({ name: 1 })).toBe(false);
    // Ajv calls the engine once for patternProperties and again for the additionalProperties check.
    expect(own(stats)).toEqual(['id', 'id']);
  });

  it('$data patterns are not compiled at schema time (record only)', () => {
    // With $data, Ajv calls the engine at validation time inside try/catch and maps a throw to
    // "invalid". wicket should not enable $data for upstream schemas.
    const stats = newStats();
    const ajv = makeAjv(stats, { $data: true });
    const validate = ajv.compile({
      type: 'object',
      properties: { p: { type: 'string' }, v: { type: 'string', pattern: { $data: '1/p' } } },
    });
    expect(own(stats)).toEqual([]);
    expect(validate({ p: '^a', v: 'abc' })).toBe(true);
    expect(validate({ p: '(a)\\1', v: 'aa' })).toBe(false);
  });
});

describe('spike 5b: catastrophic patterns stay linear', () => {
  const evil = '^(a+)+$';
  const input = `${'a'.repeat(50)}b`;
  const longInput = `${'a'.repeat(65_536)}b`;

  it('pattern', () => {
    const ajv = makeAjv(newStats());
    const validate = ajv.compile({ type: 'string', pattern: evil });
    const short = time(() => validate(input));
    const long = time(() => validate(longInput));
    expect(short.value).toBe(false);
    expect(long.value).toBe(false);
    expect(short.ms).toBeLessThan(250);
    expect(long.ms).toBeLessThan(2_000);
    console.info(`[spike5] pattern ${evil}: 51 chars ${short.ms.toFixed(2)} ms, 64 KiB ${long.ms.toFixed(2)} ms`);
  });

  it('patternProperties', () => {
    const ajv = makeAjv(newStats());
    const validate = ajv.compile({
      type: 'object',
      patternProperties: { [evil]: { type: 'number' } },
      additionalProperties: false,
    });
    const short = time(() => validate({ [input]: 1 }));
    const long = time(() => validate({ [longInput]: 1 }));
    expect(short.value).toBe(false);
    expect(long.value).toBe(false);
    expect(short.ms).toBeLessThan(250);
    expect(long.ms).toBeLessThan(2_000);
    console.info(`[spike5] patternProperties ${evil}: ${short.ms.toFixed(2)} ms, 64 KiB key ${long.ms.toFixed(2)} ms`);
  });
});

describe('spike 5c: unsupported patterns fail at compile time', () => {
  const unsupported = ['(a)\\1', '(?=a)', '(?!a)', '(?<=a)b', '(?<!a)b', '\\p{Letter}'];

  for (const pattern of unsupported) {
    it(`pattern ${pattern}`, () => {
      const ajv = makeAjv(newStats());
      expect(() => ajv.compile({ type: 'string', pattern })).toThrow(RE2JSSyntaxException);
    });
    it(`patternProperties ${pattern}`, () => {
      const ajv = makeAjv(newStats());
      expect(() => ajv.compile({ type: 'object', patternProperties: { [pattern]: {} } })).toThrow(RE2JSSyntaxException);
    });
  }

  it('a nested unsupported pattern also fails the whole compile', () => {
    const ajv = makeAjv(newStats());
    const schema = {
      type: 'object',
      properties: { a: { type: 'array', items: { type: 'string', pattern: '(x)\\1' } } },
    };
    expect(() => ajv.compile(schema)).toThrow(RE2JSSyntaxException);
  });
});

describe('spike 5d: remote $ref is never fetched', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('compile fails with a missing-ref error and makes no request', () => {
    const fetchSpy = vi.fn(() => Promise.reject(new Error('network disabled in spike')));
    vi.stubGlobal('fetch', fetchSpy);
    const ajv = makeAjv(newStats());
    const schema = { type: 'object', properties: { a: { $ref: 'https://example.invalid/schema.json' } } };
    expect(() => ajv.compile(schema)).toThrow(/can't resolve reference/);
    // compileAsync without a loadSchema option also refuses.
    expect(() => makeAjv(newStats()).compileAsync(schema)).toThrow(/options.loadSchema should be a function/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

// Prototype: counts nodes after local $ref expansion. Cycles are counted once and not expanded
// (Ajv compiles a recursive $ref as a function call, so a cycle does not multiply work at compile
// time). A DAG of refs is expanded fully, which is what a billion laughs schema relies on.
interface ExpansionResult {
  nodes: number;
  exceeded: boolean;
  unsupported?: string;
}

function resolvePointer(root: Json, ref: string): Json | undefined {
  if (ref === '#') return root;
  if (!ref.startsWith('#/')) return undefined;
  let current: Json | undefined = root;
  for (const raw of ref.slice(2).split('/')) {
    const key = decodeURIComponent(raw).replace(/~1/g, '/').replace(/~0/g, '~');
    if (current === null || typeof current !== 'object') return undefined;
    if (Array.isArray(current)) {
      if (!/^(0|[1-9][0-9]*)$/.test(key)) return undefined;
      current = current[Number(key)];
    } else {
      current = Object.hasOwn(current, key) ? current[key] : undefined;
    }
    if (current === undefined) return undefined;
  }
  return current;
}

function countExpandedNodes(root: Json, cap: number): ExpansionResult {
  type Frame = { kind: 'enter'; value: Json } | { kind: 'exit'; ref: string };
  const stack: Frame[] = [{ kind: 'enter', value: root }];
  const activeRefs = new Map<string, number>();
  let nodes = 0;
  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) break;
    if (frame.kind === 'exit') {
      const count = activeRefs.get(frame.ref) ?? 0;
      if (count <= 1) activeRefs.delete(frame.ref);
      else activeRefs.set(frame.ref, count - 1);
      continue;
    }
    nodes += 1;
    if (nodes > cap) return { nodes, exceeded: true };
    const value = frame.value;
    if (value === null || typeof value !== 'object') continue;
    if (Array.isArray(value)) {
      for (const item of value) stack.push({ kind: 'enter', value: item });
      continue;
    }
    for (const [key, child] of Object.entries(value)) {
      if (key === '$ref' && typeof child === 'string') {
        if (!child.startsWith('#')) return { nodes, exceeded: false, unsupported: `non-local $ref ${child}` };
        if (activeRefs.has(child)) continue;
        const target = resolvePointer(root, child);
        if (target === undefined) return { nodes, exceeded: false, unsupported: `unresolvable $ref ${child}` };
        activeRefs.set(child, 1);
        stack.push({ kind: 'exit', ref: child });
        stack.push({ kind: 'enter', value: target });
        continue;
      }
      stack.push({ kind: 'enter', value: child });
    }
  }
  return { nodes, exceeded: false };
}

function billionLaughs(levels: number, fanout: number): { [key: string]: Json } {
  const defs: Record<string, Json> = { l0: { type: 'string', minLength: 1 } };
  for (let i = 1; i <= levels; i += 1) {
    defs[`l${i}`] = { anyOf: Array.from({ length: fanout }, () => ({ $ref: `#/$defs/l${i - 1}` })) };
  }
  return { $defs: defs, $ref: `#/$defs/l${levels}` };
}

describe('spike 5e: local $ref expansion cap', () => {
  const CAP = 10_000;

  it('a billion laughs schema exceeds the cap quickly', () => {
    const schema = billionLaughs(9, 10);
    expect(JSON.stringify(schema).length).toBeLessThan(5_000);
    const { value, ms } = time(() => countExpandedNodes(schema, CAP));
    expect(value.exceeded).toBe(true);
    expect(ms).toBeLessThan(100);
    console.info(
      `[spike5] billion laughs ${JSON.stringify(schema).length} bytes: cap hit after ${value.nodes} nodes in ${ms.toFixed(2)} ms`,
    );
  });

  it('a normal schema with shared and recursive refs stays under the cap', () => {
    const schema: Json = {
      $defs: {
        address: { type: 'object', properties: { street: { type: 'string' }, zip: { type: 'string' } } },
        tree: {
          type: 'object',
          properties: { value: { type: 'number' }, children: { type: 'array', items: { $ref: '#/$defs/tree' } } },
        },
      },
      type: 'object',
      properties: {
        home: { $ref: '#/$defs/address' },
        work: { $ref: '#/$defs/address' },
        tree: { $ref: '#/$defs/tree' },
      },
      required: ['home'],
    };
    const result = countExpandedNodes(schema, CAP);
    expect(result.exceeded).toBe(false);
    expect(result.unsupported).toBeUndefined();
    expect(result.nodes).toBeLessThan(200);
    // Ajv compiles the same schema without trouble.
    expect(makeAjv(newStats()).compile(schema)({ home: { street: 'x' } })).toBe(true);
  });

  it('a remote $ref is reported as unsupported by the counter', () => {
    expect(countExpandedNodes({ $ref: 'https://example.invalid/x' }, CAP).unsupported).toMatch(/non-local/);
  });

  it('Ajv compiles a billion laughs schema fast, but validation grows about 10x per level', () => {
    const compile = time(() => makeAjv(newStats()).compile(billionLaughs(9, 10)));
    expect(compile.ms).toBeLessThan(2_000);
    // Validation is exponential in the number of levels, even for valid data, because Ajv 2020
    // evaluates every anyOf branch. Levels 4 and 5 keep the test fast. Level 9 is not run.
    const measure = (levels: number): { valid: number; invalid: number } => {
      const validate = makeAjv(newStats()).compile(billionLaughs(levels, 10));
      validate('warm');
      const valid = time(() => validate('ok'));
      const invalid = time(() => validate(5));
      expect(valid.value).toBe(true);
      expect(invalid.value).toBe(false);
      return { valid: valid.ms, invalid: invalid.ms };
    };
    const l4 = measure(4);
    const l5 = measure(5);
    expect(l5.invalid).toBeGreaterThan(l4.invalid * 3);
    console.info(
      `[spike5] Ajv billion laughs: compile(9 levels) ${compile.ms.toFixed(1)} ms; ` +
        `validate valid/invalid L4 ${l4.valid.toFixed(1)}/${l4.invalid.toFixed(1)} ms, ` +
        `L5 ${l5.valid.toFixed(1)}/${l5.invalid.toFixed(1)} ms`,
    );
  });
});

describe('spike 5f: records', () => {
  it('uniqueItems cost: scalar items use a hash, object items use pairwise deep equality', () => {
    const ajv = makeAjv(newStats());
    const scalar = ajv.compile({ type: 'array', items: { type: 'integer' }, uniqueItems: true });
    const objects = ajv.compile({ type: 'array', uniqueItems: true });
    const n = 2_000;
    const ints = Array.from({ length: n }, (_, i) => i);
    const objs = Array.from({ length: n }, (_, i) => ({ k: i }));
    const a = time(() => scalar(ints));
    const b = time(() => objects(objs));
    expect(a.value).toBe(true);
    expect(b.value).toBe(true);
    console.info(
      `[spike5] uniqueItems n=${n}: integers ${a.ms.toFixed(2)} ms, untyped objects ${b.ms.toFixed(2)} ms (n^2/2 = ${(n * n) / 2} comparisons)`,
    );
  });

  it('ECMA-262 vs RE2 syntax differences, raw and through translateRegExp', () => {
    const rows: [string, string, boolean | 'error', boolean | 'error'][] = [
      // [pattern, input, raw RE2JS find(), translated find()]
      ['\\d', '\u0663', false, false],
      ['\\s', '\u00a0', false, true],
      ['.', '\r', true, true],
      ['\\u0041', 'A', 'error', true],
      ['\\u{1F600}', '\u{1F600}', 'error', true],
      ['\\p{L}', '\u00e9', true, true],
      ['\\p{Letter}', '\u00e9', 'error', 'error'],
      ['(?<n>a)', 'a', true, true],
      ['[^]', 'x', 'error', true],
      ['\\cA', '\u0001', 'error', true],
      ['\\Z', 'Z', 'error', true],
      ['\\k<n>', 'k<n>', 'error', true],
    ];
    const run = (source: () => string, input: string): boolean | 'error' => {
      try {
        return RE2JS.compile(source()).matcher(input).find();
      } catch {
        return 'error';
      }
    };
    for (const [pattern, input, raw, translated] of rows) {
      expect([pattern, run(() => pattern, input)]).toEqual([pattern, raw]);
      expect([pattern, run(() => RE2JS.translateRegExp(pattern), input)]).toEqual([pattern, translated]);
    }
    // Ajv passes flags "u" by default (unicodeRegExp: true). The engine ignores them.
    let flags = '';
    const probe: RegExpEngine = Object.assign(
      (pattern: string, u: string): RegExpLike => {
        flags = u;
        const re = RE2JS.compile(pattern);
        return { test: (s: string) => re.matcher(s).find() };
      },
      { code: 'probe' },
    );
    new Ajv2020({ code: { regExp: probe } }).compile({ type: 'string', pattern: 'a' });
    expect(flags).toBe('u');
  });

  it('without translateRegExp an ECMA escape like \\u0041 quarantines the tool', () => {
    const ajv = new Ajv2020({ strict: false, code: { regExp: re2SearchEngine(newStats(), false) } });
    expect(() => ajv.compile({ type: 'string', pattern: '^\\u0041$' })).toThrow(RE2JSSyntaxException);
  });
});

describe('spike 5g: the SDK client accepts the same Ajv instance', () => {
  it('Client takes an AjvJsonSchemaValidator built on the RE2JS-backed Ajv', () => {
    const stats = newStats();
    const ajv = makeAjv(stats);
    const validator = new AjvJsonSchemaValidator(ajv);
    const client = new Client({ name: 'spike', version: '0.0.0' }, { jsonSchemaValidator: validator });
    expect(Reflect.get(client, '_jsonSchemaValidator')).toBe(validator);

    const outputSchema = {
      type: 'object',
      properties: { id: { type: 'string', pattern: '^(a+)+$' } },
      patternProperties: { '^x-': { type: 'number' } },
    } as const;
    const check = validator.getValidator<{ id: string }>(outputSchema);
    expect(own(stats)).toEqual(['^(a+)+$', '^x-']);
    const slow = time(() => check({ id: `${'a'.repeat(5_000)}b` }));
    expect(slow.value.valid).toBe(false);
    expect(slow.ms).toBeLessThan(500);
    expect(check({ id: 'aaa', 'x-n': 1 }).valid).toBe(true);
    expect(check({ id: 'aaa', 'x-n': 'no' }).valid).toBe(false);
    // An unsupported pattern throws from getValidator. The client maps that to a compile error.
    expect(() => validator.getValidator({ type: 'string', pattern: '(?=a)' })).toThrow(RE2JSSyntaxException);
  });
});
