/** Path grammar and traversal (design 6.5). */
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';

import {
  MAX_PATH_CHARS,
  MAX_PATH_SEGMENTS,
  MAX_WILDCARD_ELEMENTS,
  PathSyntaxError,
  parsePath,
  visitPath,
} from '../../../src/policy/path.ts';
import type { PathResult } from '../../../src/policy/path.ts';

function collect(path: string, root: unknown, maxElements?: number): PathResult[] {
  const results: PathResult[] = [];
  visitPath(
    parsePath(path),
    root,
    (result) => {
      results.push(result);
      return true;
    },
    maxElements,
  );
  return results;
}

const kinds = (path: string, root: unknown): string[] => collect(path, root).map((result) => result.kind);
const value = (found: unknown): PathResult => ({ kind: 'value', value: found });
const key = (name: string) => ({ kind: 'key', key: name });

describe('parsePath', () => {
  it.each([
    ['owner', [key('owner')]],
    ['options.force', [key('options'), key('force')]],
    ['files[0].path', [key('files'), { kind: 'index', index: 0 }, key('path')]],
    ['files[*].path', [key('files'), { kind: 'wildcard' }, key('path')]],
    ['["odd.key"]', [key('odd.key')]],
    ['a["b"]["c]"].d', [key('a'), key('b'), key('c]'), key('d')]],
    ['["\\u0061\\"\\\\"]', [key('a"\\')]],
    ['[""]', [key('')]],
    ['_a-b', [key('_a-b')]],
    ['a[*][*]', [key('a'), { kind: 'wildcard' }, { kind: 'wildcard' }]],
    ['a[9007199254740991]', [key('a'), { kind: 'index', index: Number.MAX_SAFE_INTEGER }]],
  ])('parses %j', (text, segments) => {
    const parsed = parsePath(text);
    expect(parsed.segments).toEqual(segments);
    expect(parsed.text).toBe(text);
    expect(parsed.hasWildcard).toBe(text.includes('[*]'));
    expect(Object.isFrozen(parsed) && Object.isFrozen(parsed.segments)).toBe(true);
  });

  it.each([
    '',
    '.',
    '.a',
    'a.',
    'a..b',
    '$.a',
    '$',
    '[0]',
    '[*]',
    '*',
    'a.*',
    'a.[0]',
    'a[',
    'a[]',
    'a[-1]',
    'a[01]',
    'a[1.0]',
    'a[ 0 ]',
    'a[0:2]',
    'a[0,1]',
    'a[9007199254740992]',
    'a[?(@.b)]',
    "a['b']",
    'a["b]',
    'a["b"',
    'a["b"x]',
    'a["\\x"]',
    'a["\n"]',
    '["\\ud800"]',
    '["a"]b',
    'a b',
    ' a',
    'a\n',
    '1a',
    '-a',
    'caf\u00e9',
  ])('rejects %j', (text) => {
    expect(() => parsePath(text)).toThrow(PathSyntaxError);
  });

  it('limits length and segments', () => {
    expect(() => parsePath('a'.repeat(MAX_PATH_CHARS))).not.toThrow();
    expect(() => parsePath('a'.repeat(MAX_PATH_CHARS + 1))).toThrow(PathSyntaxError);
    expect(parsePath(`a${'[0]'.repeat(MAX_PATH_SEGMENTS - 1)}`).segments).toHaveLength(MAX_PATH_SEGMENTS);
    expect(() => parsePath(`a${'[0]'.repeat(MAX_PATH_SEGMENTS)}`)).toThrow(PathSyntaxError);
  });

  it('throws nothing but PathSyntaxError', () => {
    const grammar = fc.constantFrom('a', '.', '[', ']', '"', '\\', '*', '0', '1', 'u', '\n', '\ud800', '["', '"]');
    const text = fc.oneof(fc.string({ unit: grammar }), fc.string({ unit: 'binary' }), fc.anything());
    fc.assert(
      fc.property(text, (input) => {
        try {
          expect(parsePath(input as string).segments.length).toBeGreaterThan(0);
        } catch (error) {
          expect(error).toBeInstanceOf(PathSyntaxError);
        }
      }),
      { numRuns: 5_000 },
    );
  });

  it('reads back any quoted key', () => {
    fc.assert(
      fc.property(fc.string({ unit: 'binary', maxLength: 40 }), (name) => {
        const quoted = parsePath(`[${JSON.stringify(name)}]`);
        expect(quoted.segments).toEqual([key(name)]);
        expect(collect(quoted.text, Object.fromEntries([[name, 1]]))).toEqual([value(1)]);
      }),
    );
  });
});

describe('visitPath without a wildcard', () => {
  it.each([
    ['a', { a: 1 }, value(1)],
    ['a', { a: null }, value(null)],
    ['a', { a: [] }, value([])],
    ['a.b', { a: { b: 'x' } }, value('x')],
    ['a[1]', { a: [1, 2] }, value(2)],
    ['a', {}, { kind: 'absent' }],
    ['a.b', {}, { kind: 'absent' }],
    ['a.b', { a: {} }, { kind: 'absent' }],
    ['a[1]', { a: [1] }, { kind: 'absent' }],
    ['a.b', { a: null }, { kind: 'wrong_type' }],
    ['a.b', { a: 'x' }, { kind: 'wrong_type' }],
    ['a.b', { a: [] }, { kind: 'wrong_type' }],
    ['a.length', { a: [1] }, { kind: 'wrong_type' }],
    ['a.length', { a: 'xyz' }, { kind: 'wrong_type' }],
    ['a[0]', { a: { 0: 'x' } }, { kind: 'wrong_type' }],
    ['a[0]', { a: 'xyz' }, { kind: 'wrong_type' }],
    ['a["0"]', { a: { 0: 'x' } }, value('x')],
  ])('%s in %j', (path, root, expected) => {
    expect(collect(path, root)).toEqual([expected]);
  });

  it('uses own properties only', () => {
    for (const name of ['constructor', 'toString', 'hasOwnProperty', '__proto__']) {
      expect(kinds(name, {})).toEqual(['absent']);
    }
    expect(collect('__proto__', JSON.parse('{"__proto__": 1}'))).toEqual([value(1)]);
    // An object with inherited values is not plain JSON, so it is unclear and not absent.
    expect(kinds('a', Object.create({ a: 1 }))).toEqual(['wrong_type']);
    expect(kinds('a', new Map([['a', 1]]))).toEqual(['wrong_type']);
    expect(collect('a', Object.assign(Object.create(null) as object, { a: 1 }))).toEqual([value(1)]);
  });

  it('never treats a value that is not JSON as clear', () => {
    for (const odd of [undefined, () => 1, 1n, Symbol('x'), Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(kinds('a', { a: odd })).toEqual(['wrong_type']);
      expect(kinds('a[*]', { a: [odd] })).toEqual(['wrong_type']);
      expect(kinds('a', odd)).toEqual(['wrong_type']);
    }
    const sparse: unknown[] = [];
    sparse[1] = 'x';
    expect(kinds('a[0]', { a: sparse })).toEqual(['wrong_type']);
    expect(kinds('a[*]', { a: sparse })).toEqual(['wrong_type', 'value']);
  });

  it.each([null, undefined, 1, 'x', [], [1]])('root %j is a wrong type', (root) => {
    expect(kinds('a', root)).toEqual(['wrong_type']);
  });
});

describe('visitPath with wildcards', () => {
  it('gives the table of design 6.5', () => {
    const path = 'files[*].path';
    expect(collect(path, {})).toEqual([{ kind: 'absent' }]);
    expect(collect(path, { files: [] })).toEqual([{ kind: 'empty_array' }]);
    expect(collect(path, { files: [{ path: '/work/site/a' }, { other: 1 }] })).toEqual([
      value('/work/site/a'),
      { kind: 'missing_in_element' },
    ]);
    expect(collect(path, { files: 'x' })).toEqual([{ kind: 'wrong_type' }]);
    expect(collect(path, { files: null })).toEqual([{ kind: 'wrong_type' }]);
    expect(collect(path, { files: ['x', null] })).toEqual([{ kind: 'wrong_type' }, { kind: 'wrong_type' }]);
  });

  it('reports absence only before the first wildcard', () => {
    expect(kinds('a.b[*]', {})).toEqual(['absent']);
    expect(kinds('a.b[*]', { a: {} })).toEqual(['absent']);
    expect(kinds('a[0].b[*]', { a: [] })).toEqual(['absent']);
    expect(kinds('a[*].b[*]', { a: [{}] })).toEqual(['missing_in_element']);
    expect(kinds('a[*][0]', { a: [[]] })).toEqual(['missing_in_element']);
  });

  it('applies the empty array result at each level', () => {
    expect(collect('a[*].b[*]', { a: [{ b: [] }, { b: [1, 2] }, {}, { b: 1 }] })).toEqual([
      { kind: 'empty_array' },
      value(1),
      value(2),
      { kind: 'missing_in_element' },
      { kind: 'wrong_type' },
    ]);
  });

  it('stops when the visitor returns false', () => {
    const seen: PathResult[] = [];
    visitPath(parsePath('a[*][*]'), { a: [[1, 2], [3]] }, (result) => {
      seen.push(result);
      return result.kind !== 'value' || result.value !== 2;
    });
    expect(seen).toEqual([value(1), value(2)]);
  });

  it('counts elements over all levels and ends with one limit result', () => {
    // The outer element counts as one, so three more fit.
    expect(collect('a[*][*]', { a: [[1, 2, 3, 4], [5]] }, 4)).toEqual([
      value(1),
      value(2),
      value(3),
      { kind: 'limit' },
    ]);
    expect(kinds('a[*]', { a: new Array(MAX_WILDCARD_ELEMENTS).fill(1) })).not.toContain('limit');
    const over = kinds('a[*]', { a: new Array(MAX_WILDCARD_ELEMENTS + 1).fill(1) });
    expect(over.at(-1)).toBe('limit');
    expect(over).toHaveLength(MAX_WILDCARD_ELEMENTS + 1);
  });

  it('stays bounded when shared arrays multiply', () => {
    let shared: unknown = [1];
    for (let level = 0; level < 20; level += 1) shared = new Array(10).fill(shared);
    expect(kinds(`a${'[*]'.repeat(21)}`, { a: shared }).at(-1)).toBe('limit');
  });

  it('calls the visitor at least once, and exactly once without a wildcard', () => {
    const paths = fc.constantFrom('a', 'a.b', 'a[0]', 'a[*]', 'a[*].b', 'a[*][*]', 'a.b[*].a');
    const json = fc.jsonValue({ maxDepth: 4 });
    const { tree } = fc.letrec<{ tree: unknown }>((tie) => ({
      tree: fc.oneof(
        { maxDepth: 5 },
        json,
        fc.array(tie('tree'), { maxLength: 3 }),
        fc.record({ a: tie('tree'), b: tie('tree') }, { requiredKeys: [] }),
      ),
    }));
    fc.assert(
      fc.property(paths, tree, (path, root) => {
        const results = collect(path, root);
        if (parsePath(path).hasWildcard) expect(results.length).toBeGreaterThan(0);
        else expect(results).toHaveLength(1);
      }),
      { numRuns: 2_000 },
    );
  });
});
