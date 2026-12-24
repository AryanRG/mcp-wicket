/** RE2JS wrapper, globs and tool selectors (design 6.5). */
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';

import { foldText } from '../../../src/policy/fold.ts';
import {
  MAX_INPUT_BYTES,
  MAX_PATTERN_CHARS,
  PatternError,
  compileFoldedGlob,
  compileGlob,
  compilePolicyRegex,
  compileSearchPattern,
  compileToolSelector,
  fullMatch,
  search,
  selectorMayMatchServer,
  withinInputLimit,
} from '../../../src/policy/safe-regex.ts';

const regex = (pattern: string, input: string): string => fullMatch(compilePolicyRegex(pattern), input);
const glob = (pattern: string, input: string): string => fullMatch(compileGlob(pattern), input);

function errorOf(run: () => unknown): Error {
  try {
    run();
  } catch (error) {
    if (error instanceof Error) return error;
  }
  throw new Error('expected an Error');
}

describe('compilePolicyRegex and fullMatch', () => {
  it.each([
    ['acme', 'acme', 'match'],
    ['acme', 'evil-acme', 'no_match'],
    ['acme', 'acme-evil', 'no_match'],
    ['acme', 'acme\n', 'no_match'],
    ['^acme$', 'acme\n', 'no_match'],
    ['(?m)^acme$', 'acme\nevil', 'no_match'],
    ['a|ab', 'ab', 'match'],
    ['a*?', 'aaa', 'match'],
    ['a.b', 'a\nb', 'no_match'],
    ['(?s)a.b', 'a\nb', 'match'],
    ['main', 'MAIN', 'no_match'],
    ['(?i)main', 'MAIN', 'match'],
    ['', '', 'match'],
    ['', 'a', 'no_match'],
  ])('%j on %j is %s', (pattern, input, expected) => {
    expect(regex(pattern, input)).toBe(expected);
  });

  it.each([
    ['\\u0041+', 'AA'],
    ['\\u{1F600}', '\u{1f600}'],
    ['\\uD83D\\uDE00', '\u{1f600}'],
    ['[\\u0041-\\u0043]', 'B'],
    ['\\cA', '\u0001'],
    ['\\\\\\u0041', '\\A'],
    ['\\Q\\u0041\\E\\u0041', '\\u0041A'],
  ])('translates the ECMAScript escape in %j', (pattern, input) => {
    expect(regex(pattern, input)).toBe('match');
  });

  it('keeps the RE2 meaning of everything else when an escape is translated', () => {
    // translateRegExp would widen \s to all JavaScript white space.
    expect(regex('\\s', '\u00a0')).toBe('no_match');
    expect(regex('\\s\\u0041', '\u00a0A')).toBe('no_match');
    expect(regex('\\s\\u0041', ' A')).toBe('match');
  });

  it.each([
    '\\c1',
    '\\c',
    '[\\c1]',
    '\\u004',
    '\\u{zz}',
    '\\u{110000}',
    '\\xg',
    '\\Z',
    '\\q',
    '\\8',
    '\\k<n>',
    '\\u0041\\Z',
    '\\',
    '[',
    '[]',
    '[^]',
    '(',
    '(a)\\1',
    '(?=a)',
    '(?!a)',
    '(?<=a)b',
    '(?<!a)b',
    '(?:a{1000}){1000}',
  ])('rejects %j', (pattern) => {
    expect(() => compilePolicyRegex(pattern)).toThrow(PatternError);
  });

  it('does not quote the pattern in the message', () => {
    for (const pattern of ['hunter2(', '(?=hunter2)', '\\Zhunter2', '(?<hunter2>a)(?<hunter2>b)']) {
      expect(errorOf(() => compilePolicyRegex(pattern)).message).not.toContain('hunter2');
      expect(errorOf(() => compileSearchPattern(pattern)).message).not.toContain('hunter2');
    }
  });

  it('limits the pattern length', () => {
    const longest = 'a'.repeat(MAX_PATTERN_CHARS);
    for (const compile of [compilePolicyRegex, compileSearchPattern, compileGlob, compileToolSelector]) {
      expect(() => compile(longest)).not.toThrow();
      expect(() => compile(`${longest}a`)).toThrow(PatternError);
      expect(() => compile(undefined as unknown as string)).toThrow(PatternError);
    }
  });

  it('is unclear above the input limit, counted in UTF-8 bytes', () => {
    const any = compilePolicyRegex('(?s).*');
    expect(fullMatch(any, 'a'.repeat(MAX_INPUT_BYTES))).toBe('match');
    expect(fullMatch(any, 'a'.repeat(MAX_INPUT_BYTES + 1))).toBe('unclear');
    expect(fullMatch(any, '\u00e9'.repeat(MAX_INPUT_BYTES / 2))).toBe('match');
    expect(fullMatch(any, `${'\u00e9'.repeat(MAX_INPUT_BYTES / 2)}a`)).toBe('unclear');
    expect(withinInputLimit('\u20ac'.repeat(21_845))).toBe(true);
    expect(withinInputLimit('\u20ac'.repeat(21_846))).toBe(false);
  });

  it('is unclear for a value that is not a string', () => {
    expect(fullMatch(compilePolicyRegex('.*'), 5 as unknown as string)).toBe('unclear');
  });

  it('keeps no state between calls', () => {
    const policy = compilePolicyRegex('a+');
    const find = compileSearchPattern('a');
    for (let i = 0; i < 5; i += 1) {
      expect(fullMatch(policy, 'aaa')).toBe('match');
      expect(fullMatch(policy, 'aab')).toBe('no_match');
      expect(search(find, 'xa')).toBe(true);
      expect(search(find, 'xb')).toBe(false);
    }
  });

  it('runs a catastrophic pattern in linear time', () => {
    const start = performance.now();
    expect(regex('(a+)+', `${'a'.repeat(65_000)}b`)).toBe('no_match');
    expect(performance.now() - start).toBeLessThan(2_000);
  });

  it('agrees with the native engine on simple patterns', () => {
    const atom = fc.constantFrom('a', 'b', '.', '[ab]', '[^a]', 'ab', '\\n', '^', '$');
    const { pattern } = fc.letrec<{ pattern: string }>((tie) => ({
      pattern: fc.oneof(
        { maxDepth: 4 },
        atom,
        fc.tuple(tie('pattern'), tie('pattern')).map(([a, b]) => a + b),
        fc.tuple(tie('pattern'), tie('pattern')).map(([a, b]) => `(?:${a}|${b})`),
        fc.tuple(tie('pattern'), fc.constantFrom('*', '+', '?', '*?', '{1,2}')).map(([a, q]) => `(?:${a})${q}`),
      ),
    }));
    const input = fc.string({ unit: fc.constantFrom('a', 'b', 'c', '\n'), maxLength: 8 });
    fc.assert(
      fc.property(pattern, input, (source, text) => {
        const expected = new RegExp(`^(?:${source})$`).test(text) ? 'match' : 'no_match';
        expect(regex(source, text)).toBe(expected);
      }),
      { numRuns: 2_000 },
    );
  });
});

describe('compileSearchPattern and search', () => {
  it('matches anywhere', () => {
    expect(search(compileSearchPattern('acme'), 'evil-acme-x')).toBe(true);
    expect(search(compileSearchPattern('^acme$'), 'evil-acme')).toBe(false);
  });

  it.each([
    ['^\\u0041$', 'A'],
    ['^\\s$', '\u00a0'],
    ['^\\cA$', '\u0001'],
    ['^\\x41$', 'A'],
    ['^a/b$', 'a/b'],
    ['^\\/$', '/'],
    ['^\\-\\.$', '-.'],
    ['^[^]$', '\n'],
    ['^(?<year>\\d{4})$', '2026'],
    ['^\\p{L}$', '\u00e9'],
  ])('accepts the ECMAScript pattern %j', (pattern, input) => {
    expect(search(compileSearchPattern(pattern), input)).toBe(true);
  });

  it.each([
    '\\c1',
    '\\u004',
    '\\xg',
    '\\Z',
    '\\q',
    '\\8',
    '(a)\\1',
    '(?<n>a)\\k<n>',
    '\\Qa\\E',
    '(?=a)',
    '(?<=a)b',
    '(',
    '\\',
  ])('rejects %j', (pattern) => {
    expect(() => compileSearchPattern(pattern)).toThrow(PatternError);
  });
});

/** Reference matcher. Works on code points, with memoized recursion and no regular expressions. */
function referenceGlob(pattern: string, input: string): boolean {
  const p = [...pattern];
  const s = [...input];
  const memo = new Map<string, boolean>();
  const at = (i: number, j: number): boolean => {
    const key = `${String(i)}:${String(j)}`;
    const known = memo.get(key);
    if (known !== undefined) return known;
    const result = compute(i, j);
    memo.set(key, result);
    return result;
  };
  const compute = (i: number, j: number): boolean => {
    if (i === p.length) return j === s.length;
    if (p[i] === '*') {
      let end = i;
      while (p[end] === '*') end += 1;
      const deep = end - i > 1;
      if (i === 0 && deep && p[end] === '/' && at(end + 1, j)) return true;
      if (at(end, j)) return true;
      // Consume one character and stay on the first star of the run.
      if (j >= s.length || (!deep && s[j] === '/')) return false;
      for (let k = j + 1; k <= s.length; k += 1) {
        if (at(end, k)) return true;
        if (!deep && s[k] === '/') return false;
      }
      return false;
    }
    if (j >= s.length) return false;
    if (p[i] === '?') return s[j] !== '/' && at(i + 1, j + 1);
    return p[i] === s[j] && at(i + 1, j + 1);
  };
  return at(0, 0);
}

describe('compileGlob', () => {
  it.each([
    ['*', 'a', 'match'],
    ['*', '', 'match'],
    ['*', 'a/b', 'no_match'],
    ['*', 'a\nb', 'match'],
    ['**', 'a/b\nc', 'match'],
    ['a/*', 'a/b/c', 'no_match'],
    ['a/**', 'a/b/c', 'match'],
    ['a/**', 'a', 'no_match'],
    ['a/**/b', 'a/b', 'no_match'],
    ['a/**/b', 'a/x/y/b', 'match'],
    ['**/.env*', '.env', 'match'],
    ['**/.env*', 'x/y/.env.local', 'match'],
    ['**/.env*', 'x.env', 'no_match'],
    ['***/a', 'a', 'match'],
    ['*/a', 'a', 'no_match'],
    ['x**/a', 'x/a', 'match'],
    ['?', '/', 'no_match'],
    ['?', '\u{1f600}', 'match'],
    ['?', '\n', 'match'],
    ['?', '', 'no_match'],
    ['a.b', 'axb', 'no_match'],
    ['[ab]', 'a', 'no_match'],
    ['[ab]', '[ab]', 'match'],
    ['{a,b}', '{a,b}', 'match'],
    ['a\\*', 'a\\x', 'match'],
    ['a\\*', 'a*', 'no_match'],
    ['(a|b)+^$', '(a|b)+^$', 'match'],
    ['release', 'release-x', 'no_match'],
    ['', '', 'match'],
    ['', 'a', 'no_match'],
  ])('%j on %j is %s', (pattern, input, expected) => {
    expect(glob(pattern, input)).toBe(expected);
  });

  it('agrees with the reference matcher', () => {
    const units = ['a', 'b', '/', '.', '[', ']', '\\', '\n', '\u{1f600}', '+', '$'];
    const patterns = fc.string({ unit: fc.constantFrom(...units, '*', '*', '*', '**', '**/', '?'), maxLength: 10 });
    const inputs = fc.string({ unit: fc.constantFrom(...units), maxLength: 10 });
    fc.assert(
      fc.property(patterns, inputs, (pattern, input) => {
        expect(glob(pattern, input)).toBe(referenceGlob(pattern, input) ? 'match' : 'no_match');
      }),
      { numRuns: 5_000 },
    );
  });

  it('agrees with the reference matcher on inputs derived from the glob', () => {
    const part = fc.oneof(
      fc.constantFrom('a', 'b', '/', '.').map((text) => [text, text] as const),
      fc.constantFrom('', 'a', 'ab', 'a/b', '/').map((text) => ['*', text] as const),
      fc.constantFrom('', 'a', 'a/b', '/').map((text) => ['**', text] as const),
      fc.constantFrom('a', '/').map((text) => ['?', text] as const),
    );
    fc.assert(
      fc.property(fc.array(part, { maxLength: 8 }), (parts) => {
        const pattern = parts.map(([p]) => p).join('');
        const input = parts.map(([, s]) => s).join('');
        expect(glob(pattern, input)).toBe(referenceGlob(pattern, input) ? 'match' : 'no_match');
      }),
      { numRuns: 5_000 },
    );
  });

  it('matches any text without wildcards literally', () => {
    fc.assert(
      fc.property(fc.string({ unit: 'binary', maxLength: 30 }), (text) => {
        fc.pre(!/[*?]/.test(text));
        expect(glob(text, text)).toBe('match');
        expect(glob(text, `${text}x`)).toBe('no_match');
      }),
      { numRuns: 1_000 },
    );
  });
});

describe('compileFoldedGlob', () => {
  it('folds the literal parts', () => {
    const pattern = compileFoldedGlob('Release/*-FINAL', foldText);
    expect(fullMatch(pattern, foldText('RELEASE/x-final'))).toBe('match');
    expect(fullMatch(pattern, foldText('release/x/y-final'))).toBe('no_match');
  });

  it('never creates a wildcard by folding', () => {
    // Fullwidth asterisk and question mark fold to * and ?.
    const pattern = compileFoldedGlob('a\uff0a\uff1f', foldText);
    expect(fullMatch(pattern, 'a*?')).toBe('match');
    expect(fullMatch(pattern, 'axyz')).toBe('no_match');
  });
});

describe('compileToolSelector', () => {
  it.each([
    ['github.get_*', 'github.get_issue', 'match'],
    ['github.get_*', 'github.GET_issue', 'no_match'],
    ['github.get_*', 'github.get_', 'match'],
    ['github.get_issue', 'githubxget_issue', 'no_match'],
    ['*.delete_*', 'github.delete_repo', 'match'],
    ['*', 'github.a.b', 'match'],
    ['**', 'github.a', 'match'],
    ['git?ub.x', 'github.x', 'match'],
  ])('%j on %j is %s', (selector, tool, expected) => {
    expect(fullMatch(compileToolSelector(selector), tool)).toBe(expected);
  });

  it.each(['', ' github.x', 'github.x ', 'github.x\n', 'github/x', 'github.[ab]', 'github.\u0261et', '{a,b}'])(
    'rejects %j',
    (selector) => {
      expect(() => compileToolSelector(selector)).toThrow(PatternError);
      expect(() => selectorMayMatchServer(selector, 'github')).toThrow(PatternError);
    },
  );
});

describe('selectorMayMatchServer', () => {
  it.each([
    ['files.read_file', 'files', true],
    ['files.read_file', 'file', false],
    ['files.*', 'files', true],
    ['files.', 'files', false],
    ['files', 'files', false],
    ['files*', 'files', true],
    ['file*', 'files', true],
    ['*.query', 'files', true],
    ['*', 'files', true],
    ['?????.?', 'files', true],
    ['??????', 'files', false],
    ['github.*', 'files', false],
    ['f*.s.x', 'files', true],
    ['Files.*', 'files', false],
  ])('%j and %j: %s', (selector, server, expected) => {
    expect(selectorMayMatchServer(selector, server)).toBe(expected);
  });

  it('agrees with brute force', () => {
    // A selector over {a, ., *, ?} cannot tell other tool characters apart, so b stands for them.
    // A shortest matching tool name is never longer than the selector.
    const names: string[] = [];
    let last = [''];
    for (let length = 1; length <= 5; length += 1) {
      last = last.flatMap((name) => ['a', 'b', '.'].map((character) => name + character));
      names.push(...last);
    }
    const selectors = fc.string({ unit: fc.constantFrom('a', '.', '*', '?'), minLength: 1, maxLength: 5 });
    fc.assert(
      fc.property(selectors, fc.constantFrom('a', 'aa', 'ab', 'b', 'a-a'), (selector, server) => {
        const compiled = compileToolSelector(selector);
        const expected = names.some((name) => fullMatch(compiled, `${server}.${name}`) === 'match');
        expect(selectorMayMatchServer(selector, server)).toBe(expected);
      }),
      { numRuns: 1_000 },
    );
  });
});
