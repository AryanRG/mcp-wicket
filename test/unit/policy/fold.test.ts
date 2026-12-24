/** Case folding and unclear text (design 6.5). */
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';

import { foldMarked, foldText, isUnclearText } from '../../../src/policy/fold.ts';
import { compileGlob, compileMarkedGlob, fullMatch } from '../../../src/policy/safe-regex.ts';

const isSurrogate = (codePoint: number): boolean => codePoint >= 0xd800 && codePoint <= 0xdfff;

describe('foldText', () => {
  it.each([
    ['MAIN', 'main'],
    ['\uff2d\uff21\uff29\uff2e', 'main'],
    ['\u212aelvin', 'kelvin'],
    ['mi\u017f\u017fion', 'mission'],
    ['stra\u00dfe', 'STRASSE'],
    ['\u1e9e', 'ss'],
    ['\ufb01le', 'FILE'],
    ['e\u0301', '\u00c9'],
    ['\u039f\u0394\u039f\u03a3', '\u03bf\u03b4\u03bf\u03c2'],
    ['\ud835\udc0c\ud835\udc00\ud835\udc08\ud835\udc0d', 'main'],
  ])('%j and %j fold together', (a, b) => {
    expect(foldText(a)).toBe(foldText(b));
  });

  it('keeps lookalike letters from other scripts apart', () => {
    expect(foldText('m\u0430in')).not.toBe(foldText('main'));
  });

  it('does not depend on context for sigma', () => {
    expect(foldText('\u03a3')).toBe('\u03c3');
    expect(foldText('\u03b1\u03a3')).toBe('\u03b1\u03c3');
    expect(foldText('\u03b1\u03a3\u03b1')).toBe('\u03b1\u03c3\u03b1');
  });

  it('is idempotent and joins upper and lower case for every code point', () => {
    const unstable: string[] = [];
    const split: string[] = [];
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      if (isSurrogate(codePoint)) continue;
      const character = String.fromCodePoint(codePoint);
      const folded = foldText(character);
      if (foldText(folded) !== folded) unstable.push(codePoint.toString(16));
      if (foldText(character.toUpperCase()) !== folded) split.push(`upper ${codePoint.toString(16)}`);
      // U+0130 lowercases to i with a combining dot, which must also fold to the same text.
      if (foldText(character.toLowerCase()) !== folded) split.push(`lower ${codePoint.toString(16)}`);
    }
    expect(unstable).toEqual([]);
    expect(split).toEqual([]);
  });

  it('is idempotent on random strings', () => {
    const interesting = fc.constantFrom(
      ...['\u0345', '\u0301', '\u0307', '\u0130', '\u0131', '\u00df', '\u03a3', '\u1fb3', '\ufdfa', '\u2100', 'A', 'e'],
    );
    const unit = fc.oneof(interesting, fc.string({ unit: 'binary', minLength: 1, maxLength: 1 }));
    fc.assert(
      fc.property(fc.array(unit, { maxLength: 20 }), (parts) => {
        const folded = foldText(parts.join(''));
        expect(foldText(folded)).toBe(folded);
      }),
      { numRuns: 5_000 },
    );
  });
});

describe('isUnclearText', () => {
  it.each([
    ['zero-width space', 0x200b],
    ['zero-width joiner', 0x200d],
    ['word joiner', 0x2060],
    ['byte order mark', 0xfeff],
    ['soft hyphen', 0xad],
    ['left-to-right mark', 0x200e],
    ['Arabic letter mark', 0x61c],
    ['right-to-left override', 0x202e],
    ['isolate', 0x2066],
    ['pop isolate', 0x2069],
    ['tag space', 0xe0020],
    ['tag range start', 0xe0000],
    ['cancel tag', 0xe007f],
    ['variation selector', 0xfe0f],
    ['Hangul filler', 0x3164],
    ['Mongolian vowel separator', 0x180e],
    ['lone high surrogate', 0xd800],
    ['lone low surrogate', 0xdfff],
  ])('reports a %s', (_name, codePoint) => {
    expect(isUnclearText(`ma${String.fromCodePoint(codePoint)}in`)).toBe(true);
  });

  it.each(['', 'main', 'a b\n\t', 'caf\u00e9', 'e\u0301', '\u65e5\u672c\u8a9e', '\u{1f600}', 'm\u0430in'])(
    'accepts %j',
    (text) => {
      expect(isUnclearText(text)).toBe(false);
    },
  );

  it('reports more than 30 combining marks in a row', () => {
    expect(isUnclearText(`a${'\u0301'.repeat(30)}`)).toBe(false);
    expect(isUnclearText(`a${'\u0301'.repeat(31)}`)).toBe(true);
  });

  it('reports a hostile run of marks quickly, and folding clear text stays quick', () => {
    const start = performance.now();
    expect(isUnclearText('\u0315\u0300'.repeat(500_000))).toBe(true);
    const clear = `a${'\u0315\u0300'.repeat(15)}`.repeat(2_000);
    expect(isUnclearText(clear)).toBe(false);
    foldText(clear);
    expect(performance.now() - start).toBeLessThan(1_000);
  });
});

describe('foldMarked with compileMarkedGlob', () => {
  const matches = (glob: string, text: string): boolean =>
    [...foldMarked(text).composed, foldMarked(text).separate].some(
      (form) => fullMatch(compileMarkedGlob(glob), form) === 'match',
    ) || fullMatch(compileMarkedGlob(glob, true), foldMarked(text).separate) === 'match';

  it.each([
    ['main*', 'MAIN\u2100', true],
    ['main?', 'MAIN\u2100', true],
    ['main?', 'MAIN\u00df', true],
    ['main?', 'MAIN\ufb03', true],
    ['main??', 'MAIN\u00df', true],
    ['main???', 'MAIN\u00df', false],
    ['stra\u00dfe?', 'STRASSE\u00df', true],
    ['strasse*x', 'STRA\u00dfE\u2105X', true],
    ['secret/*', 'SECRET\uff0fkey', true],
    ['**/key', 'A\uff0fKEY', true],
    ['caf\u00e9?', 'CAFE\u0301\u00df', true],
    ['main*', 'MAIN\u0301x', true],
    ['main??', 'MAINE\u0301', true],
    ['\uac00*', '\u1100\u1161\u2100', true],
    ['\u30ac*', '\uff76\uff9e\u2100', true],
    ['e\u0301*', 'E\u0301\u0327x', true],
    ['?/\uac00', '\ufb01/\u1100\u1161', true],
    ['?-\u30ac', '\u00df-\uff76\uff9e', true],
    ['a*\uac00k', 'A\u0301\u1100\u1161K', true],
    ['main*', 'MAIN/x', false],
    ['main?', 'MAIN', false],
    ['main?', 'MAIN/', false],
    ['main?', 'MAIN\ufdd0', true],
    ['main?', 'MAIN\ufdd0\ufdd1', false],
    ['main\ufdd0?', 'MAIN\ufdd0\u00df', true],
    ['main*', 'mai\u00df', false],
  ])('%s on %s: %s', (glob, text, expected) => {
    expect(matches(glob, text)).toBe(expected);
  });

  it('a change of case never hides an exact glob match (property)', () => {
    const letter = fc.constantFrom(
      'a',
      'S',
      's',
      '/',
      '\u00df',
      '\u2100',
      '\uff0f',
      '\ufb01',
      '\u00c9',
      '\u03c2',
      '\u0301',
    );
    const token = fc.oneof(letter, fc.constantFrom('*', '**', '?'));
    fc.assert(
      fc.property(fc.array(token, { maxLength: 8 }), fc.array(letter, { maxLength: 8 }), (tokens, letters) => {
        const glob = tokens.join('');
        const text = letters.join('');
        fc.pre(fullMatch(compileGlob(glob), text) === 'match');
        const swapped = [...text].map((c) => ([...c.toUpperCase()].length === 1 ? c.toUpperCase() : c)).join('');
        expect(matches(glob, text)).toBe(true);
        expect(matches(glob, swapped)).toBe(true);
      }),
      { numRuns: 3000 },
    );
  });
});
