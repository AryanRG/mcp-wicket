/** Case and Unicode tricks against denylists and allowlists (design 6.5, "Case and Unicode"). */
import { describe, it } from 'vitest';

import { decisionFor, GRANTS, RESTRICTIONS, singleRule, usePolicies } from './support.ts';
import type { Effect } from './support.ts';

const policies = usePolicies();

async function check(effect: Effect, operator: string, values: readonly string[], holds: boolean): Promise<void> {
  const opened = await policies.open(singleRule(effect, [`{ path: branch, ${operator} }`]));
  for (const branch of values) await opened.expectDecision(decisionFor(effect, holds), { branch });
}

/** Other spellings of `main`. */
const MAIN: readonly (readonly [string, string])[] = [
  ['upper case', 'MAIN'],
  ['mixed case', 'mAiN'],
  ['fullwidth', '\uff4d\uff41\uff49\uff4e'],
  ['fullwidth upper case', '\uff2d\uff21\uff29\uff2e'],
  ['mathematical bold', '\u{1d426}\u{1d41a}\u{1d422}\u{1d427}'],
  ['circled', '\u24dc\u24d0\u24d8\u24dd'],
  ['dotless i', 'ma\u0131n'],
];

/** Text that a reader sees as `main`, but that a comparison does not. */
const UNCLEAR: readonly (readonly [string, string])[] = [
  ['zero-width space', 'ma\u200bin'],
  ['zero-width non-joiner', 'main\u200c'],
  ['zero-width joiner', '\u200dmain'],
  ['word joiner', 'ma\u2060in'],
  ['byte order mark', '\ufeffmain'],
  ['soft hyphen', 'ma\u00adin'],
  ['variation selector', 'main\ufe0f'],
  ['Hangul filler', 'main\u3164'],
  ['right-to-left override', '\u202eniam'],
  ['isolate', '\u2066main\u2069'],
  ['left-to-right mark', 'main\u200e'],
  ['Arabic letter mark', 'main\u061c'],
  ['tag characters', 'main\u{e0061}\u{e007f}'],
  ['language tag', '\u{e0001}main'],
  ['lone high surrogate', 'main\ud800'],
  ['lone low surrogate', '\udc00main'],
  ['swapped surrogates', '\udc00\ud800'],
  ['long run of combining marks', `main${'\u0301'.repeat(31)}`],
];

describe('other spellings of a listed name', () => {
  describe.each(MAIN)('%s', (_name, value) => {
    it('are caught by deny and confirm', async () => {
      for (const effect of RESTRICTIONS) {
        for (const operator of ['equals: main', 'in: [x, main]', 'glob: "ma*"', 'glob: "main"', 'equals: MAIN']) {
          await check(effect, operator, [value], true);
        }
      }
    });

    it('do not pass a negated allow or require', async () => {
      for (const effect of GRANTS) {
        for (const operator of ['not_equals: main', 'not_in: [x, main]', 'not_glob: "ma*"']) {
          await check(effect, operator, [value], false);
        }
      }
    });

    it('do not pass an exact allow or require', async () => {
      for (const effect of GRANTS) {
        for (const operator of ['equals: main', 'in: [x, main]', 'glob: "main"', 'regex: "main"']) {
          await check(effect, operator, [value], false);
        }
      }
    });

    it('do not escape a deny or confirm that lists the safe name', async () => {
      for (const effect of RESTRICTIONS) {
        for (const operator of ['not_equals: main', 'not_in: [main]', 'not_glob: main']) {
          await check(effect, operator, [value], true);
        }
      }
    });
  });
});

describe('unclear text', () => {
  const operators = [
    'equals: main',
    'not_equals: dev',
    'in: [main]',
    'not_in: [dev]',
    'glob: "**"',
    'not_glob: dev',
    'regex: "(?s).*"',
    'not_regex: dev',
  ];
  it.each(UNCLEAR)('%s never grants and always restricts', async (_name, value) => {
    for (const operator of operators) {
      for (const effect of GRANTS) await check(effect, operator, [value], false);
      for (const effect of RESTRICTIONS) await check(effect, operator, [value], true);
    }
  });
});

describe('letters with special case rules', () => {
  it.each([
    ['Kelvin sign', 'kube', ['\u212aube', 'KUBE']],
    ['long s', 'secret', ['\u017fecret', 'SECRET']],
    ['sharp s', 'strasse', ['stra\u00dfe', 'STRASSE', 'STRA\u1e9eE']],
    ['sharp s in the config', 'stra\u00dfe', ['strasse', 'STRASSE', 'stra\u1e9ee']],
    ['ligature', 'office', ['o\ufb03ce', 'O\ufb03CE', 'OFFICE']],
    ['final sigma', '\u03bf\u03b4\u03bf\u03c2', ['\u039f\u0394\u039f\u03a3', '\u03bf\u03b4\u03bf\u03c3']],
    ['decomposed accent', 'caf\u00e9', ['cafe\u0301', 'CAFE\u0301', 'CAF\u00c9']],
  ])('%s', async (_name, listed, values) => {
    for (const operator of [`equals: "${listed}"`, `in: ["${listed}"]`, `glob: "${listed}"`]) {
      for (const effect of RESTRICTIONS) await check(effect, operator, values, true);
      for (const effect of GRANTS) await check(effect, operator, values, false);
    }
    for (const operator of [`not_equals: "${listed}"`, `not_in: ["${listed}"]`, `not_glob: "${listed}"`]) {
      for (const effect of GRANTS) await check(effect, operator, values, false);
    }
  });
});

describe('characters that NFKC turns into a slash or into wildcards', () => {
  // U+2100 becomes "a/c", U+2105 becomes "c/o", U+FF0F becomes "/".
  it('a slash that appears only after folding does not hide the exact match', async () => {
    for (const effect of RESTRICTIONS) {
      await check(effect, 'glob: "main*"', ['main\u2100', 'main\u2105', 'main\uff0f'], true);
      await check(effect, 'glob: "main?"', ['main\u2100', 'main\uff0f', 'main\u00df'], true);
    }
    for (const effect of GRANTS) {
      await check(effect, 'not_glob: "main*"', ['main\u2100', 'main\u2105', 'main\uff0f'], false);
      await check(effect, 'not_glob: "main?"', ['main\u2100', 'main\uff0f', 'main\u00df'], false);
    }
  });

  it('upper case together with such a character does not hide the match', async () => {
    // `main*` catches "main\u2100" as written, so it must catch "MAIN\u2100" too.
    for (const effect of RESTRICTIONS) {
      await check(effect, 'glob: "main*"', ['MAIN\u2100', 'MAIN\u2105', 'MAIN\uff0f'], true);
    }
    for (const effect of GRANTS) {
      await check(effect, 'not_glob: "main*"', ['MAIN\u2100', 'MAIN\u2105', 'MAIN\uff0f'], false);
    }
  });

  it('upper case together with a character that folds to two does not hide the match', async () => {
    for (const effect of RESTRICTIONS) await check(effect, 'glob: "main?"', ['MAIN\u00df', 'MAIN\ufb01'], true);
    for (const effect of GRANTS) await check(effect, 'not_glob: "main?"', ['MAIN\u00df', 'MAIN\ufb01'], false);
  });

  it('a combining mark or a composed script does not hide the match', async () => {
    const cases: readonly (readonly [string, readonly string[]])[] = [
      ['main*', ['main\u0301x', 'MAIN\u0301x', 'MAIN\u0301\u2100']],
      ['main??', ['maine\u0301', 'MAINE\u0301']],
      ['\uac00*', ['\u1100\u1161x', '\u1100\u1161\u2100']],
      ['\u30ac*', ['\uff76\uff9ex', '\uff76\uff9e\u2100']],
    ];
    for (const [glob, values] of cases) {
      for (const effect of RESTRICTIONS) await check(effect, `glob: "${glob}"`, values, true);
      for (const effect of GRANTS) await check(effect, `not_glob: "${glob}"`, values, false);
    }
  });

  it('a fullwidth slash is caught where a slash is listed', async () => {
    for (const effect of RESTRICTIONS) {
      await check(effect, 'glob: "secret/*"', ['secret\uff0fkey', 'SECRET\uff0fkey'], true);
    }
    for (const effect of GRANTS) {
      await check(effect, 'not_glob: "secret/*"', ['secret\uff0fkey', 'SECRET/key'], false);
      await check(effect, 'glob: "web/*"', ['web\uff0fkey', 'web/a/b'], false);
    }
  });

  it('a fullwidth asterisk in the config stays literal', async () => {
    for (const effect of GRANTS) await check(effect, 'glob: "web\uff0a"', ['web', 'webx', 'web*'], false);
    await check('deny', 'not_glob: "web\uff0a"', ['webx'], true);
    await check('deny', 'glob: "web\uff0a"', ['webx'], false);
    await check('deny', 'glob: "web\uff0a"', ['web*', 'web\uff0a'], true);
  });
});

describe('lookalikes and regex', () => {
  it('letters of another script fail an exact allowlist', async () => {
    for (const effect of GRANTS) {
      // Cyrillic a, Greek omicron.
      await check(effect, 'equals: acme', ['\u0430cme'], false);
      await check(effect, 'in: [docs]', ['d\u03bfcs'], false);
    }
  });

  it('a policy regex must match the whole text', async () => {
    const values = ['evil-acme', 'acme-evil', 'acme\n', '\nacme', 'x\nacme\ny', 'ACME', 'acme\0'];
    for (const effect of GRANTS) {
      for (const operator of ['regex: "acme"', 'regex: "^acme$"', 'equals: acme', 'glob: acme']) {
        await check(effect, operator, values, false);
      }
    }
  });
});
