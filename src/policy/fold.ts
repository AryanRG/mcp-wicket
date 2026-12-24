/**
 * Case folding and unclear text (design 6.5, "Case and Unicode").
 * The patterns in this file are fixed. No pattern here comes from config.
 */

const MAX_PASSES = 8;
const ASCII_ONLY = /^[\0-\x7f]*$/;

function foldCodePoints(text: string): string {
  let out = '';
  for (const character of text) {
    // One code point at a time, so a final sigma gets no special form.
    for (const upper of character.toUpperCase()) out += upper.toLowerCase();
  }
  return out;
}

/**
 * Returns the case-folded NFKC form. It does not depend on the neighbors of a letter, and
 * folding twice gives the same text as folding once.
 *
 * Call isUnclearText first and skip the fold if it is true. Normalizing a long run of combining
 * marks costs quadratic time, and isUnclearText reports such runs.
 */
export function foldText(text: string): string {
  if (ASCII_ONLY.test(text)) return text.toLowerCase();
  let current = text;
  for (let pass = 0; pass < MAX_PASSES; pass += 1) {
    const next = foldCodePoints(current.normalize('NFKC')).normalize('NFKC');
    if (next === current) break;
    current = next;
  }
  return current;
}

/** Joins the characters that one original character folds to. A noncharacter, never real text. */
export const FOLD_JOIN = '\u{fdd0}';
/** Stands for a slash that only folding produced, such as the one from U+2100. A noncharacter. */
export const FOLD_SLASH = '\u{fdd1}';

/**
 * One character with its combining marks, so that a decomposed accent folds as one unit. Also a
 * Hangul syllable in conjoining letters, and halfwidth kana with a voicing mark.
 */
const CLUSTER =
  /[\u{1100}-\u{1112}][\u{1161}-\u{1175}][\u{11a8}-\u{11c2}]?|[\u{ac00}-\u{d7a3}][\u{11a8}-\u{11c2}]|\P{Mark}[\p{Mark}\u{ff9e}\u{ff9f}]*|\p{Mark}+/gu;

/** Like CLUSTER, but combining marks are units of their own. */
const SEPARATE =
  /[\u{1100}-\u{1112}][\u{1161}-\u{1175}][\u{11a8}-\u{11c2}]?|[\u{ac00}-\u{d7a3}][\u{11a8}-\u{11c2}]|.[\u{ff9e}\u{ff9f}]?/gsu;

/** Splits text into the units of the `separate` form. */
export function separateUnits(text: string): readonly string[] {
  return text.match(SEPARATE) ?? [];
}

/** Real text that holds a mark gets another noncharacter there, so that marks are never forged. */
export function withoutMarks(text: string): string {
  return text.replace(/[\u{fdd0}\u{fdd1}]/gu, '\u{fdd2}');
}

/** Returns a function that folds one unit and marks the result. It remembers the units it saw. */
function unitMarker(): (unit: string) => string {
  const known = new Map<string, string>();
  return (unit) => {
    let marked = known.get(unit);
    if (marked === undefined) {
      marked = unit === '/' ? unit : [...foldText(unit).replaceAll('/', FOLD_SLASH)].join(FOLD_JOIN);
      known.set(unit, marked);
    }
    return marked;
  };
}

/** The forms of a text that keep apart what folding made out of one original character. */
export interface MarkedForms {
  /** Compared with a glob whose literals are folded as a whole. */
  readonly composed: readonly string[];
  /** Combining marks folded apart from their letter. Compared with a glob whose literals are folded the same way too. */
  readonly separate: string;
}

/**
 * Folds like foldText, but marks what folding made out of one original character: `\u00df` gives
 * `s`, FOLD_JOIN, `s`. A glob can then still tell that this was one character, and not a slash.
 * Use the forms only with compileMarkedGlob, and only on text for which isUnclearText is false.
 *
 * There are three forms, because characters can combine in more than one way. The text matches if
 * any of them does: each character with its combining marks; marks apart from
 * their letter, so that a mark cannot hide it; and the whole text with only the slashes marked.
 *
 * Two spellings still differ from the one that a glob matches exactly. `?` takes one character, so
 * `stra?e` matches the sharp s but not `STRASSE`. And if a mark after a literal is composed with
 * its last letter, that letter is another one. Allowlists do not have this problem.
 */
export function foldMarked(input: string): MarkedForms {
  if (ASCII_ONLY.test(input)) {
    const lower = input.toLowerCase();
    return { composed: [lower], separate: lower };
  }
  const text = withoutMarks(input);
  const mark = unitMarker();
  const separate = separateUnits(text).map(mark).join('');
  // Only a slash in a folded character differs from the plain fold.
  const slashes = Array.from(text, (character) => {
    const folded = mark(character);
    return folded.includes(FOLD_SLASH) ? folded.replaceAll(FOLD_JOIN, '') : character;
  });
  const composed = new Set([text.replace(CLUSTER, mark), foldText(slashes.join(''))]);
  return { composed: [...composed], separate };
}

/**
 * Keeps the folded forms of the arguments during one evaluation. Many rules can look at the same
 * text, and folding costs far more than matching.
 */
export class FoldCache {
  readonly #plain = new Map<string, string>();
  readonly #marked = new Map<string, MarkedForms>();

  plain(text: string): string {
    let folded = this.#plain.get(text);
    if (folded === undefined) {
      folded = foldText(text);
      this.#plain.set(text, folded);
    }
    return folded;
  }

  marked(text: string): MarkedForms {
    let forms = this.#marked.get(text);
    if (forms === undefined) {
      forms = foldMarked(text);
      this.#marked.set(text, forms);
    }
    return forms;
  }
}

/**
 * In order: lone surrogates; invisible characters (zero-width, soft hyphen, variation selectors);
 * bidirectional controls; tag characters; more than 30 combining marks in a row, the limit of the
 * Unicode Stream-Safe Text Format. U+FF9E and U+FF9F are letters, but NFKC turns them into marks.
 */
const UNCLEAR =
  /\p{Surrogate}|\p{Default_Ignorable_Code_Point}|\p{Bidi_Control}|[\u{E0000}-\u{E007F}]|[\p{Mark}\u{FF9E}\u{FF9F}]{31}/u;

/** True if a reader or a server may see other text than a comparison would. */
export function isUnclearText(text: string): boolean {
  return UNCLEAR.test(text);
}
