/**
 * The only module that runs patterns from config files or upstream servers (design 6.5).
 * RE2JS runs in linear time and rejects backreferences. Lookbehind stays disabled.
 *
 * There are two pattern types on purpose. A PolicyPattern must match the whole string. A
 * SearchPattern may match anywhere. The compiler rejects using one in place of the other.
 */
import { RE2JS, RE2JSSyntaxException } from 're2js';

import { FOLD_JOIN, FOLD_SLASH, foldText, separateUnits, withoutMarks } from './fold.js';

/** Longest accepted pattern or glob, in UTF-16 code units. */
export const MAX_PATTERN_CHARS = 1024;
/** Longest input that a policy pattern is matched against, in UTF-8 bytes. */
export const MAX_INPUT_BYTES = 65_536;

export type MatchResult = 'match' | 'no_match' | 'unclear';

/** The pattern is invalid or too long. The message never contains the pattern text. */
export class PatternError extends Error {
  override readonly name = 'PatternError';
}

class PolicyPatternImpl {
  readonly #re: RE2JS;

  constructor(re: RE2JS) {
    this.#re = re;
  }

  static fullMatch(pattern: PolicyPatternImpl, input: string, maxBytes: number): MatchResult {
    if (!withinBytes(input, maxBytes)) return 'unclear';
    try {
      return pattern.#re.matches(input) ? 'match' : 'no_match';
    } catch {
      return 'unclear';
    }
  }
}

class SearchPatternImpl {
  readonly #re: RE2JS;

  constructor(re: RE2JS) {
    this.#re = re;
  }

  static search(pattern: SearchPatternImpl, input: string): boolean {
    // A new matcher each time, so no position is kept between calls.
    return pattern.#re.matcher(input).find();
  }
}

/** A compiled pattern for policy checks. Use it with fullMatch only. */
export type PolicyPattern = PolicyPatternImpl;
/** A compiled pattern for JSON Schema and redact rules. Use it with search only. */
export type SearchPattern = SearchPatternImpl;

/** True if the input is a string of at most MAX_INPUT_BYTES UTF-8 bytes. */
export function withinInputLimit(input: string): boolean {
  return withinBytes(input, MAX_INPUT_BYTES);
}

function withinBytes(input: string, maxBytes: number): boolean {
  if (typeof input !== 'string' || input.length > maxBytes) return false;
  // One UTF-16 code unit needs at most three UTF-8 bytes.
  return input.length * 3 <= maxBytes || Buffer.byteLength(input, 'utf8') <= maxBytes;
}

/** Matches the whole input. Returns 'unclear' if the input is over the limit or the engine fails. */
export function fullMatch(pattern: PolicyPattern, input: string): MatchResult {
  return PolicyPatternImpl.fullMatch(pattern, input, MAX_INPUT_BYTES);
}

/**
 * Like fullMatch, for the forms from foldMarked. Their marks can make a text within the limit up
 * to several times longer, so the limit is higher here.
 */
export function fullMatchMarked(pattern: PolicyPattern, input: string): MatchResult {
  return PolicyPatternImpl.fullMatch(pattern, input, 4 * MAX_INPUT_BYTES);
}

/** Finds a match anywhere in the input. An engine error is thrown, and the caller must fail closed. */
export function search(pattern: SearchPattern, input: string): boolean {
  return SearchPatternImpl.search(pattern, input);
}

function checkPattern(pattern: string): void {
  if (typeof pattern !== 'string') throw new PatternError('the pattern is not a string');
  if (pattern.length > MAX_PATTERN_CHARS) {
    throw new PatternError(`the pattern is longer than ${String(MAX_PATTERN_CHARS)} characters`);
  }
}

function toPatternError(error: unknown): PatternError {
  if (error instanceof PatternError) return error;
  // `error.error` is fixed text from RE2JS. `error.message` would also quote the pattern.
  if (error instanceof RE2JSSyntaxException) return new PatternError(`invalid pattern: ${error.error}`);
  return new PatternError('the pattern cannot be compiled');
}

function compileRe2(source: string): RE2JS {
  try {
    // No LOOKBEHINDS flag, ever.
    return RE2JS.compile(source);
  } catch (error) {
    throw toPatternError(error);
  }
}

/** Escapes that ECMAScript has and RE2 writes in another way. A surrogate pair is one escape. */
const ECMA_ESCAPE =
  /\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\}|\\c[A-Za-z]/y;

function ecmaEscapeAt(pattern: string, index: number): string | undefined {
  ECMA_ESCAPE.lastIndex = index;
  return ECMA_ESCAPE.exec(pattern)?.[0];
}

/**
 * Rewrites only the ECMAScript escapes. The rest keeps its RE2 meaning. Translating the whole
 * pattern would also change `\s`, and would turn typos such as `\c1` or `\Z` into plain letters.
 */
function translateEscapes(pattern: string): string {
  let out = '';
  let i = 0;
  while (i < pattern.length) {
    if (pattern[i] !== '\\') {
      out += pattern.charAt(i);
      i += 1;
      continue;
    }
    if (pattern[i + 1] === 'Q') {
      // Quoted text is literal up to \E, or up to the end.
      const close = pattern.indexOf('\\E', i + 2);
      const end = close === -1 ? pattern.length : close + 2;
      out += pattern.slice(i, end);
      i = end;
      continue;
    }
    const escape = ecmaEscapeAt(pattern, i);
    if (escape !== undefined) {
      out += RE2JS.translateRegExp(escape);
      i += escape.length;
      continue;
    }
    out += pattern.slice(i, i + 2);
    i += 2;
  }
  return out;
}

/**
 * Compiles a `regex` or `not_regex` pattern. The syntax is RE2. If that fails, ECMAScript escapes
 * such as `\u0041` are translated and the pattern is tried once more.
 */
export function compilePolicyRegex(pattern: string): PolicyPattern {
  checkPattern(pattern);
  let re: RE2JS;
  try {
    re = compileRe2(pattern);
  } catch (error) {
    const translated = translateEscapes(pattern);
    if (translated === pattern) throw error;
    re = compileRe2(translated);
  }
  return new PolicyPatternImpl(re);
}

/** `\xHH` and `\x{H...}`. */
const HEX_ESCAPE = /\\x(?:[0-9a-fA-F]{2}|\{[0-9a-fA-F]+\})/y;
/** Letter and digit escapes, other than c, u and x, that translateRegExp and RE2 both keep. */
const KEPT_ESCAPES = new Set('nrtafvdDwWbBpPsSAz0');

/**
 * translateRegExp drops the backslash of an escape it does not know, so `\c1` becomes `c1` and
 * `\Z` becomes `Z`. It also does not know `\Q...\E`. Such patterns are errors here. ECMAScript
 * rejects them too in Unicode mode, which is the mode that Ajv uses.
 */
function checkSearchEscapes(pattern: string): void {
  for (let i = 0; i < pattern.length; i += 1) {
    if (pattern[i] !== '\\') continue;
    const next = pattern[i + 1];
    if (next === undefined) return; // RE2 reports the trailing backslash.
    let known = true;
    if (next === 'c' || next === 'u') {
      known = ecmaEscapeAt(pattern, i) !== undefined;
    } else if (next === 'x') {
      HEX_ESCAPE.lastIndex = i;
      known = HEX_ESCAPE.test(pattern);
    } else if (/^[A-Za-z0-9]$/.test(next)) {
      known = KEPT_ESCAPES.has(next);
    }
    if (!known) throw new PatternError('invalid pattern: invalid escape sequence');
    i += 1;
  }
}

/** Compiles a pattern from a JSON Schema or a redact rule. ECMAScript syntax, as far as RE2 has it. */
export function compileSearchPattern(pattern: string): SearchPattern {
  checkPattern(pattern);
  checkSearchEscapes(pattern);
  let translated: string;
  try {
    translated = RE2JS.translateRegExp(pattern);
  } catch (error) {
    throw toPatternError(error);
  }
  return new SearchPatternImpl(compileRe2(translated));
}

type GlobToken =
  | { readonly kind: 'literal'; readonly text: string }
  /** `*`: any run without a slash. */
  | { readonly kind: 'star' }
  /** `**`: any run. */
  | { readonly kind: 'globstar' }
  /** A leading `**` with its slash: nothing, or any run that ends in a slash. */
  | { readonly kind: 'leading' }
  /** `?`: one character that is not a slash. */
  | { readonly kind: 'one' };

function tokenizeGlob(glob: string): GlobToken[] {
  const tokens: GlobToken[] = [];
  let i = 0;
  while (i < glob.length) {
    const start = i;
    if (glob[i] === '?') {
      tokens.push({ kind: 'one' });
      i += 1;
      continue;
    }
    if (glob[i] === '*') {
      while (glob[i] === '*') i += 1;
      if (i - start === 1) {
        tokens.push({ kind: 'star' });
      } else if (start === 0 && glob[i] === '/') {
        tokens.push({ kind: 'leading' });
        i += 1;
      } else {
        tokens.push({ kind: 'globstar' });
      }
      continue;
    }
    while (i < glob.length && glob[i] !== '*' && glob[i] !== '?') i += 1;
    tokens.push({ kind: 'literal', text: glob.slice(start, i) });
  }
  return tokens;
}

function globTokenSource(token: GlobToken): string {
  switch (token.kind) {
    case 'literal':
      return RE2JS.quote(token.text);
    case 'star':
      return '[^/]*';
    case 'globstar':
      return '(?s:.*)';
    case 'leading':
      return '(?:(?s:.*)/)?';
    case 'one':
      return '[^/]';
  }
}

/** Compiles a glob (design 6.5). Everything except `*` and `?` is literal. */
export function compileGlob(glob: string): PolicyPattern {
  return compileFoldedGlob(glob, (text) => text);
}

/**
 * Like compileGlob, but passes the literal parts through `fold`. The glob is split first, so a
 * folded character such as a fullwidth asterisk never becomes a wildcard.
 */
export function compileFoldedGlob(glob: string, fold: (text: string) => string): PolicyPattern {
  checkPattern(glob);
  const source = tokenizeGlob(glob)
    .map((token) => (token.kind === 'literal' ? { ...token, text: fold(token.text) } : token))
    .map(globTokenSource)
    .join('');
  return new PolicyPatternImpl(compileRe2(source));
}

function markedTokenSource(token: GlobToken, separate: boolean): string {
  switch (token.kind) {
    case 'literal':
      return (separate ? separateUnits(token.text).map(foldText) : [foldText(token.text)])
        .flatMap((text) => [...text])
        .map((character) => (character === '/' ? `[/${FOLD_SLASH}]` : RE2JS.quote(character)))
        .join(`${FOLD_JOIN}?`);
    case 'leading':
      return `(?:(?s:.*)[/${FOLD_SLASH}])?`;
    case 'one':
      return `[^/${FOLD_JOIN}](?:${FOLD_JOIN}[^/${FOLD_JOIN}])*`;
    default:
      return globTokenSource(token);
  }
}

/**
 * Compiles a glob for text from foldMarked. `?` takes one original character, whatever it folds
 * to, and `*` stops only at original slashes. A slash in the glob matches both kinds of slash.
 * With `separate`, the literals are split into the same units as the form of that name.
 */
export function compileMarkedGlob(glob: string, separate = false): PolicyPattern {
  checkPattern(glob);
  const source = tokenizeGlob(withoutMarks(glob)).map((token) => markedTokenSource(token, separate));
  return new PolicyPatternImpl(compileRe2(source.join('')));
}

const TOOL_SELECTOR = /^[A-Za-z0-9_.*?-]+$/;

function checkToolSelector(selector: string): void {
  checkPattern(selector);
  if (!TOOL_SELECTOR.test(selector)) {
    throw new PatternError('a tool selector may contain only letters, digits, and the characters _ . - * ?');
  }
}

/** Compiles a `tools` entry. Matching is exact and case-sensitive. It is never folded. */
export function compileToolSelector(selector: string): PolicyPattern {
  checkToolSelector(selector);
  return compileGlob(selector);
}

/**
 * True if the selector can match some `<serverId>.<tool>` with a nonempty tool name of
 * `[A-Za-z0-9_.-]` characters. Throws PatternError for an invalid selector.
 */
export function selectorMayMatchServer(selector: string, serverId: string): boolean {
  checkToolSelector(selector);
  // Tool names contain no slash, so one star and several stars mean the same here.
  const tokens = [...selector.replace(/\*+/g, '*')];
  let states = new Set<number>();
  const enter = (set: Set<number>, index: number): void => {
    set.add(index);
    if (tokens[index] === '*') set.add(index + 1);
  };
  enter(states, 0);
  for (const character of `${serverId}.`) {
    const next = new Set<number>();
    for (const index of states) {
      const token = tokens[index];
      if (token === '*') enter(next, index);
      else if (token === '?' || token === character) enter(next, index + 1);
    }
    states = next;
  }
  // Every remaining token can match at least one tool character, so one is enough.
  for (const index of states) if (index < tokens.length) return true;
  return false;
}
