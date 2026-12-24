/**
 * Condition operators (design 6.5). Each operator judges one present value. Missing paths, empty
 * arrays and wildcards are handled in evaluate.ts.
 */
import type { FsPathCheck, Operator, Scalar, SqlCheck, UrlCheck } from '../contracts/config.js';
import { FoldCache, foldText, isUnclearText } from './fold.js';
import {
  compileFoldedGlob,
  compileGlob,
  compileMarkedGlob,
  compilePolicyRegex,
  fullMatch,
  fullMatchMarked,
  PatternError,
  withinInputLimit,
} from './safe-regex.js';
import type { PolicyPattern } from './safe-regex.js';

/** `unclear` never grants access: it fails allow and require, and it matches deny and confirm. */
export type Verdict = 'pass' | 'fail' | 'unclear';

/** `grant` is for allow and require rules, `restrict` for deny and confirm rules. */
export type Polarity = 'grant' | 'restrict';

/**
 * Checks that live outside this module. Without a hook, its operator is unclear.
 *
 * Milestone B2 builds these in policy/validators/ on top of the PathInspector and SqlParser ports.
 * A hook gets a string without lone surrogates. All other input checks are up to the hook. A throw,
 * a rejection or any other return value counts as unclear. The evaluator waits for the promise, so
 * a hook must have its own time limit.
 */
export interface ConditionValidators {
  readonly fsPath?: (value: string, check: FsPathCheck) => Promise<Verdict>;
  readonly sql?: (value: string, check: SqlCheck) => Promise<Verdict>;
  readonly url?: (value: string, check: UrlCheck, polarity: Polarity) => Verdict | Promise<Verdict>;
}

/** Pass the same cache for all values of one evaluation. */
export type ValueTest = (value: unknown, folds?: FoldCache) => Verdict;

export type CompiledOperator =
  /** Needs only to know if the path is present. */
  | { readonly kind: 'exists'; readonly value: boolean }
  /** `negated` is true for the not_* operators, which match a missing path in deny and confirm. */
  | { readonly kind: 'value'; readonly negated: boolean; readonly test: ValueTest }
  | {
      readonly kind: 'hook';
      readonly run: (value: unknown, validators: ConditionValidators) => Promise<Verdict>;
    };

/** The operator is invalid. The message has fixed words only, never a configured value. */
export class OperatorError extends Error {
  override readonly name = 'OperatorError';
}

const LONE_SURROGATE = /\p{Surrogate}/u;
const GRANT_SCHEMES: ReadonlySet<string> = new Set(['http', 'https', 'ws', 'wss']);
const MAX_SQL_BYTES = 256 * 1024;

function requireThat(condition: boolean, problem: string): asserts condition {
  if (!condition) throw new OperatorError(problem);
}

function isStringList(value: unknown): value is readonly string[] {
  // Array.from fills holes, which every() would skip.
  return Array.isArray(value) && Array.from(value).every((item) => typeof item === 'string');
}

/** Returns the frozen copy. A key that the copy does not have is an error, not something to ignore. */
function withoutExtraKeys<T extends object>(input: object, copy: T): T {
  const extra = Object.entries(input).some(([key, value]) => value !== undefined && !Object.hasOwn(copy, key));
  requireThat(!extra, 'unknown key in the operator');
  return Object.freeze(copy);
}

type ScalarType = 'string' | 'number' | 'boolean' | 'null';

function scalarType(value: unknown): ScalarType | undefined {
  if (value === null) return 'null';
  if (typeof value === 'number') return Number.isFinite(value) ? 'number' : undefined;
  return typeof value === 'string' || typeof value === 'boolean' ? (typeof value as ScalarType) : undefined;
}

function negate(verdict: Verdict): Verdict {
  if (verdict === 'unclear') return verdict;
  return verdict === 'pass' ? 'fail' : 'pass';
}

/** True if a check may run on this text at all. It also makes foldText safe to call. */
function isClearText(text: string): boolean {
  return withinInputLimit(text) && !isUnclearText(text);
}

/**
 * Case folding applies only where it makes the result stricter (design 6.5). There, the text
 * matches if the exact form or the folded form matches.
 */
function foldingIsStricter(negated: boolean, polarity: Polarity): boolean {
  return negated === (polarity === 'grant');
}

/** equals, in and their negations. `equals` is a list with one entry. */
function compileMembership(values: readonly Scalar[], negated: boolean, polarity: Polarity): CompiledOperator {
  const types = new Set(values.map(scalarType));
  requireThat(!types.has(undefined), 'a compared value must be a string, a finite number, true, false or null');
  const exact = new Set<unknown>(values);
  const folded = foldingIsStricter(negated, polarity)
    ? new Set(values.filter((value) => typeof value === 'string').map(foldText))
    : undefined;

  const contains: ValueTest = (value, folds = new FoldCache()) => {
    const type = scalarType(value);
    if (type === undefined || !types.has(type)) return 'unclear';
    if (typeof value !== 'string') return exact.has(value) ? 'pass' : 'fail';
    if (!isClearText(value)) return 'unclear';
    if (exact.has(value)) return 'pass';
    if (folded === undefined) return 'fail';
    const foldedValue = folds.plain(value);
    if (!withinInputLimit(foldedValue)) return 'unclear';
    return folded.has(foldedValue) ? 'pass' : 'fail';
  };
  return { kind: 'value', negated, test: negated ? (value, folds) => negate(contains(value, folds)) : contains };
}

function matchVerdict(pattern: PolicyPattern, text: string): Verdict {
  const result = fullMatch(pattern, text);
  if (result === 'unclear') return 'unclear';
  return result === 'match' ? 'pass' : 'fail';
}

interface FoldedGlob {
  /** Matches the output of foldText. */
  readonly plain: PolicyPattern;
  /** Match the forms from foldMarked. */
  readonly marked: PolicyPattern;
  readonly markedSeparate: PolicyPattern;
}

/**
 * glob, regex and their negations. `folded` is set only for globs, where folding is stricter.
 * The marked form is needed for text such as `MAIN` followed by U+2100, which folds to `a/c`. The
 * exact form misses the case, and `main*` does not match the slash in the plain folded form.
 */
function compileMatch(exact: PolicyPattern, folded: FoldedGlob | undefined, negated: boolean): CompiledOperator {
  const matches: ValueTest = (value, folds = new FoldCache()) => {
    if (typeof value !== 'string' || !isClearText(value)) return 'unclear';
    const verdict = matchVerdict(exact, value);
    if (verdict !== 'fail' || folded === undefined) return verdict;
    const plain = matchVerdict(folded.plain, folds.plain(value));
    if (plain !== 'fail') return plain;
    const { composed, separate } = folds.marked(value);
    const results = [...composed, separate].map((text) => fullMatchMarked(folded.marked, text));
    results.push(fullMatchMarked(folded.markedSeparate, separate));
    if (results.includes('match')) return 'pass';
    return results.includes('unclear') ? 'unclear' : 'fail';
  };
  return { kind: 'value', negated, test: negated ? (value, folds) => negate(matches(value, folds)) : matches };
}

function compileRange(min: number | undefined, max: number | undefined): CompiledOperator {
  requireThat(min !== undefined || max !== undefined, 'range needs min or max');
  requireThat(min === undefined || Number.isFinite(min), 'min must be a finite number');
  requireThat(max === undefined || Number.isFinite(max), 'max must be a finite number');
  requireThat(min === undefined || max === undefined || min <= max, 'min is greater than max');
  return {
    kind: 'value',
    negated: false,
    test: (value) => {
      if (typeof value !== 'number' || !Number.isFinite(value)) return 'unclear';
      return (min === undefined || value >= min) && (max === undefined || value <= max) ? 'pass' : 'fail';
    },
  };
}

function compileMaxLength(max: number): CompiledOperator {
  requireThat(Number.isSafeInteger(max) && max >= 0, 'max_length must be a whole number, 0 or more');
  return {
    kind: 'value',
    negated: false,
    test: (value) => {
      let length: unknown;
      if (Array.isArray(value)) length = value.length;
      else if (typeof value === 'string' && !isUnclearText(value)) length = value.length;
      if (typeof length !== 'number') return 'unclear';
      return length <= max ? 'pass' : 'fail';
    },
  };
}

/** Runs a hook. Anything but a clear answer is unclear. */
function compileHook(
  call: (value: string, validators: ConditionValidators) => Verdict | Promise<Verdict> | undefined,
): CompiledOperator {
  return {
    kind: 'hook',
    run: async (value, validators) => {
      if (typeof value !== 'string' || LONE_SURROGATE.test(value)) return 'unclear';
      try {
        const verdict: unknown = await call(value, validators);
        return verdict === 'pass' || verdict === 'fail' ? verdict : 'unclear';
      } catch {
        return 'unclear';
      }
    },
  };
}

function copyFsPathCheck(check: FsPathCheck): FsPathCheck {
  const { within, base, excludeGlobs, resolveSymlinks } = check;
  const isRoot = (path: unknown): boolean =>
    typeof path === 'string' && path.startsWith('/') && !path.split('/').includes('..');
  requireThat(isStringList(within) && within.length > 0, 'fs_path needs at least one directory in within');
  requireThat(within.every(isRoot), 'within must hold absolute paths without ".."');
  requireThat(base === undefined || isRoot(base), 'base must be an absolute path without ".."');
  requireThat(isStringList(excludeGlobs), 'exclude_globs must be a list of globs');
  requireThat(
    excludeGlobs.every((glob) => glob !== '' && !glob.startsWith('/')),
    'exclude_globs are relative to each root, so they cannot be empty or absolute',
  );
  for (const glob of excludeGlobs) compileFoldedGlob(glob, foldText);
  requireThat(typeof resolveSymlinks === 'boolean', 'resolve_symlinks must be true or false');
  return withoutExtraKeys(check, {
    within: Object.freeze([...within]),
    ...(base === undefined ? {} : { base }),
    excludeGlobs: Object.freeze([...excludeGlobs]),
    resolveSymlinks,
  });
}

function copyUrlCheck(check: UrlCheck, polarity: Polarity): UrlCheck {
  const { schemes, hosts, ports } = check;
  requireThat(schemes !== undefined || hosts !== undefined || ports !== undefined, 'url needs at least one key');
  if (schemes !== undefined) {
    requireThat(isStringList(schemes) && schemes.length > 0, 'schemes must be a list with at least one entry');
    requireThat(
      schemes.every((scheme) => /^[a-z][a-z0-9+.-]*$/.test(scheme)),
      'a scheme must be a lowercase name without a colon',
    );
    requireThat(
      polarity === 'restrict' || schemes.every((scheme) => GRANT_SCHEMES.has(scheme)),
      'allow and require rules may list only the schemes http, https, ws and wss',
    );
  }
  if (hosts !== undefined) {
    requireThat(isStringList(hosts) && hosts.length > 0, 'hosts must be a list with at least one entry');
    requireThat(!hosts.includes(''), 'a host cannot be empty');
  }
  if (ports !== undefined && ports !== 'any') {
    requireThat(Array.isArray(ports) && ports.length > 0, 'ports must be a list with at least one entry');
    requireThat(
      Array.from(ports).every((port) => Number.isInteger(port) && port >= 1 && port <= 65_535),
      'a port must be a whole number from 1 to 65535',
    );
  }
  return withoutExtraKeys(check, {
    ...(schemes === undefined ? {} : { schemes: Object.freeze([...schemes]) }),
    ...(hosts === undefined ? {} : { hosts: Object.freeze([...hosts]) }),
    ...(ports === undefined ? {} : { ports: ports === 'any' ? ports : Object.freeze([...ports]) }),
  });
}

function copySqlCheck(check: SqlCheck): SqlCheck {
  const { dialect, mode, allowFunctions, allowShow, maxBytes } = check;
  requireThat(dialect === 'postgres', 'the sql dialect must be postgres');
  requireThat(mode === 'read_only', 'the sql mode must be read_only');
  requireThat(isStringList(allowFunctions), 'allow_functions must be a list of names');
  requireThat(
    allowFunctions.every((name) => name !== '' && !name.includes('.')),
    'allow_functions must hold names without a schema',
  );
  requireThat(typeof allowShow === 'boolean', 'allow_show must be true or false');
  requireThat(
    Number.isInteger(maxBytes) && maxBytes >= 1 && maxBytes <= MAX_SQL_BYTES,
    'max_bytes must be from 1 byte to 256 KiB',
  );
  return withoutExtraKeys(check, {
    dialect,
    mode,
    allowFunctions: Object.freeze([...allowFunctions]),
    allowShow,
    maxBytes,
  });
}

/**
 * Returns a frozen copy with the known keys only, so a later change of the input has no effect.
 * Throws OperatorError or PatternError.
 */
export function copyOperator(operator: Operator, polarity: Polarity): Operator {
  requireThat(typeof operator === 'object' && operator !== null, 'the condition has no operator');
  switch (operator.op) {
    case 'equals':
    case 'not_equals':
      return withoutExtraKeys(operator, { op: operator.op, value: operator.value });
    case 'in':
    case 'not_in':
      requireThat(Array.isArray(operator.values) && operator.values.length > 0, 'the list must have an entry');
      return withoutExtraKeys(operator, { op: operator.op, values: Object.freeze([...operator.values]) });
    case 'glob':
    case 'not_glob':
    case 'regex':
    case 'not_regex':
      return withoutExtraKeys(operator, { op: operator.op, pattern: operator.pattern });
    case 'range':
      return withoutExtraKeys(operator, {
        op: operator.op,
        ...(operator.min === undefined ? {} : { min: operator.min }),
        ...(operator.max === undefined ? {} : { max: operator.max }),
      });
    case 'max_length':
      return withoutExtraKeys(operator, { op: operator.op, value: operator.value });
    case 'exists':
      requireThat(typeof operator.value === 'boolean', 'exists must be true or false');
      return withoutExtraKeys(operator, { op: operator.op, value: operator.value });
    case 'fs_path':
    case 'sql':
      // These describe what is safe, so their negation is not offered (design 6.6).
      requireThat(
        polarity === 'grant',
        `${operator.op} cannot be used in deny or confirm rules; write a require rule with the same condition`,
      );
      requireThat(typeof operator.check === 'object' && operator.check !== null, 'the check is missing');
      return operator.op === 'fs_path'
        ? withoutExtraKeys(operator, { op: operator.op, check: copyFsPathCheck(operator.check) })
        : withoutExtraKeys(operator, { op: operator.op, check: copySqlCheck(operator.check) });
    case 'url':
      requireThat(typeof operator.check === 'object' && operator.check !== null, 'the check is missing');
      return withoutExtraKeys(operator, { op: operator.op, check: copyUrlCheck(operator.check, polarity) });
    default:
      throw new OperatorError('unknown operator');
  }
}

/** Compiles an operator for one side of the policy. Throws OperatorError or PatternError. */
export function compileOperator(input: Operator, polarity: Polarity): CompiledOperator {
  const operator = copyOperator(input, polarity);
  switch (operator.op) {
    case 'equals':
    case 'not_equals':
      return compileMembership([operator.value], operator.op === 'not_equals', polarity);
    case 'in':
    case 'not_in':
      return compileMembership(operator.values, operator.op === 'not_in', polarity);
    case 'glob':
    case 'not_glob': {
      const negated = operator.op === 'not_glob';
      const folded = foldingIsStricter(negated, polarity)
        ? {
            plain: compileFoldedGlob(operator.pattern, foldText),
            marked: compileMarkedGlob(operator.pattern),
            markedSeparate: compileMarkedGlob(operator.pattern, true),
          }
        : undefined;
      return compileMatch(compileGlob(operator.pattern), folded, negated);
    }
    case 'regex':
    case 'not_regex':
      return compileMatch(compilePolicyRegex(operator.pattern), undefined, operator.op === 'not_regex');
    case 'range':
      return compileRange(operator.min, operator.max);
    case 'max_length':
      return compileMaxLength(operator.value);
    case 'exists':
      return { kind: 'exists', value: operator.value };
    case 'fs_path': {
      const { check } = operator;
      return compileHook((value, validators) => validators.fsPath?.(value, check));
    }
    case 'sql': {
      const { check } = operator;
      return compileHook((value, validators) => validators.sql?.(value, check));
    }
    case 'url': {
      const { check } = operator;
      return compileHook((value, validators) => validators.url?.(value, check, polarity));
    }
  }
}

/** True for the errors that compileOperator throws on purpose. Their messages are safe to show. */
export function isOperatorProblem(error: unknown): error is OperatorError | PatternError {
  return error instanceof OperatorError || error instanceof PatternError;
}
