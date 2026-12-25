/**
 * Filesystem path validator (design 6.6). Pure policy logic: all filesystem access goes through
 * the injected PathInspector port.
 */
import type { FsPathCheck } from '../../contracts/config.js';
import type { PathInspector } from '../../contracts/ports.js';
import { FoldCache, foldText, isUnclearText } from '../fold.js';
import type { Verdict } from '../operators.js';
import {
  compileFoldedGlob,
  compileGlob,
  compileMarkedGlob,
  fullMatch,
  fullMatchMarked,
  withinInputLimit,
} from '../safe-regex.js';
import type { PolicyPattern } from '../safe-regex.js';

/** Maximum number of symlink hops followed during one path walk (design 6.6). */
export const MAX_SYMLINK_HOPS = 40;
/** Guard against pathological symlink expansions with huge segment counts. */
const MAX_WALK_STEPS = 4096;

/** C0 controls (0x00-0x1F), DEL (0x7F), and C1 controls (0x80-0x9F). */
const CONTROL_CHARS = /\p{Cc}/u;
/** Percent-encoded '.', '/' or '\\'. */
const PERCENT_ENCODED_DOT_OR_SEP = /%(?:2[ef]|5c)/i;
const FILE_SCHEME = /^file:/i;

interface CompiledExcludeGlob {
  readonly exact: PolicyPattern;
  readonly plain: PolicyPattern;
  readonly marked: PolicyPattern;
  readonly markedSeparate: PolicyPattern;
}

const excludeCache = new WeakMap<FsPathCheck, readonly CompiledExcludeGlob[] | null>();

function compiledExcludesFor(check: FsPathCheck): readonly CompiledExcludeGlob[] | undefined {
  const cached = excludeCache.get(check);
  if (cached !== undefined) return cached ?? undefined;
  try {
    const compiled: CompiledExcludeGlob[] = [];
    for (const glob of check.excludeGlobs) {
      if (glob === '' || glob.startsWith('/')) {
        excludeCache.set(check, null);
        return undefined;
      }
      compiled.push({
        exact: compileGlob(glob),
        plain: compileFoldedGlob(glob, foldText),
        marked: compileMarkedGlob(glob),
        markedSeparate: compileMarkedGlob(glob, true),
      });
    }
    excludeCache.set(check, compiled);
    return compiled;
  } catch {
    excludeCache.set(check, null);
    return undefined;
  }
}

function formatSegments(segments: readonly string[]): string {
  return segments.length === 0 ? '/' : `/${segments.join('/')}`;
}

function splitCleanSegments(path: string): readonly string[] {
  return path.split('/').filter((segment) => segment !== '' && segment !== '.');
}

function hasValidText(text: string): boolean {
  return (
    text.length > 0 &&
    withinInputLimit(text) &&
    !isUnclearText(text) &&
    !CONTROL_CHARS.test(text) &&
    !text.includes('\\')
  );
}

function parseRootSegments(root: string): readonly string[] | undefined {
  if (!root.startsWith('/') || !hasValidText(root)) return undefined;
  if (root.split('/').includes('..')) return undefined;
  return splitCleanSegments(root);
}

function parseInputSegments(raw: string, base: string | undefined): readonly string[] | undefined {
  if (!hasValidText(raw)) return undefined;
  if (raw.startsWith('~') || FILE_SCHEME.test(raw) || PERCENT_ENCODED_DOT_OR_SEP.test(raw)) return undefined;
  if (raw.split('/').includes('..')) return undefined;
  if (raw.startsWith('/')) return splitCleanSegments(raw);
  if (base === undefined) return undefined;
  const baseSegments = parseRootSegments(base);
  if (baseSegments === undefined) return undefined;
  const combined = [...baseSegments, ...splitCleanSegments(raw)];
  if (!withinInputLimit(formatSegments(combined))) return undefined;
  return combined;
}

interface WalkResult {
  readonly resolved: readonly string[];
  readonly links: readonly (readonly string[])[];
}

/**
 * Walks an absolute path one segment at a time (design 6.6).
 * Returns undefined whenever the path is unclear (loop, >40 links, error, or '..' after missing).
 */
async function walkSegments(
  initialSegments: readonly string[],
  inspector: PathInspector,
): Promise<WalkResult | undefined> {
  let resolved: string[] = [];
  const queue: string[] = [...initialSegments];
  const links: (readonly string[])[] = [];
  let hops = 0;
  let steps = 0;

  while (queue.length > 0) {
    steps += 1;
    if (steps > MAX_WALK_STEPS) return undefined;
    const segment = queue.shift();
    if (segment === undefined) break;
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (resolved.length > 0) resolved.pop();
      continue;
    }

    const candidateSegments = [...resolved, segment];
    const candidatePath = formatSegments(candidateSegments);
    if (!withinInputLimit(candidatePath)) return undefined;

    let entry: Awaited<ReturnType<PathInspector['inspect']>>;
    try {
      entry = await inspector.inspect(candidatePath);
    } catch {
      return undefined;
    }

    if (entry.kind === 'entry') {
      resolved.push(segment);
      continue;
    }

    if (entry.kind === 'missing') {
      // A '..' among remaining segments after a missing component is unclear (design 6.6 step 5).
      if (queue.includes('..')) return undefined;
      resolved.push(segment);
      for (const remaining of queue) {
        if (remaining !== '' && remaining !== '.') resolved.push(remaining);
      }
      break;
    }

    if (entry.kind === 'symlink') {
      hops += 1;
      if (hops > MAX_SYMLINK_HOPS) return undefined;
      const { target } = entry;
      if (typeof target !== 'string' || !hasValidText(target)) return undefined;
      links.push(candidateSegments);
      if (target.startsWith('/')) resolved = [];
      const targetSegments = splitCleanSegments(target);
      queue.unshift(...targetSegments);
      if (queue.length + resolved.length > MAX_WALK_STEPS) return undefined;
      continue;
    }

    return undefined;
  }

  if (!withinInputLimit(formatSegments(resolved))) return undefined;
  return { resolved, links };
}

function isContainedIn(pathSegments: readonly string[], rootSegments: readonly string[]): boolean {
  if (pathSegments.length < rootSegments.length) return false;
  for (let i = 0; i < rootSegments.length; i += 1) {
    if (pathSegments[i] !== rootSegments[i]) return false;
  }
  return true;
}

function matchesExclude(
  glob: CompiledExcludeGlob,
  relativePath: string,
  folds: FoldCache,
): 'match' | 'no_match' | 'unclear' {
  const exact = fullMatch(glob.exact, relativePath);
  if (exact !== 'no_match') return exact;
  const plain = fullMatch(glob.plain, folds.plain(relativePath));
  if (plain !== 'no_match') return plain;
  const { composed, separate } = folds.marked(relativePath);
  const results = [...composed, separate].map((text) => fullMatchMarked(glob.marked, text));
  results.push(fullMatchMarked(glob.markedSeparate, separate));
  if (results.includes('match')) return 'match';
  return results.includes('unclear') ? 'unclear' : 'no_match';
}

function checkExclusions(
  candidates: readonly (readonly string[])[],
  roots: readonly (readonly string[])[],
  excludes: readonly CompiledExcludeGlob[],
): Verdict {
  if (excludes.length === 0) return 'pass';
  const folds = new FoldCache();
  const tested = new Set<string>();

  for (const candidate of candidates) {
    for (const root of roots) {
      if (!isContainedIn(candidate, root)) continue;
      if (candidate.length === root.length) continue;
      // Test every parent directory below the root as well as the path itself.
      for (let end = root.length + 1; end <= candidate.length; end += 1) {
        const relativePath = candidate.slice(root.length, end).join('/');
        if (tested.has(relativePath)) continue;
        tested.add(relativePath);
        if (isUnclearText(relativePath) || !withinInputLimit(relativePath)) return 'unclear';
        for (const glob of excludes) {
          const result = matchesExclude(glob, relativePath, folds);
          if (result === 'match') return 'fail';
          if (result === 'unclear') return 'unclear';
        }
      }
    }
  }
  return 'pass';
}

function dedupeSegmentLists(lists: readonly (readonly string[])[]): readonly (readonly string[])[] {
  const seen = new Set<string>();
  const out: (readonly string[])[] = [];
  for (const list of lists) {
    const key = formatSegments(list);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(list);
  }
  return out;
}

/** Validates one path value against an FsPathCheck using the given PathInspector. */
export async function validateFsPath(value: string, check: FsPathCheck, inspector: PathInspector): Promise<Verdict> {
  if (check.within.length === 0) return 'unclear';
  const excludes = compiledExcludesFor(check);
  if (excludes === undefined) return 'unclear';

  const rawRoots: (readonly string[])[] = [];
  for (const root of check.within) {
    const parsed = parseRootSegments(root);
    if (parsed === undefined) return 'unclear';
    rawRoots.push(parsed);
  }

  let rawBase: readonly string[] | undefined;
  if (check.base !== undefined) {
    rawBase = parseRootSegments(check.base);
    if (rawBase === undefined) return 'unclear';
  }

  const normalizedInput = parseInputSegments(value, check.base);
  if (normalizedInput === undefined) return 'unclear';

  let effectiveRoots: readonly (readonly string[])[] = rawRoots;
  let finalPath: readonly string[] = normalizedInput;
  const candidates: (readonly string[])[] = [normalizedInput];
  let exclusionRoots: readonly (readonly string[])[] = rawRoots;

  if (check.resolveSymlinks) {
    const resolvedRoots: (readonly string[])[] = [];
    for (const rootSegments of rawRoots) {
      const walkedRoot = await walkSegments(rootSegments, inspector);
      if (walkedRoot === undefined) return 'unclear';
      resolvedRoots.push(walkedRoot.resolved);
    }
    if (rawBase !== undefined) {
      const walkedBase = await walkSegments(rawBase, inspector);
      if (walkedBase === undefined) return 'unclear';
    }
    const walkedInput = await walkSegments(normalizedInput, inspector);
    if (walkedInput === undefined) return 'unclear';

    effectiveRoots = resolvedRoots;
    finalPath = walkedInput.resolved;
    candidates.push(...walkedInput.links, walkedInput.resolved);
    exclusionRoots = dedupeSegmentLists([...resolvedRoots, ...rawRoots]);
  }

  if (!effectiveRoots.some((root) => isContainedIn(finalPath, root))) return 'fail';

  return checkExclusions(dedupeSegmentLists(candidates), exclusionRoots, excludes);
}

/** Builds the ConditionValidators['fsPath'] hook backed by a PathInspector. */
export function createFsPathValidator(
  inspector: PathInspector,
): (value: string, check: FsPathCheck) => Promise<Verdict> {
  return (value, check) => validateFsPath(value, check, inspector);
}
