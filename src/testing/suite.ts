/**
 * Offline policy test suite parser, runner, virtual symlink inspector, and trace formatter
 * (design 4.6, 6.4, 6.6, Appendix A).
 *
 * Security invariants:
 * - Zero network, zero upstream servers, zero model calls.
 * - Strict YAML parsing for tests.yaml: rejects symlinks, non-regular files (FIFOs/dirs),
 *   files over 1 MiB, invalid UTF-8, duplicate keys, tags, merge keys, __proto__, directives,
 *   multi-doc files, lone CR, circular aliases, excess alias expansion, and deep nesting.
 * - Uses the real PolicyEngine, SchemaValidator, and SqlWorkerParser (always closed in finally).
 * - Never prints raw argument values in traces or error messages; escapes terminal controls.
 */
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { resolve } from 'node:path';

import { Composer, isAlias, isMap, isScalar, isSeq, Lexer, Parser, visit } from 'yaml';
import type { Alias, CST, Node, Pair, YAMLError } from 'yaml';

import { createFsPathInspector, createSqlWorkerParser } from '../adapters/index.js';
import type { SqlWorkerParser } from '../adapters/index.js';
import type { WicketConfig } from '../contracts/config.js';
import type { PathInspector, SchemaValidator, SqlParser } from '../contracts/ports.js';
import type {
  CanonicalToolId,
  CatalogTool,
  Decision,
  Json,
  JsonObject,
  PolicyResult,
  RuleTrace,
} from '../contracts/types.js';
import { compareUtf16 } from '../integrity/canonical.js';
import { escapeForTerminal } from '../integrity/diff.js';
import { createSchemaValidator } from '../integrity/schema-validator.js';
import { createConditionValidators, createPolicyEngine } from '../policy/index.js';
import { createCoverageTracker, formatCoverageReport } from './coverage.js';
import type { CoverageReport } from './coverage.js';

export const MAX_SUITE_FILE_BYTES = 1024 * 1024;
const MAX_YAML_NODES = 100_000;
const MAX_YAML_DEPTH = 64;
const MAX_PARSER_STACK = MAX_YAML_DEPTH + 8;
const MAX_LISTED_ISSUES = 20;

const LONE_SURROGATE = /\p{Surrogate}/u;
const CONTROL_CHARS = /\p{Cc}/u;
const CANONICAL_TOOL_ID = /^[a-z][a-z0-9-]{0,23}\.[A-Za-z0-9_.-]{1,128}$/;
const VALID_DECISIONS: ReadonlySet<string> = new Set(['allow', 'confirm', 'deny']);
const ALLOWED_ROOT_KEYS: ReadonlySet<string> = new Set(['version', 'symlinks', 'cases']);
const ALLOWED_CASE_KEYS: ReadonlySet<string> = new Set(['name', 'tool', 'args', 'expect']);
const ALLOWED_EXPECT_KEYS: ReadonlySet<string> = new Set(['decision', 'rule', 'rules']);

export interface SuiteIssue {
  readonly line: number;
  readonly column: number;
  readonly path: string;
  readonly message: string;
}

/** Error thrown when tests.yaml cannot be read, parsed, or validated. */
export class SuiteParseError extends Error {
  override readonly name = 'SuiteParseError';
  readonly path: string;
  readonly issues: readonly SuiteIssue[];

  constructor(path: string, issues: readonly SuiteIssue[]) {
    const file = escapeForTerminal(path);
    const lines = issues.slice(0, MAX_LISTED_ISSUES).map((issue) => {
      const key = issue.path === '' ? '' : `${issue.path}: `;
      return `${file}:${String(issue.line)}:${String(issue.column)}: ${key}${issue.message}`;
    });
    if (issues.length > MAX_LISTED_ISSUES) {
      lines.push(`and ${String(issues.length - MAX_LISTED_ISSUES)} more`);
    }
    super(lines.join('\n'));
    this.path = path;
    this.issues = Object.freeze(issues.map((issue) => Object.freeze({ ...issue })));
  }
}

export interface TestCaseExpect {
  readonly decision: Decision;
  readonly rule?: string;
  readonly rules?: readonly string[];
}

export interface PolicyTestCase {
  readonly name: string;
  readonly tool: string;
  readonly args: JsonObject;
  readonly expect: TestCaseExpect;
}

export interface PolicyTestSuite {
  readonly version: 1;
  readonly path: string;
  /** Present if and only if the top-level `symlinks` key was declared in tests.yaml. */
  readonly symlinks?: ReadonlyMap<string, string>;
  readonly cases: readonly PolicyTestCase[];
}

export type SchemaCheckResult =
  | { readonly status: 'valid' }
  | { readonly status: 'skipped'; readonly reason?: string }
  | { readonly status: 'invalid'; readonly message: string };

/**
 * Port for looking up verified local tool definitions without importing Lane A's catalog/
 * directly into Lane B's testing/ module (design 7.2).
 */
export interface CachedToolResolver {
  resolve(toolId: string): CatalogTool | undefined;
  /** Sorted canonical tool IDs present in the lockfile, if a lockfile was loaded. */
  readonly lockfileTools?: readonly string[];
}

export interface SingleCallEvaluation {
  readonly tool: string;
  readonly schema: SchemaCheckResult;
  readonly policy: PolicyResult;
  readonly notes: readonly string[];
}

export interface CaseEvaluationResult {
  readonly name: string;
  readonly tool: string;
  readonly passed: boolean;
  readonly expected: TestCaseExpect;
  readonly schema: SchemaCheckResult;
  readonly policy: PolicyResult;
  readonly failures: readonly string[];
  readonly notes: readonly string[];
}

export interface SuiteRunSummary {
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly schemasChecked: number;
  readonly schemasSkipped: number;
  readonly schemasInvalid: number;
}

export interface SuiteRunResult {
  readonly suitePath: string;
  readonly ok: boolean;
  readonly summary: SuiteRunSummary;
  readonly cases: readonly CaseEvaluationResult[];
  readonly coverage: CoverageReport;
  readonly requireCoverage: boolean;
  readonly requireSchemas: boolean;
  readonly coverageFailed: boolean;
  readonly schemasFailed: boolean;
}

export interface EvaluateSingleCallOptions {
  readonly config: WicketConfig;
  readonly tool: string;
  readonly args: JsonObject;
  readonly cachedTools?: CachedToolResolver;
  readonly schemaValidator?: SchemaValidator;
  readonly pathInspector?: PathInspector;
  readonly sqlParser?: SqlParser;
}

export interface RunPolicySuiteOptions {
  readonly config: WicketConfig;
  readonly suite: PolicyTestSuite;
  readonly requireCoverage?: boolean;
  readonly requireSchemas?: boolean;
  readonly cachedTools?: CachedToolResolver;
  readonly schemaValidator?: SchemaValidator;
  /** Used only when `suite.symlinks` is absent; when `suite.symlinks` is present, a virtual inspector is always used. */
  readonly pathInspector?: PathInspector;
  readonly sqlParser?: SqlParser;
}

// ---------------------------------------------------------------------------
// Strict YAML file reader and parser for tests.yaml
// ---------------------------------------------------------------------------

type PathPart = string | number;
type KeyPath = readonly PathPart[];

interface Location {
  readonly key: number;
  readonly value: number;
  readonly children: Map<PathPart, Location>;
}

interface ParsedYaml {
  readonly value: unknown;
  readonly location: Location;
}

const YAML_MESSAGES: Readonly<Partial<Record<YAMLError['code'], string>>> = {
  ALIAS_PROPS: 'an alias must not have an anchor or a tag',
  BAD_ALIAS: 'invalid anchor or alias',
  BAD_DQ_ESCAPE: 'invalid escape sequence in a double-quoted string',
  BAD_INDENT: 'wrong indentation',
  BAD_SCALAR_START: 'a plain value cannot start with this character; put quotes around the value',
  BLOCK_AS_IMPLICIT_KEY: 'a nested mapping or list cannot start on this line',
  BLOCK_IN_FLOW: 'a block value is not allowed inside [ ] or { }',
  KEY_OVER_1024_CHARS: 'the key is too long',
  MISSING_CHAR: 'a character is missing, such as a closing quote, bracket, comma, colon or space',
  MULTILINE_IMPLICIT_KEY: 'a key must be on one line; a colon may be missing',
  MULTIPLE_ANCHORS: 'more than one anchor',
  MULTIPLE_TAGS: 'tags are not supported',
  RESOURCE_EXHAUSTION: 'nested too deeply',
  TAB_AS_INDENT: 'tabs cannot be used for indentation',
  TAG_RESOLVE_FAILED: 'tags are not supported',
  UNEXPECTED_TOKEN: 'unexpected text',
};

function quoteKey(key: string): string {
  const truncated = key.length > 64 ? `${key.slice(0, 64)}...` : key;
  return `"${escapeForTerminal(truncated)}"`;
}

function formatKeyPath(path: KeyPath): string {
  let out = '';
  for (const part of path) {
    if (typeof part === 'number') out += `[${String(part)}]`;
    else if (/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(part)) out += out === '' ? part : `.${part}`;
    else out += `[${quoteKey(part)}]`;
  }
  return out;
}

class ProblemCollector {
  readonly #file: string;
  readonly #lineStarts: number[] = [0];
  readonly #found: { offset: number; path: string; message: string }[] = [];

  constructor(file: string, text: string) {
    this.#file = file;
    for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) {
      this.#lineStarts.push(i + 1);
    }
  }

  add(offset: number, path: KeyPath, message: string): void {
    this.#found.push({ offset, path: formatKeyPath(path), message });
  }

  addAt(location: Location, path: KeyPath, message: string, at: 'key' | 'value' = 'value'): void {
    let cur = location;
    let found = true;
    for (const part of path) {
      const next = cur.children.get(part);
      if (next === undefined) {
        found = false;
        break;
      }
      cur = next;
    }
    this.add(at === 'key' && found ? cur.key : cur.value, path, message);
  }

  check(): void {
    if (this.#found.length === 0) return;
    const sorted = this.#found.toSorted((a, b) => a.offset - b.offset);
    throw new SuiteParseError(
      this.#file,
      sorted.map(({ offset, path, message }) => ({ ...this.#position(offset), path, message })),
    );
  }

  #position(offset: number): { line: number; column: number } {
    let low = 0;
    let high = this.#lineStarts.length - 1;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      if ((this.#lineStarts[mid] ?? 0) <= offset) low = mid;
      else high = mid - 1;
    }
    return { line: low + 1, column: offset - (this.#lineStarts[low] ?? 0) + 1 };
  }
}

function fileError(path: string, message: string): SuiteParseError {
  return new SuiteParseError(path, [{ line: 1, column: 1, path: '', message }]);
}

function getErrnoCode(error: unknown): string | undefined {
  if (typeof error === 'object' && error !== null && 'code' in error && typeof error.code === 'string') {
    return error.code;
  }
  return undefined;
}

function noFollowFlag(): number {
  return (constants as Partial<typeof constants>).O_NOFOLLOW ?? 0;
}

function nonBlockFlag(): number {
  return (constants as Partial<typeof constants>).O_NONBLOCK ?? 0;
}

async function readSuiteBytes(filePath: string): Promise<Buffer> {
  let handle;
  try {
    handle = await open(filePath, constants.O_RDONLY | noFollowFlag() | nonBlockFlag());
    const stats = await handle.stat();
    if (!stats.isFile()) {
      throw fileError(filePath, 'not a regular file');
    }
    if (stats.size > MAX_SUITE_FILE_BYTES) {
      throw fileError(filePath, 'the file is larger than 1 MiB');
    }
    const buffer = Buffer.alloc(MAX_SUITE_FILE_BYTES + 1);
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await handle.read(buffer, length, buffer.length - length, null);
      if (bytesRead === 0) break;
      length += bytesRead;
    }
    if (length > MAX_SUITE_FILE_BYTES) {
      throw fileError(filePath, 'the file is larger than 1 MiB');
    }
    return buffer.subarray(0, length);
  } catch (error) {
    if (error instanceof SuiteParseError) throw error;
    const code = getErrnoCode(error);
    if (code === 'ENOENT') throw fileError(filePath, 'the file does not exist');
    if (code === 'ELOOP' || code === 'EMLINK') throw fileError(filePath, 'refusing to read symlinked suite file');
    if (code === 'EACCES' || code === 'EPERM') throw fileError(filePath, 'no permission to read the file');
    throw fileError(filePath, 'the file cannot be read');
  } finally {
    if (handle !== undefined) await handle.close();
  }
}

function decodeSuiteUtf8(filePath: string, bytes: Uint8Array): string {
  if (bytes.length > MAX_SUITE_FILE_BYTES) {
    throw fileError(filePath, 'the file is larger than 1 MiB');
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw fileError(filePath, 'the file is not valid UTF-8');
  }
}

function isYamlNode(value: unknown): value is Node {
  return isScalar(value) || isMap(value) || isSeq(value) || isAlias(value);
}

function isPairNode(value: unknown): boolean {
  return typeof value === 'object' && value !== null && 'key' in value;
}

function startOf(node: Node, fallback: number): number {
  return node.range?.[0] ?? fallback;
}

class LimitReached extends Error {}

function tokenizeYaml(text: string, problems: ProblemCollector): CST.Token[] | undefined {
  const parser = new Parser();
  const tokens: CST.Token[] = [];
  for (const lexeme of new Lexer().lex(text)) {
    tokens.push(...parser.next(lexeme));
    if (parser.stack.length > MAX_PARSER_STACK) {
      problems.add(Math.min(parser.offset, text.length), [], `nested more than ${String(MAX_YAML_DEPTH)} levels deep`);
      return undefined;
    }
  }
  tokens.push(...parser.end());
  return tokens;
}

function composeYamlRoot(text: string, problems: ProblemCollector): Node | undefined {
  const loneReturn = text.search(/\r(?!\n)/);
  if (loneReturn !== -1) {
    problems.add(loneReturn, [], 'a carriage return without a line feed is not supported');
    return undefined;
  }
  const tokens = tokenizeYaml(text, problems);
  if (tokens === undefined) return undefined;
  for (const token of tokens) {
    if (token.type === 'directive') {
      problems.add(token.offset, [], 'YAML directives are not supported');
    }
  }
  const composer = new Composer({
    prettyErrors: false,
    uniqueKeys: false,
    merge: false,
    version: '1.2',
    schema: 'core',
    strict: true,
    logLevel: 'silent',
  });
  const [doc, second] = [...composer.compose(tokens, false, text.length)];
  if (doc === undefined) {
    problems.add(0, [], 'the file is empty');
    return undefined;
  }
  const reported = new Set<number>();
  for (const problem of [...doc.errors, ...doc.warnings]) {
    if (reported.has(problem.pos[0])) continue;
    reported.add(problem.pos[0]);
    if (problem.code === 'BAD_DIRECTIVE') continue;
    problems.add(problem.pos[0], [], YAML_MESSAGES[problem.code] ?? 'invalid YAML');
  }
  if (second !== undefined) {
    problems.add(second.range[0], [], 'the file must hold one YAML document');
  }
  if (doc.contents === null) {
    problems.add(0, [], 'the file is empty');
    return undefined;
  }
  return doc.contents;
}

function resolveAliases(root: Node): Map<Alias, Node> {
  const anchors = new Map<string, Node>();
  const targets = new Map<Alias, Node>();
  visit(root, {
    Node(_key, node) {
      if (isAlias(node)) {
        const target = anchors.get(node.source);
        if (target !== undefined) targets.set(node, target);
      } else if ((isMap(node) || isSeq(node) || isScalar(node)) && node.anchor !== undefined) {
        anchors.set(node.anchor, node);
      }
    },
  });
  return targets;
}

function convertYamlNodes(root: Node, problems: ProblemCollector): ParsedYaml {
  const targets = resolveAliases(root);
  const active = new Set<Node>();
  let nodeCount = 0;

  const count = (offset: number, path: KeyPath): void => {
    nodeCount += 1;
    if (nodeCount <= MAX_YAML_NODES) return;
    problems.add(offset, path, `more than ${String(MAX_YAML_NODES)} values, with aliases expanded`);
    throw new LimitReached();
  };

  const convertScalar = (value: unknown, source: string | undefined, offset: number, path: KeyPath): unknown => {
    if (value === null && (source === undefined || source === '')) {
      problems.add(offset, path, 'a value is missing');
    } else if (typeof value === 'string') {
      if (LONE_SURROGATE.test(value)) {
        problems.add(offset, path, 'the text contains half of a surrogate pair');
      }
    } else if (typeof value === 'number') {
      if (!Number.isFinite(value)) {
        problems.add(offset, path, 'the number is not finite');
      } else if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
        problems.add(offset, path, 'the integer is too large to be exact');
      }
      return value === 0 ? 0 : value;
    }
    return value;
  };

  const readKey = (pair: Pair, seen: Set<string>, path: KeyPath, fallback: number): [string, number] | undefined => {
    const key = pair.key;
    const offset = isYamlNode(key) ? startOf(key, fallback) : fallback;
    if (!isScalar(key) || typeof key.value !== 'string') {
      problems.add(offset, path, 'a key must be a plain or quoted string');
      return undefined;
    }
    const name = key.value;
    if (key.anchor !== undefined) problems.add(offset, path, 'a key must not have an anchor');
    if (key.tag !== undefined) problems.add(offset, path, 'tags are not supported');
    if (LONE_SURROGATE.test(name)) problems.add(offset, path, 'the text contains half of a surrogate pair');
    if (name === '<<') {
      problems.add(offset, path, 'YAML merge keys are not supported');
      return undefined;
    }
    if (name === '__proto__') {
      problems.add(offset, path, 'this key name is not allowed');
      return undefined;
    }
    if (seen.has(name)) {
      problems.add(offset, path, `duplicate key ${quoteKey(name)}`);
      return undefined;
    }
    seen.add(name);
    return [name, offset];
  };

  const convert = (node: Node, path: KeyPath, keyOffset: number, depth: number, fallback: number): ParsedYaml => {
    const offset = startOf(node, fallback);
    const location: Location = { key: keyOffset === -1 ? offset : keyOffset, value: offset, children: new Map() };
    if (isAlias(node)) {
      const target = targets.get(node);
      if (target === undefined) {
        problems.add(offset, path, 'the alias has no anchor before it');
      } else if (active.has(target)) {
        problems.add(offset, path, 'the alias refers to a value that contains it');
      } else {
        const inner = convert(target, path, keyOffset, depth, offset);
        return { value: inner.value, location: { ...location, children: inner.location.children } };
      }
      return { value: null, location };
    }
    count(offset, path);
    if (node.tag !== undefined) problems.add(offset, path, 'tags are not supported');
    if (isScalar(node)) return { value: convertScalar(node.value, node.source, offset, path), location };
    if (depth >= MAX_YAML_DEPTH) {
      problems.add(offset, path, `nested more than ${String(MAX_YAML_DEPTH)} levels deep`);
      return { value: null, location };
    }

    active.add(node);
    let value: unknown = null;
    if (isSeq(node)) {
      const items: unknown[] = [];
      for (const [index, item] of node.items.entries()) {
        const at = [...path, index];
        if (!isYamlNode(item)) {
          problems.add(offset, at, isPairNode(item) ? 'expected a value, not a key' : 'a value is missing');
          continue;
        }
        const child = convert(item, at, -1, depth + 1, offset);
        items.push(child.value);
        location.children.set(index, child.location);
      }
      value = items;
    } else if (isMap(node)) {
      const seen = new Set<string>();
      const obj: Record<string, unknown> = {};
      for (const pair of node.items) {
        const key = readKey(pair, seen, path, offset);
        if (key === undefined) continue;
        const at = [...path, key[0]];
        if (!isYamlNode(pair.value)) {
          count(key[1], at);
          problems.add(key[1], at, 'a value is missing');
          continue;
        }
        const child = convert(pair.value, at, key[1], depth + 1, key[1]);
        obj[key[0]] = child.value;
        location.children.set(key[0], child.location);
      }
      value = obj;
    } else {
      problems.add(offset, path, 'unsupported YAML value');
    }
    active.delete(node);
    return { value, location };
  };

  return convert(root, [], -1, 0, 0);
}

function parseStrictYaml(filePath: string, text: string): ParsedYaml {
  const problems = new ProblemCollector(filePath, text);
  try {
    const root = composeYamlRoot(text, problems);
    problems.check();
    if (root === undefined) throw fileError(filePath, 'the file is empty');
    const parsed = convertYamlNodes(root, problems);
    problems.check();
    return parsed;
  } catch (error) {
    if (error instanceof SuiteParseError) throw error;
    if (error instanceof LimitReached) problems.check();
    throw fileError(filePath, 'the file cannot be parsed as YAML');
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function deepFreezeJson<T>(value: T): T {
  if (typeof value !== 'object' || value === null || Object.isFrozen(value)) return value;
  Object.freeze(value);
  if (Array.isArray(value)) {
    for (const item of value) deepFreezeJson(item);
  } else {
    for (const item of Object.values(value)) deepFreezeJson(item);
  }
  return value;
}

function isValidJsonValue(value: unknown, depth = 0): value is Json {
  if (depth > MAX_YAML_DEPTH) return false;
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      if (!(i in value) || !isValidJsonValue(value[i], depth + 1)) return false;
    }
    return true;
  }
  if (!isPlainRecord(value)) return false;
  for (const key of Object.keys(value)) {
    if (key === '__proto__') return false;
    if (!isValidJsonValue(value[key], depth + 1)) return false;
  }
  return true;
}

/** Normalizes a virtual path to canonical `/seg1/seg2` form. Returns undefined if invalid. */
export function normalizeVirtualPath(raw: string): string | undefined {
  if (raw.length === 0 || !raw.startsWith('/')) return undefined;
  if (CONTROL_CHARS.test(raw) || raw.includes('\\')) return undefined;
  const rawSegments = raw.split('/');
  if (rawSegments.includes('..')) return undefined;
  const segments = rawSegments.filter((seg) => seg !== '' && seg !== '.');
  return segments.length === 0 ? '/' : `/${segments.join('/')}`;
}

/**
 * Strictly parses and validates a policy test suite YAML document (design 4.6).
 * Throws SuiteParseError on any syntax, safety, or schema violation.
 */
export function parseSuiteYaml(filePath: string, text: string): PolicyTestSuite {
  if (Buffer.byteLength(text, 'utf8') > MAX_SUITE_FILE_BYTES) {
    throw fileError(filePath, 'the file is larger than 1 MiB');
  }
  const { value, location } = parseStrictYaml(filePath, text);
  const problems = new ProblemCollector(filePath, text);

  if (!isPlainRecord(value)) {
    problems.addAt(location, [], 'suite root must be a YAML mapping');
    problems.check();
    throw fileError(filePath, 'suite root must be a YAML mapping');
  }

  for (const key of Object.keys(value)) {
    if (!ALLOWED_ROOT_KEYS.has(key)) {
      problems.addAt(location, [key], `unknown key ${quoteKey(key)}`, 'key');
    }
  }

  if (!Object.hasOwn(value, 'version')) {
    problems.addAt(location, ['version'], 'required key "version" is missing');
  } else if (value['version'] !== 1) {
    problems.addAt(location, ['version'], 'version must be 1');
  }

  let symlinks: Map<string, string> | undefined;
  if (Object.hasOwn(value, 'symlinks')) {
    const rawSymlinks = value['symlinks'];
    if (!isPlainRecord(rawSymlinks)) {
      problems.addAt(location, ['symlinks'], 'symlinks must be a mapping of absolute link paths to targets');
    } else {
      symlinks = new Map<string, string>();
      for (const [linkKey, targetVal] of Object.entries(rawSymlinks)) {
        const normalizedLink = normalizeVirtualPath(linkKey);
        if (normalizedLink === undefined || normalizedLink === '/') {
          problems.addAt(
            location,
            ['symlinks', linkKey],
            'symlink key must be an absolute path without "..", backslashes, or control characters',
            'key',
          );
          continue;
        }
        if (symlinks.has(normalizedLink)) {
          problems.addAt(
            location,
            ['symlinks', linkKey],
            `duplicate symlink path ${quoteKey(normalizedLink)} after normalization`,
            'key',
          );
          continue;
        }
        if (typeof targetVal !== 'string' || targetVal.length === 0 || CONTROL_CHARS.test(targetVal)) {
          problems.addAt(
            location,
            ['symlinks', linkKey],
            'symlink target must be a non-empty string without control characters',
          );
          continue;
        }
        symlinks.set(normalizedLink, targetVal);
      }
    }
  }

  const parsedCases: PolicyTestCase[] = [];
  if (!Object.hasOwn(value, 'cases')) {
    problems.addAt(location, ['cases'], 'required key "cases" is missing');
  } else if (!Array.isArray(value['cases'])) {
    problems.addAt(location, ['cases'], 'cases must be a list');
  } else {
    for (const [index, rawCase] of value['cases'].entries()) {
      const basePath: KeyPath = ['cases', index];
      if (!isPlainRecord(rawCase)) {
        problems.addAt(location, basePath, 'test case must be a mapping');
        continue;
      }
      for (const key of Object.keys(rawCase)) {
        if (!ALLOWED_CASE_KEYS.has(key)) {
          problems.addAt(location, [...basePath, key], `unknown key ${quoteKey(key)}`, 'key');
        }
      }

      const rawName = rawCase['name'];
      if (!Object.hasOwn(rawCase, 'name')) {
        problems.addAt(location, [...basePath, 'name'], 'required key "name" is missing');
      } else if (typeof rawName !== 'string' || rawName.trim() === '') {
        problems.addAt(location, [...basePath, 'name'], 'name must be a non-empty string');
      }

      const rawTool = rawCase['tool'];
      const validTool = typeof rawTool === 'string' && CANONICAL_TOOL_ID.test(rawTool);
      if (!Object.hasOwn(rawCase, 'tool')) {
        problems.addAt(location, [...basePath, 'tool'], 'required key "tool" is missing');
      } else if (typeof rawTool !== 'string' || rawTool.length === 0) {
        problems.addAt(location, [...basePath, 'tool'], 'tool must be a non-empty string');
      } else if (!validTool) {
        problems.addAt(
          location,
          [...basePath, 'tool'],
          'tool must be a valid canonical tool ID (e.g. github.get_issue)',
        );
      }

      let argsObj: JsonObject = {};
      if (Object.hasOwn(rawCase, 'args')) {
        const rawArgs = rawCase['args'];
        if (!isPlainRecord(rawArgs) || !isValidJsonValue(rawArgs)) {
          problems.addAt(location, [...basePath, 'args'], 'args must be a plain JSON object');
        } else {
          argsObj = deepFreezeJson(rawArgs as JsonObject);
        }
      } else {
        argsObj = Object.freeze({});
      }

      const expectPath: KeyPath = [...basePath, 'expect'];
      let expectObj: TestCaseExpect | undefined;
      if (!Object.hasOwn(rawCase, 'expect')) {
        problems.addAt(location, expectPath, 'required key "expect" is missing');
      } else if (!isPlainRecord(rawCase['expect'])) {
        problems.addAt(location, expectPath, 'expect must be a mapping');
      } else {
        const rawExpect = rawCase['expect'];
        for (const key of Object.keys(rawExpect)) {
          if (!ALLOWED_EXPECT_KEYS.has(key)) {
            problems.addAt(location, [...expectPath, key], `unknown key ${quoteKey(key)}`, 'key');
          }
        }

        const rawDecision = rawExpect['decision'];
        let decision: Decision | undefined;
        if (!Object.hasOwn(rawExpect, 'decision')) {
          problems.addAt(location, [...expectPath, 'decision'], 'required key "decision" is missing');
        } else if (typeof rawDecision !== 'string' || !VALID_DECISIONS.has(rawDecision)) {
          problems.addAt(location, [...expectPath, 'decision'], 'decision must be "allow", "confirm", or "deny"');
        } else {
          decision = rawDecision as Decision;
        }

        let rule: string | undefined;
        if (Object.hasOwn(rawExpect, 'rule')) {
          const rawRule = rawExpect['rule'];
          if (typeof rawRule !== 'string' || rawRule.length === 0) {
            problems.addAt(location, [...expectPath, 'rule'], 'rule must be a non-empty string');
          } else {
            rule = rawRule;
          }
        }

        let rules: readonly string[] | undefined;
        if (Object.hasOwn(rawExpect, 'rules')) {
          const rawRules = rawExpect['rules'];
          if (!Array.isArray(rawRules) || rawRules.length === 0) {
            problems.addAt(location, [...expectPath, 'rules'], 'rules must be a non-empty list of rule IDs');
          } else {
            const validRules: string[] = [];
            for (const [rIdx, item] of rawRules.entries()) {
              if (typeof item !== 'string' || item.length === 0) {
                problems.addAt(location, [...expectPath, 'rules', rIdx], 'rule ID must be a non-empty string');
              } else {
                validRules.push(item);
              }
            }
            rules = Object.freeze(validRules);
          }
        }

        if (decision !== undefined) {
          expectObj = Object.freeze({
            decision,
            ...(rule !== undefined ? { rule } : {}),
            ...(rules !== undefined ? { rules } : {}),
          });
        }
      }

      if (typeof rawName === 'string' && rawName.trim() !== '' && validTool && expectObj !== undefined) {
        parsedCases.push(
          Object.freeze({
            name: rawName,
            tool: rawTool,
            args: argsObj,
            expect: expectObj,
          }),
        );
      }
    }
  }

  problems.check();

  return Object.freeze({
    version: 1 as const,
    path: filePath,
    ...(symlinks !== undefined ? { symlinks } : {}),
    cases: Object.freeze(parsedCases),
  });
}

/** Loads and strictly validates a `tests.yaml` file from disk. */
export async function loadSuiteFile(filePath: string): Promise<PolicyTestSuite> {
  const absPath = resolve(filePath);
  const bytes = await readSuiteBytes(absPath);
  const text = decodeSuiteUtf8(absPath, bytes);
  return parseSuiteYaml(absPath, text);
}

// ---------------------------------------------------------------------------
// Virtual PathInspector for portable symlink suites (design 4.6)
// ---------------------------------------------------------------------------

/**
 * Builds a virtual PathInspector using ONLY the provided symlinks map.
 * Any path not in the map is treated as a plain entry, never touching the host OS filesystem.
 */
export function createVirtualPathInspector(
  symlinks: ReadonlyMap<string, string> | Readonly<Record<string, string>>,
): PathInspector {
  const map = new Map<string, string>();
  const entries = symlinks instanceof Map ? [...symlinks.entries()] : Object.entries(symlinks);
  for (const [rawLink, target] of entries) {
    const normalized = normalizeVirtualPath(rawLink);
    if (normalized !== undefined) {
      map.set(normalized, target);
    }
  }

  return Object.freeze<PathInspector>({
    async inspect(path: string) {
      const normalized = normalizeVirtualPath(path);
      if (normalized === undefined) return { kind: 'error' };
      const target = map.get(normalized);
      if (target !== undefined) {
        return { kind: 'symlink', target };
      }
      return { kind: 'entry' };
    },
  });
}

// ---------------------------------------------------------------------------
// Evaluation helpers
// ---------------------------------------------------------------------------

function collectAuthoringNotes(policy: PolicyResult): readonly string[] {
  const notes: string[] = [];
  // Appendix A: print a note when a call reaches default because an allow condition failed.
  const reachedDefault = policy.decidingRules.length === 1 && policy.decidingRules[0] === 'default';
  if (reachedDefault) {
    const failedAllow = policy.trace.some(
      (entry) => entry.effect === 'allow' && (entry.outcome === 'not_matched' || entry.outcome === 'unclear'),
    );
    if (failedAllow) {
      notes.push(
        'call reached default because an allow condition did not match; put hard limits in a require rule to deny instead of falling through to default.',
      );
    }
  }
  return Object.freeze(notes);
}

function checkSchema(
  toolId: string,
  args: JsonObject,
  cachedTools: CachedToolResolver | undefined,
  validator: SchemaValidator,
): SchemaCheckResult {
  if (cachedTools === undefined) {
    return Object.freeze({ status: 'skipped' });
  }
  const catalogTool = cachedTools.resolve(toolId);
  if (catalogTool === undefined || catalogTool.definition === undefined) {
    return Object.freeze({ status: 'skipped' });
  }
  const result = validator.validateInput(catalogTool, args);
  if (result.ok) {
    return Object.freeze({ status: 'valid' });
  }
  return Object.freeze({ status: 'invalid', message: result.message });
}

function arraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function checkCaseExpectations(
  expected: TestCaseExpect,
  policy: PolicyResult,
  schema: SchemaCheckResult,
  requireSchemas: boolean,
): readonly string[] {
  const failures: string[] = [];

  if (schema.status === 'invalid') {
    failures.push(`schema invalid: ${schema.message}`);
  } else if (schema.status === 'skipped' && requireSchemas) {
    failures.push('schema check skipped (--require-schemas)');
  }

  if (policy.decision !== expected.decision) {
    failures.push(`expected decision ${expected.decision}, got ${policy.decision} (decided by ${policy.decidedBy})`);
  }

  if (expected.rule !== undefined && !policy.decidingRules.includes(expected.rule)) {
    failures.push(`expected deciding rule "${expected.rule}", got [${policy.decidingRules.join(', ')}]`);
  }

  if (expected.rules !== undefined) {
    const expectedSorted = [...expected.rules].sort(compareUtf16);
    if (!arraysEqual(expectedSorted, policy.decidingRules)) {
      failures.push(`expected deciding rules [${expectedSorted.join(', ')}], got [${policy.decidingRules.join(', ')}]`);
    }
  }

  return Object.freeze(failures);
}

/** Evaluates a single offline tool call with the real PolicyEngine and SchemaValidator. */
export async function evaluateSingleCall(options: EvaluateSingleCallOptions): Promise<SingleCallEvaluation> {
  let ownedSqlParser: SqlWorkerParser | undefined;
  const sqlParser = options.sqlParser ?? (ownedSqlParser = createSqlWorkerParser());
  const pathInspector = options.pathInspector ?? createFsPathInspector();
  const schemaValidator =
    options.schemaValidator ??
    createSchemaValidator({
      maxArrayItems: options.config.limits.maxArrayItems,
      maxObjectKeys: options.config.limits.maxObjectKeys,
    });

  try {
    const validators = createConditionValidators({ pathInspector, sqlParser });
    const engine = createPolicyEngine(options.config, { validators });
    const frozenArgs = deepFreezeJson(structuredClone(options.args));
    const schema = checkSchema(options.tool, frozenArgs, options.cachedTools, schemaValidator);
    const policy = await engine.evaluate(options.tool as CanonicalToolId, frozenArgs);
    const notes = collectAuthoringNotes(policy);
    return Object.freeze({
      tool: options.tool,
      schema,
      policy,
      notes,
    });
  } finally {
    if (ownedSqlParser !== undefined) {
      await ownedSqlParser.close();
    }
  }
}

/** Runs an entire policy test suite offline with real policy, schema, and coverage tracking. */
export async function runPolicySuite(options: RunPolicySuiteOptions): Promise<SuiteRunResult> {
  const requireCoverage = options.requireCoverage === true;
  const requireSchemas = options.requireSchemas === true;

  let ownedSqlParser: SqlWorkerParser | undefined;
  const sqlParser = options.sqlParser ?? (ownedSqlParser = createSqlWorkerParser());
  const pathInspector =
    options.suite.symlinks !== undefined
      ? createVirtualPathInspector(options.suite.symlinks)
      : (options.pathInspector ?? createFsPathInspector());
  const schemaValidator =
    options.schemaValidator ??
    createSchemaValidator({
      maxArrayItems: options.config.limits.maxArrayItems,
      maxObjectKeys: options.config.limits.maxObjectKeys,
    });

  try {
    const validators = createConditionValidators({ pathInspector, sqlParser });
    const engine = createPolicyEngine(options.config, { validators });
    const tracker = createCoverageTracker(options.config.rules);

    const results: CaseEvaluationResult[] = [];
    let passedCount = 0;
    let failedCount = 0;
    let schemasChecked = 0;
    let schemasSkipped = 0;
    let schemasInvalid = 0;

    for (const testCase of options.suite.cases) {
      const frozenArgs = deepFreezeJson(structuredClone(testCase.args));
      const schema = checkSchema(testCase.tool, frozenArgs, options.cachedTools, schemaValidator);
      if (schema.status === 'valid') schemasChecked += 1;
      else if (schema.status === 'invalid') {
        schemasChecked += 1;
        schemasInvalid += 1;
      } else {
        schemasSkipped += 1;
      }

      const policy = await engine.evaluate(testCase.tool as CanonicalToolId, frozenArgs);
      tracker.record(testCase.name, policy.matched);

      const failures = checkCaseExpectations(testCase.expect, policy, schema, requireSchemas);
      const passed = failures.length === 0;
      if (passed) passedCount += 1;
      else failedCount += 1;

      const notes = collectAuthoringNotes(policy);
      results.push(
        Object.freeze({
          name: testCase.name,
          tool: testCase.tool,
          passed,
          expected: testCase.expect,
          schema,
          policy,
          failures,
          notes,
        }),
      );
    }

    const coverage = tracker.report(options.cachedTools?.lockfileTools);
    const coverageFailed = requireCoverage && !coverage.passed;
    const schemasFailed = requireSchemas && schemasSkipped > 0;
    const ok = failedCount === 0 && !coverageFailed && !schemasFailed;

    return Object.freeze({
      suitePath: options.suite.path,
      ok,
      summary: Object.freeze({
        total: results.length,
        passed: passedCount,
        failed: failedCount,
        schemasChecked,
        schemasSkipped,
        schemasInvalid,
      }),
      cases: Object.freeze(results),
      coverage,
      requireCoverage,
      requireSchemas,
      coverageFailed,
      schemasFailed,
    });
  } finally {
    if (ownedSqlParser !== undefined) {
      await ownedSqlParser.close();
    }
  }
}

// ---------------------------------------------------------------------------
// Human-readable output formatters (design 4.6)
// ---------------------------------------------------------------------------

function explainDecision(policy: PolicyResult): string {
  if (policy.decidingRules.length === 1 && policy.decidingRules[0] === 'default') {
    return 'default';
  }
  const hasMatchedAllow = policy.trace.some((t) => t.effect === 'allow' && t.outcome === 'matched');
  const hasMatchedConfirm = policy.trace.some((t) => t.effect === 'confirm' && t.outcome === 'matched');
  const hasMatchedDeny = policy.trace.some((t) => t.effect === 'deny' && t.outcome === 'matched');
  const hasFailedRequire = policy.trace.some(
    (t) => t.effect === 'require' && (t.outcome === 'failed' || t.outcome === 'unclear'),
  );

  if (policy.decision === 'deny') {
    if (hasMatchedDeny) {
      if (hasMatchedConfirm) return 'deny beats confirm';
      if (hasMatchedAllow) return 'deny beats allow';
      return 'deny rule matched';
    }
    if (hasFailedRequire) {
      if (hasMatchedConfirm) return 'require beats confirm';
      if (hasMatchedAllow) return 'require beats allow';
      return 'require not satisfied';
    }
    return 'denied';
  }

  if (policy.decision === 'confirm') {
    if (hasMatchedAllow) return 'confirm beats allow';
    return 'confirm rule matched';
  }

  return 'allow rule matched';
}

function formatTraceOutcome(entry: RuleTrace): string {
  if (entry.effect === 'require' && (entry.outcome === 'failed' || entry.outcome === 'unclear')) {
    return entry.outcome.toUpperCase();
  }
  return entry.outcome;
}

/** Formats a single-call evaluation as a readable rule-by-rule trace (design 4.6). */
export function formatSingleCallTrace(evaluation: SingleCallEvaluation): string {
  const { tool, schema, policy, notes } = evaluation;
  const labelWidth = Math.max(22, ...policy.trace.map((entry) => escapeForTerminal(entry.rule).length + 2));
  const padLabel = (label: string): string => label.padEnd(labelWidth);

  const lines: string[] = [];
  const tag = policy.decision.toUpperCase();
  const prefix = tag.length < 6 ? tag.padEnd(6) : `${tag} `;
  lines.push(`${prefix}${escapeForTerminal(tool)}`);

  const schemaText =
    schema.status === 'valid'
      ? 'valid'
      : schema.status === 'skipped'
        ? 'skipped'
        : `invalid  ${escapeForTerminal(schema.message)}`;
  lines.push(`  ${padLabel('schema')}${schemaText}`);

  for (const entry of policy.trace) {
    const ruleLabel = padLabel(escapeForTerminal(entry.rule));
    const effect = entry.effect.padEnd(10);
    const outcome = formatTraceOutcome(entry).padEnd(11);
    const detail = entry.detail !== undefined ? `  ${escapeForTerminal(entry.detail)}` : '';
    lines.push(`  ${ruleLabel}${effect}${outcome.trimEnd()}${detail}`);
  }

  lines.push(`  ${padLabel('deciding rules')}${policy.decidingRules.map((id) => escapeForTerminal(id)).join(', ')}`);
  lines.push(`  ${padLabel('decision')}${policy.decision} (${explainDecision(policy)})`);

  if (policy.reason !== undefined) {
    lines.push(`  ${padLabel('reason')}${escapeForTerminal(policy.reason)}`);
  }

  for (const note of notes) {
    lines.push(`  ${padLabel('note')}${escapeForTerminal(note)}`);
  }

  return `${lines.join('\n')}\n`;
}

/** Formats a policy suite run result for human-readable terminal output. */
export function formatSuiteReport(result: SuiteRunResult): string {
  const lines: string[] = [];

  for (const item of result.cases) {
    const status = item.passed ? 'PASS' : 'FAIL';
    const schemaTag = `schema: ${item.schema.status}`;
    lines.push(`${status}  ${escapeForTerminal(item.name)}  (${escapeForTerminal(item.tool)}, ${schemaTag})`);
    for (const failure of item.failures) {
      lines.push(`      ${escapeForTerminal(failure)}`);
    }
    for (const note of item.notes) {
      lines.push(`      note: ${escapeForTerminal(note)}`);
    }
  }

  lines.push('');
  lines.push(
    `Results: ${String(result.summary.passed)} passed, ${String(result.summary.failed)} failed, ${String(result.summary.total)} total`,
  );
  if (result.summary.schemasSkipped > 0) {
    lines.push(
      `Schemas: ${String(result.summary.schemasChecked)} checked, ${String(result.summary.schemasSkipped)} skipped`,
    );
  } else if (result.summary.total > 0) {
    lines.push(`Schemas: ${String(result.summary.schemasChecked)} checked, 0 skipped`);
  }

  lines.push(formatCoverageReport(result.coverage).trimEnd());

  if (result.coverageFailed) {
    lines.push('FAILED: --require-coverage gate failed.');
  }
  if (result.schemasFailed) {
    lines.push('FAILED: --require-schemas gate failed (one or more schema checks were skipped).');
  }

  return `${lines.join('\n')}\n`;
}
