/**
 * Loads and renders wicket.yaml (design 4.9).
 *
 * The stages are: read bytes, parse YAML, check the structure (schema.ts), then check and convert.
 * Each stage reports all of its problems and stops the next one. Messages hold key names, rule IDs,
 * variable names and fixed words only. Configured and expanded values can be secrets.
 */
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { resolve } from 'node:path';

import { Composer, Document, isAlias, isMap, isScalar, isSeq, Lexer, Parser, stringify, visit } from 'yaml';
import type { Alias, CST, Node, Pair, YAMLError } from 'yaml';

import type {
  ConditionConfig,
  ConfigLoader,
  ConfigLoadOptions,
  ConfiguredValue,
  FsPathCheck,
  LoadedConfig,
  Operator,
  RuleConfig,
  ServerConfig,
  SqlCheck,
  UrlCheck,
  WicketConfig,
} from '../contracts/config.js';
import type { Json } from '../contracts/types.js';
import { parsePath, PathSyntaxError } from '../policy/path.js';
import {
  compileGlob,
  compilePolicyRegex,
  compileSearchPattern,
  compileToolSelector,
  PatternError,
  search,
  selectorMayMatchServer,
} from '../policy/safe-regex.js';
import { expand, ExpansionError, parseTemplate } from './env.js';
import type { Environment, Expansion } from './env.js';
import { fileSchema, GRANT_OPERATORS } from './schema.js';
import type { FileCondition, FileConfig, FileRule, FileServer } from './schema.js';

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_NODES = 100_000;
const MAX_DEPTH = 64;
/** The parser's stack also holds the document, a scalar and open pairs. */
const MAX_PARSER_STACK = MAX_DEPTH + 8;
const MAX_DURATION_MS = 24 * 60 * 60 * 1000;
const MAX_SIZE_BYTES = 1024 ** 3;
const MAX_SQL_BYTES = 256 * 1024;
/** Issues listed in the error message. `issues` always holds all of them. */
const MAX_LISTED = 20;

/** Where a problem is. Line and column start at 1. Columns count UTF-16 code units. */
export interface ConfigIssue {
  readonly line: number;
  readonly column: number;
  /** Key path, such as `rules[0].tools`. Empty for the file as a whole. */
  readonly path: string;
  readonly message: string;
}

/** The only error that the loader throws. It never contains a configured or expanded value. */
export class ConfigError extends Error {
  override readonly name = 'ConfigError';
  readonly path: string;
  readonly issues: readonly ConfigIssue[];

  constructor(path: string, issues: readonly ConfigIssue[]) {
    const file = printable(path);
    const lines = issues.slice(0, MAX_LISTED).map((issue) => {
      const key = issue.path === '' ? '' : `${issue.path}: `;
      return `${file}:${String(issue.line)}:${String(issue.column)}: ${key}${issue.message}`;
    });
    if (issues.length > MAX_LISTED) lines.push(`and ${String(issues.length - MAX_LISTED)} more`);
    super(lines.join('\n'));
    this.path = path;
    this.issues = Object.freeze(issues.map((issue) => Object.freeze({ ...issue })));
  }
}

/** Escapes characters that could change how a terminal shows the text. */
function printable(text: string): string {
  return text.replace(
    /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Surrogate}]/gu,
    (character) => `\\u{${(character.codePointAt(0) ?? 0).toString(16)}}`,
  );
}

/**
 * A key name for a message, escaped and shortened. The key ends before the first `=`, `:` or white
 * space, because a mistake such as `env: { TOKEN=value }` puts a secret into the key.
 */
function quoteKey(key: string): string {
  const name = /^[^=:\s]{0,64}/.exec(key)?.[0] ?? '';
  return `"${printable(name)}${name === key ? '' : '...'}"`;
}

type Path = readonly (string | number)[];

function formatPath(path: Path): string {
  let out = '';
  for (const part of path) {
    if (typeof part === 'number') out += `[${String(part)}]`;
    else if (/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(part)) out += out === '' ? part : `.${part}`;
    else out += `[${quoteKey(part)}]`;
  }
  return out;
}

/** Offsets of a value, of its key if it has one, and of everything inside. */
interface Location {
  readonly key: number;
  readonly value: number;
  readonly children: Map<string | number, Location>;
}

/** Collects the problems of one stage. */
class Problems {
  readonly #file: string;
  readonly #lineStarts: number[] = [0];
  readonly #found: { offset: number; path: string; message: string }[] = [];

  constructor(file: string, text: string) {
    this.#file = file;
    for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) this.#lineStarts.push(i + 1);
  }

  add(offset: number, path: Path, message: string): void {
    this.#found.push({ offset, path: formatPath(path), message });
  }

  /** Ends the stage. Throws if there is any problem. */
  check(): void {
    if (this.#found.length === 0) return;
    const sorted = this.#found.toSorted((a, b) => a.offset - b.offset);
    throw new ConfigError(
      this.#file,
      sorted.map(({ offset, path, message }) => ({ ...this.#position(offset), path, message })),
    );
  }

  #position(offset: number): { line: number; column: number } {
    let low = 0;
    let high = this.#lineStarts.length - 1;
    while (low < high) {
      const middle = Math.ceil((low + high) / 2);
      if ((this.#lineStarts[middle] ?? 0) <= offset) low = middle;
      else high = middle - 1;
    }
    return { line: low + 1, column: offset - (this.#lineStarts[low] ?? 0) + 1 };
  }
}

/** A problem with the file itself, before there is any text to point to. */
function fileError(path: string, message: string): ConfigError {
  return new ConfigError(path, [{ line: 1, column: 1, path: '', message }]);
}

// Stage 1: bytes.

async function readConfigFile(path: string): Promise<Buffer> {
  try {
    // Without O_NONBLOCK, opening a named pipe would wait for a writer. Windows has no such flag.
    const nonBlocking = (constants as Partial<typeof constants>).O_NONBLOCK ?? 0;
    const file = await open(path, constants.O_RDONLY | nonBlocking);
    try {
      if (!(await file.stat()).isFile()) throw fileError(path, 'not a regular file');
      // One byte more than the limit, so a file that grows meanwhile is noticed too.
      const buffer = Buffer.alloc(MAX_FILE_BYTES + 1);
      let length = 0;
      while (length < buffer.length) {
        const { bytesRead } = await file.read(buffer, length, buffer.length - length, null);
        if (bytesRead === 0) break;
        length += bytesRead;
      }
      return buffer.subarray(0, length);
    } finally {
      await file.close();
    }
  } catch (error) {
    if (error instanceof ConfigError) throw error;
    const code = typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
    if (code === 'ENOENT') throw fileError(path, 'the file does not exist');
    if (code === 'EACCES' || code === 'EPERM') throw fileError(path, 'no permission to read the file');
    throw fileError(path, 'the file cannot be read');
  }
}

function decode(file: string, bytes: Uint8Array): string {
  if (bytes.length > MAX_FILE_BYTES) throw fileError(file, 'the file is larger than 1 MiB');
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw fileError(file, 'the file is not valid UTF-8');
  }
}

// Stage 2: YAML.

/** Own wording for the parser's codes. Its messages can quote the file. */
const YAML_MESSAGES: Readonly<Partial<Record<YAMLError['code'], string>>> = {
  ALIAS_PROPS: 'an alias must not have an anchor or a tag',
  BAD_ALIAS: 'invalid anchor or alias',
  BAD_DQ_ESCAPE: 'invalid escape sequence in a double-quoted string',
  BAD_INDENT: 'wrong indentation',
  BAD_SCALAR_START: 'a plain value cannot start with this character. Put quotes around the value',
  BLOCK_AS_IMPLICIT_KEY: 'a nested mapping or list cannot start on this line',
  BLOCK_IN_FLOW: 'a block value is not allowed inside [ ] or { }',
  KEY_OVER_1024_CHARS: 'the key is too long',
  MISSING_CHAR: 'a character is missing, such as a closing quote, bracket, comma, colon or space',
  MULTILINE_IMPLICIT_KEY: 'a key must be on one line. A colon may be missing',
  MULTIPLE_ANCHORS: 'more than one anchor',
  MULTIPLE_TAGS: 'tags are not supported',
  RESOURCE_EXHAUSTION: 'nested too deeply',
  TAB_AS_INDENT: 'tabs cannot be used for indentation',
  TAG_RESOLVE_FAILED: 'tags are not supported',
  UNEXPECTED_TOKEN: 'unexpected text',
};

const TOO_DEEP = `nested more than ${String(MAX_DEPTH)} levels deep`;

/** Only an escape such as "\ud800" can produce this. No other program could receive such text. */
const LONE_SURROGATE = /\p{Surrogate}/u;
const INVALID_UNICODE = 'the text contains half of a surrogate pair';

interface ParsedYaml {
  readonly value: unknown;
  readonly location: Location;
}

/** Tokens of the file, or undefined after a reported problem that makes composing pointless. */
function tokenize(text: string, problems: Problems): CST.Token[] | undefined {
  const parser = new Parser();
  const tokens: CST.Token[] = [];
  for (const lexeme of new Lexer().lex(text)) {
    tokens.push(...parser.next(lexeme));
    // The composer is recursive, and very deep nesting can abort the process inside it.
    if (parser.stack.length > MAX_PARSER_STACK) {
      problems.add(Math.min(parser.offset, text.length), [], TOO_DEEP);
      return undefined;
    }
  }
  tokens.push(...parser.end());
  return tokens;
}

function composeDocument(text: string, problems: Problems): Node | undefined {
  // YAML counts a lone carriage return as a line break, but the parser does not. A rule after
  // `# comment\r` would silently become a part of the comment.
  const loneReturn = text.search(/\r(?!\n)/);
  if (loneReturn !== -1) {
    problems.add(loneReturn, [], 'a carriage return without a line feed is not supported');
    return undefined;
  }
  const tokens = tokenize(text, problems);
  if (tokens === undefined) return undefined;
  for (const token of tokens) {
    if (token.type === 'directive') problems.add(token.offset, [], 'YAML directives are not supported');
  }
  const composer = new Composer({
    prettyErrors: false,
    // Checked by the converter below, in linear time.
    uniqueKeys: false,
    merge: false,
    version: '1.2',
    schema: 'core',
    strict: true,
    logLevel: 'silent',
  });
  const [document, second] = [...composer.compose(tokens, false, text.length)];
  if (document === undefined) {
    problems.add(0, [], 'the file is empty');
    return undefined;
  }
  const reported = new Set<number>();
  for (const problem of [...document.errors, ...document.warnings]) {
    // The parser often reports several problems at one place. The first is the most useful.
    if (reported.has(problem.pos[0])) continue;
    reported.add(problem.pos[0]);
    // Reported above, with the position of the whole line.
    if (problem.code === 'BAD_DIRECTIVE') continue;
    problems.add(problem.pos[0], [], YAML_MESSAGES[problem.code] ?? 'invalid YAML');
  }
  if (second !== undefined) problems.add(second.range[0], [], 'the file must hold one YAML document');
  if (document.contents === null) {
    problems.add(0, [], 'the file is empty');
    return undefined;
  }
  return document.contents;
}

/** Finds the node that each alias refers to. An anchor holds until a later one has the same name. */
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

/** Thrown to leave the converter once a limit is reached. */
class LimitReached extends Error {}

/** Converts the nodes to plain values, and records where each value is. */
function convertNodes(root: Node, problems: Problems): ParsedYaml {
  const targets = resolveAliases(root);
  const active = new Set<Node>();
  let nodes = 0;

  const count = (offset: number, path: Path): void => {
    nodes += 1;
    if (nodes <= MAX_NODES) return;
    problems.add(offset, path, `more than ${String(MAX_NODES)} values, with aliases expanded`);
    throw new LimitReached();
  };

  const convertScalar = (value: unknown, source: string | undefined, offset: number, path: Path): unknown => {
    if (value === null && (source === undefined || source === '')) {
      problems.add(offset, path, 'a value is missing');
    } else if (typeof value === 'string') {
      if (LONE_SURROGATE.test(value)) problems.add(offset, path, INVALID_UNICODE);
    } else if (typeof value === 'number') {
      if (!Number.isFinite(value)) problems.add(offset, path, 'the number is not finite');
      else if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
        problems.add(offset, path, 'the integer is too large to be exact');
      }
      return value === 0 ? 0 : value;
    }
    return value;
  };

  const keyName = (pair: Pair, seen: Set<string>, path: Path, fallback: number): [string, number] | undefined => {
    const key = pair.key;
    const offset = isNode(key) ? startOf(key, fallback) : fallback;
    if (!isScalar(key) || typeof key.value !== 'string') {
      problems.add(offset, path, 'a key must be a plain or quoted string');
      return undefined;
    }
    const name = key.value;
    if (key.anchor !== undefined) problems.add(offset, path, 'a key must not have an anchor');
    if (key.tag !== undefined) problems.add(offset, path, 'tags are not supported');
    if (LONE_SURROGATE.test(name)) problems.add(offset, path, INVALID_UNICODE);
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

  /** `offset` is set for the target of an alias, so that its problems point to the alias. */
  const convert = (node: Node, path: Path, keyOffset: number, depth: number, fallback: number): ParsedYaml => {
    const offset = startOf(node, fallback);
    const location: Location = { key: keyOffset === -1 ? offset : keyOffset, value: offset, children: new Map() };
    if (isAlias(node)) {
      const target = targets.get(node);
      if (target === undefined) problems.add(offset, path, 'the alias has no anchor before it');
      else if (active.has(target)) problems.add(offset, path, 'the alias refers to a value that contains it');
      else {
        const { value, location: inner } = convert(target, path, keyOffset, depth, offset);
        return { value, location: { ...location, children: inner.children } };
      }
      return { value: null, location };
    }
    count(offset, path);
    if (node.tag !== undefined) problems.add(offset, path, 'tags are not supported');
    if (isScalar(node)) return { value: convertScalar(node.value, node.source, offset, path), location };
    if (depth >= MAX_DEPTH) {
      problems.add(offset, path, TOO_DEEP);
      return { value: null, location };
    }

    active.add(node);
    let value: unknown = null;
    if (isSeq(node)) {
      const items: unknown[] = [];
      for (const [index, item] of node.items.entries()) {
        const at = [...path, index];
        if (!isNode(item)) {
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
      const object: Record<string, unknown> = {};
      for (const pair of node.items) {
        const key = keyName(pair, seen, path, offset);
        if (key === undefined) continue;
        const at = [...path, key[0]];
        if (!isNode(pair.value)) {
          count(key[1], at);
          problems.add(key[1], at, 'a value is missing');
          continue;
        }
        const child = convert(pair.value, at, key[1], depth + 1, key[1]);
        object[key[0]] = child.value;
        location.children.set(key[0], child.location);
      }
      value = object;
    } else {
      problems.add(offset, path, 'unsupported YAML value');
    }
    active.delete(node);
    return { value, location };
  };

  return convert(root, [], -1, 0, 0);
}

function isNode(value: unknown): value is Node {
  return isScalar(value) || isMap(value) || isSeq(value) || isAlias(value);
}

function isPairNode(value: unknown): boolean {
  return typeof value === 'object' && value !== null && 'key' in value;
}

function startOf(node: Node, fallback: number): number {
  return node.range?.[0] ?? fallback;
}

function parseYaml(file: string, text: string): ParsedYaml {
  const problems = new Problems(file, text);
  try {
    const root = composeDocument(text, problems);
    problems.check();
    if (root === undefined) throw fileError(file, 'the file is empty');
    const parsed = convertNodes(root, problems);
    problems.check();
    return parsed;
  } catch (error) {
    if (error instanceof ConfigError) throw error;
    if (error instanceof LimitReached) problems.check();
    // An exception from the YAML library. Its text can quote the file.
    throw fileError(file, 'the file cannot be parsed as YAML');
  }
}

// Stage 3: structure.

const OPERATOR_HINTS: Readonly<Record<string, string>> = {
  eq: 'use equals',
  neq: 'use not_equals',
  prefix: 'use glob',
  not_prefix: 'use not_glob',
  lt: 'use range',
  lte: 'use range',
  gt: 'use range',
  gte: 'use range',
  min: 'use range',
  max: 'use range',
  type: 'there is no type operator. equals, range and max_length already check the type',
};

const REQUIRE_EXAMPLE = {
  fs_path:
    '{ effect: require, tools: [<the same tools>], when: [{ path: <the same path>, ' +
    'fs_path: { within: [<allowed directories>], exclude_globs: [<forbidden globs>] } }] }',
  sql:
    '{ effect: require, tools: [<the same tools>], when: [{ path: <the same path>, ' +
    'sql: { dialect: postgres, mode: read_only } }] }',
} as const;

function valueAt(root: unknown, path: Path): unknown {
  let current = root;
  for (const part of path) {
    if (typeof current !== 'object' || current === null || !Object.hasOwn(current, part)) return undefined;
    current = (current as Record<string | number, unknown>)[part];
  }
  return current;
}

function unknownKeyMessage(root: unknown, parent: Path, key: string): string {
  const base = `unknown key ${quoteKey(key)}`;
  const [section, , group] = parent;
  if (section === 'servers' && parent.length === 2) {
    if (key === 'command' || key === 'args' || key === 'env') return `${base}. It is valid only for transport: stdio`;
    if (key === 'url' || key === 'headers') return `${base}. It is valid only for transport: http`;
  }
  if (section !== 'rules') return base;
  if (parent.length === 2) {
    if (key === 'remember') return `${base}. It is valid only in confirm rules`;
    if (key === 'patterns') return `${base}. It is valid only in redact rules`;
    if (key === 'when') return `${base}. Redact rules have no conditions`;
  }
  if (parent.length === 4 && group === 'when') {
    if (key === 'fs_path' || key === 'sql') {
      const effect = valueAt(root, [...parent.slice(0, 2), 'effect']) === 'deny' ? 'deny' : 'confirm';
      return (
        `${key} cannot be used in a ${effect} rule, because it describes what is safe. ` +
        `Write a require rule, which denies when it is not satisfied: ${REQUIRE_EXAMPLE[key]}`
      );
    }
    const hint = Object.hasOwn(OPERATOR_HINTS, key) ? OPERATOR_HINTS[key] : undefined;
    if (hint !== undefined) return `${base}: ${hint}`;
  }
  return base;
}

/** Used where schema.ts gives no message of its own. */
function fallbackMessage(issue: { readonly code?: string | undefined }): string {
  if (issue.code === 'too_small') return 'must not be empty';
  if (issue.code === 'too_big') return 'too long';
  return 'invalid value';
}

class Checker {
  readonly #problems: Problems;
  readonly #location: Location;

  constructor(file: string, text: string, location: Location) {
    this.#problems = new Problems(file, text);
    this.#location = location;
  }

  /** Reports a problem at the value, at its key, or at the nearest parent that exists. */
  add(path: Path, message: string, at: 'value' | 'key' = 'value'): void {
    let location = this.#location;
    let found = true;
    for (const part of path) {
      const next = location.children.get(part);
      if (next === undefined) {
        found = false;
        break;
      }
      location = next;
    }
    this.#problems.add(at === 'key' && found ? location.key : location.value, path, message);
  }

  done(): void {
    this.#problems.check();
  }
}

function checkStructure(raw: unknown, checker: Checker): FileConfig {
  const result = fileSchema.safeParse(raw, { error: fallbackMessage });
  if (result.success) return result.data;
  const reported = new Set<string>();
  const report = (path: Path, message: string, at: 'value' | 'key' = 'value'): void => {
    const id = JSON.stringify(path);
    // One value can fail several checks, for example the length and the pattern.
    if (reported.has(id)) return;
    reported.add(id);
    checker.add(path, message, at);
  };
  for (const issue of result.error.issues) {
    const path = issue.path.filter((part) => typeof part !== 'symbol');
    const last = path.at(-1);
    if (issue.code === 'unrecognized_keys') {
      for (const key of issue.keys) report([...path, key], unknownKeyMessage(raw, path, key), 'key');
    } else if (issue.code === 'invalid_key') {
      report(path, issue.issues[0]?.message ?? 'invalid key', 'key');
    } else if (typeof last === 'string' && !hasPath(raw, path)) {
      report(path, `required key ${quoteKey(last)} is missing`);
    } else {
      report(path, issue.message);
    }
  }
  checker.done();
  // Not reachable: a failed parse has at least one issue.
  throw new Error('invalid structure');
}

function hasPath(root: unknown, path: Path): boolean {
  const parent = valueAt(root, path.slice(0, -1));
  const last = path.at(-1);
  return typeof parent === 'object' && parent !== null && last !== undefined && Object.hasOwn(parent, last);
}

// Stage 4: checks across keys, expansion and conversion.

const DURATION_UNITS = { ms: 1, s: 1000, m: 60_000, h: 3_600_000 } as const;
const SIZE_UNITS = { B: 1, KiB: 1024, MiB: 1024 ** 2, GiB: 1024 ** 3 } as const;

/** The schema has already checked the form. */
function withUnit(text: string, units: Readonly<Record<string, number>>): number {
  const digits = /^[0-9]+/.exec(text)?.[0] ?? '';
  return Number(digits) * (units[text.slice(digits.length)] ?? Number.NaN);
}

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function deepFreeze<T>(value: T): T {
  if (typeof value !== 'object' || value === null || Object.isFrozen(value)) return value;
  Object.freeze(value);
  if (value instanceof Map) for (const item of value.values()) deepFreeze(item);
  else for (const item of Object.values(value)) deepFreeze(item);
  return value;
}

/** Checks an upstream URL after expansion. Returns the problem, if there is one. */
function urlProblem(url: string): string | undefined {
  // The URL parser would silently remove or rewrite these.
  if (/[\s\p{Cc}\\]/u.test(url)) return 'the URL must not contain white space, control characters or backslashes';
  if (!/^https?:\/\/[^/?#]/i.test(url)) return 'expected a URL that starts with https://';
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return 'the URL is not valid';
  }
  if (parsed.protocol === 'https:') return undefined;
  const host = parsed.hostname;
  const loopback = host === 'localhost' || host === '[::1]' || /^127\.\d+\.\d+\.\d+$/.test(host);
  return loopback ? undefined : 'the URL must use https. http is accepted for loopback addresses only';
}

/** The same check for a file that is not expanded yet. Skipped if a variable can change the host. */
function templateUrlProblem(url: string): string | undefined {
  const parts = parseTemplate(url);
  const [first] = parts;
  const literal = parts.every((part) => part.kind === 'text');
  const fixedHost = first?.kind === 'text' && /^[^:/?#]+:\/\/[^/?#]*[/?#]/.test(first.text);
  if (!literal && !fixedHost) return undefined;
  return urlProblem(parts.map((part) => (part.kind === 'text' ? part.text : 'x')).join(''));
}

/** Returns the host as the URL parser writes it, or undefined if it is not in an accepted form. */
function normalizeHost(configured: string): string | undefined {
  const wildcard = configured.startsWith('*.');
  const host = wildcard ? configured.slice(2) : configured;
  let parsed: string;
  try {
    parsed = new URL(`https://${host}/`).hostname;
  } catch {
    return undefined;
  }
  if (parsed === '' || parsed.split('.').includes('')) return undefined;
  const isAddress = parsed.startsWith('[') || /^\d+\.\d+\.\d+\.\d+$/.test(parsed);
  if (isAddress) return !wildcard && parsed === host ? parsed : undefined;
  return wildcard ? `*.${parsed}` : parsed;
}

class Converter {
  readonly warnings: string[] = [];
  readonly configuredValues: ConfiguredValue[] = [];
  readonly #file: FileConfig;
  readonly #checker: Checker;
  /** Undefined for a file that is only rendered. Its references are checked, not expanded. */
  readonly #env: Environment | undefined;
  readonly #allowUnsetEnv: boolean;

  constructor(file: FileConfig, checker: Checker, env: Environment | undefined, allowUnsetEnv = false) {
    this.#file = file;
    this.#checker = checker;
    this.#env = env;
    this.#allowUnsetEnv = allowUnsetEnv;
  }

  convert(): WicketConfig {
    const { surface, defaults, lock, confirm, secrets, audit, limits, rules = [] } = this.#file;
    const servers = this.#servers();
    this.#checkExpose();
    this.#checkUnsafe();
    this.#checkRuleIds(rules);
    return {
      version: 1,
      unsafe: this.#file.unsafe ?? false,
      surface: {
        mode: surface?.mode ?? 'search',
        expose: [...(surface?.expose ?? [])],
        searchLimit: surface?.search_limit ?? 8,
      },
      servers,
      defaults: { action: defaults?.action ?? 'confirm', remember: defaults?.remember ?? 'session' },
      lock: {
        file: lock?.file ?? 'wicket.lock.json',
        required: lock?.required ?? true,
        onChange: lock?.on_change ?? 'block',
        refreshMs: this.#duration(lock?.refresh, '10m', ['lock', 'refresh']),
      },
      confirm: {
        unavailable: confirm?.unavailable ?? 'deny',
        timeoutMs: this.#duration(confirm?.timeout, '5m', ['confirm', 'timeout']),
      },
      secrets: {
        input: secrets?.input ?? 'confirm',
        results: secrets?.results ?? 'redact',
        entropy: secrets?.entropy ?? 'audit',
        ignoreEnv: [...(secrets?.ignore_env ?? [])],
      },
      audit: {
        arguments: audit?.arguments ?? 'redacted',
        onFailure: audit?.on_failure ?? 'deny',
        maxFileBytes: this.#size(audit?.max_file_size, '10MiB', ['audit', 'max_file_size']),
        maxFiles: audit?.max_files ?? 10,
      },
      limits: {
        maxArgumentBytes: this.#size(limits?.max_argument_bytes, '1MiB', ['limits', 'max_argument_bytes']),
        maxResultBytes: this.#size(limits?.max_result_bytes, '10MiB', ['limits', 'max_result_bytes']),
        maxConcurrentCalls: limits?.max_concurrent_calls ?? 16,
        maxArrayItems: limits?.max_array_items ?? 10_000,
        maxObjectKeys: limits?.max_object_keys ?? 1000,
      },
      rules: rules.map((rule, index) => this.#rule(rule, ['rules', index])),
    };
  }

  #duration(text: string | undefined, fallback: string, path: Path): number {
    const value = withUnit(text ?? fallback, DURATION_UNITS);
    if (!(value <= MAX_DURATION_MS)) this.#checker.add(path, 'the duration must be at most 24h');
    return value;
  }

  #size(size: string | number | undefined, fallback: string, path: Path, max: number = MAX_SIZE_BYTES): number {
    const value = typeof size === 'number' ? size : withUnit(size ?? fallback, SIZE_UNITS);
    if (!(value <= max)) {
      this.#checker.add(path, `the size must be at most ${max === MAX_SIZE_BYTES ? '1GiB' : '256KiB'}`);
    }
    return value;
  }

  #checkUnsafe(): void {
    const { defaults, confirm, lock, unsafe } = this.#file;
    const weak: (readonly [boolean, Path, string, string])[] = [
      [
        defaults?.action === 'allow',
        ['defaults', 'action'],
        'defaults.action: allow',
        'calls that match no rule are allowed',
      ],
      [
        confirm?.unavailable === 'allow',
        ['confirm', 'unavailable'],
        'confirm.unavailable: allow',
        'calls that need a confirmation are allowed if the client cannot ask',
      ],
      [
        lock?.required === false,
        ['lock', 'required'],
        'lock.required: false',
        'tools can be used without a pinned definition',
      ],
      [
        lock?.on_change === 'warn',
        ['lock', 'on_change'],
        'lock.on_change: warn',
        'tools can be used after their definition changed',
      ],
    ];
    for (const [active, path, setting, effect] of weak) {
      if (!active) continue;
      if (unsafe === true) this.warnings.push(`unsafe setting ${setting}: ${effect}`);
      else this.#checker.add(path, `${setting} needs unsafe: true at the top level, because ${effect}`);
    }
  }

  #checkExpose(): void {
    const seen = new Set<string>();
    for (const [index, id] of (this.#file.surface?.expose ?? []).entries()) {
      const path = ['surface', 'expose', index];
      const server = id.slice(0, id.indexOf('.'));
      if (!Object.hasOwn(this.#file.servers ?? {}, server)) {
        this.#checker.add(path, 'the server of this tool is not configured');
      }
      if (seen.has(id)) this.#checker.add(path, 'the tool is listed twice');
      seen.add(id);
    }
  }

  #checkRuleIds(rules: readonly FileRule[]): void {
    const seen = new Set<string>();
    for (const [index, { id }] of rules.entries()) {
      if (seen.has(id)) this.#checker.add(['rules', index, 'id'], `duplicate rule ID ${quoteKey(id)}`);
      seen.add(id);
    }
  }

  #servers(): Map<string, ServerConfig> {
    const servers = new Map<string, ServerConfig>();
    for (const [id, server] of Object.entries(this.#file.servers ?? {})) {
      servers.set(id, this.#server(id, server, ['servers', id]));
    }
    return servers;
  }

  #server(id: string, server: FileServer, path: Path): ServerConfig {
    const { idle_timeout: idle = 'off', summary } = server;
    const common = {
      id,
      start: server.start ?? 'lazy',
      required: server.required ?? false,
      connectTimeoutMs: this.#duration(server.connect_timeout, '30s', [...path, 'connect_timeout']),
      callTimeoutMs: this.#duration(server.call_timeout, '5m', [...path, 'call_timeout']),
      idleTimeoutMs: idle === 'off' ? null : this.#duration(idle, idle, [...path, 'idle_timeout']),
      ...(summary === undefined ? {} : { summary }),
      allowUnknownArguments: server.allow_unknown_arguments ?? false,
    };
    if (server.transport === 'http') {
      const headers = server.headers ?? {};
      return {
        ...common,
        transport: 'http',
        url: this.#url(id, server.url, [...path, 'url']),
        headers: this.#headers(id, headers, [...path, 'headers']),
        unexpanded: { url: server.url, headerNames: Object.keys(headers).sort(byCodeUnit) },
      };
    }
    if (server.command.includes('${')) {
      this.warnings.push(`servers.${id}.command contains \${, but variables are not expanded in command`);
    }
    const args = server.args ?? [];
    const env = server.env ?? {};
    return {
      ...common,
      transport: 'stdio',
      command: server.command,
      args: this.#args(id, args, [...path, 'args']),
      env: this.#envValues(id, env, [...path, 'env']),
      unexpanded: { args: [...args], envNames: Object.keys(env).sort(byCodeUnit) },
    };
  }

  /** Expands one setting. After a reported problem the text is returned as written. */
  #expand(text: string, path: Path): Expansion | undefined {
    try {
      if (this.#env !== undefined) return expand(text, this.#env, { allowUnset: this.#allowUnsetEnv });
      parseTemplate(text);
      return { value: text, variables: [], references: [] };
    } catch (error) {
      if (!(error instanceof ExpansionError)) throw error;
      this.#checker.add(path, error.message);
      return undefined;
    }
  }

  #url(server: string, text: string, path: Path): string {
    const expanded = this.#expand(text, path);
    if (expanded === undefined) return text;
    const problem =
      this.#env === undefined || expanded.hasUnset === true ? templateUrlProblem(text) : urlProblem(expanded.value);
    if (problem !== undefined) this.#checker.add(path, problem);
    this.#record({ server, setting: 'url', name: 'url' }, expanded);
    return expanded.value;
  }

  #headers(server: string, headers: Readonly<Record<string, string>>, path: Path): Record<string, string> {
    const seen = new Set<string>();
    const out: [string, string][] = [];
    for (const [name, text] of Object.entries(headers)) {
      const at = [...path, name];
      const folded = name.toLowerCase();
      if (seen.has(folded)) this.#checker.add(at, 'this header is set twice. Names ignore letter case', 'key');
      seen.add(folded);
      const expanded = this.#expand(text, at);
      if (expanded === undefined) continue;
      if (/[^\t\x20-\x7e\x80-\xff]/.test(expanded.value)) {
        this.#checker.add(at, 'the value has a line break or another character that a header cannot carry');
      }
      out.push([name, expanded.value]);
      this.#record({ server, setting: 'header', name }, expanded);
    }
    return Object.fromEntries(out);
  }

  #envValues(server: string, env: Readonly<Record<string, string>>, path: Path): Record<string, string> {
    const out: [string, string][] = [];
    for (const [name, text] of Object.entries(env)) {
      const expanded = this.#expandForProcess(text, [...path, name]);
      if (expanded === undefined) continue;
      out.push([name, expanded.value]);
      this.#record({ server, setting: 'env', name }, expanded);
    }
    return Object.fromEntries(out);
  }

  #args(server: string, args: readonly string[], path: Path): string[] {
    const out: string[] = [];
    for (const [index, text] of args.entries()) {
      const expanded = this.#expandForProcess(text, [...path, index]);
      if (expanded === undefined) continue;
      out.push(expanded.value);
      const { name, skip } = describeArg(args, index);
      const value = expanded.value.slice(skip);
      this.#record({ server, setting: 'arg', name }, { ...expanded, value });
      // Such as `-e NAME=value` or `--header "Name: value"`. The inner name can be the sensitive one.
      const inner = /^([A-Za-z_][A-Za-z0-9_.-]*)(?:=|:(?!\/\/)\s*)/.exec(text.slice(skip));
      if (inner?.[1] === undefined) continue;
      const rest = value.slice(inner[0].length);
      // The end of a padded Base64 value, not an assignment.
      if (/^=*$/.test(rest)) continue;
      this.#record({ server, setting: 'arg', name: inner[1] }, { ...expanded, value: rest });
    }
    return out;
  }

  /**
   * Adds the value, and the text of each reference that is only a part of it. A server can repeat
   * that part alone, and the redactor sees nothing but this list.
   */
  #record(from: Pick<ConfiguredValue, 'server' | 'setting' | 'name'>, expanded: Expansion): void {
    const add = (value: string, variables: readonly string[]): void => {
      this.configuredValues.push({ ...from, variables, value });
    };
    add(expanded.value, expanded.variables);
    const seen = new Set([expanded.value, '']);
    for (const { name, value } of expanded.references) {
      if (seen.has(value)) continue;
      seen.add(value);
      add(value, [name]);
    }
  }

  #expandForProcess(text: string, path: Path): Expansion | undefined {
    const expanded = this.#expand(text, path);
    if (expanded?.value.includes('\0') === true) this.#checker.add(path, 'the value contains a NUL character');
    return expanded;
  }

  #rule(rule: FileRule, path: Path): RuleConfig {
    for (const [index, selector] of rule.tools.entries()) {
      this.#pattern([...path, 'tools', index], () => compileToolSelector(selector));
    }
    const common = {
      id: rule.id,
      tools: [...rule.tools],
      ...(rule.reason === undefined ? {} : { reason: rule.reason }),
    };
    if (rule.effect === 'redact') {
      for (const [index, { regex }] of rule.patterns.entries()) {
        const at = [...path, 'patterns', index, 'regex'];
        const matchesNothing = this.#pattern(at, () => search(compileSearchPattern(regex), ''));
        if (matchesNothing === true) this.#checker.add(at, 'the pattern must not match an empty string');
      }
      return { ...common, effect: 'redact', patterns: rule.patterns.map(({ name, regex }) => ({ name, regex })) };
    }
    if (rule.effect === 'require' && rule.when === undefined) {
      this.warnings.push(`rule "${rule.id}": a require rule without conditions never blocks a call`);
    }
    const conditions: readonly FileCondition[] | undefined = rule.when;
    const when = conditions?.map((condition, index) =>
      this.#condition(condition, rule.tools, [...path, 'when', index]),
    );
    const withConditions = { ...common, ...(when === undefined ? {} : { when }) };
    if (rule.effect === 'confirm') {
      return { ...withConditions, effect: 'confirm', remember: rule.remember ?? 'none' };
    }
    return { ...withConditions, effect: rule.effect };
  }

  /** Runs a check from policy/ and reports its error at `path`. */
  #pattern<T>(path: Path, compile: () => T): T | undefined {
    try {
      return compile();
    } catch (error) {
      const known = error instanceof PatternError || error instanceof PathSyntaxError;
      this.#checker.add(path, known ? error.message : 'the pattern cannot be used');
      return undefined;
    }
  }

  #condition(condition: FileCondition, tools: readonly string[], path: Path): ConditionConfig {
    const at = [...path, 'path'];
    const parsed = this.#pattern(at, () => parsePath(condition.path));
    const optional = condition.optional ?? false;
    const allowEmpty = condition.allow_empty ?? false;
    if (allowEmpty && parsed?.hasWildcard === false) {
      this.#checker.add([...path, 'allow_empty'], 'allow_empty: true is valid only on a path with [*]');
    }
    const present = GRANT_OPERATORS.filter((key) => Object.hasOwn(condition, key));
    if (present.length !== 1) {
      const message =
        present.length === 0
          ? `the condition has no operator. Use one of: ${GRANT_OPERATORS.join(', ')}`
          : `the condition has more than one operator (${present.join(', ')}). Write one condition for each`;
      this.#checker.add(path, message);
    }
    if (condition.exists !== undefined) {
      if (parsed?.hasWildcard === true) this.#checker.add(at, 'exists cannot be used on a path with [*]');
      if (optional) this.#checker.add([...path, 'optional'], 'exists cannot be combined with optional: true');
    }
    return { path: condition.path, optional, allowEmpty, operator: this.#operator(condition, tools, path) };
  }

  #operator(condition: FileCondition, tools: readonly string[], path: Path): Operator {
    for (const op of ['equals', 'not_equals'] as const) {
      const value = condition[op];
      if (value !== undefined) return { op, value };
    }
    for (const op of ['in', 'not_in'] as const) {
      const values = condition[op];
      if (values !== undefined) return { op, values: [...values] };
    }
    for (const op of ['glob', 'not_glob', 'regex', 'not_regex'] as const) {
      const pattern = condition[op];
      if (pattern === undefined) continue;
      const compile = op.endsWith('glob') ? compileGlob : compilePolicyRegex;
      this.#pattern([...path, op], () => compile(pattern));
      return { op, pattern };
    }
    if (condition.range !== undefined) {
      const { min, max } = condition.range;
      const at = [...path, 'range'];
      if (min === undefined && max === undefined) this.#checker.add(at, 'min or max is needed');
      if (min !== undefined && max !== undefined && min > max) this.#checker.add(at, 'min is greater than max');
      return { op: 'range', ...(min === undefined ? {} : { min }), ...(max === undefined ? {} : { max }) };
    }
    if (condition.max_length !== undefined) return { op: 'max_length', value: condition.max_length };
    if (condition.exists !== undefined) return { op: 'exists', value: condition.exists };
    if (condition.url !== undefined) return { op: 'url', check: this.#urlCheck(condition.url, [...path, 'url']) };
    if ('fs_path' in condition && condition.fs_path !== undefined) {
      return { op: 'fs_path', check: this.#fsPathCheck(condition.fs_path, tools, [...path, 'fs_path']) };
    }
    if ('sql' in condition && condition.sql !== undefined) {
      return { op: 'sql', check: this.#sqlCheck(condition.sql, [...path, 'sql']) };
    }
    // No operator. This was reported, so the result is never used.
    return { op: 'exists', value: false };
  }

  #urlCheck(check: NonNullable<FileCondition['url']>, path: Path): UrlCheck {
    const { schemes, hosts, ports } = check;
    if (schemes === undefined && hosts === undefined && ports === undefined) {
      this.#checker.add(path, 'schemes, hosts or ports is needed');
    }
    const normalized = hosts?.map((host, index) => {
      const result = normalizeHost(host);
      if (result === undefined) {
        this.#checker.add(
          [...path, 'hosts', index],
          'not a usable host. Write IP addresses in their standard form, IPv6 in brackets, and no wildcard before an IP address',
        );
      }
      return result ?? host;
    });
    const numbers = ports?.filter((port) => port !== '*');
    return {
      ...(schemes === undefined ? {} : { schemes: [...schemes] }),
      ...(normalized === undefined ? {} : { hosts: normalized }),
      ...(numbers === undefined ? {} : { ports: numbers.length === 0 ? 'any' : numbers }),
    };
  }

  #fsPathCheck(
    check: NonNullable<Extract<FileCondition, { fs_path?: unknown }>['fs_path']>,
    tools: readonly string[],
    path: Path,
  ): FsPathCheck {
    for (const [index, glob] of (check.exclude_globs ?? []).entries()) {
      this.#pattern([...path, 'exclude_globs', index], () => compileGlob(glob));
    }
    if (check.resolve_symlinks !== false) {
      const remote = Object.entries(this.#file.servers ?? {}).find(
        ([id, server]) => server.transport === 'http' && tools.some((selector) => selectorMayMatchServer(selector, id)),
      );
      if (remote !== undefined) {
        this.#checker.add(
          path,
          `a selector of this rule can match the HTTP server "${remote[0]}". ` +
            'Set resolve_symlinks: false, because a remote filesystem cannot be inspected',
        );
      }
    }
    return {
      within: [...check.within],
      ...(check.base === undefined ? {} : { base: check.base }),
      excludeGlobs: [...(check.exclude_globs ?? [])],
      resolveSymlinks: check.resolve_symlinks ?? true,
    };
  }

  #sqlCheck(check: NonNullable<Extract<FileCondition, { sql?: unknown }>['sql']>, path: Path): SqlCheck {
    return {
      dialect: 'postgres',
      mode: 'read_only',
      allowFunctions: [...(check.allow_functions ?? [])],
      allowShow: check.allow_show ?? false,
      maxBytes: this.#size(check.max_bytes, '64KiB', [...path, 'max_bytes'], MAX_SQL_BYTES),
    };
  }
}

/**
 * Names an argument for the redactor. The name comes only from the text in the file, never from an
 * expanded value. `skip` is the length of a literal `--flag=` prefix, which is not part of the value.
 */
function describeArg(args: readonly string[], index: number): { readonly name: string; readonly skip: number } {
  const text = args[index] ?? '';
  const assignment = /^--?([^\s=$-][^\s=$]*)=/.exec(text);
  if (assignment?.[1] !== undefined) return { name: assignment[1], skip: assignment[0].length };
  // Not `-psecret`, where the text after the letter is a value.
  const flag = /^(?:--(?=[^-])|-(?=[^-]$))([^\s=$]+)$/.exec(args[index - 1] ?? '')?.[1];
  return { name: flag !== undefined && !text.startsWith('-') ? flag : String(index), skip: 0 };
}

function convertText(
  file: string,
  text: string,
  env: Environment | undefined,
  allowUnsetEnv = false,
): Pick<LoadedConfig, 'config' | 'configuredValues' | 'warnings'> {
  const { value, location } = parseYaml(file, text);
  const checker = new Checker(file, text, location);
  const converter = new Converter(checkStructure(value, checker), checker, env, allowUnsetEnv);
  const config = converter.convert();
  checker.done();
  return { config, configuredValues: converter.configuredValues, warnings: converter.warnings };
}

async function load(path: string, env: Environment, options?: ConfigLoadOptions): Promise<LoadedConfig> {
  const file = resolve(path);
  const bytes = await readConfigFile(file);
  const converted = convertText(file, decode(file, bytes), env, options?.allowUnsetEnv === true);
  const configHash = `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
  return deepFreeze({ ...converted, path: file, configHash });
}

// Rendering for init.

/** Stands for the file name in errors from render, because the file does not exist yet. */
const RENDERED = 'wicket.yaml';

/** Refuses anything that YAML would write as a different value. */
function checkJson(value: unknown, depth = 0): void {
  if (depth > MAX_DEPTH) throw fileError(RENDERED, TOO_DEEP);
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return;
  if (typeof value === 'number' && Number.isFinite(value)) return;
  if (typeof value === 'object') {
    const prototype: unknown = Object.getPrototypeOf(value);
    if (Array.isArray(value) || prototype === Object.prototype || prototype === null) {
      const items: readonly unknown[] = Array.isArray(value) ? Array.from(value) : Object.values(value);
      for (const item of items) checkJson(item, depth + 1);
      return;
    }
  }
  throw fileError(RENDERED, 'the input is not JSON');
}

function addComment(document: Document, path: string, comment: string): void {
  if (/[^\P{Cc}\n]|[\p{Zl}\p{Zp}\p{Surrogate}]/u.test(comment)) {
    throw fileError(RENDERED, `the comment for ${quoteKey(path)} contains a control character`);
  }
  let node: unknown = document.contents;
  let pair: Pair | undefined;
  for (const name of path.split('.')) {
    pair = isMap(node) ? node.items.find((item) => isScalar(item.key) && item.key.value === name) : undefined;
    node = pair?.value;
  }
  if (!isScalar(pair?.key)) throw fileError(RENDERED, `there is no key ${quoteKey(path)} for the comment`);
  pair.key.commentBefore = comment
    .split('\n')
    .map((line) => ` ${line}`)
    .join('\n');
}

function render(file: { readonly [k: string]: Json }, comments: Readonly<Record<string, string>>): string {
  let text: string;
  let expected: string;
  try {
    checkJson(file);
    expected = JSON.stringify(file);
    const document = new Document(file, {
      version: '1.2',
      schema: 'core',
      merge: false,
      // Also quotes strings that a YAML 1.1 reader would take for another type, such as "yes".
      compat: 'yaml-1.1',
      aliasDuplicateObjects: false,
      logLevel: 'silent',
    });
    if (isMap(document.contents)) {
      for (const [index, { key }] of document.contents.items.entries()) {
        if (index > 0 && isScalar(key)) key.spaceBefore = true;
      }
    }
    for (const [path, comment] of Object.entries(comments)) addComment(document, path, comment);
    text = stringify(document, { lineWidth: 0, blockQuote: false });
  } catch (error) {
    if (error instanceof ConfigError) throw error;
    throw fileError(RENDERED, 'the input cannot be written as YAML');
  }
  if (Buffer.byteLength(text, 'utf8') > MAX_FILE_BYTES) throw fileError(RENDERED, 'the file is larger than 1 MiB');
  // Read it back, so that no string or comment can change the meaning of the file.
  if (LONE_SURROGATE.test(text) || JSON.stringify(parseYaml(RENDERED, text).value) !== expected) {
    throw fileError(RENDERED, 'the input cannot be written as YAML without a change');
  }
  convertText(RENDERED, text, undefined);
  return text;
}

export function createConfigLoader(): ConfigLoader {
  return { load, render };
}
