/** YAML errors with their exact line and column (design 4.9, "Validation rules"). */
import { describe, expect, it } from 'vitest';

import { places, show, useFiles } from './support.ts';

const files = useFiles();
const issues = async (text: string): Promise<string[]> => show((await files.fail(text)).issues);

const TAGS = 'tags are not supported';
const LONE_CR = 'a carriage return without a line feed is not supported';
const MISSING = 'a value is missing';
const TOO_DEEP = 'nested more than 64 levels deep';

describe('YAML errors', () => {
  it.each<[string, string, string[]]>([
    ['an empty file', '', ['1:1  the file is empty']],
    ['only comments', '# a\n\n# b\n', ['1:1  the file is empty']],
    ['an empty document', '---\n', [`1:4  ${MISSING}`]],
    ['a scalar', 'version', ['1:1  expected a mapping']],
    ['a list', '- version: 1\n', ['1:1  expected a mapping']],
    ['a duplicate key', 'version: 1\nlock:\n  file: a\n  file: b\n', ['4:3 lock duplicate key "file"']],
    ['a duplicate quoted key', 'version: 1\n"version": 1\n', ['2:1  duplicate key "version"']],
    ['a duplicate key in a flow mapping', 'lock: { file: a, file: b }', ['1:18 lock duplicate key "file"']],
    ['a custom tag', 'version: !int 1', [`1:10  ${TAGS}`]],
    ['a standard tag', 'version: !!int 1', [`1:16 version ${TAGS}`]],
    ['a non-specific tag', 'version: ! 1', [`1:12 version ${TAGS}`]],
    ['a tag on a mapping', 'lock: !!map { file: a }', [`1:13 lock ${TAGS}`]],
    ['a tag on a list', 'version: 1\nrules: !!seq []', [`2:14 rules ${TAGS}`]],
    ['a tag on a key', '!!str version: 1', [`1:7  ${TAGS}`]],
    ['a merge key', 'a: &a {}\nlock:\n  <<: *a\n', ['3:3 lock YAML merge keys are not supported']],
    ['a quoted merge key', '"<<": {}', ['1:1  YAML merge keys are not supported']],
    ['a numeric key', '1: a', ['1:1  a key must be a plain or quoted string']],
    ['a boolean key', 'true: a', ['1:1  a key must be a plain or quoted string']],
    ['an empty key', ': a', ['1:1  a key must be a plain or quoted string']],
    ['a mapping as a key', '? { a: b }\n: c', ['1:3  a key must be a plain or quoted string']],
    ['an alias as a key', 'a: &x b\n*x : c', ['2:1  a key must be a plain or quoted string']],
    ['an anchored key', '&x version: 1', ['1:4  a key must not have an anchor']],
    ['a prototype key', 'lock:\n  __proto__: { file: a }', ['2:3 lock this key name is not allowed']],
    ['an alias without an anchor', 'a: *b', ['1:4 a the alias has no anchor before it']],
    ['an alias before its anchor', 'a: *b\nc: &b d', ['1:4 a the alias has no anchor before it']],
    ['an alias cycle', 'a: &b [1, *b]', ['1:11 a[1] the alias refers to a value that contains it']],
    ['half of a surrogate pair', 'version: "\\ud800"', ['1:10 version the text contains half of a surrogate pair']],
    ['an empty value', 'version: 1\nlock:\n  file:\n', [`3:8 lock.file ${MISSING}`]],
    ['an empty list item', 'rules:\n  -\n', [`2:4 rules[0] ${MISSING}`]],
    ['a flow key without a value', 'lock: { file }', [`1:9 lock.file ${MISSING}`]],
    ['an infinite number', 'version: .inf', ['1:10 version the number is not finite']],
    ['not a number', 'version: .nan', ['1:10 version the number is not finite']],
    ['a huge exponent', 'version: 1e999', ['1:10 version the number is not finite']],
    ['an unsafe integer', 'version: 9007199254740993', ['1:10 version the integer is too large to be exact']],
    [
      'an unsafe hexadecimal integer',
      'version: 0xffffffffffffffff',
      ['1:10 version the integer is too large to be exact'],
    ],
    ['a second document', 'version: 1\n---\nversion: 1\n', ['2:1  the file must hold one YAML document']],
    ['a directive', '%YAML 1.1\n---\nversion: 1\n', ['1:1  YAML directives are not supported']],
    ['an unknown directive', '%FOO bar\n---\nversion: 1\n', ['1:1  YAML directives are not supported']],
    ['a key hidden by a lone CR', 'version: 1\n# a\rlock: 5\n', [`2:4  ${LONE_CR}`]],
    ['a CR before CRLF', 'version: 1\r\r\n', [`1:11  ${LONE_CR}`]],
    ['tab indentation', 'lock:\n\tfile: a', ['2:1  tabs cannot be used for indentation']],
    ['a bad escape', 'lock: { file: "\\q" }', ['1:16  invalid escape sequence in a double-quoted string']],
  ])('rejects %s', async (_name, text, expected) => {
    expect(await issues(text)).toEqual(expected);
  });

  it('accepts an explicit null only where the schema has one', async () => {
    const rule = (value: string) =>
      `version: 1\nrules:\n  - { id: a, effect: deny, tools: [a.b], when: [{ path: p, equals: ${value} }] }\n`;
    expect((await files.load(rule('null'))).config.rules).toHaveLength(1);
    expect((await files.load(rule('~'))).config.rules).toHaveLength(1);
    expect(await issues(rule(''))).toEqual([`3:69 rules[0].when[0].equals ${MISSING}`]);
    expect(await issues('version: 1\nlock: null\n')).toEqual(['2:7 lock expected a mapping']);
  });

  it('accepts CRLF, and a CR written as an escape', async () => {
    const { config } = await files.load(
      'version: 1\r\nrules:\r\n  # note\r\n  - { id: a, effect: deny, tools: [a.b], reason: "a\\rb" }\r\n',
    );
    expect(config.rules[0]?.reason).toBe('a\rb');
  });

  it('uses the YAML 1.2 core schema', async () => {
    expect(await issues('version: 1\nunsafe: yes\n')).toEqual(['2:9 unsafe expected true or false']);
  });

  it('reports all problems of a stage in file order', async () => {
    expect(places((await files.fail('b: *x\n1: 2\nc:\nd: !!map {}\nc: 1\n')).issues)).toEqual([
      '1:4 b',
      '2:1 ',
      '3:3 c',
      '4:10 d',
      '5:1 ',
    ]);
  });

  it('counts lines with CRLF and columns after wide characters', async () => {
    expect(places((await files.fail('version: 1\r\nlock: { file: "é😀", x: 1 }\r\n')).issues)).toEqual(['2:22 lock.x']);
  });

  it('points to the alias, and to the source of nested problems', async () => {
    const text = 'version: 1\nservers:\n  a: &a\n    transport: stdio\n    command: x\n    y: 1\n  b: *a\n';
    expect(places((await files.fail(text)).issues)).toEqual(['6:5 servers.a.y', '6:5 servers.b.y']);
    expect(places((await files.fail('version: 1\nlock: { file: &f a }\nsurface: *f\n')).issues)).toEqual([
      '3:10 surface',
    ]);
  });
});

describe('limits', () => {
  it('accepts 64 levels and rejects 65', async () => {
    const nested = (levels: number) => `x: ${'['.repeat(levels - 1)}1${']'.repeat(levels - 1)}`;
    expect(await issues(nested(64))).toContain('1:1 x unknown key "x"');
    const deep = await files.fail(nested(65));
    expect(deep.issues.map(({ line, column, message }) => [line, column, message])).toEqual([[1, 67, TOO_DEEP]]);
  });

  it('counts the levels behind aliases', async () => {
    const lines = ['a0: &a0 [1]'];
    for (let i = 1; i < 70; i += 1) lines.push(`a${String(i)}: &a${String(i)} [*a${String(i - 1)}]`);
    expect((await files.fail(lines.join('\n'))).issues.map(({ message }) => message)).toContain(TOO_DEEP);
  });

  it.each([
    ['flow lists', '['],
    ['flow mappings', '{a: '],
    ['block lists', '- '],
    ['explicit keys', '? '],
    ['empty keys', ': '],
  ])('rejects a 1 MiB file of nested %s quickly', async (_name, unit) => {
    const error = await files.fail(unit.repeat(Math.floor((1024 * 1024) / unit.length)));
    expect(error.issues.map(({ message }) => message)).toEqual([TOO_DEEP]);
  });

  it('caps alias expansion', async () => {
    const lines = ['a0: &a0 [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]'];
    for (let i = 1; i < 12; i += 1) {
      const alias = `*a${String(i - 1)}`;
      lines.push(`a${String(i)}: &a${String(i)} [${Array(10).fill(alias).join(', ')}]`);
    }
    const { issues: found } = await files.fail(lines.join('\n'));
    expect(found.map(({ message }) => message)).toEqual(['more than 100000 values, with aliases expanded']);
  });

  it('checks many keys without quadratic work', async () => {
    const keys = Array.from({ length: 90_000 }, (_, i) => `k${String(i)}: 1`);
    const error = await files.fail(keys.join('\n'));
    expect(error.issues).toHaveLength(90_001);
    expect(error.message.split('\n')).toHaveLength(21);
    expect(error.message).toMatch(/and 89981 more$/);
  });
});

describe('ConfigError', () => {
  it('names the file, the position and the key', async () => {
    const error = await files.fail('version: 1\nlock: { x: 1 }\n');
    expect(error.name).toBe('ConfigError');
    expect(error.message).toBe(`${error.path}:2:9: lock.x: unknown key "x"`);
    expect(Object.isFrozen(error.issues)).toBe(true);
  });

  it('escapes control characters and shortens long keys', async () => {
    const { issues: found, message } = await files.fail(`version: 1\n"a\\e[31m\\u202e": 1\n${'k'.repeat(200)}: 1\n`);
    expect(found[0]?.message).toBe('unknown key "a\\u{1b}[31m\\u{202e}"');
    expect(found[1]?.message).toBe(`unknown key "${'k'.repeat(64)}..."`);
    expect(message).not.toMatch(/[^\P{Cc}\n]|\p{Cf}/u);
  });
});
