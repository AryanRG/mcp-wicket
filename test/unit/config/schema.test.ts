/** The published JSON Schema against the loader's own structure check. */
import { readFileSync } from 'node:fs';

import { Ajv2020 } from 'ajv/dist/2020.js';
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import * as z from 'zod';

import { buildJsonSchema, fileSchema } from '../../../src/config/schema.ts';
import { EXAMPLE } from './support.ts';

const published = buildJsonSchema();
const compile = (schema: Record<string, unknown>) => {
  const validate = new Ajv2020({ strict: true, strictTypes: false, strictRequired: false }).compile(schema);
  return (value: unknown): boolean => validate(value);
};
const accepts = compile(published);
const example = parse(EXAMPLE) as Record<string, unknown>;

/** A file with one condition in a rule with this effect. */
const when = (condition: unknown, effect = 'require') => ({
  version: 1,
  rules: [{ id: 'r', effect, tools: ['a.b'], when: [condition] }],
});
const server = (value: unknown, id = 's') => ({ version: 1, servers: { [id]: value } });

describe('schema/wicket.schema.json', () => {
  it('is generated from src/config/schema.ts', () => {
    const file = readFileSync(new URL('../../../schema/wicket.schema.json', import.meta.url), 'utf8');
    expect(file).toBe(`${JSON.stringify(published, null, 2)}\n`);
  });

  it('has no nonempty list of plain values, which prettier would reformat', () => {
    const check = (value: unknown): void => {
      if (typeof value !== 'object' || value === null) return;
      if (Array.isArray(value)) expect(value.length === 0 || value.some((item) => typeof item === 'object')).toBe(true);
      Object.values(value).forEach(check);
    };
    check(published);
  });

  it('accepts the example of design 4.9 and a minimal file', () => {
    expect(accepts(example)).toBe(true);
    expect(accepts({ version: 1 })).toBe(true);
  });

  it.each<[string, unknown]>([
    [
      'every kind of condition',
      when({ path: 'a[*]["x y"]', optional: true, allow_empty: true, in: [1, 'a', null, true] }),
    ],
    ['a null operand', when({ path: 'a', equals: null })],
    ['a url check', when({ path: 'a', url: { hosts: ['*.a.example', '[::1]', '10.0.0.1'], ports: ['*'] } }, 'deny')],
    ['a deny scheme', when({ path: 'a', url: { schemes: ['file'] } }, 'deny')],
    ['a size as a number', { version: 1, limits: { max_result_bytes: 1 } }],
    ['a command in a path with spaces', server({ transport: 'stdio', command: '/a b/c' })],
  ])('accepts %s', (_name, value) => {
    expect(fileSchema.safeParse(value).success).toBe(true);
    expect(accepts(value)).toBe(true);
  });

  it.each<[string, unknown]>([
    ['no version', {}],
    ['another version', { version: 2 }],
    ['an unknown key', { version: 1, rule: [] }],
    ['a wrong word', { version: 1, surface: { mode: 'x' } }],
    ['a number for a word', { version: 1, surface: { mode: 1 } }],
    ['a bad duration', { version: 1, lock: { refresh: '1 m' } }],
    ['a bad size', { version: 1, limits: { max_result_bytes: '1MB' } }],
    ['a zero count', { version: 1, limits: { max_array_items: 0 } }],
    ['a wildcard in expose', { version: 1, surface: { expose: ['a.*'] } }],
    ['a reserved server', server({ transport: 'stdio', command: 'x' }, 'wicket')],
    ['a server without a transport', server({ command: 'x' })],
    ['a server without a command', server({ transport: 'stdio' })],
    ['a shell string', server({ transport: 'stdio', command: 'npx -y @a/b' })],
    ['mixed transports', server({ transport: 'http', url: 'https://a', command: 'x' })],
    ['an Mcp- header', server({ transport: 'http', url: 'https://a', headers: { 'mcp-x': 'a' } })],
    ['a number in env', server({ transport: 'stdio', command: 'x', env: { A: 1 } })],
    ['a reserved rule ID', { version: 1, rules: [{ id: 'default', effect: 'deny', tools: ['a.b'] }] }],
    ['a rule without an effect', { version: 1, rules: [{ id: 'a', tools: ['a.b'] }] }],
    ['a rule without tools', { version: 1, rules: [{ id: 'a', effect: 'deny' }] }],
    ['empty tools', { version: 1, rules: [{ id: 'a', effect: 'deny', tools: [] }] }],
    ['empty conditions', { version: 1, rules: [{ id: 'a', effect: 'deny', tools: ['a.b'], when: [] }] }],
    ['remember in a deny rule', { version: 1, rules: [{ id: 'a', effect: 'deny', tools: ['a.b'], remember: 'none' }] }],
    ['a redact rule without patterns', { version: 1, rules: [{ id: 'a', effect: 'redact', tools: ['a.b'] }] }],
    ['no operator', when({ path: 'a' })],
    ['two operators', when({ path: 'a', equals: 1, glob: 'a' })],
    ['two operators with null', when({ path: 'a', equals: null, exists: true })],
    ['two operators with optional', when({ path: 'a', equals: 1, exists: true, optional: true })],
    ['a condition without a path', when({ equals: 1 })],
    ['a bad path', when({ path: 'a..b', equals: 1 })],
    ['a path that starts with an index', when({ path: '[0]', equals: 1 })],
    ['an unknown operator', when({ path: 'a', eq: 1 })],
    ['an object operand', when({ path: 'a', equals: {} })],
    ['optional in a deny rule', when({ path: 'a', equals: 1, optional: true }, 'deny')],
    ['exists with optional', when({ path: 'a', exists: true, optional: true })],
    ['fs_path in a deny rule', when({ path: 'a', fs_path: { within: ['/a'] } }, 'deny')],
    ['sql in a confirm rule', when({ path: 'a', sql: { dialect: 'postgres', mode: 'read_only' } }, 'confirm')],
    ['a relative directory', when({ path: 'a', fs_path: { within: ['a'] } })],
    ['an absolute exclude glob', when({ path: 'a', fs_path: { within: ['/a'], exclude_globs: ['/b'] } })],
    ['an empty url check', when({ path: 'a', url: {} })],
    ['a deny scheme in an allow rule', when({ path: 'a', url: { schemes: ['file'] } }, 'allow')],
    ['a host with a port', when({ path: 'a', url: { hosts: ['a:1'] } })],
    ['mixed ports', when({ path: 'a', url: { ports: ['*', 1] } })],
    ['an empty range', when({ path: 'a', range: {} })],
    ['another SQL dialect', when({ path: 'a', sql: { dialect: 'mysql', mode: 'read_only' } })],
    ['a large SQL limit', when({ path: 'a', sql: { dialect: 'postgres', mode: 'read_only', max_bytes: '1MiB' } })],
  ])('rejects %s', (_name, value) => {
    expect(accepts(value)).toBe(false);
  });

  it('property: the rewritten lists do not change what the schema accepts', () => {
    const { $schema: _dialect, ...raw } = z.toJSONSchema(fileSchema, { target: 'draft-2020-12', io: 'input' });
    const original = compile(raw);
    // Every place in the example: remove it, replace it, or add a key next to it.
    const paths: (string | number)[][] = [];
    const collect = (value: unknown, path: (string | number)[]): void => {
      paths.push(path);
      if (Array.isArray(value))
        value.forEach((item, index) => {
          collect(item, [...path, index]);
        });
      else if (typeof value === 'object' && value !== null)
        for (const [key, item] of Object.entries(value)) collect(item, [...path, key]);
    };
    collect(example, []);
    const values = fc.constantFrom<unknown>(
      null,
      1,
      0,
      '',
      'a',
      'off',
      'allow',
      'deny',
      'redact',
      'http',
      [],
      {},
      true,
      ['a.b'],
    );
    const keys = fc.constantFrom('equals', 'exists', 'optional', 'remember', 'when', 'fs_path', 'url', 'x', 'patterns');
    const mutation = fc.record({
      path: fc.constantFrom(...paths.filter((path) => path.length > 0)),
      kind: fc.constantFrom('remove', 'replace', 'add'),
      value: values,
      key: keys,
    });
    let accepted = 0;
    fc.assert(
      fc.property(fc.array(mutation, { minLength: 1, maxLength: 2 }), (mutations) => {
        const file = structuredClone(example);
        for (const { path, kind, value, key } of mutations) {
          let parent: unknown = file;
          for (const part of path.slice(0, -1))
            parent = (parent as Record<string | number, unknown> | undefined)?.[part];
          if (typeof parent !== 'object' || parent === null) continue;
          const last = path.at(-1) ?? '';
          const target = parent as Record<string | number, unknown>;
          if (kind === 'replace') target[last] = value;
          else if (kind === 'add' && !Array.isArray(parent)) target[key] = value;
          else if (Array.isArray(parent)) parent.splice(Number(last), 1);
          else Reflect.deleteProperty(target, last);
        }
        const verdict = accepts(file);
        expect(verdict).toBe(original(file));
        // The loader's structure check is never stricter than the published schema.
        if (verdict) expect(fileSchema.safeParse(file).success).toBe(true);
        if (verdict) accepted += 1;
      }),
      { numRuns: 1000 },
    );
    expect(accepted).toBeGreaterThan(10);
  });
});
