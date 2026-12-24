/** Properties of the config loader on generated input. */
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';

import { ConfigError, createConfigLoader } from '../../../src/config/index.ts';
import type { Json } from '../../../src/contracts/types.ts';
import { EXAMPLE, useFiles } from './support.ts';

const files = useFiles();

async function loadOrConfigError(content: string | Uint8Array): Promise<void> {
  try {
    const { config } = await files.load(content, { GITHUB_TOKEN: 'a', WAREHOUSE_READONLY_URL: 'b' });
    expect(config.version).toBe(1);
  } catch (error) {
    if (!(error instanceof ConfigError)) throw error;
    expect(error.issues.length).toBeGreaterThan(0);
    const lines = (typeof content === 'string' ? content : '').split('\n');
    for (const { line, column } of error.issues) {
      expect(line).toBeGreaterThan(0);
      expect(column).toBeGreaterThan(0);
      if (typeof content === 'string') expect(column).toBeLessThanOrEqual((lines[line - 1]?.length ?? -1) + 1);
    }
  }
}

describe('load throws only ConfigError, with positions inside the file', () => {
  it('on arbitrary text', async () => {
    await fc.assert(fc.asyncProperty(fc.string({ unit: 'grapheme', maxLength: 200 }), loadOrConfigError));
  });

  it('on arbitrary bytes', async () => {
    await fc.assert(fc.asyncProperty(fc.uint8Array({ maxLength: 200 }), loadOrConfigError));
  });

  it('on YAML fragments', async () => {
    const fragment = fc.constantFrom(
      ...['version: 1', 'rules', 'servers', 'when', ':', ': ', '- ', '? ', '\n', '\n  ', '\n    ', '[', ']', '{', '}'],
      ...[',', '"', "'", '&a ', '*a', '!t ', '!!str ', '|', '>', '#', '---\n', '...\n', '%YAML 1.1\n', '<<', '\t', '~'],
      ...['a', '1', '\\', '${', '}', '\0', '\r', '__proto__', 'constructor', 'toString', '\ufeff'],
    );
    const text = fc.array(fragment, { maxLength: 40 }).map((parts) => parts.join(''));
    await fc.assert(fc.asyncProperty(text, loadOrConfigError), { numRuns: 500 });
  });

  it('on a damaged example', async () => {
    const edit = fc.record({
      at: fc.nat(EXAMPLE.length),
      remove: fc.nat(20),
      insert: fc.oneof(fc.string({ maxLength: 5 }), fc.constantFrom('\n', '- ', ': ', '{', ']', '*a', '"')),
    });
    await fc.assert(
      fc.asyncProperty(fc.array(edit, { minLength: 1, maxLength: 3 }), (edits) => {
        let text = EXAMPLE;
        for (const { at, remove, insert } of edits) text = text.slice(0, at) + insert + text.slice(at + remove);
        return loadOrConfigError(text);
      }),
    );
  });
});

describe('render', () => {
  const text = fc.oneof(
    fc.string({ unit: 'grapheme' }),
    fc.string({ unit: 'binary-ascii' }),
    fc.constantFrom('yes', 'null', '1', '- a', '#', 'a: b', '\n\n', ' \n a', '${A}'),
  );
  const plain = text.map((value) => value.replaceAll('${', '').replaceAll('\0', ''));

  it('writes a file that loads back to the same values', async () => {
    const scalar = fc.oneof(
      text,
      fc.integer(),
      fc.double({ noNaN: true, noDefaultInfinity: true, max: 1e15, min: -1e15 }),
      fc.boolean(),
      fc.constant(null),
    );
    await fc.assert(
      fc.asyncProperty(
        fc.array(plain, { maxLength: 5 }),
        fc.dictionary(fc.stringMatching(/^[A-Za-z_]{1,8}$/), plain, { maxKeys: 5 }),
        fc.array(scalar, { minLength: 1, maxLength: 5 }),
        text,
        fc.stringMatching(/^[ -~\n]{0,60}$/),
        async (args, env, values, reason, comment) => {
          const rule: Json = { id: 'r', effect: 'deny', tools: ['a.b'], when: [{ path: 'p', in: values }], reason };
          const file = { version: 1, servers: { a: { transport: 'stdio', command: 'x', args, env } }, rules: [rule] };
          const rendered = createConfigLoader().render(file, {
            version: comment,
            servers: comment,
            'servers.a': comment,
          });
          expect(rendered).toMatch(/[^\n]\n$|^\n$/);
          const { config } = await files.load(rendered);
          expect(config.servers.get('a')).toMatchObject({ args });
          expect((config.servers.get('a') as { env: unknown }).env).toEqual(env);
          expect(config.rules[0]).toMatchObject({
            reason,
            when: [{ operator: { op: 'in', values: values.map((value) => (value === 0 ? 0 : value)) } }],
          });
        },
      ),
    );
  });

  it('throws only ConfigError on arbitrary JSON', () => {
    fc.assert(
      fc.property(
        fc.dictionary(fc.string(), fc.jsonValue()),
        fc.dictionary(fc.string(), fc.string()),
        (file, comments) => {
          try {
            createConfigLoader().render(file as { readonly [k: string]: Json }, comments);
          } catch (error) {
            if (!(error instanceof ConfigError)) throw error;
          }
        },
      ),
    );
  });
});
