/** Variable expansion (design 4.9). */
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';

import { expand, ExpansionError } from '../../../src/config/env.ts';
import { fakeSecret } from './support.ts';

function errorOf(text: string, env: Readonly<Record<string, string | undefined>> = {}): ExpansionError {
  try {
    expand(text, env);
  } catch (error) {
    if (error instanceof ExpansionError) return error;
    throw error;
  }
  throw new Error('no error');
}

describe('expand', () => {
  it.each([
    ['plain', 'plain', []],
    ['', '', []],
    ['${A}', 'one', ['A']],
    ['x${A}y${_b2}z', 'xoneytwoz', ['A', '_b2']],
    ['${A}${A}', 'oneone', ['A']],
    ['${UNSET:-fallback}', 'fallback', ['UNSET']],
    ['${UNSET:-}', '', ['UNSET']],
    ['${EMPTY:-fallback}', 'fallback', ['EMPTY']],
    ['${EMPTY}', '', ['EMPTY']],
    ['${A:-fallback}', 'one', ['A']],
    ['${UNSET:-a:-b $C {d}', 'a:-b $C {d', ['UNSET']],
    ['${UNSET:-two\nlines}', 'two\nlines', ['UNSET']],
    ['$A $$ $ $}', '$A $$ $ $}', []],
    ['$${A}', '$one', ['A']],
  ])('expands %j', (text, value, variables) => {
    expect(expand(text, { A: 'one', _b2: 'two', EMPTY: '' })).toMatchObject({ value, variables });
  });

  it('lists the text of each reference in order', () => {
    expect(expand('x${A}${A}${B:-d}$C', { A: 'one' }).references).toEqual([
      { name: 'A', value: 'one' },
      { name: 'A', value: 'one' },
      { name: 'B', value: 'd' },
    ]);
  });

  it.each(['${', '${}', '${A', '${A-b}', '${A:b}', '${A:+b}', '${1A}', '${A }', '${ A}', '${é}', 'ok ${A} ${'])(
    'rejects %j',
    (text) => {
      expect(errorOf(text, { A: '1' }).message).toBe('invalid variable reference. Use ${NAME} or ${NAME:-default}');
    },
  );

  it('rejects a reference inside a default', () => {
    expect(errorOf('${A:-${B}}', { A: '1', B: '2' }).message).toContain('must not contain another reference');
  });

  it('names every unset variable and nothing else', () => {
    const secret = fakeSecret('text');
    const { message } = errorOf(`${secret}\${ONE}\${SET}\${TWO}`, { SET: fakeSecret('env') });
    expect(message).toBe('environment variable not set, and no default given: ONE, TWO');
  });

  it('uses own properties of the environment only', () => {
    expect(errorOf('${constructor}').message).toContain('constructor');
    expect(errorOf('${A}', Object.create({ A: 'inherited' }) as Record<string, string>).message).toContain('A');
    expect(errorOf('${A}', { A: undefined }).message).toContain('A');
  });

  it('expands once', () => {
    expect(expand('${A}', { A: '${B}', B: 'no' }).value).toBe('${B}');
    expect(expand('${A}{B}', { A: '$', B: 'no' }).value).toBe('${B}');
  });

  it('property: the result is the concatenation of literal texts and raw values', () => {
    const name = fc.constantFrom('A', 'B', 'C');
    const literal = fc.string().filter((text) => !text.includes('$'));
    const value = fc.oneof(fc.string(), fc.constantFrom('${A}', '${', '${B:-x}', '$', '{A}'));
    fc.assert(
      fc.property(
        fc.array(
          fc.oneof(
            literal,
            name.map((variable) => ({ variable })),
          ),
        ),
        fc.record({ A: value, B: value, C: value }),
        (parts, env) => {
          const text = parts.map((part) => (typeof part === 'string' ? part : `\${${part.variable}}`)).join('');
          const expected = parts.map((part) => (typeof part === 'string' ? part : env[part.variable])).join('');
          expect(expand(text, env).value).toBe(expected);
        },
      ),
    );
  });
});
