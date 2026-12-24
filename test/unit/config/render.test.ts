/** Rendering a new file for init (design 4.4 and 4.9). */
import { describe, expect, it } from 'vitest';

import { ConfigError, createConfigLoader } from '../../../src/config/index.ts';
import type { Json } from '../../../src/contracts/types.ts';
import { fakeSecret, useFiles } from './support.ts';

const files = useFiles();
type File = { readonly [k: string]: Json };
const render = (file: File, comments: Readonly<Record<string, string>> = {}): string =>
  createConfigLoader().render(file, comments);

function failure(file: File, comments: Readonly<Record<string, string>> = {}): ConfigError {
  try {
    render(file, comments);
  } catch (error) {
    if (error instanceof ConfigError) return error;
    throw error;
  }
  throw new Error('the input was accepted');
}

const FILE: File = {
  version: 1,
  surface: { mode: 'direct' },
  servers: {
    github: { transport: 'http', url: '${GITHUB_URL}', headers: { Authorization: 'Bearer ${GITHUB_TOKEN}' } },
    local: { transport: 'stdio', command: 'npx', args: ['-y', 'x@1.0.0'], env: { MODE: 'yes', COUNT: '1' } },
  },
  defaults: { action: 'confirm' },
  lock: { required: true },
};

describe('render', () => {
  it('writes the file in the given key order, with comments above the keys', () => {
    expect(render(FILE, { defaults: 'First line.\n\nSecond line.', 'servers.github': 'Imported.' })).toBe(`version: 1

surface:
  mode: direct

servers:
  # Imported.
  github:
    transport: http
    url: \${GITHUB_URL}
    headers:
      Authorization: Bearer \${GITHUB_TOKEN}
  local:
    transport: stdio
    command: npx
    args:
      - -y
      - x@1.0.0
    env:
      MODE: "yes"
      COUNT: "1"

# First line.
#
# Second line.
defaults:
  action: confirm

lock:
  required: true
`);
  });

  it('is deterministic and loads back', async () => {
    const text = render(FILE, { version: 'a' });
    expect(render(FILE, { version: 'a' })).toBe(text);
    const { config } = await files.load(text, { GITHUB_URL: 'https://a.example', GITHUB_TOKEN: 't' });
    expect(config.servers.get('local')).toMatchObject({ env: { MODE: 'yes', COUNT: '1' } });
    expect(config.surface.mode).toBe('direct');
  });

  it('applies the structure and the validation rules', () => {
    expect(failure({ version: 1, rule: [] }).issues[0]?.message).toBe('unknown key "rule"');
    expect(failure({ version: 1, lock: { required: false } }).message).toContain('needs unsafe: true');
    expect(failure({ version: 1, rules: [{ id: 'a', effect: 'deny', tools: [] }] }).message).toContain('empty');
    const env = { transport: 'stdio', command: 'x', env: { A: '${' } };
    expect(failure({ version: 1, servers: { a: env } }).message).toContain('invalid variable reference');
  });

  it('checks a URL as far as it is known', () => {
    const file = (url: string): File => ({ version: 1, servers: { a: { transport: 'http', url } } });
    for (const url of ['${URL}', '${S}://a', 'http://${H}/x', 'http://a${H}', 'https://a/${P}?x=${Q:-/}']) {
      expect(render(file(url))).toContain('url: ');
    }
    for (const url of ['http://a.example', 'http://a.example/${P}', 'https://a.example/ ${P}', 'ftp://a/${P}']) {
      expect(failure(file(url)).issues[0]?.path).toBe('servers.a.url');
    }
  });

  it('does not let a comment break out', async () => {
    const text = render({ version: 1 }, { version: 'x\nunsafe: true\n---\n%YAML 1.1\n - #' });
    expect(text.split('\n').filter((line) => line !== '' && !line.startsWith('#'))).toEqual(['version: 1']);
    expect((await files.load(text)).config.unsafe).toBe(false);
  });

  it.each(['\r', '\0', '\t', '\x1b[31m', '\x85', '\u2028', '\u2029', '\ud800'])(
    'rejects %j in a comment',
    (character) => {
      expect(failure({ version: 1 }, { version: `a${character}unsafe: true` }).message).toContain('control character');
    },
  );

  it.each(['', 'lock', 'version.a', 'servers.b', 'servers.', '__proto__'])('rejects the comment path %j', (path) => {
    const file: File = { version: 1, servers: { a: { transport: 'stdio', command: 'x' } } };
    expect(failure(file, { [path]: 'x' }).message).toContain('there is no key');
  });

  it('keeps strings that look like something else', async () => {
    const values = ['null', '~', 'true', 'no', '1', '1.0', '0x1', '.nan', '', ' a ', '# a', 'a: b', '*a', '&a', '!a'];
    values.push(
      '- a',
      '"',
      "'",
      '[',
      '{',
      '<<',
      '---',
      '...',
      'a\nb',
      'a\n',
      '\n',
      '%a',
      '@a',
      '`a',
      '\u0085',
      '\u2028x',
    );
    const args = [...values, 'x '.repeat(200)];
    const text = render({ version: 1, servers: { a: { transport: 'stdio', command: 'x', args } } });
    expect((await files.load(text)).config.servers.get('a')).toMatchObject({ args });
  });

  it('rejects input that is not JSON, and never shows a value', () => {
    const secret = fakeSecret('render');
    const cyclic: Record<string, unknown> = { version: 1 };
    cyclic['servers'] = cyclic;
    const inputs: unknown[] = [
      cyclic,
      { version: Number.NaN },
      { version: undefined },
      { version: 1n },
      { version: new Date(0) },
      { version: 1, servers: { a: { transport: 'stdio', command: 'x', args: [`${secret}\ud800`] } } },
      { version: secret, [secret.slice(0, 4)]: 1 },
      { version: 1, servers: { a: { transport: 'stdio', command: `x ${secret}`, env: { A: `${secret}\${` } } } },
      JSON.parse('{"version":1,"__proto__":{"unsafe":true}}'),
      { version: 1, '<<': {} },
      [],
      null,
      secret,
    ];
    for (const input of inputs) {
      const error = failure(input as File);
      expect(`${error.message}\n${String(error.stack)}`).not.toContain(secret);
    }
  });
});
