/** Loading, defaults and conversion (design 4.9). */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, symlink } from 'node:fs/promises';
import { join, relative } from 'node:path';

import { describe, expect, it } from 'vitest';

import { ConfigError, createConfigLoader } from '../../../src/config/index.ts';
import type { ConditionConfig, Operator, RuleConfig } from '../../../src/contracts/config.ts';
import { httpServer, makeConfig, stdioServer } from '../../fakes/config.ts';
import { EXAMPLE, fakeSecret, show, useFiles } from './support.ts';

const files = useFiles();

const condition = (path: string, operator: Operator): ConditionConfig => ({
  path,
  optional: false,
  allowEmpty: false,
  operator,
});

describe('the example of design 4.9', () => {
  const env = { GITHUB_TOKEN: fakeSecret('token'), WAREHOUSE_READONLY_URL: `postgres://u:${fakeSecret('pw')}@db/x` };

  it('gives exactly the expected config', async () => {
    const { config, warnings } = await files.load(EXAMPLE, env);
    const npx = (args: string[]) => ({ command: 'npx', args, unexpanded: { args, envNames: [] } });
    const rules: RuleConfig[] = [
      { id: 'github-reads', effect: 'allow', tools: ['github.get_*', 'github.list_*', 'github.search_*'] },
      {
        id: 'github-draft-prs',
        effect: 'allow',
        tools: ['github.create_pull_request'],
        when: [
          condition('owner', { op: 'equals', value: 'acme' }),
          condition('repo', { op: 'in', values: ['web', 'docs'] }),
        ],
      },
      {
        id: 'github-prs-must-be-draft',
        effect: 'require',
        tools: ['github.create_pull_request'],
        when: [condition('draft', { op: 'equals', value: true })],
        reason: 'Agents may open draft pull requests only.',
      },
      {
        id: 'github-no-delete',
        effect: 'deny',
        tools: ['github.delete_*'],
        reason: 'Deletions are done by people.',
      },
      { id: 'warehouse-queries', effect: 'allow', tools: ['warehouse.query'] },
      {
        id: 'warehouse-read-only',
        effect: 'require',
        tools: ['warehouse.query'],
        when: [
          condition('sql', {
            op: 'sql',
            check: { dialect: 'postgres', mode: 'read_only', allowFunctions: [], allowShow: false, maxBytes: 65_536 },
          }),
        ],
        reason: 'Only single read-only statements are allowed.',
      },
      { id: 'file-access', effect: 'allow', tools: ['files.read_file', 'files.list_directory'] },
      {
        id: 'files-stay-in-site',
        effect: 'require',
        tools: ['files.read_file', 'files.list_directory'],
        when: [
          condition('path', {
            op: 'fs_path',
            check: { within: ['/work/site'], excludeGlobs: [], resolveSymlinks: true },
          }),
        ],
        reason: 'File access is limited to the site directory.',
      },
      {
        id: 'no-env-files',
        effect: 'require',
        tools: ['files.*'],
        when: [
          condition('path', {
            op: 'fs_path',
            check: { within: ['/work/site'], excludeGlobs: ['**/.env*'], resolveSymlinks: true },
          }),
        ],
        reason: 'Environment files are never read or written.',
      },
      {
        id: 'hide-emails',
        effect: 'redact',
        tools: ['warehouse.query'],
        patterns: [{ name: 'email', regex: '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}' }],
      },
    ];
    expect(config).toStrictEqual(
      makeConfig({
        surface: { mode: 'search', expose: ['github.get_issue'], searchLimit: 8 },
        servers: [
          httpServer('github', {
            url: 'https://mcp.example.com/github',
            headers: { Authorization: `Bearer ${env.GITHUB_TOKEN}` },
            summary: 'Issues and pull requests',
          }),
          stdioServer('warehouse', {
            ...npx(['-y', 'example-postgres-mcp@1.4.2']),
            env: { DATABASE_URL: env.WAREHOUSE_READONLY_URL },
            unexpanded: { args: ['-y', 'example-postgres-mcp@1.4.2'], envNames: ['DATABASE_URL'] },
            summary: 'Analytics database',
          }),
          stdioServer('files', npx(['-y', 'example-filesystem-mcp@2.1.0', '/work/site'])),
        ],
        rules,
      }),
    );
    expect(warnings).toEqual([]);
  });

  it('lists the configured values and where they came from', async () => {
    const { configuredValues } = await files.load(EXAMPLE, env);
    expect(configuredValues.filter(({ setting }) => setting !== 'arg')).toEqual([
      { server: 'github', setting: 'url', name: 'url', variables: [], value: 'https://mcp.example.com/github' },
      {
        server: 'github',
        setting: 'header',
        name: 'Authorization',
        variables: ['GITHUB_TOKEN'],
        value: `Bearer ${env.GITHUB_TOKEN}`,
      },
      {
        server: 'github',
        setting: 'header',
        name: 'Authorization',
        variables: ['GITHUB_TOKEN'],
        value: env.GITHUB_TOKEN,
      },
      {
        server: 'warehouse',
        setting: 'env',
        name: 'DATABASE_URL',
        variables: ['WAREHOUSE_READONLY_URL'],
        value: env.WAREHOUSE_READONLY_URL,
      },
    ]);
  });
});

describe('load', () => {
  it('fills in the safe defaults', async () => {
    const { config } = await files.load('version: 1\n');
    expect(config).toStrictEqual(makeConfig());
  });

  it('fills in the defaults of partial sections', async () => {
    const { config } = await files.load('version: 1\nlock: { file: a.json }\nsurface: { mode: direct }\naudit: {}\n');
    const base = makeConfig();
    expect(config).toStrictEqual(
      makeConfig({ lock: { ...base.lock, file: 'a.json' }, surface: { ...base.surface, mode: 'direct' } }),
    );
  });

  it('returns the absolute path and the hash of the raw bytes', async () => {
    const text = 'version: 1 # comment\n';
    const path = await files.write(text);
    const loaded = await createConfigLoader().load(relative(process.cwd(), path), {});
    expect(loaded.path).toBe(path);
    expect(loaded.configHash).toBe(`sha256:${createHash('sha256').update(text).digest('hex')}`);
  });

  it('hashes the unexpanded file', async () => {
    const text = 'version: 1\nservers: { a: { transport: stdio, command: x, args: ["${A}"] } }\n';
    const one = await files.load(text, { A: '1' });
    const two = await files.load(text, { A: '2' });
    expect(one.configHash).toBe(two.configHash);
    expect(one.config).not.toEqual(two.config);
  });

  it('freezes everything it returns', async () => {
    const loaded = await files.load(EXAMPLE, { GITHUB_TOKEN: 'a', WAREHOUSE_READONLY_URL: 'b' });
    const check = (value: unknown): void => {
      if (typeof value !== 'object' || value === null) return;
      expect(Object.isFrozen(value)).toBe(true);
      for (const item of value instanceof Map ? value.values() : Object.values(value)) check(item);
    };
    check(loaded);
  });

  it('converts durations and sizes', async () => {
    const { config } = await files.load(`version: 1
servers:
  a: { transport: stdio, command: x, connect_timeout: 1ms, call_timeout: 24h, idle_timeout: 90s }
lock: { refresh: 1440m }
audit: { max_file_size: 1GiB }
limits: { max_argument_bytes: 7, max_result_bytes: 12B }
`);
    expect(config.servers.get('a')).toMatchObject({
      connectTimeoutMs: 1,
      callTimeoutMs: 86_400_000,
      idleTimeoutMs: 90_000,
    });
    expect(config.lock.refreshMs).toBe(86_400_000);
    expect(config.audit.maxFileBytes).toBe(1024 ** 3);
    expect(config.limits).toMatchObject({ maxArgumentBytes: 7, maxResultBytes: 12 });
  });

  it('converts every operator', async () => {
    const { config } = await files.load(`version: 1
rules:
  - id: all
    effect: require
    tools: [a.b]
    when:
      - { path: a, equals: null }
      - { path: a, not_equals: 1.5 }
      - { path: a, in: [1, "1", true, null] }
      - { path: a, not_in: [x] }
      - { path: a, glob: "a*" }
      - { path: a, not_glob: "**/b" }
      - { path: a, regex: 'a\\d+' }
      - { path: a, not_regex: b }
      - { path: a, range: { min: -1 } }
      - { path: a, range: { min: 0, max: 0 } }
      - { path: a, max_length: 0 }
      - { path: a, exists: false }
      - { path: a, url: { hosts: [API.Example.com, "*.bücher.example", 10.0.0.1, "[::1]"], ports: ["*"] } }
      - { path: a, url: { schemes: [wss], ports: [1, 65535] } }
      - { path: "a[*].b", optional: true, allow_empty: true, sql: { dialect: postgres, mode: read_only, allow_functions: [f], allow_show: true, max_bytes: 256KiB } }
      - { path: a, fs_path: { within: [/], base: /work, exclude_globs: ["a/**"], resolve_symlinks: false } }
  - { id: ask, effect: confirm, tools: [a.b] }
  - { id: ask-once, effect: confirm, tools: [a.b], remember: session }
`);
    const [all, ask, once] = config.rules;
    const when = all?.effect === 'require' ? (all.when ?? []) : [];
    expect(when.map(({ operator }) => operator)).toStrictEqual([
      { op: 'equals', value: null },
      { op: 'not_equals', value: 1.5 },
      { op: 'in', values: [1, '1', true, null] },
      { op: 'not_in', values: ['x'] },
      { op: 'glob', pattern: 'a*' },
      { op: 'not_glob', pattern: '**/b' },
      { op: 'regex', pattern: 'a\\d+' },
      { op: 'not_regex', pattern: 'b' },
      { op: 'range', min: -1 },
      { op: 'range', min: 0, max: 0 },
      { op: 'max_length', value: 0 },
      { op: 'exists', value: false },
      {
        op: 'url',
        check: { hosts: ['api.example.com', '*.xn--bcher-kva.example', '10.0.0.1', '[::1]'], ports: 'any' },
      },
      { op: 'url', check: { schemes: ['wss'], ports: [1, 65_535] } },
      {
        op: 'sql',
        check: { dialect: 'postgres', mode: 'read_only', allowFunctions: ['f'], allowShow: true, maxBytes: 262_144 },
      },
      {
        op: 'fs_path',
        check: { within: ['/'], base: '/work', excludeGlobs: ['a/**'], resolveSymlinks: false },
      },
    ]);
    expect(when[14]).toMatchObject({ path: 'a[*].b', optional: true, allowEmpty: true });
    expect(ask).toStrictEqual({ id: 'ask', effect: 'confirm', tools: ['a.b'], remember: 'none' });
    expect(once).toMatchObject({ remember: 'session' });
  });

  it('expands only args, env, url and headers', async () => {
    const { config, configuredValues, warnings } = await files.load(
      `version: 1
servers:
  a:
    transport: stdio
    command: "\${CMD}"
    args: ["\${A}", "--token=\${T}", --key, "\${T}", --, "\${UNSET:-d}", -v, --x=1]
    env: { Z: "\${A}", B: "" }
    summary: "\${A}"
  h:
    transport: http
    url: "http://\${HOST}:8080/"
    headers: { X-Z: "\${A}", X-A: b }
rules:
  - { id: r, effect: deny, tools: [a.b], reason: "\${A}", when: [{ path: p, equals: "\${A}" }] }
`,
      { A: '${T}', T: 'value-of-t', HOST: 'localhost' },
    );
    const a = config.servers.get('a');
    expect(a).toMatchObject({
      command: '${CMD}',
      args: ['${T}', '--token=value-of-t', '--key', 'value-of-t', '--', 'd', '-v', '--x=1'],
      env: { Z: '${T}', B: '' },
      summary: '${A}',
      unexpanded: {
        args: ['${A}', '--token=${T}', '--key', '${T}', '--', '${UNSET:-d}', '-v', '--x=1'],
        envNames: ['B', 'Z'],
      },
    });
    expect(config.servers.get('h')).toMatchObject({
      url: 'http://localhost:8080/',
      headers: { 'X-Z': '${T}', 'X-A': 'b' },
      unexpanded: { url: 'http://${HOST}:8080/', headerNames: ['X-A', 'X-Z'] },
    });
    expect(config.rules[0]).toMatchObject({ reason: '${A}', when: [{ operator: { value: '${A}' } }] });
    expect(warnings).toEqual(['servers.a.command contains ${, but variables are not expanded in command']);
    expect(
      configuredValues.filter(({ setting }) => setting === 'arg').map((v) => [v.name, v.value, v.variables]),
    ).toEqual([
      ['0', '${T}', ['A']],
      ['token', 'value-of-t', ['T']],
      ['2', '--key', []],
      ['key', 'value-of-t', ['T']],
      ['4', '--', []],
      ['5', 'd', ['UNSET']],
      ['6', '-v', []],
      ['x', '1', []],
    ]);
  });

  it('lists a referenced value on its own if it is only a part of a setting', async () => {
    const { configuredValues } = await files.load(
      `version: 1
servers:
  a:
    transport: stdio
    command: x
    args: [-e, "DB_PASSWORD=\${X}", --header, "Authorization: Bearer \${X}", "-p\${X}", "\${H:-h}/\${X}", "\${X}\${X}", KEY=lit]
  h: { transport: http, url: "https://a.example/\${X}/mcp" }
`,
      { X: 'value-of-x' },
    );
    expect(configuredValues.map((v) => [v.name, v.value, v.variables])).toEqual([
      ['0', '-e', []],
      ['e', 'DB_PASSWORD=value-of-x', ['X']],
      ['e', 'value-of-x', ['X']],
      ['DB_PASSWORD', 'value-of-x', ['X']],
      ['2', '--header', []],
      ['header', 'Authorization: Bearer value-of-x', ['X']],
      ['header', 'value-of-x', ['X']],
      ['Authorization', 'Bearer value-of-x', ['X']],
      ['Authorization', 'value-of-x', ['X']],
      ['4', '-pvalue-of-x', ['X']],
      ['4', 'value-of-x', ['X']],
      ['5', 'h/value-of-x', ['H', 'X']],
      ['5', 'h', ['H']],
      ['5', 'value-of-x', ['X']],
      ['6', 'value-of-xvalue-of-x', ['X']],
      ['6', 'value-of-x', ['X']],
      ['7', 'KEY=lit', []],
      ['KEY', 'lit', []],
      ['url', 'https://a.example/value-of-x/mcp', ['X']],
      ['url', 'value-of-x', ['X']],
    ]);
  });

  it('names the inner part of an argument, and never uses a value as a name', async () => {
    const names = async (args: string): Promise<unknown> => {
      const text = `version: 1\nservers: { a: { transport: stdio, command: x, args: ${args} } }\n`;
      return (await files.load(text)).configuredValues.map((v) => [v.name, v.value]);
    };
    expect(await names('[--set, "db.password=lit"]')).toContainEqual(['db.password', 'lit']);
    expect(await names('[--header, "X-Api-Key:lit"]')).toContainEqual(['X-Api-Key', 'lit']);
    expect(await names('["https://a.example/"]')).toEqual([['0', 'https://a.example/']]);
    expect(await names('[--token, "bGl0=="]')).toEqual([
      ['0', '--token'],
      ['token', 'bGl0=='],
    ]);
    expect(await names('[-plit, db]')).toEqual([
      ['0', '-plit'],
      ['1', 'db'],
    ]);
    expect(await names('[-p, lit]')).toContainEqual(['p', 'lit']);
  });

  it('supports anchors and aliases on values', async () => {
    const { config } = await files.load(`version: 1
servers:
  a: &base { transport: stdio, command: x, args: &args [one] }
  b: *base
  c: { transport: stdio, command: y, args: *args }
`);
    expect(config.servers.get('b')).toStrictEqual({ ...config.servers.get('a'), id: 'b' });
    expect(config.servers.get('c')).toMatchObject({ args: ['one'] });
  });

  it('uses the latest anchor with the same name', async () => {
    const { config } = await files.load(`version: 1
servers:
  a: { transport: stdio, command: &x one, args: [*x] }
  b: { transport: stdio, command: &x two, args: [*x] }
`);
    expect(config.servers.get('a')).toMatchObject({ args: ['one'] });
    expect(config.servers.get('b')).toMatchObject({ args: ['two'] });
  });
});

describe('the file itself', () => {
  const failure = async (path: string): Promise<string[]> => {
    const error: unknown = await createConfigLoader()
      .load(path, {})
      .catch((e: unknown) => e);
    if (!(error instanceof ConfigError)) throw new Error('expected a ConfigError');
    expect(error.path).toBe(path);
    return show(error.issues);
  };

  it('reports a missing file, a directory and a bad path', async () => {
    expect(await failure(join(files.dir(), 'missing.yaml'))).toEqual(['1:1  the file does not exist']);
    const directory = join(files.dir(), 'directory');
    await mkdir(directory);
    expect(await failure(directory)).toEqual(['1:1  not a regular file']);
    expect(await failure(join(files.dir(), 'a\0b'))).toEqual(['1:1  the file cannot be read']);
  });

  it.skipIf(process.platform === 'win32')('does not wait for a named pipe', async () => {
    const pipe = join(files.dir(), 'pipe');
    execFileSync('mkfifo', [pipe]);
    expect(await failure(pipe)).toEqual(['1:1  not a regular file']);
  });

  it.skipIf(process.platform === 'win32')('follows a link to a regular file', async () => {
    const link = join(files.dir(), 'link.yaml');
    await symlink(await files.write('version: 1\n'), link);
    expect((await createConfigLoader().load(link, {})).path).toBe(link);
  });

  it('accepts exactly 1 MiB and rejects one byte more', async () => {
    const head = 'version: 1\n#';
    const full = head + 'x'.repeat(1024 * 1024 - head.length);
    expect((await files.load(full)).config.version).toBe(1);
    expect(show((await files.fail(`${full}x`)).issues)).toEqual(['1:1  the file is larger than 1 MiB']);
  });

  it('rejects invalid UTF-8 and accepts a byte order mark', async () => {
    const bytes = Buffer.concat([Buffer.from('version: 1 # '), Buffer.from([0xff])]);
    expect(show((await files.fail(bytes)).issues)).toEqual(['1:1  the file is not valid UTF-8']);
    expect((await files.load('\ufeffversion: 1\n')).config.version).toBe(1);
  });
});
