/** The validation rules of design 4.9, with the position of each error. */
import { describe, expect, it } from 'vitest';

import { ConfigError } from '../../../src/config/index.ts';
import type { Env } from './support.ts';
import { EXAMPLE, fakeSecret, places, show, useFiles } from './support.ts';

const files = useFiles();
const issues = async (text: string, env: Env = {}): Promise<string[]> => show((await files.fail(text, env)).issues);

/** One stdio server `s` on line 3. The extra keys start at column 38. */
const stdio = (extra: string) => `version: 1\nservers:\n  s: { transport: stdio, command: x, ${extra} }\n`;
const http = (url: string, extra = '') =>
  `version: 1\nservers:\n  s: { transport: http, url: ${JSON.stringify(url)}${extra} }\n`;
/** One rule on line 3. */
const rule = (keys: string) => `version: 1\nrules:\n  - { id: r, ${keys} }\n`;
/** One condition on line 4, from column 5. */
const when = (condition: string, effect = 'require', tools = 's.t') =>
  `version: 1\nrules:\n  - { id: r, effect: ${effect}, tools: ["${tools}"], when: [\n    ${condition}\n    ] }\n`;

describe('structure', () => {
  it.each<[string, string, string[]]>([
    ['a missing version', 'unsafe: false\n', ['1:1 version required key "version" is missing']],
    ['another version', 'version: 2\n', ['1:10 version expected 1']],
    ['a version string', 'version: "1"\n', ['1:10 version expected 1']],
    ['an unknown top-level key', 'version: 1\nrule: []\n', ['2:1 rule unknown key "rule"']],
    ['an unknown nested key', 'version: 1\nlock:\n  on-change: warn\n', ['3:3 lock.on-change unknown key "on-change"']],
    ['a wrong word', 'version: 1\nsurface: { mode: list }\n', ['2:18 surface.mode expected one of: search, direct']],
    [
      'a search limit over 20',
      'version: 1\nsurface: { search_limit: 21 }\n',
      ['2:26 surface.search_limit expected 1 to 20'],
    ],
    [
      'a missing transport',
      'version: 1\nservers:\n  s: { command: x }\n',
      ['3:6 servers.s.transport required key "transport" is missing'],
    ],
    [
      'a missing command',
      'version: 1\nservers:\n  s: { transport: stdio }\n',
      ['3:6 servers.s.command required key "command" is missing'],
    ],
    [
      'a url on a stdio server',
      stdio('url: y'),
      ['3:38 servers.s.url unknown key "url". It is valid only for transport: http'],
    ],
    [
      'a command on an http server',
      http('https://a', ', command: x'),
      ['3:43 servers.s.command unknown key "command". It is valid only for transport: stdio'],
    ],
    [
      'an unquoted number in env',
      stdio('env: { A: 1 }'),
      ['3:48 servers.s.env.A expected a string. Put quotes around the value'],
    ],
    ['a number in args', stdio('args: [1]'), ['3:45 servers.s.args[0] expected a string']],
    [
      'remember in an allow rule',
      rule('effect: allow, tools: [a.b], remember: none'),
      ['3:43 rules[0].remember unknown key "remember". It is valid only in confirm rules'],
    ],
    [
      'conditions in a redact rule',
      rule('effect: redact, tools: [a.b], patterns: [{ name: a, regex: a }], when: []'),
      ['3:79 rules[0].when unknown key "when". Redact rules have no conditions'],
    ],
    [
      'patterns in a deny rule',
      rule('effect: deny, tools: [a.b], patterns: []'),
      ['3:42 rules[0].patterns unknown key "patterns". It is valid only in redact rules'],
    ],
    [
      'an unknown effect',
      rule('effect: block, tools: [a.b]'),
      ['3:22 rules[0].effect expected one of: allow, require, deny, confirm, redact'],
    ],
    ['a rule without tools', rule('effect: deny'), ['3:5 rules[0].tools required key "tools" is missing']],
  ])('rejects %s', async (_name, text, expected) => {
    expect(await issues(text)).toEqual(expected);
  });

  it.each(['tools', 'when'])('rejects an empty %s list', async (key) => {
    const other = key === 'when' ? 'tools: [a.b], ' : '';
    for (const effect of ['allow', 'require', 'deny', 'confirm']) {
      const found = await issues(rule(`effect: ${effect}, ${other}${key}: []`));
      expect(found).toHaveLength(1);
      expect(found[0]).toContain(`rules[0].${key} must not be empty`);
    }
  });

  it.each([
    ['eq', 'use equals'],
    ['neq', 'use not_equals'],
    ['prefix', 'use glob'],
    ['not_prefix', 'use not_glob'],
    ['lt', 'use range'],
    ['gte', 'use range'],
    ['min', 'use range'],
    ['type', 'there is no type operator. equals, range and max_length already check the type'],
  ])('gives a hint for the operator %s', async (key, hint) => {
    expect(await issues(when(`{ path: a, ${key}: 1 }`))).toEqual([
      `4:16 rules[0].when[0].${key} unknown key "${key}": ${hint}`,
    ]);
  });

  it.each(['0s', '05s', '1', '1.5s', '-1s', '1d', '1 s', '1S', 's', 'on', '100h'])(
    'rejects the duration %s',
    async (value) => {
      expect(await issues(`version: 1\nlock: { refresh: ${value} }\n`)).toEqual([
        '2:18 lock.refresh expected a duration such as 500ms, 30s, 5m or 1h, at most 24h',
      ]);
    },
  );

  it.each(['86400001ms', '86401s', '1441m', '25h'])('rejects the duration %s over 24h', async (value) => {
    expect(await issues(`version: 1\nlock: { refresh: ${value} }\n`)).toEqual([
      '2:18 lock.refresh the duration must be at most 24h',
    ]);
  });

  it('accepts off for idle_timeout only', async () => {
    expect((await files.load(stdio('idle_timeout: off'))).config.servers.get('s')?.idleTimeoutMs).toBeNull();
    expect(places((await files.fail(stdio('call_timeout: off'))).issues)).toEqual(['3:52 servers.s.call_timeout']);
  });

  it.each(['0', '-1', '1.5', '1073741825', '0B', '1KB', '1 MiB', '2GiB', '1025MiB', '"5"'])(
    'rejects the size %s',
    async (value) => {
      expect(places((await files.fail(`version: 1\nlimits: { max_result_bytes: ${value} }\n`)).issues)).toEqual([
        '2:29 limits.max_result_bytes',
      ]);
    },
  );

  it.each(['0', '1.5', '-1', '"1"'])('rejects the count %s', async (value) => {
    expect(await issues(`version: 1\nlimits: { max_array_items: ${value} }\n`)).toEqual([
      '2:28 limits.max_array_items expected a positive integer',
    ]);
  });
});

describe('names', () => {
  it.each(['wicket', 'A', '1a', 'a_b', 'a.b', '-a', `a${'b'.repeat(24)}`])('rejects the server ID %s', async (id) => {
    const found = (await files.fail(`version: 1\nservers:\n  ${id}: { transport: stdio, command: x }\n`)).issues;
    expect(found.map(({ line, column, message }) => [line, column, message.slice(0, 11)])).toEqual([
      [3, 3, 'a server ID'],
    ]);
  });

  it.each(['default', 'A', '1a', 'a_b', 'secrets.input', `a${'b'.repeat(64)}`])(
    'rejects the rule ID %s',
    async (id) => {
      const found = await issues(`version: 1\nrules:\n  - { id: ${id}, effect: deny, tools: [a.b] }\n`);
      expect(found).toHaveLength(1);
      expect(found[0]).toMatch(/^3:11 rules\[0\]\.id a rule ID must be .* default is reserved$/);
    },
  );

  it('rejects duplicate rule IDs at the later rule', async () => {
    const text = `version: 1\nrules:\n  - { id: a, effect: deny, tools: [a.b] }\n  - { id: a, effect: allow, tools: [a.b] }\n`;
    expect(await issues(text)).toEqual(['4:11 rules[1].id duplicate rule ID "a"']);
  });

  it.each(['github get', 'a/b', 'a.{b,c}', 'ä.b', 'a.b '])('rejects the selector %j', async (selector) => {
    const found = await issues(rule(`effect: deny, tools: [x.y, ${JSON.stringify(selector)}]`));
    expect(found).toHaveLength(1);
    expect(found[0]).toMatch(/^3:41 rules\[0\]\.tools\[1\] a tool selector may contain only/);
  });

  it('checks surface.expose', async () => {
    const text = `version: 1
servers: { a: { transport: stdio, command: x } }
surface: { expose: [a.b, c.d, a.b] }
`;
    expect(await issues(text)).toEqual([
      '3:26 surface.expose[1] the server of this tool is not configured',
      '3:31 surface.expose[2] the tool is listed twice',
    ]);
    expect(places((await files.fail(text.replace('a.b,', 'a.*,'))).issues)).toEqual(['3:21 surface.expose[0]']);
  });
});

describe('stdio servers', () => {
  it.each(['npx -y @scope/server', 'npx -y server', 'node x.js', 'a\\tb', '/a\\nb', ' ', '', ' /bin/x'])(
    'rejects the command "%s"',
    async (command) => {
      const text = `version: 1\nservers:\n  s: { transport: stdio, command: "${command}" }\n`;
      expect(await issues(text)).toEqual([
        '3:35 servers.s.command expected one executable without arguments. Put the arguments in args',
      ]);
    },
  );

  it.each(['npx', '/opt/My Tools/run', './my tools/run', 'C:\\Program Files\\x.exe'])(
    'accepts the command %s',
    async (command) => {
      const text = `version: 1\nservers:\n  s: { transport: stdio, command: '${command}' }\n`;
      expect((await files.load(text)).config.servers.get('s')).toMatchObject({ command });
    },
  );

  it.each(['""', '"A=B"', '"A B"', '"A\\0"'])('rejects the environment name %s', async (name) => {
    const found = (await files.fail(stdio(`env: { ${name}: x }`))).issues;
    expect(found.map(({ line, column }) => [line, column])).toEqual([[3, 45]]);
    expect(found[0]?.message).toContain('an environment name must not be empty');
  });

  it('rejects NUL in args and env, before and after expansion', async () => {
    const text = stdio('args: ["a\\0b", "${N}"], env: { A: "${N}" }');
    expect(await issues(text, { N: '\0' })).toEqual([
      '3:45 servers.s.args[0] the value contains a NUL character',
      '3:53 servers.s.args[1] the value contains a NUL character',
      '3:72 servers.s.env.A the value contains a NUL character',
    ]);
  });

  it('reports every unset variable and invalid reference', async () => {
    const text = stdio('args: ["${ONE}", "${"], env: { A: "${TWO}" }');
    expect(await issues(text)).toEqual([
      '3:45 servers.s.args[0] environment variable not set, and no default given: ONE',
      '3:55 servers.s.args[1] invalid variable reference. Use ${NAME} or ${NAME:-default}',
      '3:72 servers.s.env.A environment variable not set, and no default given: TWO',
    ]);
  });
});

describe('http servers', () => {
  it.each([
    'https://example.com',
    'HTTPS://example.com/x?y#z',
    'http://localhost:3000/mcp',
    'http://127.0.0.1/',
    'http://127.9.8.7:1',
    'http://[::1]:8080/',
  ])('accepts %s', async (url) => {
    expect((await files.load(http(url))).config.servers.get('s')).toMatchObject({ url });
  });

  it.each([
    'http://example.com',
    'http://localhost.example.com',
    'http://localhost.',
    'http://127.0.0.1.example.com',
    'http://localhost@example.com',
    'http://0.0.0.0',
    'http://[::ffff:127.0.0.1]',
    'http://10.0.0.1',
    'ftp://example.com',
    'file:///etc/x',
    'example.com',
    'https:example.com',
    'https:/example.com',
    'https:///example.com',
    'https://a b',
    ' https://example.com',
    'https://example.com\n',
    'https://exam\tple.com',
    'http://localhost\\@example.com',
    'https://exa%mple.com',
  ])('rejects %j, also from a variable', async (url) => {
    expect(places((await files.fail(http(url))).issues)).toEqual(['3:30 servers.s.url']);
    expect(places((await files.fail(http('${URL}'), { URL: url })).issues)).toEqual(['3:30 servers.s.url']);
  });

  it('checks the scheme after expansion', async () => {
    expect(await issues(http('http://${H}/'), { H: 'example.com' })).toEqual([
      '3:30 servers.s.url the URL must use https. http is accepted for loopback addresses only',
    ]);
  });

  it.each(['Mcp-Session-Id', 'mcp-x', 'MCP-'])('rejects the header name %s', async (name) => {
    expect(places((await files.fail(http('https://a', `, headers: { ${name}: x }`))).issues)).toEqual([
      `3:54 servers.s.headers.${name}`,
    ]);
  });

  it.each(['""', '"a b"', '"a:"', '"a\\n"', '"é"'])('rejects the header name %s', async (name) => {
    const found = (await files.fail(http('https://a', `, headers: { ${name}: x }`))).issues;
    expect(found.map(({ line, column }) => [line, column])).toEqual([[3, 54]]);
  });

  it('rejects header names that differ only in case', async () => {
    expect(await issues(http('https://a', ', headers: { X-A: a, x-a: b }'))).toEqual([
      '3:62 servers.s.headers.x-a this header is set twice. Names ignore letter case',
    ]);
  });

  it.each(['\r', '\n', '\0', '\x7f', '\u20ac'])(
    'rejects %j in a header value, also from a variable',
    async (character) => {
      const literal = http('https://a', `, headers: { A: ${JSON.stringify(`x${character}y`)} }`);
      expect(places((await files.fail(literal)).issues)).toEqual(['3:57 servers.s.headers.A']);
      const variable = http('https://a', ', headers: { A: "${V}" }');
      expect(places((await files.fail(variable, { V: `x${character}y` })).issues)).toEqual([
        '3:57 servers.s.headers.A',
      ]);
    },
  );
});

describe('conditions', () => {
  it('needs exactly one operator', async () => {
    expect((await issues(when('{ path: a }')))[0]).toMatch(/^4:5 rules\[0\]\.when\[0\] the condition has no operator/);
    expect(await issues(when('{ path: a, equals: null, glob: a }'))).toEqual([
      '4:5 rules[0].when[0] the condition has more than one operator (equals, glob). Write one condition for each',
    ]);
  });

  it.each(['""', '"a..b"', '"$.a"', '"[0]"', '"a[?(@.b)]"', '"a[-1]"', '"a.*"'])(
    'rejects the path %s',
    async (path) => {
      expect(places((await files.fail(when(`{ path: ${path}, exists: true }`))).issues)).toEqual([
        '4:13 rules[0].when[0].path',
      ]);
    },
  );

  it.each([
    ['regex: "("', 23],
    ['not_regex: "(?=a)"', 27],
    ['regex: "(a)\\\\1"', 23],
    ['regex: "(?<=a)b"', 23],
    ['regex: ""', 23],
    ['glob: ""', 22],
  ])('rejects the pattern in %s', async (operator, column) => {
    expect(places((await files.fail(when(`{ path: a, ${operator} }`))).issues)).toEqual([
      `4:${String(column)} rules[0].when[0].${operator.slice(0, operator.indexOf(':'))}`,
    ]);
  });

  it('limits patterns to 1024 characters', async () => {
    const glob = (length: number) => when(`{ path: a, glob: ${'x'.repeat(length)} }`);
    expect((await files.load(glob(1024))).config.rules).toHaveLength(1);
    expect(await issues(glob(1025))).toEqual(['4:22 rules[0].when[0].glob must not be longer than 1024 characters']);
  });

  it.each([
    ['range: {}', 'range min or max is needed'],
    ['range: { min: 2, max: 1 }', 'range min is greater than max'],
    ['range: { min: "1" }', 'range.min expected a number'],
    ['in: []', 'in must not be empty'],
    ['in: [[a]]', 'in[0] expected a string, number, true, false or null'],
    ['equals: { a: 1 }', 'equals expected a string, number, true, false or null'],
    ['max_length: -1', 'max_length expected an integer of 0 or more'],
    ['exists: 1', 'exists expected true or false'],
    ['url: {}', 'url schemes, hosts or ports is needed'],
  ])('rejects %s', async (operator, expected) => {
    const found = await issues(when(`{ path: a, ${operator} }`));
    expect(found).toHaveLength(1);
    expect(found[0]).toContain(`rules[0].when[0].${expected}`);
  });

  it.each(['deny', 'confirm'])('rejects optional: true in a %s rule', async (effect) => {
    expect(await issues(when('{ path: a, equals: 1, optional: true }', effect))).toEqual([
      '4:37 rules[0].when[0].optional optional: true is valid only in allow and require rules',
    ]);
    expect((await files.load(when('{ path: a, equals: 1, optional: false }', effect))).config.rules).toHaveLength(1);
  });

  it.each(['deny', 'confirm'])('rejects fs_path and sql in a %s rule and shows a require rule', async (effect) => {
    const [path] = await issues(when('{ path: a, fs_path: { within: [/a] } }', effect));
    expect(path).toMatch(
      new RegExp(`^4:16 rules\\[0\\]\\.when\\[0\\]\\.fs_path fs_path cannot be used in a ${effect}`),
    );
    expect(path).toContain('effect: require');
    expect(path).toContain('exclude_globs');
    const [sql] = await issues(when('{ path: a, sql: { dialect: postgres, mode: read_only } }', effect));
    expect(sql).toMatch(/^4:16 .*effect: require.*sql: \{ dialect: postgres, mode: read_only \}/);
  });

  it('restricts exists and allow_empty', async () => {
    expect(await issues(when('{ path: "a[*]", exists: true }'))).toEqual([
      '4:13 rules[0].when[0].path exists cannot be used on a path with [*]',
    ]);
    expect(await issues(when('{ path: a, exists: true, optional: true }'))).toEqual([
      '4:40 rules[0].when[0].optional exists cannot be combined with optional: true',
    ]);
    expect(await issues(when('{ path: \'["[*]"]\', equals: 1, allow_empty: true }'))).toEqual([
      '4:48 rules[0].when[0].allow_empty allow_empty: true is valid only on a path with [*]',
    ]);
  });
});

describe('fs_path', () => {
  it.each([
    'within: []',
    'within: [a]',
    'within: ["/a/../b"]',
    'within: ["/.."]',
    "within: ['C:\\a']",
    'within: ["/a\\nb"]',
  ])('rejects %s', async (keys) => {
    expect(places((await files.fail(when(`{ path: a, fs_path: { ${keys} } }`))).issues)).toEqual([
      keys === 'within: []' ? '4:35 rules[0].when[0].fs_path.within' : '4:36 rules[0].when[0].fs_path.within[0]',
    ]);
  });

  it('needs an absolute base', async () => {
    expect(places((await files.fail(when('{ path: a, fs_path: { within: [/a], base: b } }'))).issues)).toEqual([
      '4:47 rules[0].when[0].fs_path.base',
    ]);
  });

  it.each(['/a', '/**/x', '../a', 'a/../b', 'a/..', './a', 'a//b', 'a/', '**/', '', 'a\\b'])(
    'rejects the glob %j, which could never match or would break',
    async (glob) => {
      const text = when(`{ path: a, fs_path: { within: [/a], exclude_globs: ['${glob}'] } }`);
      expect(places((await files.fail(text)).issues)).toEqual(['4:57 rules[0].when[0].fs_path.exclude_globs[0]']);
    },
  );

  it.each(['**/.env*', '.git/**', '...', '..a/b', '[id].tsx', 'a b'])('accepts the glob %s', async (glob) => {
    const text = when(`{ path: a, fs_path: { within: [/a], exclude_globs: ['${glob}'] } }`);
    expect((await files.load(text)).config.rules).toHaveLength(1);
  });

  it('needs resolve_symlinks: false if a selector can match an HTTP server', async () => {
    const text = (selector: string, extra: string) =>
      `version: 1
servers: { web: { transport: http, url: "https://a" }, local: { transport: stdio, command: x } }
rules:
  - { id: r, effect: require, tools: ["${selector}"], when: [
    { path: a, fs_path: { within: [/a]${extra} } }] }
`;
    for (const selector of ['web.read', 'web.*', '*', 'w?b.read', '*.read']) {
      for (const extra of ['', ', resolve_symlinks: true']) {
        const found = await issues(text(selector, extra));
        expect(found).toHaveLength(1);
        expect(found[0]).toMatch(/^5:25 rules\[0\]\.when\[0\]\.fs_path .*"web".*resolve_symlinks: false/);
      }
      expect((await files.load(text(selector, ', resolve_symlinks: false'))).config.rules).toHaveLength(1);
    }
    expect((await files.load(text('local.*', ''))).config.rules).toHaveLength(1);
  });
});

describe('url', () => {
  const url = (keys: string, effect = 'require') => when(`{ path: a, url: { ${keys} } }`, effect);

  it.each(['ftp', 'HTTPS', 'https:'])('rejects the scheme %s in allow and require', async (scheme) => {
    for (const effect of ['allow', 'require']) {
      expect(await issues(url(`schemes: ["${scheme}"]`, effect))).toEqual([
        '4:33 rules[0].when[0].url.schemes[0] expected one of: http, https, ws, wss',
      ]);
    }
  });

  it('accepts any lowercase scheme in deny and confirm', async () => {
    expect((await files.load(url('schemes: [file, git+ssh]', 'deny'))).config.rules).toHaveLength(1);
    // The parsed scheme is always in lowercase, so this entry would never match.
    expect(await issues(url('schemes: [FILE]', 'deny'))).toHaveLength(1);
  });

  it('rejects an unsupported embedded IPv4 host alongside a usable host at load time', async () => {
    const error = await files.fail(url('hosts: [api.example.com, "[::ffff:7f00:1]"]'));
    expect(error.issues.map((issue) => issue.path)).toEqual(['rules[0].when[0].url.hosts[1]']);
    expect(error.message).not.toContain('7f00');
  });

  it.each([
    'example.com.',
    'example.com:443',
    'https://example.com',
    'user@example.com',
    'example.com/x',
    '*',
    'a.*.com',
    '*a.com',
    '*.*.com',
    '**.a.com',
    '*.',
    'a..b',
    '.a',
    '',
    'a b',
    '127.1',
    '0x7f.0.0.1',
    '010.0.0.1',
    '2130706433',
    '*.127.0.0.1',
    '1.2.3.4.5',
    '::1',
    '[::1',
    '[0:0:0:0:0:0:0:1]',
    '[FE80::1]',
    '[::ffff:1.2.3.4]',
    '*.[::1]',
    'a。b。',
    'a%2eb',
  ])('rejects the host %j', async (host) => {
    const found = (await files.fail(url(`hosts: [${JSON.stringify(host)}]`))).issues;
    expect(places(found)).toEqual(['4:31 rules[0].when[0].url.hosts[0]']);
  });

  it.each(['[]', '[0]', '[65536]', '["443"]', '["*", 443]', '[443, "*"]', '["*", "*"]', '[1.5]', '"*"'])(
    'rejects the ports %s',
    async (ports) => {
      const found = (await files.fail(url(`ports: ${ports}`))).issues;
      expect(found.length).toBeGreaterThan(0);
      for (const { line, path } of found) expect([line, path.slice(0, 26)]).toEqual([4, 'rules[0].when[0].url.ports']);
    },
  );
});

describe('sql', () => {
  it.each([
    ['dialect: mysql, mode: read_only', 'dialect only postgres is supported'],
    ['mode: read_only', 'dialect required key "dialect" is missing'],
    ['dialect: postgres', 'mode required key "mode" is missing'],
    ['dialect: postgres, mode: any', 'mode only read_only is supported'],
    ['dialect: postgres, mode: read_only, max_bytes: 257KiB', 'max_bytes the size must be at most 256KiB'],
    ['dialect: postgres, mode: read_only, max_bytes: 1MiB', 'max_bytes expected a positive number of bytes'],
    ['dialect: postgres, mode: read_only, max_bytes: 262145', 'max_bytes expected a positive number of bytes'],
    ['dialect: postgres, mode: read_only, allow_functions: [pg_catalog.f]', 'allow_functions[0] expected a function'],
  ])('rejects %s', async (keys, expected) => {
    const found = await issues(when(`{ path: a, sql: { ${keys} } }`));
    expect(found).toHaveLength(1);
    expect(found[0]).toContain(`rules[0].when[0].sql.${expected}`);
  });
});

describe('redact', () => {
  const redact = (regex: string) =>
    rule(`effect: redact, tools: [a.b], patterns: [{ name: x, regex: ${JSON.stringify(regex)} }]`);

  it.each(['a*', '^', '', 'a|', '(', '(?=a)', '\\Z'])('rejects the pattern %j', async (regex) => {
    expect(places((await files.fail(redact(regex))).issues)).toEqual(['3:73 rules[0].patterns[0].regex']);
  });

  it('needs a pattern and a plain name', async () => {
    expect(await issues(rule('effect: redact, tools: [a.b], patterns: []'))).toEqual([
      '3:54 rules[0].patterns must not be empty',
    ]);
    const text = rule('effect: redact, tools: [a.b], patterns: [{ name: "a]", regex: a }]');
    expect(places((await files.fail(text)).issues)).toEqual(['3:63 rules[0].patterns[0].name']);
  });
});

describe('unsafe settings', () => {
  const cases = [
    ['defaults: { action: allow }', 'defaults.action: allow', 21],
    ['confirm: { unavailable: allow }', 'confirm.unavailable: allow', 25],
    ['lock: { required: false }', 'lock.required: false', 19],
    ['lock: { on_change: warn }', 'lock.on_change: warn', 20],
  ] as const;

  it.each(cases)('%s needs unsafe: true', async (line, setting, column) => {
    for (const unsafe of ['', 'unsafe: false\n']) {
      const found = await issues(`version: 1\n${line}\n${unsafe}`);
      expect(found).toHaveLength(1);
      expect(found[0]).toContain(`2:${String(column)} ${setting.slice(0, setting.indexOf(':'))} ${setting} needs`);
    }
    const { warnings } = await files.load(`version: 1\n${line}\nunsafe: true\n`);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(`unsafe setting ${setting}`);
  });

  it('warns once for each', async () => {
    const text =
      'version: 1\nunsafe: true\ndefaults: { action: allow }\nconfirm: { unavailable: allow }\n' +
      'lock: { required: false, on_change: warn }\n';
    expect((await files.load(text)).warnings).toHaveLength(4);
    expect((await files.load('version: 1\nunsafe: true\n')).warnings).toEqual([]);
  });

  it('warns about a require rule without conditions', async () => {
    expect((await files.load(rule('effect: require, tools: [a.b]'))).warnings).toEqual([
      'rule "r": a require rule without conditions never blocks a call',
    ]);
  });
});

describe('secrets stay out of errors', () => {
  /** Everything a caller could print or log. */
  const visible = (error: ConfigError): string =>
    [error.message, error.stack, String(error.cause), JSON.stringify(error), JSON.stringify(error.issues)].join('\n');

  it('does not show file values, whatever is wrong with them', async () => {
    const secret = fakeSecret('file');
    const texts = [
      `version: ${secret}`,
      `version: 1\nunsafe: ${secret}`,
      `version: 1\nlock: ${secret}`,
      `version: 1\nlock: { refresh: ${secret} }`,
      `version: 1\nlimits: { max_files: ${secret}, max_array_items: ${secret}, max_result_bytes: ${secret} }`,
      `version: 1\nsurface: { mode: ${secret}, expose: [${secret}, ${secret}.x] }`,
      stdio(`args: ["${secret}\\0", "${secret}\${"], env: { A: ["${secret}"], B: "\${${secret}-}" }`),
      stdio(`env: { A: "${secret}\${UNSET_NAME}", B: "\${X:-${secret}\${Y}}" }`),
      `version: 1\nservers:\n  s: { transport: ${secret}, command: "a ${secret}" }`,
      `version: 1\nservers:\n  s: { transport: stdio, command: "a ${secret}" }`,
      http(`http://${secret}.example.com/?k=${secret}`, `, headers: { A: "${secret}\\n" }`),
      http(`https://user:${secret}@exa mple.com`),
      `version: 1\nrules: [{ id: "${secret} x", effect: ${secret}, tools: ["${secret} x"] }]`,
      when(`{ path: "${secret} x", regex: "${secret}(" }`),
      when(
        `{ path: a, equals: [${secret}], url: { hosts: ["${secret} x"], schemes: [${secret}], ports: [${secret}] } }`,
      ),
      when(`{ path: a, fs_path: { within: [${secret}], exclude_globs: ["/${secret}"] } }`),
      when(`{ path: a, sql: { dialect: ${secret}, mode: ${secret}, allow_functions: ["${secret}."] } }`),
      rule(`effect: redact, tools: [a.b], patterns: [{ name: "${secret} ", regex: "${secret}|" }]`),
      `version: "${secret}`,
      `version: '${secret}' ${secret}`,
      `version: !${secret} ${secret}`,
      `version: "\\q${secret}"`,
      `version: 1\n%${secret}\n---\n`,
      `%${secret}\n---\n- ${secret}`,
      `a: &${secret} [*${secret}]\nb: *${secret}x`,
      `- ${secret}\n${secret}\n  ]`,
      `{ a: "${secret}", [${secret}]: 1 }`,
      `a: >x${secret}\n  ${secret}`,
    ];
    for (const text of texts) {
      const error = await files.fail(text);
      expect(visible(error), text.replaceAll(secret, 'SECRET')).not.toContain(secret);
      expect(error.cause).toBeUndefined();
    }
  });

  it('does not show a secret that was typed into a key', async () => {
    const secret = fakeSecret('key');
    const texts = [
      stdio(`env: { TOKEN=${secret} }`),
      stdio(`env: { TOKEN:${secret} }`),
      stdio(`env: { "TOKEN=${secret}": "" }`),
      stdio(`env: { "TOKEN=${secret}": a, "TOKEN=${secret}": b }`),
      stdio(`args: { --token=${secret} }`),
      stdio(`args: [--token=${secret}: ]`),
      stdio(`TOKEN=${secret}: x`),
      http('https://a.example', `, headers: { "Authorization: Bearer ${secret}" }`),
      http('https://a.example', `, headers: { Authorization=${secret}: x }`),
    ];
    for (const text of texts) {
      expect(visible(await files.fail(text)), text.replaceAll(secret, 'SECRET')).not.toContain(secret);
    }
  });

  it('does not show environment values', async () => {
    const secret = fakeSecret('env');
    const env = { S: secret, BAD: `${secret}\0\n`, URL: `http://${secret}.example.com/` };
    const texts = [
      stdio('args: ["${BAD}"], env: { A: "${BAD}", B: "${S}${MISSING}" }'),
      http('${URL}', ', headers: { A: "${BAD}", B: "${S}", b: "${S}" }'),
      http('${S}'),
      http('https://x:${S}@a b'),
    ];
    for (const text of texts) expect(visible(await files.fail(text, env))).not.toContain(secret);
    const { warnings } = await files.load(stdio('args: ["${S}"]').replace('command: x', 'command: "${S}"'), env);
    expect(warnings.join()).not.toContain(secret);
  });

  it('does not show values in the example when any line is broken', async () => {
    const secret = fakeSecret('line');
    const env = { GITHUB_TOKEN: secret, WAREHOUSE_READONLY_URL: secret };
    const lines = EXAMPLE.split('\n');
    for (const [index, line] of lines.entries()) {
      const colon = line.indexOf(': ');
      if (colon === -1) continue;
      const broken = lines.with(index, `${line.slice(0, colon)}: "${secret}\\q" ]`).join('\n');
      const error = await files.fail(broken, env);
      expect(visible(error)).not.toContain(secret);
    }
    expect(new ConfigError('x', []).message).toBe('');
  });
});
