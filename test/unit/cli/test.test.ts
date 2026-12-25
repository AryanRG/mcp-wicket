/**
 * Unit tests for `mcp-wicket test` CLI command (design 4.6).
 *
 * Covers suite mode, single-call trace mode (--args inline and @file), real lockfile +
 * verified DefinitionCache schema validation, tampered cache rejection, --require-coverage,
 * --require-schemas, --json output with schemaVersion, and exit-2 usage/input errors.
 */
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { DefinitionCache } from '../../../src/catalog/cache.ts';
import { runTest } from '../../../src/cli/test.ts';
import { createConfigLoader } from '../../../src/config/index.ts';
import type { ToolDefinition } from '../../../src/contracts/types.ts';
import { buildPinnedServer, createDefinitionHasher, formatLockfile } from '../../../src/integrity/index.ts';
import { fakeCommandIo } from '../../fakes/index.ts';

const SAMPLE_CONFIG = `
version: 1
servers:
  github:
    transport: http
    url: https://mcp.example.com/github
  warehouse:
    transport: stdio
    command: node
    args: ["warehouse.js"]
  files:
    transport: stdio
    command: node
    args: ["files.js"]
defaults:
  action: confirm
rules:
  - id: github-draft-prs
    effect: allow
    tools: ["github.create_pull_request"]
    when:
      - { path: owner, equals: acme }
      - { path: repo, in: [web, docs] }
  - id: github-prs-must-be-draft
    effect: require
    tools: ["github.create_pull_request"]
    when:
      - { path: draft, equals: true }
    reason: Agents may open draft pull requests only.
  - id: warehouse-queries
    effect: allow
    tools: ["warehouse.query"]
  - id: warehouse-read-only
    effect: require
    tools: ["warehouse.query"]
    when:
      - path: sql
        sql: { dialect: postgres, mode: read_only }
    reason: Only single read-only statements are allowed.
  - id: file-access
    effect: allow
    tools: ["files.read_file"]
  - id: no-env-files
    effect: require
    tools: ["files.*"]
    when:
      - path: path
        fs_path:
          within: ["/work/site"]
          exclude_globs: ["**/.env*"]
          resolve_symlinks: true
    reason: Environment files are never read or written.
`;

const FULL_SUITE = `
version: 1
symlinks:
  /work/site/readme.txt: /work/site/.env
cases:
  - name: draft PR allowed
    tool: github.create_pull_request
    args: { owner: acme, repo: web, draft: true }
    expect: { decision: allow, rule: github-draft-prs }
  - name: ready PR blocked
    tool: github.create_pull_request
    args: { owner: acme, repo: web, draft: false }
    expect: { decision: deny, rule: github-prs-must-be-draft }
  - name: CTE delete blocked
    tool: warehouse.query
    args: { sql: "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d" }
    expect: { decision: deny, rule: warehouse-read-only }
  - name: read query allowed
    tool: warehouse.query
    args: { sql: "SELECT count(*) FROM orders" }
    expect: { decision: allow, rule: warehouse-queries }
  - name: symlink to env blocked
    tool: files.read_file
    args: { path: /work/site/readme.txt }
    expect: { decision: deny, rules: [no-env-files] }
`;

describe('mcp-wicket test CLI', () => {
  let root: string;
  let configPath: string;
  let suitePath: string;
  let stateDir: string;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), 'wicket-test-cli-'));
    configPath = join(root, 'wicket.yaml');
    suitePath = join(root, 'tests.yaml');
    stateDir = join(root, 'state');
    await writeFile(configPath, SAMPLE_CONFIG, 'utf8');
    await writeFile(suitePath, FULL_SUITE, 'utf8');
  });

  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('runs a passing suite with --require-coverage and emits clean --json with schemaVersion', async () => {
    const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    const exit = await runTest({ config: configPath, suite: suitePath, requireCoverage: true, json: true }, io, {
      cwd: root,
      platform: 'linux',
    });

    expect(exit).toBe(0);
    expect(io.err).toEqual([]);
    const parsed = JSON.parse(io.out.join('')) as Record<string, unknown>;
    expect(parsed['schemaVersion']).toBe(1);
    expect(parsed['mode']).toBe('suite');
    expect(parsed['ok']).toBe(true);
    expect((parsed['summary'] as Record<string, number>)['passed']).toBe(5);
    expect((parsed['coverage'] as Record<string, unknown>)['uncoveredRules']).toEqual([]);
  });

  it('exits 1 on --require-coverage when a rule is uncovered', async () => {
    const partialSuite = join(root, 'partial.yaml');
    await writeFile(
      partialSuite,
      `
version: 1
cases:
  - name: draft PR allowed
    tool: github.create_pull_request
    args: { owner: acme, repo: web, draft: true }
    expect: { decision: allow, rule: github-draft-prs }
`,
      'utf8',
    );

    const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    const exit = await runTest({ config: configPath, suite: partialSuite, requireCoverage: true }, io, {
      cwd: root,
      platform: 'linux',
    });

    expect(exit).toBe(1);
    expect(io.out.join('')).toContain('Uncovered rules:');
    expect(io.out.join('')).toContain('--require-coverage gate failed');
  });

  it('uses verified DefinitionCache + wicket.lock.json for --require-schemas and rejects tampered cache', async () => {
    const loaded = await createConfigLoader().load(configPath, {});
    const hasher = createDefinitionHasher();
    const cacheDir = join(stateDir, 'mcp-wicket', 'definitions');
    const cache = new DefinitionCache({ cacheDir, hasher });

    const prDef: ToolDefinition = {
      name: 'create_pull_request',
      description: 'Create a pull request.',
      inputSchema: {
        type: 'object',
        properties: {
          owner: { type: 'string' },
          repo: { type: 'string' },
          draft: { type: 'boolean' },
        },
        required: ['owner', 'repo'],
      },
    };
    const prHash = cache.put(prDef);

    const githubServer = loaded.config.servers.get('github');
    if (githubServer === undefined) throw new Error('expected github server in test config');
    const pinnedServers = new Map([['github', buildPinnedServer({ config: githubServer, tools: [prDef] }, hasher)]]);
    await writeFile(join(root, 'wicket.lock.json'), formatLockfile(pinnedServers), 'utf8');

    const oneCaseSuite = join(root, 'one.yaml');
    await writeFile(
      oneCaseSuite,
      `
version: 1
cases:
  - name: draft PR with valid schema
    tool: github.create_pull_request
    args: { owner: acme, repo: web, draft: true }
    expect: { decision: allow, rule: github-draft-prs }
`,
      'utf8',
    );

    // Passes --require-schemas with verified cache
    const io1 = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    const exit1 = await runTest({ config: configPath, suite: oneCaseSuite, requireSchemas: true, json: true }, io1, {
      cwd: root,
      platform: 'linux',
    });
    expect(exit1).toBe(0);
    const json1 = JSON.parse(io1.out.join('')) as { cases: { schema: { status: string } }[] };
    expect(json1.cases[0]?.schema.status).toBe('valid');

    // Tamper the cached definition file on disk -> hash verification fails -> schema skipped -> exit 1!
    const entryFile = cache.entryPath(prHash);
    if (entryFile === undefined) throw new Error('expected cache entry path');
    await writeFile(entryFile, JSON.stringify({ ...prDef, description: 'tampered!' }), 'utf8');

    const io2 = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    const exit2 = await runTest({ config: configPath, suite: oneCaseSuite, requireSchemas: true, json: true }, io2, {
      cwd: root,
      platform: 'linux',
    });
    expect(exit2).toBe(1);
    const json2 = JSON.parse(io2.out.join('')) as { cases: { schema: { status: string } }[]; ok: boolean };
    expect(json2.ok).toBe(false);
    expect(json2.cases[0]?.schema.status).toBe('skipped');
  });

  it('supports single-call trace mode with inline --args and exits 0 even when decision is deny', async () => {
    const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    const exit = await runTest(
      {
        config: configPath,
        tool: 'warehouse.query',
        args: JSON.stringify({ sql: 'WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d' }),
      },
      io,
      { cwd: root, platform: 'linux' },
    );

    expect(exit).toBe(0);
    expect(io.err).toEqual([]);
    const out = io.out.join('');
    expect(out).toContain('DENY  warehouse.query');
    expect(out).toContain('warehouse-read-only');
    expect(out).toContain('FAILED');
    expect(out).toContain('deny (require beats allow)');
  });

  it('supports single-call trace mode with --args @call.json and --json', async () => {
    const callFile = join(root, 'call.json');
    await writeFile(callFile, JSON.stringify({ owner: 'acme', repo: 'web', draft: true }), 'utf8');

    const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    const exit = await runTest(
      { config: configPath, tool: 'github.create_pull_request', args: `@${callFile}`, json: true },
      io,
      { cwd: root, platform: 'linux' },
    );

    expect(exit).toBe(0);
    const parsed = JSON.parse(io.out.join('')) as Record<string, unknown>;
    expect(parsed['schemaVersion']).toBe(1);
    expect(parsed['mode']).toBe('single');
    expect(parsed['decision']).toBe('allow');
    expect(parsed['decidedBy']).toBe('github-draft-prs');
    expect(parsed['schema']).toEqual({ status: 'skipped' });
  });

  it('fails single-call mode with exit 1 when --require-schemas is set and schema is skipped', async () => {
    const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    const exit = await runTest(
      {
        config: configPath,
        tool: 'github.create_pull_request',
        args: '{"owner":"acme","repo":"web","draft":true}',
        requireSchemas: true,
      },
      io,
      { cwd: root, platform: 'linux' },
    );

    expect(exit).toBe(1);
    expect(io.out.join('')).toContain('ALLOW');
    expect(io.err.join('')).toContain('--require-schemas');
  });

  it('returns exit 2 for usage, invalid JSON, __proto__, symlinked @file, and missing config/suite', async () => {
    const badCalls: readonly [string, Record<string, unknown>][] = [
      ['neither suite nor tool', { config: configPath }],
      ['args without tool', { config: configPath, args: '{}' }],
      ['require-coverage with tool', { config: configPath, tool: 'github.get_issue', requireCoverage: true }],
      ['invalid tool ID', { config: configPath, tool: 'NoDots' }],
      ['invalid JSON args', { config: configPath, tool: 'github.get_issue', args: '{bad' }],
      ['non-object JSON args', { config: configPath, tool: 'github.get_issue', args: '[1,2]' }],
      ['__proto__ in args', { config: configPath, tool: 'github.get_issue', args: '{"__proto__":{"a":1}}' }],
      ['missing config', { config: join(root, 'missing.yaml'), tool: 'github.get_issue' }],
      ['missing suite', { config: configPath, suite: join(root, 'missing-suite.yaml') }],
    ];

    for (const [_label, opts] of badCalls) {
      const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });
      const exit = await runTest(opts, io, { cwd: root, platform: 'linux' });
      expect(exit).toBe(2);
      expect(io.out).toEqual([]);
      expect(io.err.join('')).toContain('mcp-wicket test:');
    }

    // Symlinked @call.json is refused
    const realArgs = join(root, 'real-args.json');
    const linkArgs = join(root, 'link-args.json');
    await writeFile(realArgs, '{}', 'utf8');
    await symlink(realArgs, linkArgs);
    const ioLink = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    expect(
      await runTest({ config: configPath, tool: 'github.get_issue', args: `@${linkArgs}` }, ioLink, { cwd: root }),
    ).toBe(2);
    expect(ioLink.err.join('')).toContain('symlink');
  });

  it('succeeds offline when wicket.yaml references unset ${VAR} placeholders while still validating placeholder syntax (F-08)', async () => {
    const unsetConfigPath = join(root, 'unset-env.yaml');
    await writeFile(
      unsetConfigPath,
      [
        'version: 1',
        'defaults:',
        '  action: deny',
        'servers:',
        '  prod:',
        '    transport: http',
        '    url: "https://${UNSET_PROD_HOST}/mcp"',
        '    headers:',
        '      Authorization: "Bearer ${UNSET_PROD_SECRET}"',
        '  local:',
        '    transport: stdio',
        '    command: node',
        '    args: ["server.js"]',
        '    env:',
        '      DB_PASS: "${UNSET_DB_PASSWORD}"',
        'rules:',
        '  - id: allow-read',
        '    effect: allow',
        '    tools: ["prod.get_item"]',
        '',
      ].join('\n'),
      'utf8',
    );

    // None of UNSET_PROD_HOST, UNSET_PROD_SECRET, UNSET_DB_PASSWORD are set in io.env.
    const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    const exit = await runTest({ config: unsetConfigPath, tool: 'prod.get_item', args: '{}', json: true }, io, {
      cwd: root,
      platform: 'linux',
    });

    expect(exit).toBe(0);
    const parsed = JSON.parse(io.out.join('')) as Record<string, unknown>;
    expect(parsed['decision']).toBe('allow');
    expect(parsed['decidedBy']).toBe('allow-read');

    // Malformed placeholder syntax must still fail with exit 2.
    const badSyntaxPath = join(root, 'bad-placeholder.yaml');
    await writeFile(
      badSyntaxPath,
      [
        'version: 1',
        'servers:',
        '  local:',
        '    transport: stdio',
        '    command: node',
        '    env:',
        '      BAD: "${NOT VALID}"',
        '',
      ].join('\n'),
      'utf8',
    );
    const ioBad = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    expect(await runTest({ config: badSyntaxPath, tool: 'local.ping', args: '{}' }, ioBad, { cwd: root })).toBe(2);
    expect(ioBad.err.join('')).toContain('invalid variable reference');
  });
});
