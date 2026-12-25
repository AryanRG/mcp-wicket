/**
 * Unit tests for offline policy suite parsing, virtual symlink PathInspector, real PolicyEngine /
 * SqlWorkerParser / SchemaValidator integration, order independence, and trace formatting (design 4.6).
 */
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

import { afterEach, describe, expect, it } from 'vitest';

import { createConfigLoader } from '../../../src/config/index.ts';
import type { CanonicalToolId, CatalogTool, ToolDefinition } from '../../../src/contracts/types.ts';
import { createDefinitionHasher } from '../../../src/integrity/index.ts';
import {
  createVirtualPathInspector,
  evaluateSingleCall,
  formatSingleCallTrace,
  formatSuiteReport,
  loadSuiteFile,
  MAX_SUITE_FILE_BYTES,
  parseSuiteYaml,
  runPolicySuite,
  SuiteParseError,
} from '../../../src/testing/index.ts';
import type { CachedToolResolver } from '../../../src/testing/index.ts';

const execFileAsync = promisify(execFile);

const DESIGN_4_9_CONFIG = `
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
  remember: session
rules:
  - id: github-reads
    effect: allow
    tools: ["github.get_*", "github.list_*", "github.search_*"]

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

  - id: github-no-delete
    effect: deny
    tools: ["github.delete_*"]
    reason: Deletions are done by people.

  - id: warehouse-queries
    effect: allow
    tools: ["warehouse.query"]

  - id: warehouse-read-only
    effect: require
    tools: ["warehouse.query"]
    when:
      - path: sql
        sql: { dialect: postgres, mode: read_only, max_bytes: 64KiB }
    reason: Only single read-only statements are allowed.

  - id: file-access
    effect: allow
    tools: ["files.read_file", "files.list_directory"]

  - id: files-stay-in-site
    effect: require
    tools: ["files.read_file", "files.list_directory"]
    when:
      - path: path
        fs_path: { within: ["/work/site"], resolve_symlinks: true }
    reason: File access is limited to the site directory.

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

const DESIGN_4_6_SUITE = `
version: 1
symlinks:
  /work/site/readme.txt: /work/site/.env
cases:
  - name: draft PR in an approved repository is allowed
    tool: github.create_pull_request
    args: { owner: acme, repo: web, title: Fix typo, head: fix, base: main, draft: true }
    expect: { decision: allow, rule: github-draft-prs }

  - name: ready PR is blocked
    tool: github.create_pull_request
    args: { owner: acme, repo: web, title: Fix typo, head: fix, base: main, draft: false }
    expect: { decision: deny, rule: github-prs-must-be-draft }

  - name: a write hidden in a CTE is blocked
    tool: warehouse.query
    args: { sql: "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d" }
    expect: { decision: deny, rule: warehouse-read-only }

  - name: a NUL byte cannot hide a second statement
    tool: warehouse.query
    args: { sql: "SELECT 1\\0; DROP TABLE users" }
    expect: { decision: deny, rule: warehouse-read-only }

  - name: a symlink to an env file is blocked
    tool: files.read_file
    args: { path: /work/site/readme.txt }
    expect: { decision: deny, rules: [no-env-files] }
`;

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'wicket-suite-'));
  tempDirs.push(dir);
  return dir;
}

async function loadTestConfig(yamlText: string = DESIGN_4_9_CONFIG) {
  const dir = await makeTempDir();
  const cfgPath = join(dir, 'wicket.yaml');
  await writeFile(cfgPath, yamlText, 'utf8');
  return createConfigLoader().load(cfgPath, {});
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) {
      await rm(dir, { recursive: true, force: true });
    }
  }
});

describe('design 4.6 worked examples with real PolicyEngine and SqlWorkerParser', () => {
  it('passes all five worked examples from design 4.6 offline', async () => {
    const loaded = await loadTestConfig();
    const suite = parseSuiteYaml('tests.yaml', DESIGN_4_6_SUITE);

    const result = await runPolicySuite({
      config: loaded.config,
      suite,
    });

    expect(result.ok).toBe(true);
    expect(result.summary.total).toBe(5);
    expect(result.summary.passed).toBe(5);
    expect(result.summary.failed).toBe(0);
    expect(result.summary.schemasSkipped).toBe(5);
    expect(result.cases.every((c) => c.passed)).toBe(true);
    expect(result.cases.every((c) => c.schema.status === 'skipped')).toBe(true);

    // Coverage detects rules not exercised by the 5 worked examples (github-reads, github-no-delete).
    expect(result.coverage.uncoveredRules).toEqual(['github-no-delete', 'github-reads']);
    expect(result.coverageFailed).toBe(false);

    const reportText = formatSuiteReport(result);
    expect(reportText).toContain('PASS  draft PR in an approved repository is allowed');
    expect(reportText).toContain('schema: skipped');
    expect(reportText).toContain('Uncovered rules:');
    expect(reportText).toContain('github-no-delete');
  });

  it('fails with --require-coverage when any rule is uncovered', async () => {
    const loaded = await loadTestConfig();
    const suite = parseSuiteYaml('tests.yaml', DESIGN_4_6_SUITE);

    const result = await runPolicySuite({
      config: loaded.config,
      suite,
      requireCoverage: true,
    });

    expect(result.ok).toBe(false);
    expect(result.coverageFailed).toBe(true);
    expect(result.summary.failed).toBe(0);
  });

  it('produces order-independent results for expect.rule and expect.rules regardless of rule order', async () => {
    const loadedForward = await loadTestConfig();
    const reversedConfig = {
      ...loadedForward.config,
      rules: [...loadedForward.config.rules].reverse(),
    };

    const suite = parseSuiteYaml(
      'tests.yaml',
      `
version: 1
symlinks:
  /work/site/out.txt: /tmp/outside/pwn
cases:
  - name: dangling outside link triggers both require rules (order-independent expect.rules)
    tool: files.read_file
    args: { path: /work/site/out.txt }
    expect: { decision: deny, rules: [no-env-files, files-stay-in-site] }
  - name: expect.rule matches any one of multiple deciding rules
    tool: files.read_file
    args: { path: /work/site/out.txt }
    expect: { decision: deny, rule: no-env-files }
`,
    );

    const resForward = await runPolicySuite({ config: loadedForward.config, suite });
    const resReversed = await runPolicySuite({ config: reversedConfig, suite });

    expect(resForward.ok).toBe(true);
    expect(resReversed.ok).toBe(true);
    expect(resForward.cases[0]?.policy.decidingRules).toEqual(['files-stay-in-site', 'no-env-files']);
    expect(resReversed.cases[0]?.policy.decidingRules).toEqual(['files-stay-in-site', 'no-env-files']);
  });

  it('fails expect.rules when a deciding rule is missing from the expected list', async () => {
    const loaded = await loadTestConfig();
    const suite = parseSuiteYaml(
      'tests.yaml',
      `
version: 1
symlinks:
  /work/site/out.txt: /tmp/outside/pwn
cases:
  - name: incomplete rules list fails
    tool: files.read_file
    args: { path: /work/site/out.txt }
    expect: { decision: deny, rules: [no-env-files] }
`,
    );

    const res = await runPolicySuite({ config: loaded.config, suite });
    expect(res.ok).toBe(false);
    expect(res.cases[0]?.passed).toBe(false);
    expect(res.cases[0]?.failures[0]).toContain('expected deciding rules [no-env-files]');
    expect(res.cases[0]?.failures[0]).toContain('[files-stay-in-site, no-env-files]');
  });
});

describe('virtual symlinks vs real filesystem PathInspector', () => {
  it('uses ONLY the virtual symlinks map when declared (ignoring real host filesystem)', async () => {
    const inspector = createVirtualPathInspector({
      '/work/site/link.txt': '.env.local',
    });
    expect(await inspector.inspect('/work/site/link.txt')).toEqual({ kind: 'symlink', target: '.env.local' });
    expect(await inspector.inspect('/work/site/nonexistent-on-host.txt')).toEqual({ kind: 'entry' });
    expect(await inspector.inspect('/definitely/does/not/exist')).toEqual({ kind: 'entry' });
  });

  it('uses the real filesystem PathInspector when top-level symlinks is omitted', async () => {
    const dir = await makeTempDir();
    const siteDir = join(dir, 'site');
    await mkdir(siteDir, { recursive: true });
    const envFile = join(siteDir, '.env');
    const linkFile = join(siteDir, 'readme.txt');
    await writeFile(envFile, 'KEY=value\n', 'utf8');
    await symlink(envFile, linkFile);

    const loaded = await loadTestConfig(`
version: 1
servers:
  files:
    transport: stdio
    command: node
    args: ["files.js"]
rules:
  - id: file-access
    effect: allow
    tools: ["files.read_file"]
  - id: no-env-files
    effect: require
    tools: ["files.*"]
    when:
      - path: path
        fs_path:
          within: [${JSON.stringify(siteDir)}]
          exclude_globs: ["**/.env*"]
          resolve_symlinks: true
`);

    const suite = parseSuiteYaml(
      'tests.yaml',
      `
version: 1
cases:
  - name: real filesystem symlink to .env is blocked
    tool: files.read_file
    args: { path: ${JSON.stringify(linkFile)} }
    expect: { decision: deny, rule: no-env-files }
`,
    );

    expect(suite.symlinks).toBeUndefined();
    const res = await runPolicySuite({ config: loaded.config, suite });
    expect(res.ok).toBe(true);
  });
});

describe('schema validation and --require-schemas gate', () => {
  function makeResolver(defs: Record<string, ToolDefinition>): CachedToolResolver {
    const hasher = createDefinitionHasher();
    const lockfileTools = Object.keys(defs).sort();
    return {
      lockfileTools,
      resolve(toolId: string): CatalogTool | undefined {
        const def = defs[toolId];
        if (def === undefined) return undefined;
        const dot = toolId.indexOf('.');
        return {
          id: toolId as CanonicalToolId,
          server: toolId.slice(0, dot),
          definition: def,
          definitionHash: hasher.definition(def),
          state: 'available',
          allowUnknownArguments: false,
        };
      },
    };
  }

  it('validates arguments against verified cached schemas and fails invalid arguments', async () => {
    const loaded = await loadTestConfig();
    const resolver = makeResolver({
      'github.create_pull_request': {
        name: 'create_pull_request',
        inputSchema: {
          type: 'object',
          properties: {
            owner: { type: 'string' },
            repo: { type: 'string' },
            draft: { type: 'boolean' },
          },
          required: ['owner', 'repo'],
        },
      },
    });

    const suite = parseSuiteYaml(
      'tests.yaml',
      `
version: 1
cases:
  - name: valid schema and policy allow
    tool: github.create_pull_request
    args: { owner: acme, repo: web, draft: true }
    expect: { decision: allow, rule: github-draft-prs }
  - name: unknown argument rejected by strict schema check
    tool: github.create_pull_request
    args: { owner: acme, repo: web, draft: true, undocumented: 1 }
    expect: { decision: allow }
`,
    );

    const res = await runPolicySuite({
      config: loaded.config,
      suite,
      cachedTools: resolver,
      requireSchemas: true,
    });

    expect(res.ok).toBe(false);
    expect(res.cases[0]?.passed).toBe(true);
    expect(res.cases[0]?.schema).toEqual({ status: 'valid' });
    expect(res.cases[1]?.passed).toBe(false);
    expect(res.cases[1]?.schema.status).toBe('invalid');
    expect(res.cases[1]?.failures[0]).toContain('schema invalid');
    expect(res.summary.schemasChecked).toBe(2);
    expect(res.summary.schemasInvalid).toBe(1);
    expect(res.summary.schemasSkipped).toBe(0);
  });

  it('fails --require-schemas when a tool has no verified cached definition', async () => {
    const loaded = await loadTestConfig();
    const suite = parseSuiteYaml(
      'tests.yaml',
      `
version: 1
cases:
  - name: missing schema
    tool: github.get_issue
    args: { number: 1 }
    expect: { decision: allow, rule: github-reads }
`,
    );

    const res = await runPolicySuite({
      config: loaded.config,
      suite,
      requireSchemas: true,
    });

    expect(res.ok).toBe(false);
    expect(res.schemasFailed).toBe(true);
    expect(res.cases[0]?.passed).toBe(false);
    expect(res.cases[0]?.failures).toContain('schema check skipped (--require-schemas)');
  });
});

describe('single-call trace evaluation and Appendix A authoring note', () => {
  it('formats a readable rule-by-rule trace matching design 4.6', async () => {
    const loaded = await loadTestConfig();
    const evaluation = await evaluateSingleCall({
      config: loaded.config,
      tool: 'warehouse.query',
      args: { sql: 'WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d' },
    });

    expect(evaluation.policy.decision).toBe('deny');
    expect(evaluation.policy.decidingRules).toEqual(['warehouse-read-only']);

    const trace = formatSingleCallTrace(evaluation);
    expect(trace).toContain('DENY  warehouse.query');
    expect(trace).toContain('schema');
    expect(trace).toContain('skipped');
    expect(trace).toContain('warehouse-read-only');
    expect(trace).toContain('FAILED');
    expect(trace).toContain('warehouse-queries');
    expect(trace).toContain('deciding rules');
    expect(trace).toContain('deny (require beats allow)');
  });

  it('adds Appendix A authoring note when a call reaches default after an allow condition fails', async () => {
    const loaded = await loadTestConfig();
    const evaluation = await evaluateSingleCall({
      config: loaded.config,
      tool: 'github.create_pull_request',
      args: { owner: 'other', repo: 'web', draft: true },
    });

    expect(evaluation.policy.decision).toBe('confirm');
    expect(evaluation.policy.decidedBy).toBe('default');
    expect(evaluation.notes.length).toBe(1);
    expect(evaluation.notes[0]).toContain('require rule');

    const trace = formatSingleCallTrace(evaluation);
    expect(trace).toContain('CONFIRM github.create_pull_request');
    expect(trace).toContain('note');
    expect(trace).toContain('require rule');
  });
});

describe('strict YAML parsing and file hardening for tests.yaml', () => {
  it.each([
    ['duplicate top-level keys', 'version: 1\ncases: []\ncases: []\n', 'duplicate key'],
    [
      'duplicate keys in args',
      'version: 1\ncases:\n  - name: a\n    tool: x.y\n    args: { a: 1, a: 2 }\n    expect: { decision: allow }\n',
      'duplicate key',
    ],
    ['YAML custom tag', 'version: 1\ncases: !custom []\n', 'tags are not supported'],
    ['__proto__ key at root', 'version: 1\n__proto__: {}\ncases: []\n', 'not allowed'],
    [
      '__proto__ key in args',
      'version: 1\ncases:\n  - name: a\n    tool: x.y\n    args: { __proto__: { polluted: true } }\n    expect: { decision: allow }\n',
      'not allowed',
    ],
    [
      'YAML merge key',
      'version: 1\ncases:\n  - name: a\n    tool: x.y\n    args: { <<: { a: 1 } }\n    expect: { decision: allow }\n',
      'merge keys',
    ],
    ['YAML directive', '%YAML 1.2\n---\nversion: 1\ncases: []\n', 'directives are not supported'],
    ['multiple YAML documents', 'version: 1\ncases: []\n---\nversion: 1\ncases: []\n', 'one YAML document'],
    ['lone carriage return', 'version: 1\rcases: []\n', 'carriage return'],
    ['unknown root key', 'version: 1\nextra: true\ncases: []\n', 'unknown key'],
    [
      'unknown expect key',
      'version: 1\ncases:\n  - name: a\n    tool: x.y\n    expect: { decision: allow, bogus: 1 }\n',
      'unknown key',
    ],
    ['invalid version', 'version: 2\ncases: []\n', 'version must be 1'],
    [
      'exposed tool name even when the case expects denial',
      'version: 1\ncases:\n  - name: a\n    tool: github__get_issue\n    expect: { decision: deny }\n',
      'bad.yaml:4:11: cases[0].tool: tool must be a valid canonical tool ID',
    ],
    ['relative symlink key', 'version: 1\nsymlinks:\n  rel/path: /target\ncases: []\n', 'absolute path'],
    ['symlink key with ..', 'version: 1\nsymlinks:\n  /work/../etc: /target\ncases: []\n', 'absolute path'],
    [
      'empty expect.rules',
      'version: 1\ncases:\n  - name: a\n    tool: x.y\n    expect: { decision: deny, rules: [] }\n',
      'non-empty list',
    ],
    [
      'non-object args',
      'version: 1\ncases:\n  - name: a\n    tool: x.y\n    args: [1, 2]\n    expect: { decision: deny }\n',
      'plain JSON object',
    ],
  ])('rejects %s', (_label, yamlText, expectedMessage) => {
    expect(() => parseSuiteYaml('bad.yaml', yamlText)).toThrow(SuiteParseError);
    try {
      parseSuiteYaml('bad.yaml', yamlText);
    } catch (error) {
      expect(error).toBeInstanceOf(SuiteParseError);
      expect((error as SuiteParseError).message).toContain(expectedMessage);
    }
  });

  it('rejects files over 1 MiB, symlinks, directories, invalid UTF-8, and FIFOs', async () => {
    const dir = await makeTempDir();

    // Oversized file (> 1 MiB)
    const hugePath = join(dir, 'huge.yaml');
    await writeFile(hugePath, `version: 1\ncases: []\n# ${'a'.repeat(MAX_SUITE_FILE_BYTES + 16)}\n`);
    await expect(loadSuiteFile(hugePath)).rejects.toThrow(/1 MiB/);

    // Symlinked file
    const realPath = join(dir, 'real.yaml');
    const linkPath = join(dir, 'link.yaml');
    await writeFile(realPath, 'version: 1\ncases: []\n');
    await symlink(realPath, linkPath);
    await expect(loadSuiteFile(linkPath)).rejects.toThrow(/symlink/);

    // Directory
    await expect(loadSuiteFile(dir)).rejects.toThrow(/not a regular file/);

    // Invalid UTF-8
    const badUtf8 = join(dir, 'bad-utf8.yaml');
    await writeFile(badUtf8, Buffer.from([0xff, 0xfe, 0xfd]));
    await expect(loadSuiteFile(badUtf8)).rejects.toThrow(/UTF-8/);

    // Named pipe (FIFO) does not hang thanks to O_NONBLOCK + isFile() check
    const fifoPath = join(dir, 'pipe.yaml');
    await execFileAsync('mkfifo', [fifoPath]);
    await expect(loadSuiteFile(fifoPath)).rejects.toThrow(/not a regular file/);
  });
});
