/** Shared by the config tests. */
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll } from 'vitest';

import { ConfigError, createConfigLoader } from '../../../src/config/index.ts';
import type { ConfigIssue } from '../../../src/config/index.ts';
import type { LoadedConfig } from '../../../src/contracts/config.ts';

export type Env = Readonly<Record<string, string | undefined>>;

/** The example of design 4.9, copied without its side comments. */
export const EXAMPLE = `version: 1

surface:
  mode: search
  expose: [github.get_issue]
  search_limit: 8

servers:
  github:
    transport: http
    url: https://mcp.example.com/github
    headers:
      Authorization: "Bearer \${GITHUB_TOKEN}"
    summary: Issues and pull requests

  warehouse:
    transport: stdio
    command: npx
    args: ["-y", "example-postgres-mcp@1.4.2"]
    env:
      DATABASE_URL: "\${WAREHOUSE_READONLY_URL}"
    start: lazy
    required: false
    connect_timeout: 30s
    call_timeout: 5m
    idle_timeout: off
    summary: Analytics database

  files:
    transport: stdio
    command: npx
    args: ["-y", "example-filesystem-mcp@2.1.0", "/work/site"]

defaults:
  action: confirm
  remember: session

lock:
  file: wicket.lock.json
  required: true
  on_change: block
  refresh: 10m

confirm:
  unavailable: deny
  timeout: 5m

secrets:
  input: confirm
  results: redact
  entropy: audit
  ignore_env: []

audit:
  arguments: redacted
  on_failure: deny
  max_file_size: 10MiB
  max_files: 10

limits:
  max_argument_bytes: 1MiB
  max_result_bytes: 10MiB
  max_array_items: 10000
  max_object_keys: 1000
  max_concurrent_calls: 16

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

  - id: hide-emails
    effect: redact
    tools: ["warehouse.query"]
    patterns:
      - { name: email, regex: '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}' }
`;

export interface Files {
  write(content: string | Uint8Array): Promise<string>;
  load(content: string | Uint8Array, env?: Env): Promise<LoadedConfig>;
  /** Loads a file that must be refused, and returns the error. */
  fail(content: string | Uint8Array, env?: Env): Promise<ConfigError>;
  dir(): string;
}

/** Temporary config files for one test file. */
export function useFiles(): Files {
  let directory = '';
  let count = 0;
  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), 'wicket-config-'));
  });
  afterAll(() => rm(directory, { recursive: true, force: true }));
  const files: Files = {
    dir: () => directory,
    async write(content) {
      count += 1;
      const path = join(directory, `${String(count)}.yaml`);
      await writeFile(path, content);
      return path;
    },
    async load(content, env = {}) {
      return createConfigLoader().load(await files.write(content), env);
    },
    async fail(content, env = {}) {
      const path = await files.write(content);
      try {
        await createConfigLoader().load(path, env);
      } catch (error) {
        if (error instanceof ConfigError) return error;
        throw error;
      }
      throw new Error('the config was accepted');
    },
  };
  return files;
}

/** `line:column path message` */
export function show(issues: readonly ConfigIssue[]): string[] {
  return issues.map((i) => `${String(i.line)}:${String(i.column)} ${i.path} ${i.message}`);
}

/** `line:column path` */
export function places(issues: readonly ConfigIssue[]): string[] {
  return issues.map((i) => `${String(i.line)}:${String(i.column)} ${i.path}`);
}

/** A fake secret, built at runtime so that scanners do not flag the repository. */
export function fakeSecret(label: string): string {
  return ['fake', label, 'Zq7'.repeat(6)].join('_');
}
