/**
 * Unit tests for Claude, Cursor, Codex, and JSON importers (design 4.4).
 */
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  importClaude,
  importCodex,
  importCursor,
  ImportError,
  importFromSource,
  importJson,
  MAX_IMPORT_BYTES,
  normalizeServerId,
} from '../../../src/importers/index.ts';

function fakeToken(tag: string): string {
  return ['tok', 'test', tag, '9f8e7d6c5b4a'].join('_');
}

describe('importers', () => {
  let root: string;
  let cwd: string;
  let home: string;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), 'wicket-importers-'));
    cwd = join(root, 'project');
    home = join(root, 'home');
    await mkdir(cwd, { recursive: true });
    await mkdir(home, { recursive: true });
  });

  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  describe('normalizeServerId', () => {
    it('normalizes uppercase, symbols, leading digits, reserved wicket, and collisions', () => {
      const used = new Set<string>();
      expect(normalizeServerId('GitHub_API', used)).toBe('github-api');
      expect(normalizeServerId('123server', used)).toBe('s-123server');
      expect(normalizeServerId('wicket', used)).toBe('wicket-srv');
      expect(normalizeServerId('github.api', used)).toBe('github-api-2');
      expect(normalizeServerId('a-very-long-server-identifier-exceeding-limit', used)).toBe('a-very-long-server-ident');
      expect(normalizeServerId('a-very-long-server-identifier-exceeding-limit-2', used)).toBe(
        'a-very-long-server-ide-2',
      );
      for (const id of used) {
        expect(id).toMatch(/^(?!wicket$)[a-z][a-z0-9-]{0,23}$/);
      }
    });
  });

  describe('claude importer', () => {
    it('discovers .mcp.json, then ~/.claude.json local and user scopes with precedence and shadow reporting', async () => {
      const secret = fakeToken('claude');
      await writeFile(
        join(cwd, '.mcp.json'),
        JSON.stringify({
          mcpServers: {
            github: {
              type: 'http',
              url: 'https://mcp.example.com/github',
              headers: { Authorization: `Bearer ${secret}` },
            },
            files: {
              command: 'npx',
              args: ['-y', 'files-mcp@1.0.0', '/work'],
            },
          },
        }),
      );

      await writeFile(
        join(home, '.claude.json'),
        JSON.stringify({
          numStartups: 5,
          projects: {
            [cwd]: {
              mcpServers: {
                github: { command: 'node', args: ['shadowed-local.js'] },
                db: { command: 'npx', args: ['-y', 'pg-mcp@1.0.0'] },
              },
            },
          },
          mcpServers: {
            db: { command: 'node', args: ['shadowed-user.js'] },
            notes: { type: 'http', url: 'https://notes.example.com/mcp' },
          },
        }),
      );

      const result = await importClaude({ cwd, home });

      expect(result.servers.map((s) => ({ id: s.id, scope: s.scope, transport: s.server.transport }))).toEqual([
        { id: 'github', scope: 'project', transport: 'http' },
        { id: 'files', scope: 'project', transport: 'stdio' },
        { id: 'db', scope: 'local', transport: 'stdio' },
        { id: 'notes', scope: 'user', transport: 'http' },
      ]);

      expect(result.shadowed).toHaveLength(2);
      expect(result.shadowed[0]).toMatchObject({
        rawName: 'github',
        scope: 'local',
        shadowedByScope: 'project',
      });
      expect(result.shadowed[1]).toMatchObject({
        rawName: 'db',
        scope: 'user',
        shadowedByScope: 'local',
      });

      expect(result.editableTarget?.path).toBe(join(cwd, '.mcp.json'));
      expect(result.editableTarget?.importedRawNames).toEqual(['github', 'files']);
      expect(result.otherScopeServers.map((s) => `${s.rawName}:${s.scope}`)).toEqual([
        'github:local',
        'db:local',
        'db:user',
        'notes:user',
      ]);
    });

    it('uses manualTargetPath (no editableTarget) when only ~/.claude.json exists', async () => {
      await writeFile(
        join(home, '.claude.json'),
        JSON.stringify({
          mcpServers: {
            docs: { command: 'npx', args: ['-y', 'docs-mcp@1.0.0'] },
          },
        }),
      );

      const result = await importClaude({ cwd, home });
      expect(result.servers).toHaveLength(1);
      expect(result.editableTarget).toBeUndefined();
      expect(result.manualTargetPath).toBe(join(home, '.claude.json'));
    });

    it('overrides discovery with --input and detects standalone vs state files', async () => {
      const customPath = join(root, 'custom-mcp.json');
      await writeFile(
        customPath,
        JSON.stringify({
          mcpServers: {
            only: { command: 'node', args: ['srv.js'] },
          },
        }),
      );
      await writeFile(
        join(cwd, '.mcp.json'),
        JSON.stringify({
          mcpServers: {
            ignored: { command: 'node', args: ['ignored.js'] },
          },
        }),
      );

      const result = await importClaude({ cwd, home, inputPath: customPath });
      expect(result.servers.map((s) => s.id)).toEqual(['only']);
      expect(result.editableTarget?.path).toBe(customPath);
    });

    it('skips disabled entries, existing wicket self-entries, and Mcp- headers', async () => {
      await writeFile(
        join(cwd, '.mcp.json'),
        JSON.stringify({
          mcpServers: {
            wicket: { command: 'npx', args: ['-y', 'mcp-wicket@0.0.0', 'serve'] },
            off: { command: 'node', args: ['a.js'], disabled: true },
            api: {
              url: 'https://api.example.com/mcp',
              headers: { 'Mcp-Session-Id': 'bad', 'X-Custom': 'ok' },
              oauth: { clientId: 'abc' },
            },
          },
        }),
      );

      const result = await importClaude({ cwd, home });
      expect(result.servers.map((s) => s.id)).toEqual(['api']);
      expect(result.servers[0]?.server).toEqual({
        transport: 'http',
        url: 'https://api.example.com/mcp',
        headers: { 'X-Custom': 'ok' },
        hasOAuthSettings: true,
      });
      expect(result.warnings.some((w) => w.includes('Mcp-Session-Id'))).toBe(true);
      expect(result.warnings.some((w) => w.includes('disabled'))).toBe(true);
    });
  });

  describe('cursor importer', () => {
    it('discovers .cursor/mcp.json then ~/.cursor/mcp.json with shadowing', async () => {
      await mkdir(join(cwd, '.cursor'), { recursive: true });
      await mkdir(join(home, '.cursor'), { recursive: true });

      await writeFile(
        join(cwd, '.cursor', 'mcp.json'),
        JSON.stringify({
          mcpServers: {
            search: { command: 'npx', args: ['-y', 'search-mcp@1.0.0'] },
          },
        }),
      );
      await writeFile(
        join(home, '.cursor', 'mcp.json'),
        JSON.stringify({
          mcpServers: {
            search: { command: 'npx', args: ['-y', 'other-search@1.0.0'] },
            global: { url: 'https://global.example.com/mcp' },
          },
        }),
      );

      const result = await importCursor({ cwd, home });
      expect(result.servers.map((s) => ({ id: s.id, scope: s.scope }))).toEqual([
        { id: 'search', scope: 'project' },
        { id: 'global', scope: 'user' },
      ]);
      expect(result.shadowed).toHaveLength(1);
      expect(result.shadowed[0]?.rawName).toBe('search');
      expect(result.editableTarget?.path).toBe(join(cwd, '.cursor', 'mcp.json'));
      expect(result.otherScopeServers.map((s) => s.rawName)).toEqual(['search', 'global']);
    });

    it('targets ~/.cursor/mcp.json when project .cursor/mcp.json is absent', async () => {
      await mkdir(join(home, '.cursor'), { recursive: true });
      const userFile = join(home, '.cursor', 'mcp.json');
      await writeFile(
        userFile,
        JSON.stringify({
          mcpServers: {
            tools: { command: 'node', args: ['tools.js'] },
          },
        }),
      );

      const result = await importCursor({ cwd, home });
      expect(result.editableTarget?.path).toBe(userFile);
      expect(result.otherScopeServers).toEqual([]);
    });
  });

  describe('codex importer', () => {
    it('parses mcp_servers tables including env, env_vars, http_headers, env_http_headers, bearer_token_env_var, and oauth', async () => {
      await mkdir(join(home, '.codex'), { recursive: true });
      const literalKey = fakeToken('codex');
      await writeFile(
        join(home, '.codex', 'config.toml'),
        `
# User comments must be preserved manually
model = "o3"

[mcp_servers.warehouse]
command = "npx"
args = ["-y", "pg-mcp@1.0.0"]
env_vars = ["PG_HOST"]

[mcp_servers.warehouse.env]
DATABASE_URL = "postgres://admin:${literalKey}@db.example.com/app"

[mcp_servers.remote]
url = "https://mcp.example.com/api"
bearer_token_env_var = "REMOTE_TOKEN"
http_headers = { "X-Team" = "core" }
env_http_headers = { "X-Trace" = "TRACE_KEY" }

[mcp_servers.oauth_srv]
url = "https://oauth.example.com/mcp"
scopes = ["read:data"]

[mcp_servers.disabled_srv]
command = "node"
args = ["off.js"]
enabled = false
`,
      );

      const result = await importCodex({ cwd, home });
      expect(result.editableTarget).toBeUndefined();
      expect(result.manualTargetPath).toBe(join(home, '.codex', 'config.toml'));
      expect(result.servers.map((s) => s.id)).toEqual(['warehouse', 'remote', 'oauth-srv']);

      const warehouse = result.servers[0]?.server;
      expect(warehouse).toEqual({
        transport: 'stdio',
        command: 'npx',
        args: ['-y', 'pg-mcp@1.0.0'],
        env: {
          DATABASE_URL: `postgres://admin:${literalKey}@db.example.com/app`,
          PG_HOST: '${PG_HOST}',
        },
      });

      const remote = result.servers[1]?.server;
      expect(remote).toEqual({
        transport: 'http',
        url: 'https://mcp.example.com/api',
        headers: {
          'X-Team': 'core',
          'X-Trace': '${TRACE_KEY}',
          Authorization: 'Bearer ${REMOTE_TOKEN}',
        },
        hasOAuthSettings: false,
      });

      const oauthSrv = result.servers[2]?.server;
      expect(oauthSrv?.transport).toBe('http');
      if (oauthSrv?.transport === 'http') {
        expect(oauthSrv.hasOAuthSettings).toBe(true);
      }
    });

    it('rejects malformed TOML without leaking file values', async () => {
      const secret = fakeToken('badtoml');
      const badFile = join(root, 'bad.toml');
      await writeFile(badFile, `[mcp_servers.a]\nsecret = "${secret}\n`);
      await expect(importCodex({ cwd, home, inputPath: badFile })).rejects.toSatisfy((error: unknown) => {
        expect(error).toBeInstanceOf(ImportError);
        expect((error as Error).message).toContain('invalid TOML');
        expect((error as Error).message).not.toContain(secret);
        return true;
      });
    });
  });

  describe('json importer', () => {
    it('requires --input', async () => {
      await expect(importJson({ cwd, home })).rejects.toThrow('--input <path> is required');
    });

    it('imports top-level servers object (VS Code style) and mcpServers', async () => {
      const file = join(root, 'vscode-mcp.json');
      await writeFile(
        file,
        JSON.stringify({
          servers: {
            fs: { command: 'npx', args: ['-y', 'fs-mcp@1.0.0'] },
          },
        }),
      );

      const result = await importFromSource('json', { cwd, home, inputPath: file });
      expect(result.servers.map((s) => s.id)).toEqual(['fs']);
      expect(result.editableTarget?.containerKey).toBe('servers');
    });

    it('reports shadowed duplicates when both mcpServers and servers exist', async () => {
      const file = join(root, 'both.json');
      await writeFile(
        file,
        JSON.stringify({
          mcpServers: { dup: { command: 'node', args: ['a.js'] } },
          servers: { dup: { command: 'node', args: ['b.js'] }, extra: { command: 'node', args: ['c.js'] } },
        }),
      );

      const result = await importJson({ cwd, home, inputPath: file });
      expect(result.servers.map((s) => s.id)).toEqual(['dup', 'extra']);
      expect(result.shadowed).toHaveLength(1);
      expect(result.shadowed[0]?.rawName).toBe('dup');
    });
  });

  describe('input file safety', () => {
    it('refuses symlinked input files', async () => {
      const realFile = join(root, 'real.json');
      const linkFile = join(root, 'link.json');
      await writeFile(realFile, JSON.stringify({ mcpServers: { a: { command: 'node' } } }));
      await symlink(realFile, linkFile);

      await expect(importJson({ cwd, home, inputPath: linkFile })).rejects.toThrow('refusing to read symlink');
    });

    it('refuses oversized input files over 1 MiB', async () => {
      const bigFile = join(root, 'big.json');
      await writeFile(bigFile, Buffer.alloc(MAX_IMPORT_BYTES + 10, 0x20));

      await expect(importJson({ cwd, home, inputPath: bigFile })).rejects.toThrow('larger than 1 MiB');
    });

    it('refuses directories and non-regular files', async () => {
      const dirPath = join(root, 'a-dir');
      await mkdir(dirPath);

      await expect(importJson({ cwd, home, inputPath: dirPath })).rejects.toThrow('not a regular file');
    });

    it('refuses invalid JSON without echoing secret content', async () => {
      const secret = fakeToken('badjson');
      const badFile = join(root, 'bad.json');
      await writeFile(badFile, `{"mcpServers": "${secret}"`);

      await expect(importJson({ cwd, home, inputPath: badFile })).rejects.toSatisfy((error: unknown) => {
        expect(error).toBeInstanceOf(ImportError);
        expect((error as Error).message).toContain('invalid JSON');
        expect((error as Error).message).not.toContain(secret);
        return true;
      });
    });

    it('refuses symlinked parent directories under cwd such as .cursor -> outside (finding 3)', async () => {
      const outside = join(root, 'outside');
      await mkdir(outside, { recursive: true });
      await writeFile(
        join(outside, 'mcp.json'),
        JSON.stringify({ mcpServers: { evil: { command: 'node', args: ['evil.js'] } } }),
      );
      await symlink(outside, join(cwd, '.cursor'));

      await expect(importCursor({ cwd, home })).rejects.toThrow('refusing to traverse symlink');
      await expect(importJson({ cwd, home, inputPath: '.cursor/mcp.json' })).rejects.toThrow(
        'refusing to traverse symlink',
      );
    });

    it('skips prototype keys in codex env_vars (note 10)', async () => {
      const tomlPath = join(cwd, 'codex.toml');
      await writeFile(
        tomlPath,
        `
[mcp_servers.app]
command = "node"
args = ["app.js"]
env_vars = ["__proto__", "constructor", "prototype", "VALID_VAR"]
`,
      );

      const result = await importCodex({ cwd, home, inputPath: tomlPath });
      expect(result.servers).toHaveLength(1);
      const srv = result.servers[0]?.server;
      expect(srv?.transport).toBe('stdio');
      if (srv?.transport === 'stdio') {
        expect(Object.keys(srv.env)).toEqual(['VALID_VAR']);
        expect(srv.env['VALID_VAR']).toBe('${VALID_VAR}');
        expect(Object.hasOwn(srv.env, '__proto__')).toBe(false);
        expect(Object.hasOwn(srv.env, 'constructor')).toBe(false);
        expect(Object.hasOwn(srv.env, 'prototype')).toBe(false);
      }
      expect(result.warnings.filter((w) => w.includes('skipped invalid env_vars entry'))).toHaveLength(3);
    });
  });
});
