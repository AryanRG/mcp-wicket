/**
 * Unit tests for `mcp-wicket init` CLI command (design 4.4).
 *
 * Covers dry-run, ConfigLoader round-trip validation, all 3 conditional notes,
 * --write, --install, --force, --restore byte-identical round-trips, symlink
 * refusal, and manual-steps-only handling for ~/.claude.json and Codex TOML.
 */
import { mkdtemp, mkdir, readdir, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { main } from '../../../src/cli/index.ts';
import { runInit } from '../../../src/cli/init.ts';
import { createConfigLoader } from '../../../src/config/index.ts';
import { VERSION } from '../../../src/version.ts';
import { fakeCommandIo } from '../../fakes/index.ts';

function fakeSecret(tag: string): string {
  return ['sec', 'init', tag, '42a7b9c1'].join('_');
}

describe('mcp-wicket init', () => {
  let root: string;
  let cwd: string;
  let home: string;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), 'wicket-init-cli-'));
    cwd = join(root, 'work');
    home = join(root, 'home');
    await mkdir(cwd, { recursive: true });
    await mkdir(home, { recursive: true });
  });

  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('dry run prints valid YAML to stdout, changes zero files, omits secret values, and loads via ConfigLoader', async () => {
    const token = fakeSecret('dryrun');
    const urlPass = fakeSecret('urlpass');
    await writeFile(
      join(cwd, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          github: {
            type: 'http',
            url: 'https://mcp.example.com/github',
            headers: { Authorization: `Bearer ${token}` },
          },
          warehouse: {
            command: 'npx',
            args: ['-y', 'pg-mcp@1.0.0', `postgres://ro:${urlPass}@db.example.com/prod`],
            env: { APP_MODE: 'strict' },
          },
        },
      }),
    );

    const beforeFiles = (await readdir(cwd)).sort();
    const io = fakeCommandIo({ HOME: home });
    const exit = await runInit({ from: 'claude', output: 'wicket.yaml' }, io, { cwd, home });

    expect(exit).toBe(0);
    expect((await readdir(cwd)).sort()).toEqual(beforeFiles);

    const yaml = io.out.join('');
    const stderr = io.err.join('');

    // Zero literal secrets in YAML or stderr.
    expect(yaml).not.toContain(token);
    expect(yaml).not.toContain(urlPass);
    expect(yaml).not.toContain('strict');
    expect(stderr).not.toContain(token);
    expect(stderr).not.toContain(urlPass);
    expect(stderr).not.toContain('strict');

    // Variable names printed on stderr.
    expect(stderr).toContain('AUTHORIZATION_TOKEN');
    expect(stderr).toContain('ARG_URL_PASSWORD');
    expect(stderr).toContain('APP_MODE');

    // Commented rule example only, no active allow rules.
    expect(yaml).toContain('#   - id: github-reads');
    expect(yaml).toContain('Calls that match no rule ask for approval.');

    // Generated YAML parses cleanly through ConfigLoader.load!
    const tmpYaml = join(root, 'validated.yaml');
    await writeFile(tmpYaml, yaml, 'utf8');
    const loaded = await createConfigLoader().load(tmpYaml, {
      AUTHORIZATION_TOKEN: token,
      ARG_URL_PASSWORD: urlPass,
      APP_MODE: 'strict',
    });
    expect(loaded.config.surface.mode).toBe('direct');
    expect(loaded.config.defaults.action).toBe('confirm');
    expect(loaded.config.lock.required).toBe(true);
    expect(loaded.config.rules).toEqual([]);
    expect(loaded.config.servers.get('github')).toMatchObject({
      transport: 'http',
      url: 'https://mcp.example.com/github',
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(loaded.config.servers.get('warehouse')).toMatchObject({
      transport: 'stdio',
      command: 'npx',
      args: ['-y', 'pg-mcp@1.0.0', `postgres://ro:${urlPass}@db.example.com/prod`],
      env: { APP_MODE: 'strict' },
    });
  });

  describe('conditional notes (design 4.4)', () => {
    it('emits note #1 and #2 for direct surface, and note #3 once per HTTP server lacking Authorization or having OAuth', async () => {
      const token = fakeSecret('notes');
      await writeFile(
        join(cwd, '.mcp.json'),
        JSON.stringify({
          mcpServers: {
            authed: {
              url: 'https://authed.example.com/mcp',
              headers: { Authorization: `Bearer ${token}` },
            },
            noauth: {
              url: 'https://noauth.example.com/mcp',
            },
            withoauth: {
              url: 'https://oauth.example.com/mcp',
              headers: { Authorization: `Bearer ${token}` },
              oauth: { clientId: 'cid' },
            },
            local: {
              command: 'node',
              args: ['srv.js'],
            },
          },
        }),
      );

      const io = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude' }, io, { cwd, home })).toBe(0);

      const stderr = io.err.join('');
      const yaml = io.out.join('');

      // Note #1: direct surface + budget
      expect(stderr).toContain(
        'note: surface "direct" was chosen because this client can defer MCP tools itself.\n' +
          '      Run "mcp-wicket budget" to see whether "search" would save tokens for you.',
      );
      // Note #2: confirm / elicitation DENY (stderr + YAML comment above defaults)
      expect(stderr).toContain(
        'note: calls that match no rule ask for approval. If your client does not support\n' +
          '      MCP form elicitation, those calls are DENIED until you add allow rules.',
      );
      expect(yaml).toContain(
        '# Calls that match no rule ask for approval. If your client does not support\n' +
          '# MCP form elicitation, those calls are DENIED until you add allow rules.\n' +
          'defaults:\n' +
          '  action: confirm',
      );
      // Note #3: noauth and withoauth only; NOT authed and NOT local
      expect(stderr).toContain('note: server "noauth" uses HTTP without a static credential.');
      expect(stderr).toContain('note: server "withoauth" uses HTTP without a static credential.');
      expect(stderr).not.toContain('note: server "authed"');
      expect(stderr).not.toContain('note: server "local"');
    });

    it('omits note #1 when surface is search (default for json, or --surface search override)', async () => {
      const inputFile = join(cwd, 'servers.json');
      await writeFile(
        inputFile,
        JSON.stringify({
          servers: {
            local: { command: 'node', args: ['srv.js'] },
          },
        }),
      );

      const ioJson = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'json', input: inputFile }, ioJson, { cwd, home })).toBe(0);
      expect(ioJson.out.join('')).toContain('mode: search');
      expect(ioJson.err.join('')).not.toContain('mcp-wicket budget');
      expect(ioJson.err.join('')).toContain('MCP form elicitation');
      expect(ioJson.err.join('')).not.toContain('interactive OAuth');

      // Override json to --surface direct -> note #1 appears.
      const ioDirect = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'json', input: inputFile, surface: 'direct' }, ioDirect, { cwd, home })).toBe(0);
      expect(ioDirect.out.join('')).toContain('mode: direct');
      expect(ioDirect.err.join('')).toContain('mcp-wicket budget');

      // Override claude to --surface search -> note #1 omitted.
      await writeFile(
        join(cwd, '.mcp.json'),
        JSON.stringify({ mcpServers: { local: { command: 'node', args: ['srv.js'] } } }),
      );
      const ioClaudeSearch = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', surface: 'search' }, ioClaudeSearch, { cwd, home })).toBe(0);
      expect(ioClaudeSearch.out.join('')).toContain('mode: search');
      expect(ioClaudeSearch.err.join('')).not.toContain('mcp-wicket budget');
    });
  });

  describe('--write, --install, --force, and --restore', () => {
    it('uses --config as the output path and rejects an explicit --output alongside it', async () => {
      const input = join(cwd, 'servers.json');
      const output = join(cwd, 'custom.yaml');
      await writeFile(input, JSON.stringify({ servers: { local: { command: 'node' } } }));
      const args = ['init', '--from', 'json', '--input', input, '--config', output, '--write'];
      const conflict = fakeCommandIo({ HOME: home });
      expect(await main([...args, '--output', join(cwd, 'other.yaml')], conflict)).toBe(2);
      expect(conflict.err.join('')).toContain('--config');
      expect(conflict.err.join('')).toContain('--output');
      expect(await readdir(cwd)).toEqual(['servers.json']);

      const sameFile = fakeCommandIo({ HOME: home });
      expect(
        await runInit({ from: 'json', input, config: input, write: true, force: true }, sameFile, { cwd, home }),
      ).toBe(2);
      expect(sameFile.err.join('')).toContain('cannot be the same as the client config file');

      expect(await main(args, fakeCommandIo({ HOME: home }))).toBe(0);
      expect(await readFile(output, 'utf8')).toContain('local:');
    });

    it.each(['mcpServers', 'servers'])(
      'preserves an existing %s.wicket and the managed YAML even with --force',
      async (key) => {
        const input = join(cwd, 'client.json');
        const secret = fakeSecret('managed');
        const wicket = { command: 'npx', args: ['-y', `mcp-wicket@${VERSION}`, 'serve'], env: { TOKEN: secret } };
        const original = JSON.stringify({
          mcpServers: { fresh: { command: 'node' }, ...(key === 'mcpServers' ? { wicket } : {}) },
          ...(key === 'servers' ? { servers: { wicket } } : {}),
        });
        const yamlPath = join(cwd, 'wicket.yaml');
        const managed = 'version: 1\nservers:\n  original: { transport: stdio, command: node }\n';
        await writeFile(input, original);
        await writeFile(yamlPath, managed);
        const io = fakeCommandIo({ HOME: home });
        expect(await runInit({ from: 'json', input, install: true, force: true }, io, { cwd, home })).toBe(2);
        expect(io.err.join('')).toContain('existing "wicket" entry');
        expect(io.out.join('') + io.err.join('')).not.toContain(secret);
        expect(await readFile(input, 'utf8')).toBe(original);
        expect(await readFile(yamlPath, 'utf8')).toBe(managed);
        expect((await readdir(cwd)).sort()).toEqual(['client.json', 'wicket.yaml']);
      },
    );

    it('leaves legacy SSE entries in the client, including a shadowed secondary entry', async () => {
      const input = join(cwd, 'client.json');
      const legacy = { type: 'sse', url: 'https://legacy.example.com/sse' };
      const modern = { type: 'streamable-http', url: 'https://modern.example.com/mcp' };
      const secondary = { api: legacy, legacy: { command: 'node', args: ['shadowed.js'] } };
      await writeFile(input, JSON.stringify({ mcpServers: { legacy, api: modern }, servers: secondary }));
      const io = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'json', input, install: true }, io, { cwd, home })).toBe(0);
      expect(io.err.join('')).toContain('unsupported legacy SSE');
      const yaml = await readFile(join(cwd, 'wicket.yaml'), 'utf8');
      expect(yaml).toContain(modern.url);
      expect(yaml).not.toContain(legacy.url);
      expect(yaml).not.toContain('shadowed.js');
      const updated = JSON.parse(await readFile(input, 'utf8')) as {
        mcpServers: Record<string, unknown>;
        servers: Record<string, unknown>;
      };
      expect(updated.mcpServers).toEqual({ legacy, wicket: expect.objectContaining({ command: 'npx' }) });
      expect(updated.servers).toEqual(secondary);
    });

    it('keeps a project SSE server ahead of a same-named Claude user server on --install', async () => {
      const projectPath = join(cwd, '.mcp.json');
      const userPath = join(home, '.claude.json');
      const api = { type: 'sse', url: 'https://legacy.example.com/sse' };
      const userConfig = JSON.stringify({ mcpServers: { api: { command: 'node', args: ['user-api.js'] } } });
      await writeFile(projectPath, JSON.stringify({ mcpServers: { api, docs: { command: 'node' } } }));
      await writeFile(userPath, userConfig);

      const io = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', install: true }, io, { cwd, home })).toBe(0);
      expect(io.err.join('')).toContain('shadowed: server "api"');
      const loaded = await createConfigLoader().load(join(cwd, 'wicket.yaml'), {});
      expect([...loaded.config.servers.keys()]).toEqual(['docs']);
      const updated = JSON.parse(await readFile(projectPath, 'utf8')) as { mcpServers: Record<string, unknown> };
      expect(updated.mcpServers).toEqual({ api, wicket: expect.objectContaining({ command: 'npx' }) });
      expect(await readFile(userPath, 'utf8')).toBe(userConfig);
    });

    it('installs into .mcp.json with pinned version, moves secrets to wicket env, backs up 0600, and restores byte-identically', async () => {
      const token = fakeSecret('install');
      const mcpJsonPath = join(cwd, '.mcp.json');
      // Deliberately irregular spacing and no trailing newline to verify byte-identical restore.
      const originalBytes = Buffer.from(
        `{  "otherKey": 1, "mcpServers": { "github": { "url": "https://mcp.example.com/gh", "headers": { "Authorization": "Bearer ${token}" } } } }`,
        'utf8',
      );
      await writeFile(mcpJsonPath, originalBytes);

      const ioInstall = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', install: true, output: 'wicket.yaml' }, ioInstall, { cwd, home })).toBe(0);

      // wicket.yaml written without any literal secret.
      const wicketYamlPath = join(cwd, 'wicket.yaml');
      const yaml = await readFile(wicketYamlPath, 'utf8');
      expect(yaml).not.toContain(token);
      expect(yaml).toContain('Bearer ${AUTHORIZATION_TOKEN}');

      // Backup created next to .mcp.json with mode 0600 and exact original bytes.
      const entries = await readdir(cwd);
      const backupName = entries.find((name) => name.startsWith('.mcp.json.wicket-backup-'));
      expect(backupName).toBeDefined();
      const backupPath = join(cwd, backupName ?? '');
      const backupStat = await stat(backupPath);
      expect(backupStat.mode & 0o777).toBe(0o600);
      expect(await readFile(backupPath)).toEqual(originalBytes);

      // Updated .mcp.json removed github, preserved otherKey, and added pinned wicket entry with secret in env.
      const updatedJson = JSON.parse(await readFile(mcpJsonPath, 'utf8')) as {
        otherKey: number;
        mcpServers: Record<string, { command: string; args: string[]; env?: Record<string, string> }>;
      };
      expect(updatedJson.otherKey).toBe(1);
      expect(Object.keys(updatedJson.mcpServers)).toEqual(['wicket']);
      expect(updatedJson.mcpServers['wicket']).toEqual({
        command: 'npx',
        args: ['-y', `mcp-wicket@${VERSION}`, 'serve', '--config', wicketYamlPath],
        env: { AUTHORIZATION_TOKEN: token },
      });

      // Standalone commands need the name even after the value moves to the client.
      expect(ioInstall.err.join('')).toMatch(/shell.*mcp-wicket lock.*mcp-wicket budget.*\n {2}AUTHORIZATION_TOKEN/);
      expect(ioInstall.out.join('') + ioInstall.err.join('')).not.toContain(token);

      // Restore round-trip is byte-identical.
      const ioRestore = fakeCommandIo({ HOME: home });
      expect(await runInit({ restore: backupPath }, ioRestore, { cwd, home })).toBe(0);
      expect(await readFile(mcpJsonPath)).toEqual(originalBytes);
    });

    it('refuses --restore over later edits without --force, and restores with --force', async () => {
      const mcpJsonPath = join(cwd, '.mcp.json');
      const originalBytes = Buffer.from(
        JSON.stringify({ mcpServers: { local: { command: 'node', args: ['a.js'] } } }),
        'utf8',
      );
      await writeFile(mcpJsonPath, originalBytes);

      const ioInstall = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', install: true }, ioInstall, { cwd, home })).toBe(0);

      const backupName = (await readdir(cwd)).find((name) => name.startsWith('.mcp.json.wicket-backup-'));
      const backupPath = join(cwd, backupName ?? '');

      // Make a later edit to .mcp.json.
      const laterContent = `${await readFile(mcpJsonPath, 'utf8')}\n`;
      await writeFile(mcpJsonPath, laterContent, 'utf8');

      // Refused without --force.
      const ioRefused = fakeCommandIo({ HOME: home });
      expect(await runInit({ restore: backupPath }, ioRefused, { cwd, home })).toBe(2);
      expect(ioRefused.err.join('')).toContain('refusing to overwrite later edits');
      expect(await readFile(mcpJsonPath, 'utf8')).toBe(laterContent);

      // Allowed with --force, restoring byte-identically.
      const ioForced = fakeCommandIo({ HOME: home });
      expect(await runInit({ restore: backupPath, force: true }, ioForced, { cwd, home })).toBe(0);
      expect(await readFile(mcpJsonPath)).toEqual(originalBytes);
    });

    it('warns about servers remaining in other scopes on --install', async () => {
      await writeFile(
        join(cwd, '.mcp.json'),
        JSON.stringify({ mcpServers: { github: { command: 'node', args: ['gh.js'] } } }),
      );
      await writeFile(
        join(home, '.claude.json'),
        JSON.stringify({ mcpServers: { github: { command: 'node', args: ['gh-user.js'] } } }),
      );

      const io = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', install: true }, io, { cwd, home })).toBe(0);
      expect(io.err.join('')).toContain('other client config scopes');
      expect(io.err.join('')).toContain('.claude.json');
    });

    it('requires --force to replace existing wicket.yaml and creates a mode 0600 backup first', async () => {
      await writeFile(
        join(cwd, '.mcp.json'),
        JSON.stringify({ mcpServers: { local: { command: 'node', args: ['a.js'] } } }),
      );
      const wicketPath = join(cwd, 'wicket.yaml');
      const oldYaml = Buffer.from('# old config\nversion: 1\n', 'utf8');
      await writeFile(wicketPath, oldYaml);

      const ioNoForce = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', write: true }, ioNoForce, { cwd, home })).toBe(2);
      expect(ioNoForce.err.join('')).toContain('--force');
      expect(await readFile(wicketPath)).toEqual(oldYaml);

      const ioForce = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', write: true, force: true }, ioForce, { cwd, home })).toBe(0);
      const backupName = (await readdir(cwd)).find((name) => name.startsWith('wicket.yaml.wicket-backup-'));
      expect(backupName).toBeDefined();
      const backupPath = join(cwd, backupName ?? '');
      expect((await stat(backupPath)).mode & 0o777).toBe(0o600);
      expect(await readFile(backupPath)).toEqual(oldYaml);
    });

    it('prints manual steps and never modifies ~/.claude.json or ~/.codex/config.toml on --install', async () => {
      const claudeSecret = fakeSecret('claude_state');
      const claudePath = join(home, '.claude.json');
      const claudeOriginal = Buffer.from(
        JSON.stringify({
          numStartups: 9,
          mcpServers: {
            gh: { command: 'npx', args: ['-y', 'gh@1.0.0'], env: { GH_TOKEN: claudeSecret } },
          },
        }),
        'utf8',
      );
      await writeFile(claudePath, claudeOriginal);

      const ioClaude = fakeCommandIo({ HOME: home });
      expect(
        await runInit({ from: 'claude', install: true, output: 'claude-wicket.yaml' }, ioClaude, { cwd, home }),
      ).toBe(0);
      expect(await readFile(claudePath)).toEqual(claudeOriginal);
      expect(ioClaude.out.join('')).toContain(`mcp-wicket@${VERSION}`);
      expect(ioClaude.out.join('')).toContain(join(cwd, 'claude-wicket.yaml'));
      expect(ioClaude.out.join('') + ioClaude.err.join('')).not.toContain(claudeSecret);

      const codexSecret = fakeSecret('codex_state');
      await mkdir(join(home, '.codex'), { recursive: true });
      const codexPath = join(home, '.codex', 'config.toml');
      const codexOriginal = Buffer.from(
        `# keep this comment\n[mcp_servers.api]\ncommand = "node"\nargs = ["api.js"]\nenv = { API_KEY = "${codexSecret}" }\n`,
        'utf8',
      );
      await writeFile(codexPath, codexOriginal);

      const ioCodex = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'codex', install: true, output: 'codex-wicket.yaml' }, ioCodex, { cwd, home })).toBe(
        0,
      );
      expect(await readFile(codexPath)).toEqual(codexOriginal);
      expect(ioCodex.out.join('')).toContain('[mcp_servers.wicket]');
      expect(ioCodex.out.join('')).toContain(`mcp-wicket@${VERSION}`);
      expect(ioCodex.out.join('') + ioCodex.err.join('')).not.toContain(codexSecret);
    });
  });

  describe('symlink refusal and error handling', () => {
    it('refuses symlinked output wicket.yaml without modifying the link target', async () => {
      await writeFile(
        join(cwd, '.mcp.json'),
        JSON.stringify({ mcpServers: { local: { command: 'node', args: ['a.js'] } } }),
      );
      const target = join(root, 'outside.yaml');
      await writeFile(target, 'untouched\n');
      await symlink(target, join(cwd, 'wicket.yaml'));

      const io = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', write: true, force: true }, io, { cwd, home })).toBe(2);
      expect(io.err.join('')).toContain('symlink');
      expect(await readFile(target, 'utf8')).toBe('untouched\n');
    });

    it('refuses symlinked backup file and symlinked restore target (including dangling)', async () => {
      const mcpJsonPath = join(cwd, '.mcp.json');
      await writeFile(mcpJsonPath, JSON.stringify({ mcpServers: { a: { command: 'node' } } }));

      const ioInstall = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', install: true }, ioInstall, { cwd, home })).toBe(0);

      const backupName = (await readdir(cwd)).find((name) => name.startsWith('.mcp.json.wicket-backup-'));
      const backupPath = join(cwd, backupName ?? '');

      // Symlinked backup path
      const backupLinkDir = join(root, 'linkdir');
      await mkdir(backupLinkDir);
      const symlinkedBackup = join(backupLinkDir, backupName ?? '');
      await symlink(backupPath, symlinkedBackup);

      const ioLinkBackup = fakeCommandIo({ HOME: home });
      expect(await runInit({ restore: symlinkedBackup, force: true }, ioLinkBackup, { cwd, home })).toBe(2);
      expect(ioLinkBackup.err.join('')).toContain('symlink');

      // Dangling symlink at restore target
      await rm(mcpJsonPath);
      await symlink(join(root, 'does-not-exist'), mcpJsonPath);

      const ioDangling = fakeCommandIo({ HOME: home });
      expect(await runInit({ restore: backupPath, force: true }, ioDangling, { cwd, home })).toBe(2);
      expect(ioDangling.err.join('')).toContain('symlink');
    });

    it('returns exit 2 for missing flags, invalid option combinations, and invalid generated config (non-HTTPS URL)', async () => {
      const ioEmpty = fakeCommandIo({ HOME: home });
      expect(await runInit({}, ioEmpty, { cwd, home })).toBe(2);

      const ioJsonNoInput = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'json' }, ioJsonNoInput, { cwd, home })).toBe(2);

      const ioRestoreConflict = fakeCommandIo({ HOME: home });
      expect(await runInit({ restore: 'x', write: true }, ioRestoreConflict, { cwd, home })).toBe(2);

      // Non-HTTPS non-loopback URL fails ConfigLoader.render cleanly with exit 2.
      const insecure = join(cwd, 'insecure.json');
      await writeFile(
        insecure,
        JSON.stringify({
          mcpServers: { bad: { url: 'http://remote.example.com/mcp' } },
        }),
      );
      const ioBadUrl = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'json', input: insecure }, ioBadUrl, { cwd, home })).toBe(2);
      expect(ioBadUrl.err.join('')).toContain('https');
    });

    it('installs into Cursor .cursor/mcp.json and warns about ~/.cursor/mcp.json', async () => {
      await mkdir(join(cwd, '.cursor'), { recursive: true });
      await mkdir(join(home, '.cursor'), { recursive: true });
      const projectCursor = join(cwd, '.cursor', 'mcp.json');
      const userCursor = join(home, '.cursor', 'mcp.json');
      const key = fakeSecret('cursor');
      const original = Buffer.from(
        JSON.stringify({ mcpServers: { docs: { command: 'node', args: ['docs.js'], env: { DOCS_KEY: key } } } }),
        'utf8',
      );
      await writeFile(projectCursor, original);
      await writeFile(userCursor, JSON.stringify({ mcpServers: { docs: { command: 'node', args: ['old.js'] } } }));

      const io = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'cursor', install: true }, io, { cwd, home })).toBe(0);

      const updated = JSON.parse(await readFile(projectCursor, 'utf8')) as {
        mcpServers: Record<string, { env?: Record<string, string> }>;
      };
      expect(Object.keys(updated.mcpServers)).toEqual(['wicket']);
      expect(updated.mcpServers['wicket']?.env).toEqual({ DOCS_KEY: key });
      expect(io.err.join('')).toContain('other client config scopes');
      expect(io.out.join('') + io.err.join('')).not.toContain(key);
    });

    it('refuses installIntoClientJson if the target file changed since it was read', async () => {
      const { importJson, installIntoClientJson } = await import('../../../src/importers/index.ts');
      const file = join(cwd, 'servers.json');
      await writeFile(file, JSON.stringify({ mcpServers: { a: { command: 'node', args: ['a.js'] } } }));

      const imported = await importJson({ cwd, home, inputPath: file });
      expect(imported.editableTarget).toBeDefined();

      // Mutate the file after read to simulate concurrent modification.
      await writeFile(file, JSON.stringify({ mcpServers: { a: { command: 'node', args: ['changed.js'] } } }));

      if (imported.editableTarget !== undefined) {
        await expect(
          installIntoClientJson(imported.editableTarget, { command: 'npx', args: ['-y', `mcp-wicket@${VERSION}`] }),
        ).rejects.toThrow('file changed since it was read');
      }
    });

    it('never copies ~/.claude.json secrets into repo-local .mcp.json on --install and prints their names on stderr (finding 1)', async () => {
      const projectSecret = fakeSecret('proj_only');
      const personalSecret = fakeSecret('personal_home');

      const mcpJsonPath = join(cwd, '.mcp.json');
      await writeFile(
        mcpJsonPath,
        JSON.stringify({
          mcpServers: {
            proj: { command: 'node', args: ['proj.js'], env: { PROJ_SECRET: projectSecret } },
          },
        }),
      );
      await writeFile(
        join(home, '.claude.json'),
        JSON.stringify({
          numStartups: 3,
          mcpServers: {
            personal: { command: 'node', args: ['personal.js'], env: { PERSONAL_TOKEN: personalSecret } },
          },
        }),
      );

      const io = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', install: true }, io, { cwd, home })).toBe(0);

      const updatedRaw = await readFile(mcpJsonPath, 'utf8');
      expect(updatedRaw).not.toContain(personalSecret);
      const updated = JSON.parse(updatedRaw) as {
        mcpServers: Record<string, { env?: Record<string, string> }>;
      };
      expect(updated.mcpServers['wicket']?.env).toEqual({ PROJ_SECRET: projectSecret });

      const stderr = io.err.join('');
      expect(stderr).toContain('PERSONAL_TOKEN');
      expect(stderr).not.toContain(personalSecret);
      expect(stderr).not.toContain(projectSecret);
      expect(io.out.join('')).not.toContain(personalSecret);
    });

    it('refuses symlinked parent directories (.cursor -> outside, --output linkdir/wicket.yaml, --restore linkdir/...) (finding 3)', async () => {
      const outside = join(root, 'outside');
      await mkdir(outside, { recursive: true });
      const outsideMcp = join(outside, 'mcp.json');
      const outsideContent = JSON.stringify({ mcpServers: { ext: { command: 'node', args: ['ext.js'] } } });
      await writeFile(outsideMcp, outsideContent);
      await symlink(outside, join(cwd, '.cursor'));

      // Refused on cursor read and --install.
      const ioCursorRead = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'cursor' }, ioCursorRead, { cwd, home })).toBe(2);
      expect(ioCursorRead.err.join('')).toContain('symlink');

      const ioCursorInstall = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'cursor', install: true }, ioCursorInstall, { cwd, home })).toBe(2);
      expect(ioCursorInstall.err.join('')).toContain('symlink');
      expect(await readFile(outsideMcp, 'utf8')).toBe(outsideContent);

      // Refused on --write to --output linkdir/wicket.yaml.
      await writeFile(
        join(cwd, '.mcp.json'),
        JSON.stringify({ mcpServers: { local: { command: 'node', args: ['a.js'] } } }),
      );
      const linkOut = join(root, 'outside-out');
      await mkdir(linkOut, { recursive: true });
      await symlink(linkOut, join(cwd, 'linkdir'));

      const ioWriteLinkDir = fakeCommandIo({ HOME: home });
      expect(
        await runInit({ from: 'claude', write: true, output: 'linkdir/wicket.yaml' }, ioWriteLinkDir, { cwd, home }),
      ).toBe(2);
      expect(ioWriteLinkDir.err.join('')).toContain('symlink');
      expect(await readdir(linkOut)).toEqual([]);

      // Refused on --restore through symlinked parent dir under cwd.
      const fakeBackupName = '.mcp.json.wicket-backup-20260101T000000Z-0123456789abcdef-deadbeef';
      await writeFile(join(linkOut, fakeBackupName), '{}');
      const ioRestoreLinkDir = fakeCommandIo({ HOME: home });
      expect(
        await runInit({ restore: `linkdir/${fakeBackupName}`, force: true }, ioRestoreLinkDir, { cwd, home }),
      ).toBe(2);
      expect(ioRestoreLinkDir.err.join('')).toContain('symlink');
    });

    it('removes imported and shadowed servers from both mcpServers and servers on --from json --install (finding 6)', async () => {
      const bothPath = join(cwd, 'both.json');
      const secretA = fakeSecret('both_a');
      const secretB = fakeSecret('both_b');
      await writeFile(
        bothPath,
        JSON.stringify({
          mcpServers: {
            dup: { command: 'node', args: ['a.js'], env: { TOK_A: secretA } },
            onlyMcp: { command: 'node', args: ['only.js'] },
          },
          servers: {
            dup: { command: 'node', args: ['shadowed.js'] },
            extra: { command: 'node', args: ['extra.js'], env: { TOK_B: secretB } },
          },
        }),
      );

      const io = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'json', input: bothPath, install: true }, io, { cwd, home })).toBe(0);

      const updated = JSON.parse(await readFile(bothPath, 'utf8')) as {
        mcpServers: Record<string, unknown>;
        servers: Record<string, unknown>;
      };
      expect(Object.keys(updated.mcpServers)).toEqual(['wicket']);
      expect(Object.keys(updated.servers)).toEqual([]);
    });

    it('escapes ANSI escape sequences in query keys and header names on stderr (finding 7)', async () => {
      const tok1 = fakeSecret('esc_q');
      const tok2 = fakeSecret('esc_h');
      const inputPath = join(cwd, 'ansi.json');
      await writeFile(
        inputPath,
        JSON.stringify({
          mcpServers: {
            web: {
              type: 'http',
              url: `https://mcp.example.com/api?\u001b[31mgithub_token=${tok1}`,
            },
            cli: {
              command: 'node',
              args: ['srv.js', '-H', `X-\u001b[31mAuth: Bearer ${tok2}`],
            },
          },
        }),
      );

      const io = fakeCommandIo({ HOME: home });
      const exit = await runInit({ from: 'json', input: inputPath }, io, { cwd, home });
      // ConfigLoader rejects control characters in the HTTP URL, but flagged warnings are emitted before render.
      expect(exit).toBe(2);

      const stderr = io.err.join('');
      expect(stderr).not.toContain('\u001b');
      expect(stderr).toContain('URL query parameter "\\u{1b}[31mgithub_token"');
      expect(stderr).toContain('credential in header argument "X-\\u{1b}[31mAuth"');
      expect(stderr).not.toContain(tok1);
      expect(stderr).not.toContain(tok2);
    });

    it('rejects --output aliasing client config target on --install --force without touching client config (note 9)', async () => {
      const mcpJsonPath = join(cwd, '.mcp.json');
      const original = Buffer.from(
        JSON.stringify({ mcpServers: { local: { command: 'node', args: ['a.js'] } } }),
        'utf8',
      );
      await writeFile(mcpJsonPath, original);

      const io = fakeCommandIo({ HOME: home });
      expect(
        await runInit({ from: 'claude', install: true, force: true, output: '.mcp.json' }, io, { cwd, home }),
      ).toBe(2);
      expect(io.err.join('')).toContain('cannot be the same as the client config file');
      expect(await readFile(mcpJsonPath)).toEqual(original);
    });

    it('runs pre-flight checks before emitting conditional notes on failing --write runs (note 11)', async () => {
      await writeFile(
        join(cwd, '.mcp.json'),
        JSON.stringify({ mcpServers: { local: { command: 'node', args: ['a.js'] } } }),
      );
      await writeFile(join(cwd, 'wicket.yaml'), 'version: 1\n');

      const io = fakeCommandIo({ HOME: home });
      expect(await runInit({ from: 'claude', write: true }, io, { cwd, home })).toBe(2);
      const stderr = io.err.join('');
      expect(stderr).toContain('file already exists');
      expect(stderr).not.toContain('mcp-wicket budget');
      expect(stderr).not.toContain('MCP form elicitation');
    });
  });
});
