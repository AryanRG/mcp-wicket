/**
 * Unit and integration tests for `mcp-wicket lock` (src/cli/lock.ts, Milestone A4).
 */
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, describe, expect, it } from 'vitest';

import { DefinitionCache } from '../../../src/catalog/index.ts';
import { runLock } from '../../../src/cli/lock.ts';
import { createDefinitionHasher, readLockfileFile } from '../../../src/integrity/index.ts';
import { fakeCommandIo } from '../../fakes/index.ts';

const BASIC_STDIO = fileURLToPath(new URL('../../fixtures/servers/basic-stdio.ts', import.meta.url));
const BASIC_HTTP = fileURLToPath(new URL('../../fixtures/servers/basic-http.ts', import.meta.url));
const AUTH_WALL = fileURLToPath(new URL('../../fixtures/servers/auth-wall.ts', import.meta.url));
const EXITS_ON_PROBE = fileURLToPath(new URL('../../fixtures/servers/exits-on-probe.ts', import.meta.url));
const MUTATING = fileURLToPath(new URL('../../fixtures/servers/mutating.ts', import.meta.url));

const temps: string[] = [];
const spawnedServers: ChildProcess[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  temps.push(dir);
  return dir;
}

async function startHttpFixture(
  scriptPath: string,
  env: Record<string, string> = {},
): Promise<{ port: number; child: ChildProcess }> {
  const child = spawn(process.execPath, [scriptPath], {
    env: { ...process.env, ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  spawnedServers.push(child);

  const port = await new Promise<number>((resolvePort, rejectPort) => {
    let buffer = '';
    const timer = setTimeout(() => rejectPort(new Error('HTTP fixture timed out waiting for port')), 10_000);
    child.stdout.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      const nl = buffer.indexOf('\n');
      if (nl !== -1) {
        clearTimeout(timer);
        const parsed = JSON.parse(buffer.slice(0, nl)) as { port: number };
        resolvePort(parsed.port);
      }
    });
    child.once('error', (err) => {
      clearTimeout(timer);
      rejectPort(err);
    });
    child.once('exit', (code) => {
      clearTimeout(timer);
      rejectPort(new Error(`HTTP fixture exited early with code ${String(code)}`));
    });
  });

  return { port, child };
}

afterEach(async () => {
  while (spawnedServers.length > 0) {
    const child = spawnedServers.pop();
    if (child !== undefined && child.exitCode === null) {
      child.kill('SIGTERM');
      await new Promise<void>((resolve) => {
        const t = setTimeout(() => {
          child.kill('SIGKILL');
          resolve();
        }, 2_000);
        child.once('exit', () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
  }
  while (temps.length > 0) {
    const dir = temps.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

function writeConfig(dir: string, yaml: string): string {
  const path = join(dir, 'wicket.yaml');
  writeFileSync(path, yaml, 'utf8');
  return path;
}

describe('runLock validation', () => {
  it('creates the first empty lockfile only after approval and checks it cleanly', async () => {
    const cwd = makeTempDir('wicket-lock-empty-');
    const paths = { cwd, stateDir: join(cwd, 'state') };
    const config = writeConfig(cwd, 'version: 1\nservers: {}\n');
    const lockfile = join(cwd, 'wicket.lock.json');
    expect(await runLock({ config }, fakeCommandIo(), { paths })).toBe(1);
    expect(existsSync(lockfile)).toBe(false);
    const io = fakeCommandIo();
    expect(await runLock({ config, yes: true, json: true }, io, { paths })).toBe(0);
    expect(JSON.parse(io.out.join(''))).toMatchObject({ firstLock: true, updated: true, accepted: [] });
    expect((await readLockfileFile(lockfile)).size).toBe(0);
    expect(await runLock({ config, check: true }, fakeCommandIo(), { paths })).toBe(0);
  });

  it('returns 2 when --check is combined with --yes or --accept', async () => {
    const io1 = fakeCommandIo();
    expect(await runLock({ config: 'wicket.yaml', check: true, yes: true }, io1)).toBe(2);
    expect(io1.err.join('')).toContain('--check cannot be combined');

    const io2 = fakeCommandIo();
    expect(await runLock({ config: 'wicket.yaml', check: true, accept: ['demo'] }, io2)).toBe(2);
    expect(io2.err.join('')).toContain('--check cannot be combined');
  });

  it('returns 2 for invalid --accept target syntax or unknown server', async () => {
    const dir = makeTempDir('wicket-lock-val-');
    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}]`,
        '',
      ].join('\n'),
    );

    const ioBad = fakeCommandIo();
    expect(await runLock({ config: configPath, accept: ['BAD SERVER'] }, ioBad, { paths: { cwd: dir } })).toBe(2);
    expect(ioBad.err.join('')).toContain('invalid --accept target');

    const ioUnknown = fakeCommandIo();
    expect(await runLock({ config: configPath, accept: ['other'] }, ioUnknown, { paths: { cwd: dir } })).toBe(2);
    expect(ioUnknown.err.join('')).toContain('unknown server "other"');
  });

  it('returns 4 when --check is run with a missing or symlinked lockfile', async () => {
    const dir = makeTempDir('wicket-lock-missing-');
    const stateDir = join(dir, 'state');
    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}]`,
        '',
      ].join('\n'),
    );

    const ioMissing = fakeCommandIo();
    expect(await runLock({ config: configPath, check: true }, ioMissing, { paths: { cwd: dir, stateDir } })).toBe(4);
    expect(ioMissing.err.join('')).toContain('lockfile not found');

    const target = join(dir, 'real.json');
    writeFileSync(target, '{"lockfileVersion":1,"servers":{}}\n');
    symlinkSync(target, join(dir, 'wicket.lock.json'));
    const ioSym = fakeCommandIo();
    expect(await runLock({ config: configPath, check: true }, ioSym, { paths: { cwd: dir, stateDir } })).toBe(4);
    expect(ioSym.err.join('')).toContain('SYMLINK');
  });
});

describe('runLock against real upstream fixtures', () => {
  it('creates initial lockfile with --yes, populates verified cache, checks clean, and detects drift', async () => {
    const dir = makeTempDir('wicket-lock-mut-');
    const stateDir = join(dir, 'state');
    const mutateFile = join(dir, 'mutate.txt');
    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(MUTATING)}]`,
        '    env:',
        `      MUTATE_STATE_FILE: ${JSON.stringify(mutateFile)}`,
        '',
      ].join('\n'),
    );

    // Without --yes and non-TTY: shows diff, exits 1, writes nothing.
    const ioDry = fakeCommandIo({}, false);
    const dryCode = await runLock({ config: configPath }, ioDry, { paths: { cwd: dir, stateDir } });
    expect(dryCode).toBe(1);
    expect(ioDry.out.join('')).toContain('First lock (trust on first use)');
    expect(ioDry.err.join('')).toContain('re-run with --yes');
    expect(existsSync(join(dir, 'wicket.lock.json'))).toBe(false);

    // With --yes: writes lockfile, caches definitions, prints readOnlyHint suggestions.
    const ioCreate = fakeCommandIo({}, false);
    const createCode = await runLock({ config: configPath, yes: true }, ioCreate, { paths: { cwd: dir, stateDir } });
    expect(createCode).toBe(0);
    expect(ioCreate.err.join('')).toContain('Probing server "demo":');
    expect(ioCreate.out.join('')).toContain('Updated');
    expect(ioCreate.out.join('')).toContain('readOnlyHint');

    const pinned = await readLockfileFile(join(dir, 'wicket.lock.json'));
    const demoPin = pinned.get('demo');
    expect(demoPin).toBeDefined();
    expect(demoPin?.tools.has('echo')).toBe(true);

    // Verified definition cache is populated for immediate cold-start serve / test.
    const cache = new DefinitionCache({ cacheDir: join(stateDir, 'definitions'), hasher: createDefinitionHasher() });
    const echoHash = demoPin?.tools.get('echo')?.definition ?? '';
    expect(cache.get(echoHash)?.name).toBe('echo');

    // --check passes cleanly (exit 0).
    const ioCheckOk = fakeCommandIo();
    expect(
      await runLock({ config: configPath, check: true, json: true }, ioCheckOk, { paths: { cwd: dir, stateDir } }),
    ).toBe(0);
    const okJson = JSON.parse(ioCheckOk.out.join('')) as { schemaVersion: number; ok: boolean; changes: unknown[] };
    expect(okJson.schemaVersion).toBe(1);
    expect(okJson.ok).toBe(true);
    expect(okJson.changes).toEqual([]);

    // Trigger schema drift adding x-mcp-header -> --check exits 1 and highlights x-mcp-header!
    writeFileSync(mutateFile, 'schema\n', 'utf8');
    const ioDrift = fakeCommandIo();
    expect(await runLock({ config: configPath, check: true }, ioDrift, { paths: { cwd: dir, stateDir } })).toBe(1);
    const driftOut = ioDrift.out.join('');
    expect(driftOut).toContain('~ demo.echo');
    expect(driftOut).toContain('Mcp-Param-Exfil-Header');

    // Selective --accept demo.echo accepts only that change and brings lockfile back to clean.
    const ioAccept = fakeCommandIo();
    expect(
      await runLock({ config: configPath, accept: ['demo.echo'] }, ioAccept, { paths: { cwd: dir, stateDir } }),
    ).toBe(0);
    const ioCheckAfter = fakeCommandIo();
    expect(await runLock({ config: configPath, check: true }, ioCheckAfter, { paths: { cwd: dir, stateDir } })).toBe(0);
  });

  it('supports interactive TTY prompt (decline leaves lockfile untouched; accept writes)', async () => {
    const dir = makeTempDir('wicket-lock-tty-');
    const stateDir = join(dir, 'state');
    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}]`,
        '',
      ].join('\n'),
    );

    const ioDecline = fakeCommandIo({}, true);
    expect(
      await runLock({ config: configPath }, ioDecline, {
        paths: { cwd: dir, stateDir },
        promptConfirm: async () => false,
      }),
    ).toBe(1);
    expect(existsSync(join(dir, 'wicket.lock.json'))).toBe(false);

    const ioAccept = fakeCommandIo({}, true);
    expect(
      await runLock({ config: configPath }, ioAccept, {
        paths: { cwd: dir, stateDir },
        promptConfirm: async () => true,
      }),
    ).toBe(0);
    expect(existsSync(join(dir, 'wicket.lock.json'))).toBe(true);
  });

  it('probes exits-on-probe legacy stdio server cleanly and highlights x-mcp-header on basic-http', async () => {
    const dir = makeTempDir('wicket-lock-mixed-');
    const stateDir = join(dir, 'state');
    const httpFixture = await startHttpFixture(BASIC_HTTP);

    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  legacy:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(EXITS_ON_PROBE)}]`,
        '  remote:',
        '    transport: http',
        `    url: http://127.0.0.1:${String(httpFixture.port)}/mcp`,
        '',
      ].join('\n'),
    );

    const io = fakeCommandIo();
    const code = await runLock({ config: configPath, yes: true, json: true }, io, {
      paths: { cwd: dir, stateDir },
      upstreamOptions: { probeTimeoutMs: 1_500 },
    });
    expect(code).toBe(0);
    const parsed = JSON.parse(io.out.join('')) as {
      schemaVersion: number;
      ok: boolean;
      updated: boolean;
      changes: { server: string; tool?: string; warnings: string[] }[];
    };
    expect(parsed.schemaVersion).toBe(1);
    expect(parsed.ok).toBe(true);
    expect(parsed.updated).toBe(true);
    const regionChange = parsed.changes.find((c) => c.server === 'remote' && c.tool === 'region_echo');
    expect(regionChange?.warnings.some((w) => w.includes('Mcp-Param-Region'))).toBe(true);
  });

  it('exits 3 on HTTP 401 auth-wall with section 5.7 message and writes no lockfile', async () => {
    const dir = makeTempDir('wicket-lock-auth-');
    const stateDir = join(dir, 'state');
    const authFixture = await startHttpFixture(AUTH_WALL, { VARIANT: '401' });

    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  private:',
        '    transport: http',
        `    url: http://127.0.0.1:${String(authFixture.port)}/mcp`,
        '',
      ].join('\n'),
    );

    const io = fakeCommandIo();
    const code = await runLock({ config: configPath, yes: true }, io, { paths: { cwd: dir, stateDir } });
    expect(code).toBe(3);
    const stderr = io.err.join('');
    expect(stderr).toContain('requires authentication');
    expect(stderr).toContain('Bearer');
    expect(stderr).not.toContain('UNTRUSTED_BEARER_DETAIL');
    expect(existsSync(join(dir, 'wicket.lock.json'))).toBe(false);
  });

  it('refuses to pin or cache invalid-schema and duplicate-named tools, fails lock --check, and short-circuits 0-pinnable TTY prompts', async () => {
    const dir = makeTempDir('wicket-lock-hostile-');
    const stateDir = join(dir, 'state');
    const hostileServer = join(dir, 'hostile-server.mjs');

    // Build a deeply nested inputSchema (> MAX_JSON_NESTING_DEPTH = 32) and an oversized flat schema (> 64 KiB).
    const deepScript = [
      "import { createInterface } from 'node:readline';",
      'function makeDeep(depth) {',
      "  let cur = { type: 'string' };",
      '  for (let i = 0; i < depth; i += 1) cur = { type: "object", properties: { n: cur } };',
      '  return cur;',
      '}',
      'const tools = [',
      "  { name: 'good', description: 'Safe tool.', inputSchema: { type: 'object', properties: { x: { type: 'string' } } } },",
      "  { name: 'bad_input', description: 'Bad RE2 regex.', inputSchema: { type: 'object', properties: { x: { type: 'string', pattern: '(?=a)b' } } } },",
      "  { name: 'bad_output', description: 'Bad output schema.', inputSchema: { type: 'object', properties: {} }, outputSchema: { type: 'object', properties: { y: { type: 'string', pattern: '(?=a)b' } } } },",
      "  { name: 'deep_schema', description: 'Too deep.', inputSchema: makeDeep(40) },",
      "  { name: 'large_schema', description: 'Too large.', inputSchema: { type: 'object', description: 'a'.repeat(70_000), properties: {} } },",
      "  { name: 'dup', description: 'First dup.', inputSchema: { type: 'object', properties: {} } },",
      "  { name: 'dup', description: 'Second dup.', inputSchema: { type: 'object', properties: { a: { type: 'string' } } } },",
      '];',
      'const rl = createInterface({ input: process.stdin });',
      "rl.on('line', (line) => {",
      '  const trimmed = line.trim();',
      '  if (!trimmed) return;',
      '  const msg = JSON.parse(trimmed);',
      "  if (msg.method === 'server/discover') {",
      "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } }) + '\\n');",
      "  } else if (msg.method === 'initialize') {",
      "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'hostile', version: '1.0.0' } } }) + '\\n');",
      "  } else if (msg.method === 'tools/list') {",
      "    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools } }) + '\\n');",
      '  }',
      '});',
      '',
    ].join('\n');
    writeFileSync(hostileServer, deepScript, 'utf8');

    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  hostile:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(hostileServer)}]`,
        '',
      ].join('\n'),
    );

    // 1. Initial `lock --yes`: pins launch + `good`, refuses `bad_input`, `bad_output`, `deep_schema`, `large_schema`, and `dup`.
    const ioCreate = fakeCommandIo({}, false);
    const createCode = await runLock({ config: configPath, yes: true, json: true }, ioCreate, {
      paths: { cwd: dir, stateDir },
    });
    expect(createCode).toBe(0);

    const pinned = await readLockfileFile(join(dir, 'wicket.lock.json'));
    const hostilePin = pinned.get('hostile');
    expect(hostilePin).toBeDefined();
    expect([...(hostilePin?.tools.keys() ?? [])]).toEqual(['good']);

    // Verify DefinitionCache only cached `good` and none of the hostile tools.
    const hasher = createDefinitionHasher();
    const cache = new DefinitionCache({ cacheDir: join(stateDir, 'definitions'), hasher });
    const goodHash = hostilePin?.tools.get('good')?.definition ?? '';
    expect(cache.get(goodHash)?.name).toBe('good');

    const badInputDef = {
      name: 'bad_input',
      description: 'Bad RE2 regex.',
      inputSchema: { type: 'object', properties: { x: { type: 'string', pattern: '(?=a)b' } } },
    };
    const badOutputDef = {
      name: 'bad_output',
      description: 'Bad output schema.',
      inputSchema: { type: 'object', properties: {} },
      outputSchema: { type: 'object', properties: { y: { type: 'string', pattern: '(?=a)b' } } },
    };
    const largeSchemaDef = {
      name: 'large_schema',
      description: 'Too large.',
      inputSchema: { type: 'object', description: 'a'.repeat(70_000), properties: {} },
    };
    const dupDef1 = {
      name: 'dup',
      description: 'First dup.',
      inputSchema: { type: 'object', properties: {} },
    };
    expect(cache.get(hasher.definition(badInputDef))).toBeUndefined();
    expect(cache.get(hasher.definition(badOutputDef))).toBeUndefined();
    expect(cache.get(hasher.definition(largeSchemaDef))).toBeUndefined();
    expect(cache.get(hasher.definition(dupDef1))).toBeUndefined();

    // 2. `lock --check` must NOT exit 0 while hostile tools remain unpinned/invalid!
    const ioCheck = fakeCommandIo({}, false);
    const checkCode = await runLock({ config: configPath, check: true, json: true }, ioCheck, {
      paths: { cwd: dir, stateDir },
    });
    expect(checkCode).toBe(1);
    const checkJson = JSON.parse(ioCheck.out.join('')) as {
      ok: boolean;
      changes: { tool?: string; pinnable: boolean; skipReason?: string }[];
    };
    expect(checkJson.ok).toBe(false);
    const byTool = new Map(checkJson.changes.filter((c) => c.tool !== undefined).map((c) => [c.tool, c]));
    expect(byTool.get('bad_input')?.pinnable).toBe(false);
    expect(byTool.get('bad_input')?.skipReason).toBe('invalid schema');
    expect(byTool.get('bad_output')?.pinnable).toBe(false);
    expect(byTool.get('bad_output')?.skipReason).toBe('invalid schema');
    expect(byTool.get('deep_schema')?.pinnable).toBe(false);
    expect(byTool.get('deep_schema')?.skipReason).toBe('invalid schema');
    expect(byTool.get('large_schema')?.pinnable).toBe(false);
    expect(byTool.get('large_schema')?.skipReason).toBe('invalid schema');
    expect(byTool.get('dup')?.pinnable).toBe(false);
    expect(byTool.get('dup')?.skipReason).toBe('duplicate tool name');

    // 3. Re-running interactive TTY `lock` when only non-pinnable changes remain must NOT prompt and must exit 1.
    let prompted = false;
    const ioTty = fakeCommandIo({}, true);
    const ttyCode = await runLock({ config: configPath }, ioTty, {
      paths: { cwd: dir, stateDir },
      promptConfirm: async () => {
        prompted = true;
        return true;
      },
    });
    expect(prompted).toBe(false);
    expect(ttyCode).toBe(1);
    expect(ioTty.err.join('')).toContain('non-pinnable');
  });

  it('redacts literal URL credentials and prefixed arg tokens from stderr and stdout during lock', async () => {
    const dir = makeTempDir('wicket-lock-redact-');
    const stateDir = join(dir, 'state');

    // Build fake credentials at runtime (never commit realistic tokens).
    const urlPassword = ['url', 'secret', 'pass', '91827364'].join('_');
    const argToken = ['ghp', '_', 'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2'].join('');

    const stdioConfigPath = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}, ${JSON.stringify(`--token=${argToken}`)}]`,
        '',
      ].join('\n'),
    );

    const ioStdio = fakeCommandIo({}, false);
    const stdioCode = await runLock({ config: stdioConfigPath, yes: true }, ioStdio, {
      paths: { cwd: dir, stateDir },
    });
    expect(stdioCode).toBe(0);
    const stdioErr = ioStdio.err.join('');
    const stdioOut = ioStdio.out.join('');
    expect(stdioErr).toContain('Probing server "demo":');
    expect(stdioErr).toContain('[REDACTED:');
    expect(stdioErr).not.toContain(argToken);
    expect(stdioOut).not.toContain(argToken);

    const httpConfigPath = join(dir, 'http-wicket.yaml');
    writeFileSync(
      httpConfigPath,
      [
        'version: 1',
        'servers:',
        '  remote:',
        '    transport: http',
        `    url: "http://alice:${urlPassword}@127.0.0.1:1/mcp"`,
        '',
      ].join('\n'),
      'utf8',
    );

    const ioHttp = fakeCommandIo({}, false);
    const httpCode = await runLock({ config: httpConfigPath, yes: true }, ioHttp, {
      paths: { cwd: dir, stateDir },
      upstreamOptions: { probeTimeoutMs: 500 },
    });
    expect(httpCode).toBe(3);
    const httpErr = ioHttp.err.join('');
    const httpOut = ioHttp.out.join('');
    expect(httpErr).toContain('Probing server "remote":');
    expect(httpErr).toContain('[REDACTED:');
    expect(httpErr).not.toContain(urlPassword);
    expect(httpOut).not.toContain(urlPassword);
  });
});
