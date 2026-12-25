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
});
