#!/usr/bin/env node
// Spike 9 (design 8.5): the packaged CLI starts under `npx` on Node 22, 24
// and 26. Not part of CI: it downloads official Node builds from nodejs.org.
//
// Usage: node test/spikes/support/npx-node-versions.mjs [version ...]
// Env:   NODE_CACHE=<dir> (default: <os tmpdir>/wicket-node-cache)
//
// For each version it packs the repository once, installs nothing globally,
// and runs `npx --yes --package=<tgz> mcp-wicket --version` with that Node and
// its bundled npm, in an empty temp directory. It also checks that `serve`
// writes zero bytes to stdout and exits 70 while it is a stub.
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { arch, platform, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..', '..', '..');
const versions =
  process.argv.slice(2).length > 0 ? process.argv.slice(2) : ['22.12.0', '22.24.0', '24.24.0', '26.15.1'];
const cache = process.env.NODE_CACHE ?? join(tmpdir(), 'wicket-node-cache');
const os = platform() === 'darwin' ? 'darwin' : 'linux';
const cpu = arch() === 'arm64' ? 'arm64' : 'x64';
const expected = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version;

mkdirSync(cache, { recursive: true });

function nodeDir(version) {
  const name = `node-v${version}-${os}-${cpu}`;
  const dir = join(cache, name);
  if (!existsSync(join(dir, 'bin', 'node'))) {
    const url = `https://nodejs.org/dist/v${version}/${name}.tar.xz`;
    const archive = join(cache, `${name}.tar.xz`);
    execFileSync('curl', ['-fsSL', '-o', archive, url], { stdio: 'inherit' });
    execFileSync('tar', ['-xJf', archive, '-C', cache], { stdio: 'inherit' });
    rmSync(archive);
  }
  return dir;
}

const packDir = mkdtempSync(join(tmpdir(), 'wicket-pack-'));
const results = [];
try {
  execFileSync('npm', ['run', 'build'], { cwd: root, stdio: ['ignore', 'ignore', 'inherit'] });
  execFileSync('npm', ['pack', '--ignore-scripts', '--pack-destination', packDir], { cwd: root, stdio: 'ignore' });
  const tgz = join(
    packDir,
    readdirSync(packDir).find((name) => name.endsWith('.tgz')),
  );

  for (const version of versions) {
    const dir = nodeDir(version);
    const bin = join(dir, 'bin');
    const work = mkdtempSync(join(tmpdir(), `wicket-npx-${version}-`));
    const env = {
      PATH: `${bin}:/usr/bin:/bin`,
      HOME: work,
      npm_config_cache: join(work, '.npm'),
      npm_config_update_notifier: 'false',
      npm_config_fund: 'false',
      npm_config_audit: 'false',
    };
    const npx = join(bin, 'npx');
    const started = Date.now();
    const ver = spawnSync(npx, ['--yes', `--package=${tgz}`, 'mcp-wicket', '--version'], {
      cwd: work,
      env,
      encoding: 'utf8',
    });
    const firstMs = Date.now() - started;
    const serve = spawnSync(npx, ['--yes', `--package=${tgz}`, 'mcp-wicket', 'serve'], {
      cwd: work,
      env,
      encoding: 'utf8',
      input: '',
    });
    const npmVersion = spawnSync(join(bin, 'npm'), ['--version'], { env, encoding: 'utf8' }).stdout.trim();
    const ok = ver.status === 0 && ver.stdout.trim() === expected && serve.status === 70 && serve.stdout.length === 0;
    results.push({
      node: version,
      npm: npmVersion,
      versionExit: ver.status,
      versionOut: ver.stdout.trim(),
      serveExit: serve.status,
      serveStdoutBytes: serve.stdout.length,
      firstRunMs: firstMs,
      ok,
      ...(ok ? {} : { stderr: `${ver.stderr}\n${serve.stderr}`.trim().slice(0, 2000) }),
    });
    rmSync(work, { recursive: true, force: true });
  }
} finally {
  rmSync(packDir, { recursive: true, force: true });
}

for (const result of results) console.log(JSON.stringify(result));
process.exitCode = results.every((result) => result.ok) ? 0 : 1;
