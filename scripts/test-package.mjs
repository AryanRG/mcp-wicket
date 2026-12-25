#!/usr/bin/env node
// Package test (design 8.2, "Package"). Builds, packs the tarball, installs
// it into an empty temporary project with --ignore-scripts, and runs the
// installed CLI. The MCP handshake check is added when `serve` exists (A4).
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const STUBS = ['serve', 'lock', 'budget'];
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const failures = [];
const temps = [];

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...options });
  if (result.error !== undefined) throw result.error;
  return result;
}

function mustRun(label, command, args, options) {
  const result = run(command, args, options);
  if (result.status !== 0) {
    process.stderr.write(result.stdout ?? '');
    process.stderr.write(result.stderr ?? '');
    throw new Error(`${label} failed with exit code ${String(result.status)}`);
  }
  return result;
}

function check(label, ok, detail) {
  if (ok) {
    process.stdout.write(`  ok    ${label}\n`);
  } else {
    process.stdout.write(`  FAIL  ${label}: ${detail}\n`);
    failures.push(label);
  }
}

function tempDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  temps.push(dir);
  return dir;
}

try {
  process.stdout.write('test:package: building\n');
  mustRun('npm run build', npm, ['run', 'build']);
  if (!existsSync(pkg.bin['mcp-wicket'])) {
    throw new Error(`build did not produce ${pkg.bin['mcp-wicket']}`);
  }

  const packDir = tempDir('wicket-pack-');
  process.stdout.write('test:package: packing\n');
  mustRun('npm pack', npm, ['pack', '--ignore-scripts', '--pack-destination', packDir]);
  const tarballs = readdirSync(packDir).filter((name) => name.endsWith('.tgz'));
  if (tarballs.length !== 1) throw new Error(`expected one tarball, found ${tarballs.length}`);
  const tarball = join(packDir, tarballs[0]);

  const projectDir = tempDir('wicket-install-');
  writeFileSync(
    join(projectDir, 'package.json'),
    `${JSON.stringify({ name: 'wicket-package-test', version: '0.0.0', private: true }, null, 2)}\n`,
  );
  process.stdout.write('test:package: installing the tarball into an empty project\n');
  mustRun('npm install', npm, ['install', '--ignore-scripts', '--no-audit', '--no-fund', tarball], {
    cwd: projectDir,
  });

  const bin = join(projectDir, 'node_modules', '.bin', process.platform === 'win32' ? 'mcp-wicket.cmd' : 'mcp-wicket');
  if (!existsSync(bin)) throw new Error('the installed package did not link the mcp-wicket bin');
  const cli = (args) => run(bin, args, { cwd: projectDir, env: { ...process.env, NO_COLOR: '1' } });

  process.stdout.write('test:package: running the installed CLI\n');
  const version = cli(['--version']);
  check(
    '--version prints the package version and exits 0',
    version.status === 0 && version.stdout.trim() === pkg.version,
    `exit ${String(version.status)}, stdout ${JSON.stringify(version.stdout.trim())}`,
  );

  for (const name of STUBS) {
    const result = cli([name]);
    check(
      `${name} exits 70 with the stub message`,
      result.status === 70 && result.stderr.includes(`mcp-wicket ${name}: not implemented yet`),
      `exit ${String(result.status)}`,
    );
  }

  const initUsage = cli(['init']);
  check(
    'init with no flags exits 2 with usage error',
    initUsage.status === 2 && initUsage.stderr.includes('mcp-wicket init:') && initUsage.stdout.length === 0,
    `exit ${String(initUsage.status)}`,
  );

  const sampleSecret = ['pkg', 'smoke', 'secret', '7f3e2d1c'].join('_');
  const sampleJson = join(projectDir, 'sample-mcp.json');
  writeFileSync(
    sampleJson,
    JSON.stringify({
      mcpServers: {
        demo: { command: 'node', args: ['demo.js'], env: { DEMO_KEY: sampleSecret } },
      },
    }),
  );
  const initDryRun = cli(['init', '--from', 'json', '--input', sampleJson]);
  check(
    'init --from json --input <file> exits 0, emits YAML, and strips literal secrets',
    initDryRun.status === 0 &&
      initDryRun.stdout.includes('version: 1') &&
      initDryRun.stdout.includes('${DEMO_KEY}') &&
      !initDryRun.stdout.includes(sampleSecret) &&
      !initDryRun.stderr.includes(sampleSecret),
    `exit ${String(initDryRun.status)}`,
  );

  const testUsage = cli(['test']);
  check(
    'test with no flags exits 2 with usage error',
    testUsage.status === 2 && testUsage.stderr.includes('mcp-wicket test:') && testUsage.stdout.length === 0,
    `exit ${String(testUsage.status)}`,
  );

  const smokeConfig = join(projectDir, 'smoke-wicket.yaml');
  writeFileSync(
    smokeConfig,
    'version: 1\nservers:\n  demo:\n    transport: stdio\n    command: node\n    args: ["demo.js"]\nrules:\n  - id: demo-allow\n    effect: allow\n    tools: ["demo.ping"]\n',
  );
  const testTrace = cli(['test', '--config', smokeConfig, '--tool', 'demo.ping', '--args', '{}', '--json']);
  check(
    'test --tool evaluates offline and emits JSON with schemaVersion',
    testTrace.status === 0 && testTrace.stdout.includes('"schemaVersion": 1') && testTrace.stdout.includes('"allow"'),
    `exit ${String(testTrace.status)}`,
  );

  const auditMissing = cli(['audit', '--config', 'missing-wicket.yaml']);
  check(
    'audit with missing config exits 2 with error',
    auditMissing.status === 2 && auditMissing.stderr.includes('mcp-wicket audit:') && auditMissing.stdout.length === 0,
    `exit ${String(auditMissing.status)}`,
  );

  const auditEmpty = cli(['audit', '--config', smokeConfig, '--json']);
  check(
    'audit with valid config exits 0 and emits JSON with schemaVersion',
    auditEmpty.status === 0 &&
      auditEmpty.stdout.includes('"schemaVersion": 1') &&
      auditEmpty.stdout.includes('"records"'),
    `exit ${String(auditEmpty.status)}`,
  );

  const serve = cli(['serve']);
  check('serve writes zero bytes to stdout', serve.stdout.length === 0, `${serve.stdout.length} bytes on stdout`);

  const unknownOption = cli(['lock', '--no-such-option']);
  check('an unknown option exits 2', unknownOption.status === 2, `exit ${String(unknownOption.status)}`);
  const unknownCommand = cli(['no-such-command']);
  check('an unknown command exits 2', unknownCommand.status === 2, `exit ${String(unknownCommand.status)}`);

  process.stdout.write(
    'test:package: note: the stdio MCP handshake check is deferred until serve is implemented (A4)\n',
  );
} catch (error) {
  failures.push(error instanceof Error ? error.message : String(error));
  process.stderr.write(`test:package: ${error instanceof Error ? error.message : String(error)}\n`);
} finally {
  for (const dir of temps) rmSync(dir, { recursive: true, force: true });
}

if (failures.length > 0) {
  process.stderr.write(`test:package: ${failures.length} failure(s)\n`);
  process.exitCode = 1;
} else {
  process.stdout.write('test:package: ok\n');
}
