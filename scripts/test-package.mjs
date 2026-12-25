#!/usr/bin/env node
// Package test (design 8.2, "Package"). Builds, packs the tarball, installs
// it into an empty temporary project with --ignore-scripts, and runs the
// installed CLI. The MCP handshake check is added when `serve` exists (A4).
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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

function runServeHandshake(command, args, { cwd, env, timeoutMs = 15_000 }) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, env, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdoutBuffer = '';
    const stdoutLines = [];
    const responses = new Map();
    let allJsonRpc = true;
    let sawInitializeResult = false;
    let sawSearchMetaTool = false;
    let sentToolsList = false;
    let endedStdin = false;

    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`installed serve handshake timed out after ${String(timeoutMs)}ms`));
    }, timeoutMs);

    const sendRpc = (msg) => {
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...msg })}\n`);
    };

    const handleLine = (line) => {
      stdoutLines.push(line);
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        allJsonRpc = false;
        return;
      }
      if (msg.jsonrpc !== '2.0') allJsonRpc = false;
      if (typeof msg.id === 'number') {
        responses.set(msg.id, msg);
      }
      if (msg.id === 1 && msg.result?.serverInfo?.name === 'mcp-wicket') {
        sawInitializeResult = true;
      }
      if (msg.id === 2 && Array.isArray(msg.result?.tools)) {
        sawSearchMetaTool = msg.result.tools.some((t) => t.name === 'wicket_search');
      }

      if (!sentToolsList && responses.has(1)) {
        sentToolsList = true;
        sendRpc({ method: 'notifications/initialized' });
        sendRpc({ id: 2, method: 'tools/list', params: {} });
      }
      if (!endedStdin && responses.has(1) && responses.has(2)) {
        endedStdin = true;
        child.stdin.end();
      }
    };

    child.stdout.on('data', (chunk) => {
      stdoutBuffer += chunk.toString('utf8');
      let nl = stdoutBuffer.indexOf('\n');
      while (nl !== -1) {
        const line = stdoutBuffer.slice(0, nl).trim();
        stdoutBuffer = stdoutBuffer.slice(nl + 1);
        if (line.length > 0) handleLine(line);
        nl = stdoutBuffer.indexOf('\n');
      }
    });

    child.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });

    child.on('close', (status) => {
      clearTimeout(timer);
      const trailing = stdoutBuffer.trim();
      if (trailing.length > 0) handleLine(trailing);
      resolve({
        status,
        lines: stdoutLines.length,
        allJsonRpc: allJsonRpc && stdoutLines.length >= 2,
        sawInitializeResult,
        sawSearchMetaTool,
      });
    });

    sendRpc({
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'pkg-smoke', version: '0.0.0' },
      },
    });
  });
}

try {
  process.stdout.write('test:package: building\n');
  mustRun('npm run build', npm, ['run', 'build']);
  if (!existsSync(pkg.bin['mcp-wicket'])) {
    throw new Error(`build did not produce ${pkg.bin['mcp-wicket']}`);
  }
  if (!existsSync('dist/sql-worker.js')) {
    throw new Error('build did not produce dist/sql-worker.js');
  }

  const packDir = tempDir('wicket-pack-');
  process.stdout.write('test:package: packing\n');
  mustRun('npm pack', npm, ['pack', '--ignore-scripts', '--pack-destination', packDir]);
  const tarballs = readdirSync(packDir).filter((name) => name.endsWith('.tgz'));
  if (tarballs.length !== 1) throw new Error(`expected one tarball, found ${tarballs.length}`);
  const tarball = join(packDir, tarballs[0]);

  const tarList = mustRun('tar -tzf', 'tar', ['-tzf', tarball]);
  const tarEntries = tarList.stdout
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  const hasTestFiles = tarEntries.some((entry) => entry.startsWith('package/test/') || entry.includes('/test/'));
  const hasSourceMaps = tarEntries.some((entry) => entry.endsWith('.map'));
  check('tarball contains zero test/ files', !hasTestFiles, `found test files in tarball`);
  check('tarball contains zero .map source maps', !hasSourceMaps, `found .map files in tarball`);
  check(
    'tarball includes dist/bin.js, dist/sql-worker.js, and schema/wicket.schema.json',
    tarEntries.includes('package/dist/bin.js') &&
      tarEntries.includes('package/dist/sql-worker.js') &&
      tarEntries.includes('package/schema/wicket.schema.json'),
    `missing required files in tarball`,
  );

  const projectDir = tempDir('wicket-install-');
  const stateDir = join(projectDir, 'state');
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
  const installedPkgDir = join(projectDir, 'node_modules', 'mcp-wicket');
  const installedWorker = join(installedPkgDir, 'dist', 'sql-worker.js');
  const installedSchema = join(installedPkgDir, 'schema', 'wicket.schema.json');
  check('installed package includes dist/sql-worker.js', existsSync(installedWorker), 'missing dist/sql-worker.js');
  check(
    'installed package includes schema/wicket.schema.json',
    existsSync(installedSchema),
    'missing schema/wicket.schema.json',
  );
  const localPathPattern = /\/(?:home|Users|root)\/|C:\\/i;
  const distFilesWithLocalPaths = readdirSync(join(installedPkgDir, 'dist'), { withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => entry.name)
    .filter((name) => localPathPattern.test(readFileSync(join(installedPkgDir, 'dist', name), 'utf8')));
  check(
    'installed dist/ files contain zero embedded local paths',
    distFilesWithLocalPaths.length === 0,
    `found local paths in: ${distFilesWithLocalPaths.join(', ')}`,
  );

  const childEnv = { ...process.env, NO_COLOR: '1', HOME: projectDir, XDG_STATE_HOME: stateDir };
  const cli = (args, extraOpts = {}) =>
    run(bin, args, {
      cwd: projectDir,
      env: childEnv,
      ...extraOpts,
    });

  process.stdout.write('test:package: running the installed CLI\n');
  const version = cli(['--version']);
  check(
    '--version prints the package version and exits 0',
    version.status === 0 && version.stdout.trim() === pkg.version,
    `exit ${String(version.status)}, stdout ${JSON.stringify(version.stdout.trim())}`,
  );

  const budgetMissing = cli(['budget', '--config', 'missing-wicket.yaml']);
  check(
    'budget with missing config exits 2 and writes zero bytes to stdout',
    budgetMissing.status === 2 &&
      budgetMissing.stderr.includes('mcp-wicket budget:') &&
      budgetMissing.stdout.length === 0,
    `exit ${String(budgetMissing.status)}`,
  );

  // Tiny self-contained JSON-RPC stdio MCP server to verify bundled o200k_base tokenizer in packed tarball.
  const tinyMcpScript = join(projectDir, 'tiny-mcp.mjs');
  writeFileSync(
    tinyMcpScript,
    [
      "import { createInterface } from 'node:readline';",
      'const rl = createInterface({ input: process.stdin });',
      'rl.on("line", (line) => {',
      '  const msg = JSON.parse(line);',
      '  if (msg.method === "initialize") {',
      '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "tiny", version: "1.0.0" } } }) + "\\n");',
      '  } else if (msg.method === "tools/list") {',
      '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "ping", description: "Return pong.", inputSchema: { type: "object", properties: {} } }] } }) + "\\n");',
      '  }',
      '});',
      '',
    ].join('\n'),
  );
  const budgetConfig = join(projectDir, 'budget-wicket.yaml');
  writeFileSync(
    budgetConfig,
    [
      'version: 1',
      'surface:',
      '  mode: search',
      'servers:',
      '  tiny:',
      '    transport: stdio',
      `    command: ${JSON.stringify(process.execPath)}`,
      `    args: [${JSON.stringify(tinyMcpScript)}]`,
      '',
    ].join('\n'),
  );
  const budgetRun = cli(['budget', '--config', budgetConfig, '--calls', '1', '--by-tool', '--json']);
  let budgetOk = false;
  if (budgetRun.status === 0) {
    try {
      const parsed = JSON.parse(budgetRun.stdout);
      budgetOk =
        parsed.schemaVersion === 1 &&
        parsed.tokenizer === 'o200k_base' &&
        parsed.totals?.tools === 1 &&
        parsed.comparisons?.vsEager?.atStart?.costsMore === true &&
        Array.isArray(parsed.byTool) &&
        parsed.byTool.length === 1;
    } catch {
      budgetOk = false;
    }
  }
  check(
    'budget measures live stdio server with bundled o200k_base tokenizer and reports extra cost honestly',
    budgetOk,
    `exit ${String(budgetRun.status)}, stderr=${budgetRun.stderr.trim().slice(0, 200)}`,
  );

  const budgetFailOver = cli(['budget', '--config', budgetConfig, '--fail-over', '1']);
  check(
    'budget --fail-over exits 1 when start cost exceeds threshold',
    budgetFailOver.status === 1 && budgetFailOver.stdout.includes('o200k_base'),
    `exit ${String(budgetFailOver.status)}`,
  );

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
    [
      'version: 1',
      'servers:',
      '  demo:',
      '    transport: stdio',
      '    command: node',
      '    args: ["demo.js"]',
      'rules:',
      '  - id: demo-allow',
      '    effect: allow',
      '    tools: ["demo.ping", "demo.query"]',
      '  - id: demo-sql-read-only',
      '    effect: require',
      '    tools: ["demo.query"]',
      '    when:',
      '      - path: sql',
      '        sql: { dialect: postgres, mode: read_only }',
      '',
    ].join('\n'),
  );
  const testTrace = cli(['test', '--config', smokeConfig, '--tool', 'demo.ping', '--args', '{}', '--json']);
  check(
    'test --tool evaluates offline and emits JSON with schemaVersion',
    testTrace.status === 0 && testTrace.stdout.includes('"schemaVersion": 1') && testTrace.stdout.includes('"allow"'),
    `exit ${String(testTrace.status)}`,
  );

  const sqlAllow = cli([
    'test',
    '--config',
    smokeConfig,
    '--tool',
    'demo.query',
    '--args',
    '{"sql":"SELECT 1"}',
    '--json',
  ]);
  const sqlDeny = cli([
    'test',
    '--config',
    smokeConfig,
    '--tool',
    'demo.query',
    '--args',
    '{"sql":"DELETE FROM users"}',
    '--json',
  ]);
  check(
    'bundled dist/sql-worker.js evaluates PostgreSQL AST rules in packed tarball',
    sqlAllow.status === 0 &&
      sqlAllow.stdout.includes('"decision": "allow"') &&
      sqlDeny.status === 0 &&
      sqlDeny.stdout.includes('"decision": "deny"'),
    `allow=${String(sqlAllow.status)}, deny=${String(sqlDeny.status)}`,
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

  const lockMissing = cli(['lock', '--config', 'missing-wicket.yaml']);
  check(
    'lock with missing config exits 2 and writes zero bytes to stdout',
    lockMissing.status === 2 && lockMissing.stderr.includes('mcp-wicket lock:') && lockMissing.stdout.length === 0,
    `exit ${String(lockMissing.status)}`,
  );

  const serveMissingConfig = cli(['serve', '--config', 'missing-wicket.yaml']);
  check(
    'serve with missing config exits 2 and writes zero bytes to stdout',
    serveMissingConfig.status === 2 &&
      serveMissingConfig.stderr.includes('mcp-wicket serve:') &&
      serveMissingConfig.stdout.length === 0,
    `exit ${String(serveMissingConfig.status)}`,
  );

  const serveMissingLock = cli(['serve', '--config', smokeConfig]);
  check(
    'serve with missing lockfile exits 4 and writes zero bytes to stdout',
    serveMissingLock.status === 4 &&
      serveMissingLock.stderr.includes('mcp-wicket lock') &&
      serveMissingLock.stdout.length === 0,
    `exit ${String(serveMissingLock.status)}`,
  );

  // Real stdio MCP handshake (initialize + tools/list) against the installed tarball (design 8.2).
  // End stdin only after receiving JSON-RPC responses for id 1 and id 2 to avoid stdin-EOF races.
  const serveLockfile = join(projectDir, 'wicket.lock.json');
  writeFileSync(serveLockfile, `${JSON.stringify({ lockfileVersion: 1, servers: {} }, null, 2)}\n`);
  const handshake = await runServeHandshake(bin, ['serve', '--config', smokeConfig], {
    cwd: projectDir,
    env: childEnv,
    timeoutMs: 15_000,
  });
  check(
    'installed serve completes stdio MCP handshake + tools/list with pure JSON-RPC on stdout',
    handshake.status === 0 && handshake.allJsonRpc && handshake.sawInitializeResult && handshake.sawSearchMetaTool,
    `exit ${String(handshake.status)}, lines=${String(handshake.lines)}, init=${String(handshake.sawInitializeResult)}, tools=${String(handshake.sawSearchMetaTool)}`,
  );

  const unknownOption = cli(['lock', '--no-such-option']);
  check('an unknown option exits 2', unknownOption.status === 2, `exit ${String(unknownOption.status)}`);
  const unknownCommand = cli(['no-such-command']);
  check('an unknown command exits 2', unknownCommand.status === 2, `exit ${String(unknownCommand.status)}`);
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
