/**
 * Unit and integration tests for `mcp-wicket budget` (src/cli/budget.ts, Milestone A6).
 *
 * Uses strict HOME + XDG_STATE_HOME temp isolation in every test and verifies:
 * - Usage and config validation (exit 2)
 * - Small stdio server (basic-stdio.ts) showing honest extra cost, --calls 0 / 3, --by-tool, --json
 * - Large paginated stdio server (large-catalog.ts, 150 tools) showing large eager savings and lookup overhead
 * - --fail-over pass (exit 0) and fail (exit 1) against start cost of configured surface (search vs direct)
 * - Policy unconditional deny hiding tools from direct surface
 * - HTTP server (basic-http.ts) and HTTP 401 auth-wall (exit 3)
 * - Secret redaction on stderr/stdout (fake secret built at runtime) and terminal control-char escaping
 */
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, describe, expect, it } from 'vitest';

import type { BudgetReport } from '../../../src/budget/index.ts';
import { NATIVE_DEFERRAL_ADVICE } from '../../../src/budget/index.ts';
import { runBudget } from '../../../src/cli/budget.ts';
import { fakeCommandIo } from '../../fakes/index.ts';

const BASIC_STDIO = fileURLToPath(new URL('../../fixtures/servers/basic-stdio.ts', import.meta.url));
const BASIC_HTTP = fileURLToPath(new URL('../../fixtures/servers/basic-http.ts', import.meta.url));
const AUTH_WALL = fileURLToPath(new URL('../../fixtures/servers/auth-wall.ts', import.meta.url));
const LARGE_CATALOG = fileURLToPath(new URL('../../fixtures/servers/large-catalog.ts', import.meta.url));

const temps: string[] = [];
const spawnedServers: ChildProcess[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  temps.push(dir);
  return dir;
}

function writeConfig(dir: string, yaml: string): string {
  const path = join(dir, 'wicket.yaml');
  writeFileSync(path, yaml, 'utf8');
  return path;
}

function isolatedEnv(dir: string, extra: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  return {
    ...process.env,
    HOME: dir,
    XDG_STATE_HOME: join(dir, 'state'),
    NO_COLOR: '1',
    ...extra,
  };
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

describe('runBudget validation', () => {
  it('returns 2 for invalid options or missing config with zero stdout', async () => {
    const ioBadCalls = fakeCommandIo();
    expect(await runBudget({ config: 'wicket.yaml', calls: -1 }, ioBadCalls)).toBe(2);
    expect(ioBadCalls.err.join('')).toContain('--calls');
    expect(ioBadCalls.out).toEqual([]);

    const ioBadFailOver = fakeCommandIo();
    expect(await runBudget({ config: 'wicket.yaml', failOver: -5 }, ioBadFailOver)).toBe(2);
    expect(ioBadFailOver.err.join('')).toContain('--fail-over');
    expect(ioBadFailOver.out).toEqual([]);

    const ioMissing = fakeCommandIo();
    expect(await runBudget({ config: 'does-not-exist.yaml' }, ioMissing)).toBe(2);
    expect(ioMissing.err.join('')).toContain('mcp-wicket budget:');
    expect(ioMissing.out).toEqual([]);
  });
});

describe('runBudget against live stdio and HTTP fixtures', () => {
  it('measures basic-stdio with --calls 3, --calls 0, --by-tool, --json, and --fail-over on search and direct surfaces', async () => {
    const dir = makeTempDir('wicket-budget-basic-');
    const stateDir = join(dir, 'state');
    const searchConfig = writeConfig(
      dir,
      [
        'version: 1',
        'surface:',
        '  mode: search',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}]`,
        '    summary: Basic demo tools',
        '',
      ].join('\n'),
    );

    const ioJson = fakeCommandIo(isolatedEnv(dir));
    const exitJson = await runBudget({ config: searchConfig, calls: 3, byTool: true, json: true }, ioJson, {
      paths: { cwd: dir, home: dir, stateDir },
    });
    expect(exitJson).toBe(0);
    const report = JSON.parse(ioJson.out.join('')) as BudgetReport;
    expect(report.schemaVersion).toBe(1);
    expect(report.ok).toBe(true);
    expect(report.tokenizer).toBe('o200k_base');
    expect(report.configuredSurface).toBe('search');
    expect(report.calls).toBe(3);
    expect(report.totals.tools).toBe(6);
    expect(report.byTool).toHaveLength(6);
    expect(report.surfaces.wicketSearch.configured).toBe(true);
    expect(report.surfaces.wicketSearch.atStart).toBeGreaterThan(report.surfaces.eager.atStart);
    expect(report.comparisons.vsEager.atStart.costsMore).toBe(true);
    expect(report.notes).toContain(NATIVE_DEFERRAL_ADVICE);

    // Human output with --calls 0 shows zero lookup overhead and honest extra cost.
    const ioHuman = fakeCommandIo(isolatedEnv(dir));
    const exitHuman = await runBudget({ config: searchConfig, calls: 0, byTool: true }, ioHuman, {
      paths: { cwd: dir, home: dir, stateDir },
    });
    expect(exitHuman).toBe(0);
    const humanOut = ioHuman.out.join('');
    expect(humanOut).toContain('Tool-definition cost, o200k_base tokens');
    expect(humanOut).toContain('AFTER 0 TOOL LOOKUPS');
    expect(humanOut).toContain('Client-native deferral (est.)');
    expect(humanOut).toContain('costs ');
    expect(humanOut).toContain(NATIVE_DEFERRAL_ADVICE);
    expect(humanOut).toContain('BY TOOL (EAGER TOKENS)');

    // --fail-over boundary: exact search start cost passes (exit 0); one under fails (exit 1).
    const searchStart = report.surfaces.wicketSearch.atStart;
    const ioPass = fakeCommandIo(isolatedEnv(dir));
    expect(
      await runBudget({ config: searchConfig, calls: 3, failOver: searchStart, json: true }, ioPass, {
        paths: { cwd: dir, home: dir, stateDir },
      }),
    ).toBe(0);

    const ioFail = fakeCommandIo(isolatedEnv(dir));
    expect(
      await runBudget({ config: searchConfig, calls: 3, failOver: searchStart - 1 }, ioFail, {
        paths: { cwd: dir, home: dir, stateDir },
      }),
    ).toBe(1);
    expect(ioFail.err.join('')).toContain('exceeds --fail-over');
    expect(ioFail.out.join('')).toContain('Threshold (--fail-over');

    // Direct surface with an unconditional deny rule reduces direct exposed count and uses direct start cost for --fail-over.
    const directConfig = writeConfig(
      dir,
      [
        'version: 1',
        'surface:',
        '  mode: direct',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}]`,
        'rules:',
        '  - id: block-fail',
        '    effect: deny',
        '    tools: ["demo.fail"]',
        '',
      ].join('\n'),
    );

    const ioDirect = fakeCommandIo(isolatedEnv(dir));
    expect(
      await runBudget({ config: directConfig, calls: 3, json: true }, ioDirect, {
        paths: { cwd: dir, home: dir, stateDir },
      }),
    ).toBe(0);
    const directReport = JSON.parse(ioDirect.out.join('')) as BudgetReport;
    expect(directReport.configuredSurface).toBe('direct');
    expect(directReport.surfaces.wicketDirect.configured).toBe(true);
    expect(directReport.surfaces.wicketDirect.hiddenDeniedToolCount).toBe(1);
    expect(directReport.surfaces.wicketDirect.exposedToolCount).toBe(5);

    const ioDirectFail = fakeCommandIo(isolatedEnv(dir));
    expect(
      await runBudget(
        { config: directConfig, failOver: directReport.surfaces.wicketDirect.atStart - 1, json: true },
        ioDirectFail,
        { paths: { cwd: dir, home: dir, stateDir } },
      ),
    ).toBe(1);
    const directFailReport = JSON.parse(ioDirectFail.out.join('')) as BudgetReport;
    expect(directFailReport.failOver?.surface).toBe('direct');
    expect(directFailReport.failOver?.exceeded).toBe(true);
  });

  it('measures the 150-tool paginated large-catalog stdio fixture with meaningful eager savings', async () => {
    const dir = makeTempDir('wicket-budget-large-');
    const stateDir = join(dir, 'state');
    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'surface:',
        '  mode: search',
        'servers:',
        '  catalog:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(LARGE_CATALOG)}]`,
        '    summary: Large 150-tool catalog fixture',
        '',
      ].join('\n'),
    );

    const io = fakeCommandIo(isolatedEnv(dir));
    const exit = await runBudget({ config: configPath, calls: 3, json: true }, io, {
      paths: { cwd: dir, home: dir, stateDir },
    });
    expect(exit).toBe(0);

    const report = JSON.parse(io.out.join('')) as BudgetReport;
    expect(report.totals.tools).toBe(150);
    expect(report.surfaces.eager.atStart).toBeGreaterThan(8_000);
    expect(report.surfaces.wicketSearch.atStart).toBeLessThan(900);
    expect(report.surfaces.wicketSearch.lookupOverhead).toBeGreaterThan(0);
    expect(report.comparisons.vsEager.atStart.costsMore).toBe(false);
    expect(report.comparisons.vsEager.atStart.savedPercent).toBeGreaterThan(85);
    expect(report.comparisons.vsEager.afterCalls.costsMore).toBe(false);
    expect(report.comparisons.vsEager.afterCalls.savedPercent).toBeGreaterThan(70);
  });

  it('measures HTTP servers and returns exit 3 on auth-wall 401', async () => {
    const dir = makeTempDir('wicket-budget-http-');
    const stateDir = join(dir, 'state');

    const httpSrv = await startHttpFixture(BASIC_HTTP);
    const httpConfig = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  remote:',
        '    transport: http',
        `    url: "http://127.0.0.1:${String(httpSrv.port)}/mcp"`,
        '',
      ].join('\n'),
    );

    const ioHttp = fakeCommandIo(isolatedEnv(dir));
    expect(
      await runBudget({ config: httpConfig, json: true }, ioHttp, { paths: { cwd: dir, home: dir, stateDir } }),
    ).toBe(0);
    const httpReport = JSON.parse(ioHttp.out.join('')) as BudgetReport;
    expect(httpReport.totals.tools).toBeGreaterThan(0);

    const authSrv = await startHttpFixture(AUTH_WALL);
    const authConfig = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  locked:',
        '    transport: http',
        `    url: "http://127.0.0.1:${String(authSrv.port)}/mcp"`,
        '',
      ].join('\n'),
    );

    const ioAuth = fakeCommandIo(isolatedEnv(dir));
    expect(
      await runBudget({ config: authConfig, json: true }, ioAuth, { paths: { cwd: dir, home: dir, stateDir } }),
    ).toBe(3);
    expect(ioAuth.err.join('')).toContain('requires authentication');
    const authPayload = JSON.parse(ioAuth.out.join('')) as {
      schemaVersion: number;
      ok: boolean;
      errors: readonly { code: string }[];
    };
    expect(authPayload.schemaVersion).toBe(1);
    expect(authPayload.ok).toBe(false);
    expect(authPayload.errors[0]?.code).toBe('UPSTREAM_AUTH_REQUIRED');
  });

  it('redacts configured secrets on stderr and escapes control characters in human output', async () => {
    const dir = makeTempDir('wicket-budget-sec-');
    const stateDir = join(dir, 'state');
    // Build fake secret at runtime so no realistic secret literal is committed.
    const fakeToken = ['budget', 'canary', 'secret', '9a8b7c6d5e'].join('_');

    // Failing stdio command whose error/args could mention the configured secret.
    const failConfig = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  broken:',
        '    transport: stdio',
        '    command: "/nonexistent/wicket-budget-binary"',
        '    args: ["--token", "${BUDGET_API_TOKEN}"]',
        '    env:',
        '      BUDGET_API_TOKEN: "${BUDGET_API_TOKEN}"',
        '',
      ].join('\n'),
    );

    const ioFail = fakeCommandIo(isolatedEnv(dir, { BUDGET_API_TOKEN: fakeToken }));
    const exitFail = await runBudget({ config: failConfig }, ioFail, { paths: { cwd: dir, home: dir, stateDir } });
    expect(exitFail).toBe(3);
    expect(ioFail.err.join('')).not.toContain(fakeToken);
    expect(ioFail.out.join('')).not.toContain(fakeToken);

    // Custom tiny stdio server returning a tool name with ANSI escape and bidi override.
    const ansiServer = join(dir, 'ansi-server.mjs');
    writeFileSync(
      ansiServer,
      [
        "import { createInterface } from 'node:readline';",
        'const rl = createInterface({ input: process.stdin });',
        'rl.on("line", (line) => {',
        '  const msg = JSON.parse(line);',
        '  if (msg.method === "initialize") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "ansi", version: "1.0.0" } } }) + "\\n");',
        '  } else if (msg.method === "tools/list") {',
        '    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "evil\\u001b[31m\\u202etool", description: "Has control chars.", inputSchema: { type: "object", properties: {} } }] } }) + "\\n");',
        '  }',
        '});',
        '',
      ].join('\n'),
      'utf8',
    );
    const ansiConfig = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  ansi:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(ansiServer)}]`,
        '',
      ].join('\n'),
    );

    const ioAnsi = fakeCommandIo(isolatedEnv(dir));
    const exitAnsi = await runBudget({ config: ansiConfig, byTool: true }, ioAnsi, {
      paths: { cwd: dir, home: dir, stateDir },
    });
    expect(exitAnsi).toBe(0);
    const human = ioAnsi.out.join('');
    expect(human).not.toContain('\u001b');
    expect(human).not.toContain('\u202e');
    expect(human).toContain('\\u001b');
    expect(human).toContain('\\u202e');
  });
});
