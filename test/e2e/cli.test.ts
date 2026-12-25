/**
 * End-to-end checks of the built CLI (design 8.2), plus an SDK client
 * handshake against the basic-stdio fixture. The handshake proves that the
 * fixture and the client setup work. It does not go through the wicket proxy,
 * which arrives with `serve` in A4.
 */
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';

import { BIN, ensureBuilt, runCli } from '../helpers/built-cli.ts';

const BASIC_STDIO = fileURLToPath(new URL('../fixtures/servers/basic-stdio.ts', import.meta.url));
const temps: string[] = [];

function runCliWithEnv(args: readonly string[], env: Record<string, string | undefined>, cwd: string) {
  return new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
    const child = spawn(process.execPath, [BIN, ...args], {
      cwd,
      env: { ...process.env, NO_COLOR: '1', ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout.on('data', (chunk: Buffer) => out.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => err.push(chunk));
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`mcp-wicket ${args.join(' ')} timed out`));
    }, 30_000);
    child.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({
        code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
    child.stdin.end();
  });
}

afterEach(() => {
  while (temps.length > 0) {
    const dir = temps.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

beforeAll(() => {
  ensureBuilt();
}, 120_000);

const PACKAGE_VERSION = (
  JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8')) as { version: string }
).version;

describe('built CLI', () => {
  it('--version prints the package version and exits 0', async () => {
    const result = await runCli(['--version']);
    expect(result.code).toBe(0);
    expect(result.stdout.toString('utf8').trim()).toBe(PACKAGE_VERSION);
  });

  it('init without --from or --restore exits 2 with a helpful usage error on stderr', async () => {
    const result = await runCli(['init']);
    expect(result.code).toBe(2);
    expect(result.stdout.length).toBe(0);
    expect(result.stderr).toContain('mcp-wicket init:');
    expect(result.stderr).toContain('--from');
  });

  it('test without --suite or --tool exits 2 with a helpful usage error on stderr', async () => {
    const result = await runCli(['test']);
    expect(result.code).toBe(2);
    expect(result.stdout.length).toBe(0);
    expect(result.stderr).toContain('mcp-wicket test:');
    expect(result.stderr).toContain('--suite');
  });

  it('audit with a missing config exits 2 with a helpful error on stderr', async () => {
    const result = await runCli(['audit', '--config', 'nonexistent-wicket.yaml']);
    expect(result.code).toBe(2);
    expect(result.stdout.length).toBe(0);
    expect(result.stderr).toContain('mcp-wicket audit:');
  });

  it('lock with a missing config exits 2 with a helpful error on stderr', async () => {
    const result = await runCli(['lock', '--config', 'nonexistent-wicket.yaml']);
    expect(result.code).toBe(2);
    expect(result.stdout.length).toBe(0);
    expect(result.stderr).toContain('mcp-wicket lock:');
  });

  it('budget with a missing config exits 2 with a helpful error on stderr', async () => {
    const result = await runCli(['budget', '--config', 'nonexistent-wicket.yaml']);
    expect(result.code).toBe(2);
    expect(result.stdout.length).toBe(0);
    expect(result.stderr).toContain('mcp-wicket budget:');
  });

  it('budget measures a live stdio server, emits JSON with schemaVersion 1, and enforces --fail-over', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'wicket-e2e-budget-'));
    temps.push(dir);
    const stateDir = join(dir, 'state');
    const configPath = join(dir, 'wicket.yaml');
    writeFileSync(
      configPath,
      [
        'version: 1',
        'surface:',
        '  mode: search',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}]`,
        '',
      ].join('\n'),
      'utf8',
    );

    const env = { HOME: dir, XDG_STATE_HOME: stateDir };
    const pass = await runCliWithEnv(
      ['budget', '--config', configPath, '--calls', '3', '--by-tool', '--json'],
      env,
      dir,
    );
    expect(pass.code).toBe(0);
    const parsed = JSON.parse(pass.stdout) as {
      schemaVersion: number;
      tokenizer: string;
      configuredSurface: string;
      totals: { tools: number; eagerTokens: number };
      byTool: readonly unknown[];
    };
    expect(parsed.schemaVersion).toBe(1);
    expect(parsed.tokenizer).toBe('o200k_base');
    expect(parsed.configuredSurface).toBe('search');
    expect(parsed.totals.tools).toBe(6);
    expect(parsed.totals.eagerTokens).toBeGreaterThan(0);
    expect(parsed.byTool).toHaveLength(6);

    const fail = await runCliWithEnv(['budget', '--config', configPath, '--fail-over', '1', '--json'], env, dir);
    expect(fail.code).toBe(1);
    const failedReport = JSON.parse(fail.stdout) as { ok: boolean; failOver: { exceeded: boolean } };
    expect(failedReport.ok).toBe(false);
    expect(failedReport.failOver.exceeded).toBe(true);
  });

  it('no command prints help to stderr and exits 2', async () => {
    const result = await runCli([]);
    expect(result.code).toBe(2);
    expect(result.stdout.length).toBe(0);
    expect(result.stderr).toContain('Usage: mcp-wicket');
  });

  it('serve with missing config exits 2 and leaves stdout empty', async () => {
    const result = await runCli(['serve', '--config', 'nonexistent-wicket.yaml']);
    expect(result.code).toBe(2);
    expect(result.stdout.length).toBe(0);
    expect(result.stderr).toContain('mcp-wicket serve:');
  });
});

describe('basic-stdio fixture with the SDK client', () => {
  it('lists tools and calls add', async () => {
    const client = new Client({ name: 'wicket-e2e', version: '0.0.0' }, { versionNegotiation: { mode: 'legacy' } });
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [BASIC_STDIO],
      stderr: 'pipe',
    });
    await client.connect(transport);
    try {
      const tools = await client.listTools();
      expect(tools.tools.map((tool) => tool.name)).toContain('echo');
      const result = await client.callTool({ name: 'add', arguments: { a: 2, b: 3 } });
      expect(result.structuredContent).toEqual({ sum: 5 });
    } finally {
      await client.close();
    }
  });
});
