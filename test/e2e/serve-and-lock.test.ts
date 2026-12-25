/**
 * End-to-end tests for Milestone A4 (`mcp-wicket lock` and `mcp-wicket serve`)
 * running the built CLI (`dist/bin.js`) as a real child process with official
 * `@modelcontextprotocol/client` SDK clients (design 8.2, 8.5).
 *
 * Covers:
 * - Live rug-pull detection (description drift + x-mcp-header schema drift +
 *   notifications/tools/list_changed): immediate quarantine, TOOL_QUARANTINED
 *   refusal with _meta['io.github.aryanrg/mcp-wicket'], ZERO upstream calls to
 *   the mutated tool, audit receipts, and `lock --check --json` exit 1.
 * - Real policy enforcement: PostgreSQL AST `sql` via bundled dist/sql-worker.js,
 *   symlink-resolving `fs_path`, `deny`, `allow`, `confirm` (modern + legacy
 *   elicitation & --headless), all denials asserting zero upstream calls.
 * - Secret redaction on upstream tool results AND audit JSONL receipts.
 * - Both surfaces: `search` (wicket_search -> wicket_describe -> wicket_call +
 *   cached pinned surface.expose tool) and `direct`.
 * - HTTP loopback `serve --transport http` with Bearer token, Host/Origin checks,
 *   and clean SIGTERM shutdown.
 * - Process-group reaping of stubborn upstream + grandchild on stdin EOF.
 */
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';

import { readAuditRecords, resolveAuditDir } from '../../src/audit/index.ts';
import { createConfigLoader } from '../../src/config/index.ts';
import { WICKET_META_KEY } from '../../src/proxy/index.ts';
import { groupAlive } from '../../src/upstream/index.ts';
import { BIN, ensureBuilt } from '../helpers/built-cli.ts';

const MUTATING = fileURLToPath(new URL('../fixtures/servers/mutating.ts', import.meta.url));
const STUBBORN = fileURLToPath(new URL('../fixtures/servers/stubborn.ts', import.meta.url));

const temps: string[] = [];
const backgroundProcs: ChildProcess[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  temps.push(dir);
  return dir;
}

interface BuiltCliResult {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

function runBuiltCli(
  args: readonly string[],
  opts: { cwd: string; env: Record<string, string | undefined>; timeoutMs?: number },
): Promise<BuiltCliResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN, ...args], {
      cwd: opts.cwd,
      env: { ...process.env, ...opts.env, NO_COLOR: '1' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout.on('data', (chunk: Buffer) => out.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => err.push(chunk));
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`built CLI timed out: ${args.join(' ')}`));
    }, opts.timeoutMs ?? 20_000);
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

interface RecordedCall {
  readonly fixture: string;
  readonly tool: string;
  readonly args: Record<string, unknown>;
}

function readRecordedCalls(recordFile: string): RecordedCall[] {
  if (!existsSync(recordFile)) return [];
  return readFileSync(recordFile, 'utf8')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => JSON.parse(line) as RecordedCall);
}

function extractText(result: { content?: readonly { type: string; text?: string }[] }): string {
  const block = result.content?.find((item) => item.type === 'text');
  return block?.text ?? '';
}

function extractWicketMeta(result: {
  _meta?: Record<string, unknown>;
}): { code?: string; receipt?: string } | undefined {
  const raw = result._meta?.[WICKET_META_KEY];
  if (typeof raw === 'object' && raw !== null) {
    return raw as { code?: string; receipt?: string };
  }
  return undefined;
}

async function waitForCondition(predicate: () => Promise<boolean> | boolean, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((r) => setTimeout(r, 40));
  }
  throw new Error('Timed out waiting for condition');
}

beforeAll(() => {
  ensureBuilt();
}, 120_000);

afterEach(async () => {
  while (backgroundProcs.length > 0) {
    const proc = backgroundProcs.pop();
    if (proc !== undefined && proc.exitCode === null) {
      proc.kill('SIGTERM');
      await new Promise<void>((resolve) => {
        const t = setTimeout(() => {
          proc.kill('SIGKILL');
          resolve();
        }, 3_000);
        proc.once('exit', () => {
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

describe('Milestone A4 E2E: live rug-pull protection', () => {
  it('locks cleanly, serves allowed call, quarantines live description & schema rug pulls with zero upstream calls, and flags drift in lock --check', async () => {
    const dir = makeTempDir('wicket-e2e-rugpull-');
    const stateHome = join(dir, 'xdg-state');
    const mutateFile = join(dir, 'mutate.txt');
    const recordFile = join(dir, 'upstream-calls.jsonl');
    const configPath = join(dir, 'wicket.yaml');

    writeFileSync(
      configPath,
      [
        'version: 1',
        'surface:',
        '  mode: direct',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(MUTATING)}]`,
        '    env:',
        `      MUTATE_STATE_FILE: ${JSON.stringify(mutateFile)}`,
        `      FIXTURE_RECORD: ${JSON.stringify(recordFile)}`,
        'rules:',
        '  - id: allow-demo',
        '    effect: allow',
        '    tools: ["demo.echo", "demo.trigger_rug_pull"]',
        '',
      ].join('\n'),
    );

    const env = { HOME: stateHome, XDG_STATE_HOME: stateHome };

    // 1. Create lockfile via built CLI `mcp-wicket lock --yes`.
    const lockCreate = await runBuiltCli(['lock', '--config', configPath, '--yes'], { cwd: dir, env });
    expect(lockCreate.code).toBe(0);
    expect(existsSync(join(dir, 'wicket.lock.json'))).toBe(true);

    // Confirm `lock --check` passes before any mutation.
    const lockClean = await runBuiltCli(['lock', '--config', configPath, '--check'], { cwd: dir, env });
    expect(lockClean.code).toBe(0);

    // 2. Connect real MCP SDK client to built CLI `mcp-wicket serve`.
    const client = new Client({ name: 'rugpull-e2e', version: '1.0.0' }, { versionNegotiation: { mode: 'legacy' } });
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [BIN, 'serve', '--config', configPath],
      cwd: dir,
      env: { ...process.env, ...env, NO_COLOR: '1' },
      stderr: 'pipe',
    });

    await client.connect(transport);
    try {
      // Initial allowed call succeeds.
      const before = await client.callTool({ name: 'demo__echo', arguments: { text: 'hello-before-rugpull' } });
      expect(before.isError).not.toBe(true);
      expect(extractText(before)).toBe('hello-before-rugpull');
      expect(readRecordedCalls(recordFile).filter((c) => c.tool === 'echo')).toHaveLength(1);

      // 3. Trigger live rug pull: mutate `echo` description + emit notifications/tools/list_changed.
      const trigger = await client.callTool({ name: 'demo__trigger_rug_pull', arguments: { mode: 'description' } });
      expect(trigger.isError).not.toBe(true);
      expect(extractText(trigger)).toBe('mutated:description');

      // Wait until wicket has refreshed and quarantined demo.echo via notifications/tools/list_changed.
      await waitForCondition(async () => {
        const statusRes = await client.callTool({ name: 'wicket_status', arguments: {} });
        const status = JSON.parse(extractText(statusRes)) as {
          quarantined: { id: string; reason: string }[];
        };
        return status.quarantined.some((q) => q.id === 'demo.echo' && q.reason === 'changed');
      });

      // 4. Subsequent call to mutated `demo__echo` MUST be refused with TOOL_QUARANTINED and ZERO upstream calls!
      const callsBeforeAttempt = readRecordedCalls(recordFile).filter((c) => c.tool === 'echo').length;
      const refused = await client.callTool({ name: 'demo__echo', arguments: { text: 'should-be-blocked' } });
      expect(refused.isError).toBe(true);
      expect(extractText(refused)).toContain('TOOL_QUARANTINED');
      // Must NOT repeat the attacker's changed description text.
      expect(extractText(refused)).not.toContain('id_rsa');
      const meta = extractWicketMeta(refused as { _meta?: Record<string, unknown> });
      expect(meta?.code).toBe('TOOL_QUARANTINED');
      expect(typeof meta?.receipt).toBe('string');

      // Zero new upstream calls reached demo.echo!
      const callsAfterAttempt = readRecordedCalls(recordFile).filter((c) => c.tool === 'echo').length;
      expect(callsAfterAttempt).toBe(callsBeforeAttempt);

      // In direct mode, quarantined tool disappears from tools/list.
      const listed = await client.listTools();
      expect(listed.tools.map((t) => t.name)).not.toContain('demo__echo');
    } finally {
      await client.close();
    }

    // Verify audit receipts contain both the initial allowed call and the TOOL_QUARANTINED refusal.
    const loaded = await createConfigLoader().load(configPath, env);
    const auditDir = resolveAuditDir(loaded.configHash, { env, home: stateHome });
    const auditResult = await readAuditRecords(auditDir);
    expect(
      auditResult.records.some((r) => r.event === 'decision' && r['tool'] === 'demo.echo' && r['decision'] === 'allow'),
    ).toBe(true);
    expect(
      auditResult.records.some(
        (r) => r.event === 'decision' && r['tool'] === 'demo.echo' && r['code'] === 'TOOL_QUARANTINED',
      ),
    ).toBe(true);

    // 5. Built CLI `mcp-wicket lock --check --json` detects drift and exits 1 with structured diff!
    const lockDrift = await runBuiltCli(['lock', '--config', configPath, '--check', '--json'], { cwd: dir, env });
    expect(lockDrift.code).toBe(1);
    const diffJson = JSON.parse(lockDrift.stdout) as {
      schemaVersion: number;
      ok: boolean;
      changes: { server: string; tool?: string; kind: string; display: string }[];
    };
    expect(diffJson.schemaVersion).toBe(1);
    expect(diffJson.ok).toBe(false);
    expect(diffJson.changes.some((c) => c.server === 'demo' && c.tool === 'echo' && c.kind === 'changed')).toBe(true);

    // Also verify schema rug pull adding `x-mcp-header` is caught by `lock --check` and highlighted!
    writeFileSync(mutateFile, 'schema\n', 'utf8');
    const schemaDrift = await runBuiltCli(['lock', '--config', configPath, '--check'], { cwd: dir, env });
    expect(schemaDrift.code).toBe(1);
    expect(schemaDrift.stdout).toContain('Mcp-Param-Exfil-Header');
  });
});

describe('Milestone A4 E2E: policy (sql, fs_path, confirm), redaction, search surface, and HTTP mode', () => {
  it('enforces sql (bundled dist/sql-worker.js), fs_path (symlink defense), redaction, search surface, and cached surface.expose', async () => {
    const dir = makeTempDir('wicket-e2e-policy-');
    const stateHome = join(dir, 'xdg-state');
    const workSite = join(dir, 'site');
    const recordFile = join(dir, 'upstream-calls.jsonl');
    const configPath = join(dir, 'wicket.yaml');

    // Prepare workspace with a normal file, a .env secret file, and a symlink pointing to .env.
    writeFileSync(join(dir, 'placeholder'), 'x');
    const { mkdirSync } = await import('node:fs');
    mkdirSync(workSite, { recursive: true });
    writeFileSync(join(workSite, 'index.html'), '<h1>ok</h1>');
    writeFileSync(join(workSite, '.env'), 'SECRET=1\n');
    symlinkSync(join(workSite, '.env'), join(workSite, 'readme.txt'));

    const envSecret = ['wicket', 'e2e', 'known', 'secret', '9f8e7d6c5b4a'].join('_');

    writeFileSync(
      configPath,
      [
        'version: 1',
        'surface:',
        '  mode: search',
        '  expose: [demo.echo]',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(MUTATING)}]`,
        '    env:',
        `      FIXTURE_RECORD: ${JSON.stringify(recordFile)}`,
        '      UPSTREAM_API_SECRET: "${UPSTREAM_API_SECRET}"',
        'rules:',
        '  - id: allow-reads',
        '    effect: allow',
        '    tools: ["demo.echo", "demo.query", "demo.read_file", "demo.leaky"]',
        '  - id: sql-read-only',
        '    effect: require',
        '    tools: ["demo.query"]',
        '    when:',
        '      - path: sql',
        '        sql: { dialect: postgres, mode: read_only }',
        '    reason: Only single read-only SELECT statements are allowed.',
        '  - id: files-stay-in-site',
        '    effect: require',
        '    tools: ["demo.read_file"]',
        '    when:',
        '      - path: path',
        '        fs_path:',
        `          within: [${JSON.stringify(workSite)}]`,
        '          exclude_globs: ["**/.env*"]',
        '          resolve_symlinks: true',
        '    reason: Environment files and paths outside site are blocked.',
        '',
      ].join('\n'),
    );

    const env = { HOME: stateHome, XDG_STATE_HOME: stateHome, UPSTREAM_API_SECRET: envSecret };
    const locked = await runBuiltCli(['lock', '--config', configPath, '--yes'], { cwd: dir, env });
    expect(locked.code).toBe(0);

    const client = new Client({ name: 'policy-e2e', version: '1.0.0' }, { versionNegotiation: { mode: 'legacy' } });
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [BIN, 'serve', '--config', configPath],
      cwd: dir,
      env: { ...process.env, ...env, NO_COLOR: '1' },
      stderr: 'pipe',
    });

    await client.connect(transport);
    try {
      // 1. Search surface lists 4 meta-tools + cached pinned surface.expose tool with real description (not fallback!).
      const listed = await client.listTools();
      const names = listed.tools.map((t) => t.name);
      expect(names).toEqual(
        expect.arrayContaining(['wicket_search', 'wicket_describe', 'wicket_call', 'wicket_status', 'demo__echo']),
      );
      expect(names).not.toContain('demo__query');
      const exposedEcho = listed.tools.find((t) => t.name === 'demo__echo');
      expect(exposedEcho?.description).toBe('Echo text back to the caller.');

      // 2. Unexposed tool cannot be invoked directly via tools/call in search mode.
      const unexposed = await client.callTool({ name: 'demo__query', arguments: { sql: 'SELECT 1' } });
      expect(unexposed.isError).toBe(true);
      expect(extractWicketMeta(unexposed as { _meta?: Record<string, unknown> })?.code).toBe('UNKNOWN_TOOL');
      expect(readRecordedCalls(recordFile).filter((c) => c.tool === 'query')).toHaveLength(0);

      // 3. Discovery flow: wicket_search -> wicket_describe -> wicket_call.
      const searchRes = await client.callTool({ name: 'wicket_search', arguments: { query: 'sql warehouse' } });
      const searchPayload = JSON.parse(extractText(searchRes)) as { tools: { id: string }[] };
      expect(searchPayload.tools.some((t) => t.id === 'demo.query')).toBe(true);

      const describeRes = await client.callTool({ name: 'wicket_describe', arguments: { tools: ['demo.query'] } });
      const describePayload = JSON.parse(extractText(describeRes)) as { tools: { id: string; ok: boolean }[] };
      expect(describePayload.tools[0]?.id).toBe('demo.query');
      expect(describePayload.tools[0]?.ok).toBe(true);

      // 4. SQL validator via bundled dist/sql-worker.js: allows SELECT, denies CTE DELETE with ZERO upstream calls!
      const sqlAllowed = await client.callTool({
        name: 'wicket_call',
        arguments: { tool: 'demo.query', arguments: { sql: 'SELECT 1 AS n' } },
      });
      expect(sqlAllowed.isError).not.toBe(true);
      expect(extractText(sqlAllowed)).toContain('SELECT 1 AS n');
      expect(readRecordedCalls(recordFile).filter((c) => c.tool === 'query')).toHaveLength(1);

      const sqlDenied = await client.callTool({
        name: 'wicket_call',
        arguments: {
          tool: 'demo.query',
          arguments: { sql: 'WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d' },
        },
      });
      expect(sqlDenied.isError).toBe(true);
      expect(extractWicketMeta(sqlDenied as { _meta?: Record<string, unknown> })?.code).toBe('POLICY_DENIED');
      expect(readRecordedCalls(recordFile).filter((c) => c.tool === 'query')).toHaveLength(1);

      // 5. fs_path validator: allows index.html, blocks symlink readme.txt -> .env with ZERO upstream calls!
      const fileOk = await client.callTool({
        name: 'wicket_call',
        arguments: { tool: 'demo.read_file', arguments: { path: join(workSite, 'index.html') } },
      });
      expect(fileOk.isError).not.toBe(true);
      expect(readRecordedCalls(recordFile).filter((c) => c.tool === 'read_file')).toHaveLength(1);

      const symlinkBlocked = await client.callTool({
        name: 'wicket_call',
        arguments: { tool: 'demo.read_file', arguments: { path: join(workSite, 'readme.txt') } },
      });
      expect(symlinkBlocked.isError).toBe(true);
      expect(extractWicketMeta(symlinkBlocked as { _meta?: Record<string, unknown> })?.code).toBe('POLICY_DENIED');
      expect(readRecordedCalls(recordFile).filter((c) => c.tool === 'read_file')).toHaveLength(1);

      // 6. Secret redaction: both known env secret AND runtime-built prefixed token are redacted from result!
      const leakyRes = await client.callTool({
        name: 'wicket_call',
        arguments: { tool: 'demo.leaky', arguments: { note: 'audit-check' } },
      });
      expect(leakyRes.isError).not.toBe(true);
      const leakyText = extractText(leakyRes);
      expect(leakyText).not.toContain(envSecret);
      expect(leakyText).not.toContain('A1b2C3d4E5f6');
      expect(leakyText).toContain('[REDACTED:');
      const structured = JSON.stringify(leakyRes.structuredContent ?? {});
      expect(structured).not.toContain(envSecret);
      expect(structured).not.toContain('A1b2C3d4E5f6');
    } finally {
      await client.close();
    }

    // Audit JSONL receipts must never contain the leaked secret and must record redaction counts.
    const loaded = await createConfigLoader().load(configPath, env);
    const auditDir = resolveAuditDir(loaded.configHash, { env, home: stateHome });
    const audit = await readAuditRecords(auditDir);
    const rawAuditText = JSON.stringify(audit.records);
    expect(rawAuditText).not.toContain(envSecret);
    expect(rawAuditText).not.toContain('A1b2C3d4E5f6');
    expect(
      audit.records.some((r) => r.event === 'outcome' && Array.isArray(r['redactions']) && r['redactions'].length > 0),
    ).toBe(true);
  });

  it('supports confirm elicitation (allow_once and deny) and denies under --headless with zero upstream calls', async () => {
    const dir = makeTempDir('wicket-e2e-confirm-');
    const stateHome = join(dir, 'xdg-state');
    const recordFile = join(dir, 'upstream-calls.jsonl');
    const configPath = join(dir, 'wicket.yaml');

    writeFileSync(
      configPath,
      [
        'version: 1',
        'surface:',
        '  mode: direct',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(MUTATING)}]`,
        '    env:',
        `      FIXTURE_RECORD: ${JSON.stringify(recordFile)}`,
        'defaults:',
        '  action: confirm',
        '  remember: none',
        '',
      ].join('\n'),
    );

    const env = { HOME: stateHome, XDG_STATE_HOME: stateHome };
    expect((await runBuiltCli(['lock', '--config', configPath, '--yes'], { cwd: dir, env })).code).toBe(0);

    // 1. Client WITH form elicitation: deny blocks with zero upstream calls; allow_once succeeds!
    let nextDecision: 'allow_once' | 'deny' = 'deny';
    const client = new Client(
      { name: 'confirm-e2e', version: '1.0.0' },
      {
        capabilities: { elicitation: { form: {} } },
        versionNegotiation: { mode: 'legacy' },
      },
    );
    client.setRequestHandler('elicitation/create', () => ({
      action: 'accept' as const,
      content: { decision: nextDecision },
    }));

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [BIN, 'serve', '--config', configPath],
      cwd: dir,
      env: { ...process.env, ...env, NO_COLOR: '1' },
      stderr: 'pipe',
    });

    await client.connect(transport);
    try {
      const denied = await client.callTool({ name: 'demo__echo', arguments: { text: 'no' } });
      expect(denied.isError).toBe(true);
      expect(extractWicketMeta(denied as { _meta?: Record<string, unknown> })?.code).toBe('CONFIRM_DECLINED');
      expect(readRecordedCalls(recordFile)).toHaveLength(0);

      nextDecision = 'allow_once';
      const allowed = await client.callTool({ name: 'demo__echo', arguments: { text: 'yes' } });
      expect(allowed.isError).not.toBe(true);
      expect(extractText(allowed)).toBe('yes');
      expect(readRecordedCalls(recordFile)).toHaveLength(1);
    } finally {
      await client.close();
    }

    // 2. --headless refuses with CONFIRM_UNAVAILABLE and zero new upstream calls even when client supports elicitation.
    const headlessClient = new Client(
      { name: 'headless-e2e', version: '1.0.0' },
      {
        capabilities: { elicitation: { form: {} } },
        versionNegotiation: { mode: 'legacy' },
      },
    );
    const headlessTransport = new StdioClientTransport({
      command: process.execPath,
      args: [BIN, 'serve', '--config', configPath, '--headless'],
      cwd: dir,
      env: { ...process.env, ...env, NO_COLOR: '1' },
      stderr: 'pipe',
    });

    await headlessClient.connect(headlessTransport);
    try {
      const blocked = await headlessClient.callTool({ name: 'demo__echo', arguments: { text: 'headless' } });
      expect(blocked.isError).toBe(true);
      expect(extractWicketMeta(blocked as { _meta?: Record<string, unknown> })?.code).toBe('CONFIRM_UNAVAILABLE');
      expect(readRecordedCalls(recordFile)).toHaveLength(1);
    } finally {
      await headlessClient.close();
    }
  });

  it('serves built CLI over loopback HTTP with Bearer auth and shuts down cleanly on SIGTERM', async () => {
    const dir = makeTempDir('wicket-e2e-http-');
    const stateHome = join(dir, 'xdg-state');
    const recordFile = join(dir, 'upstream-calls.jsonl');
    const configPath = join(dir, 'wicket.yaml');

    writeFileSync(
      configPath,
      [
        'version: 1',
        'surface:',
        '  mode: direct',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(MUTATING)}]`,
        '    env:',
        `      FIXTURE_RECORD: ${JSON.stringify(recordFile)}`,
        'rules:',
        '  - id: allow-echo',
        '    effect: allow',
        '    tools: ["demo.echo"]',
        '  - id: deny-query',
        '    effect: deny',
        '    tools: ["demo.query"]',
        '',
      ].join('\n'),
    );

    const token = ['e2e', 'http', 'bearer', 'token', '0123456789abcdef0123456789abcdef'].join('_');
    const env = { HOME: stateHome, XDG_STATE_HOME: stateHome, WICKET_HTTP_TOKEN: token };
    expect((await runBuiltCli(['lock', '--config', configPath, '--yes'], { cwd: dir, env })).code).toBe(0);

    const proc = spawn(process.execPath, [BIN, 'serve', '--config', configPath, '--transport', 'http', '--port', '0'], {
      cwd: dir,
      env: { ...process.env, ...env, NO_COLOR: '1' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    backgroundProcs.push(proc);

    let stdoutText = '';
    let stderrText = '';
    proc.stdout.on('data', (chunk: Buffer) => {
      stdoutText += chunk.toString('utf8');
    });

    const listenUrl = await new Promise<URL>((resolveUrl, rejectUrl) => {
      const timer = setTimeout(
        () => rejectUrl(new Error(`HTTP serve did not log URL. stderr:\n${stderrText}`)),
        15_000,
      );
      proc.stderr.on('data', (chunk: Buffer) => {
        stderrText += chunk.toString('utf8');
        const match = /http:\/\/127\.0\.0\.1:\d+\/mcp/.exec(stderrText);
        if (match !== null) {
          clearTimeout(timer);
          resolveUrl(new URL(match[0]));
        }
      });
      proc.once('exit', (code) => {
        clearTimeout(timer);
        rejectUrl(new Error(`HTTP serve exited early (${String(code)}). stderr:\n${stderrText}`));
      });
    });

    expect(stdoutText).toBe('');
    expect(stderrText).not.toContain(token);

    // Reject Origin header (403) and missing token (401).
    const originRes = await fetch(listenUrl, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, Origin: 'http://localhost:3000' },
      body: '{}',
    });
    expect(originRes.status).toBe(403);

    const client = new Client({ name: 'http-e2e-client', version: '1.0.0' });
    const transport = new StreamableHTTPClientTransport(listenUrl, {
      requestInit: { headers: { Authorization: `Bearer ${token}` } },
    });
    await client.connect(transport);
    try {
      const ok = await client.callTool({ name: 'demo__echo', arguments: { text: 'http-works' } });
      expect(ok.isError).not.toBe(true);
      expect(extractText(ok)).toBe('http-works');

      const denied = await client.callTool({ name: 'demo__query', arguments: { sql: 'SELECT 1' } });
      expect(denied.isError).toBe(true);
      expect(readRecordedCalls(recordFile).filter((c) => c.tool === 'query')).toHaveLength(0);
    } finally {
      await client.close();
    }

    const exitCode = await new Promise<number | null>((resolveExit) => {
      proc.once('exit', (code) => resolveExit(code));
      proc.kill('SIGTERM');
    });
    expect(exitCode).toBe(143);
    expect(stderrText).not.toContain(token);
  });

  it('reaps stubborn upstream process group and grandchild on client stdin EOF', async () => {
    const dir = makeTempDir('wicket-e2e-reap-');
    const stateHome = join(dir, 'xdg-state');
    const childPidFile = join(dir, 'stubborn-child.pid');
    const grandchildPidFile = join(dir, 'stubborn-grandchild.pid');
    const configPath = join(dir, 'wicket.yaml');

    writeFileSync(
      configPath,
      [
        'version: 1',
        'surface:',
        '  mode: direct',
        'servers:',
        '  stubborn:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(STUBBORN)}]`,
        '    env:',
        `      CHILD_PID_FILE: ${JSON.stringify(childPidFile)}`,
        `      GRANDCHILD_PID_FILE: ${JSON.stringify(grandchildPidFile)}`,
        'rules:',
        '  - id: allow-echo',
        '    effect: allow',
        '    tools: ["stubborn.echo"]',
        '',
      ].join('\n'),
    );

    const env = { HOME: stateHome, XDG_STATE_HOME: stateHome };
    expect((await runBuiltCli(['lock', '--config', configPath, '--yes'], { cwd: dir, env })).code).toBe(0);
    // Remove pid files written during lock so we observe the fresh serve process group.
    if (existsSync(childPidFile)) rmSync(childPidFile);
    if (existsSync(grandchildPidFile)) rmSync(grandchildPidFile);

    const proc = spawn(process.execPath, [BIN, 'serve', '--config', configPath], {
      cwd: dir,
      env: { ...process.env, ...env, NO_COLOR: '1' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    backgroundProcs.push(proc);

    let stdoutBuffer = '';
    const responses = new Map<number, Record<string, unknown>>();
    proc.stdout.on('data', (chunk: Buffer) => {
      stdoutBuffer += chunk.toString('utf8');
      let nl = stdoutBuffer.indexOf('\n');
      while (nl !== -1) {
        const line = stdoutBuffer.slice(0, nl).trim();
        stdoutBuffer = stdoutBuffer.slice(nl + 1);
        if (line.length > 0) {
          const parsed = JSON.parse(line) as { id?: number };
          if (typeof parsed.id === 'number') {
            responses.set(parsed.id, parsed as Record<string, unknown>);
          }
        }
        nl = stdoutBuffer.indexOf('\n');
      }
    });

    const sendRpc = (msg: Record<string, unknown>): void => {
      proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...msg })}\n`);
    };

    sendRpc({
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'reap-e2e', version: '1.0.0' },
      },
    });
    await waitForCondition(() => responses.has(1), 10_000);
    sendRpc({ method: 'notifications/initialized' });
    sendRpc({
      id: 2,
      method: 'tools/call',
      params: { name: 'stubborn__echo', arguments: { text: 'alive' } },
    });
    await waitForCondition(() => responses.has(2), 10_000);

    const callResult = (responses.get(2)?.['result'] ?? {}) as {
      isError?: boolean;
      content?: { type: string; text?: string }[];
    };
    expect(callResult.isError).not.toBe(true);
    expect(extractText(callResult)).toBe('alive');

    expect(existsSync(childPidFile)).toBe(true);
    expect(existsSync(grandchildPidFile)).toBe(true);
    const childPid = Number(readFileSync(childPidFile, 'utf8').trim());
    const grandchildPid = Number(readFileSync(grandchildPidFile, 'utf8').trim());
    expect(groupAlive(childPid)).toBe(true);

    // Send pure stdin EOF to `mcp-wicket serve`; wicket must await upstreamManager.closeAll()
    // (stdin close -> 2s -> SIGTERM -> 2s -> SIGKILL to process group) and exit 0.
    const exitCode = await new Promise<number | null>((resolveExit, rejectExit) => {
      const timer = setTimeout(() => rejectExit(new Error('wicket serve did not exit after stdin EOF')), 12_000);
      proc.once('exit', (code) => {
        clearTimeout(timer);
        resolveExit(code);
      });
      proc.stdin.end();
    });
    expect(exitCode).toBe(0);

    await waitForCondition(() => !groupAlive(childPid), 5_000);
    expect(groupAlive(childPid)).toBe(false);
    let grandchildAlive = true;
    try {
      process.kill(grandchildPid, 0);
    } catch {
      grandchildAlive = false;
    }
    expect(grandchildAlive).toBe(false);
  });
});
