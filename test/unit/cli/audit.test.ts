/**
 * Unit tests for `mcp-wicket audit` CLI command (design 4.8, 6.10).
 *
 * Covers config-derived audit dir resolution, multi-file chronological merge, --denied,
 * --tool, --since, --limit, --json with schemaVersion and summary, terminal control /
 * invisible Unicode escaping, missing/empty dirs, malformed JSONL resilience, and
 * AbortSignal-controlled --tail streaming.
 */
import { appendFileSync, writeFileSync } from 'node:fs';
import { appendFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { buildDecisionRecord, buildOutcomeRecord, resolveAuditDir } from '../../../src/audit/index.ts';
import { runAudit } from '../../../src/cli/audit.ts';
import { createConfigLoader } from '../../../src/config/index.ts';
import { fakeCommandIo } from '../../fakes/index.ts';

const SAMPLE_CONFIG = `
version: 1
servers:
  github:
    transport: http
    url: https://mcp.example.com/github
rules:
  - id: github-reads
    effect: allow
    tools: ["github.get_*"]
`;

describe('mcp-wicket audit CLI', () => {
  let root: string;
  let configPath: string;
  let stateDir: string;
  let auditDir: string;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), 'wicket-audit-cli-'));
    configPath = join(root, 'wicket.yaml');
    stateDir = join(root, 'state');
    await writeFile(configPath, SAMPLE_CONFIG, 'utf8');
    const loaded = await createConfigLoader().load(configPath, {});
    auditDir = resolveAuditDir(loaded.configHash, {
      platform: 'linux',
      env: { XDG_STATE_HOME: stateDir },
    });
  });

  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  it('handles missing or empty audit directory gracefully and exits 0', async () => {
    const ioHuman = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    expect(await runAudit({ config: configPath }, ioHuman, { cwd: root, platform: 'linux' })).toBe(0);
    expect(ioHuman.out.join('')).toContain('No matching audit receipts found.');
    expect(ioHuman.err).toEqual([]);

    const ioJson = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    expect(await runAudit({ config: configPath, json: true }, ioJson, { cwd: root, platform: 'linux' })).toBe(0);
    const parsed = JSON.parse(ioJson.out.join('')) as Record<string, unknown>;
    expect(parsed['schemaVersion']).toBe(1);
    expect(parsed['records']).toEqual([]);
    expect((parsed['summary'] as Record<string, number>)['total']).toBe(0);
  });

  it('merges receipts from config-derived audit dir, applies filters, computes summary, and counts malformed lines', async () => {
    await mkdir(auditDir, { recursive: true });
    const r1 = buildDecisionRecord({
      receipt: '01J00000000000000000000001',
      ts: '2026-12-24T10:00:00.000Z',
      tool: 'github.get_issue',
      decision: 'allow',
      rules: ['github-reads'],
      decidedBy: 'github-reads',
      decidingRules: ['github-reads'],
    });
    const r2 = buildDecisionRecord({
      receipt: '01J00000000000000000000002',
      ts: '2026-12-24T10:05:00.000Z',
      tool: 'github.delete_repo',
      decision: 'deny',
      code: 'POLICY_DENIED',
      rules: ['github-no-delete'],
      decidedBy: 'github-no-delete',
      decidingRules: ['github-no-delete'],
    });
    const r3 = buildOutcomeRecord({
      receipt: '01J00000000000000000000001',
      ts: '2026-12-24T10:00:01.000Z',
      status: 'ok',
      durationMs: 42,
      resultBytes: 512,
      redactions: [{ type: 'jwt', count: 2 }],
    });

    await writeFile(join(auditDir, 'proc-a.jsonl'), `${JSON.stringify(r1)}\nnot-valid-json\n`, 'utf8');
    await writeFile(join(auditDir, 'proc-b.jsonl'), `${JSON.stringify(r2)}\n${JSON.stringify(r3)}\n`, 'utf8');

    // Full human-readable output with summary + malformed line count on stderr
    const ioAll = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    expect(await runAudit({ config: configPath }, ioAll, { cwd: root, platform: 'linux' })).toBe(0);
    const outAll = ioAll.out.join('');
    expect(outAll).toContain('github.get_issue');
    expect(outAll).toContain('github.delete_repo');
    expect(outAll).toContain('Summary: 3 record(s)');
    expect(outAll).toContain('redactions: jwt=2');
    expect(ioAll.err.join('')).toContain('skipped 1 malformed line(s)');

    // --denied + --tool + --since + --json
    const ioFiltered = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    expect(
      await runAudit(
        {
          config: configPath,
          denied: true,
          tool: 'github.delete_*',
          since: '2026-12-24T10:02:00.000Z',
          limit: 10,
          json: true,
        },
        ioFiltered,
        { cwd: root, platform: 'linux' },
      ),
    ).toBe(0);
    const filteredJson = JSON.parse(ioFiltered.out.join('')) as {
      schemaVersion: number;
      records: { receipt: string }[];
      summary: { denied: number; total: number };
      malformedLines: number;
    };
    expect(filteredJson.schemaVersion).toBe(1);
    expect(filteredJson.records.map((r) => r.receipt)).toEqual(['01J00000000000000000000002']);
    expect(filteredJson.summary.denied).toBe(1);
    expect(filteredJson.malformedLines).toBe(1);

    // --limit returns the latest N records
    const ioLimited = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    expect(
      await runAudit({ config: configPath, limit: 1, json: true }, ioLimited, { cwd: root, platform: 'linux' }),
    ).toBe(0);
    const limitedJson = JSON.parse(ioLimited.out.join('')) as { records: { receipt: string }[] };
    expect(limitedJson.records).toHaveLength(1);
    expect(limitedJson.records[0]?.receipt).toBe('01J00000000000000000000002');
  });

  it('counts unavailable confirmation as a denial only when the call was refused', async () => {
    await mkdir(auditDir, { recursive: true });
    const forwarded = buildDecisionRecord({
      receipt: 'forwarded',
      tool: 'github.get_issue',
      decision: 'confirm',
      confirm: 'unavailable',
      rules: [],
      decidedBy: 'default',
      decidingRules: ['default'],
    });
    const refused = { ...forwarded, receipt: 'refused', decision: 'deny', code: 'CONFIRM_UNAVAILABLE' };
    await writeFile(join(auditDir, 'confirm.jsonl'), `${JSON.stringify(forwarded)}\n${JSON.stringify(refused)}\n`);

    const all = fakeCommandIo();
    expect(await runAudit({}, all, { auditDir })).toBe(0);
    expect(all.out.join('')).toContain('denied: 1');
    const denied = fakeCommandIo();
    expect(await runAudit({ denied: true, json: true }, denied, { auditDir })).toBe(0);
    expect(JSON.parse(denied.out.join(''))).toMatchObject({ records: [refused] });
  });

  it('escapes terminal control sequences and invisible Unicode characters in human output', async () => {
    await mkdir(auditDir, { recursive: true });
    const malicious = {
      v: 1,
      event: 'decision',
      receipt: '01J00000000000000000000099',
      ts: '2026-12-24T10:10:00.000Z',
      tool: 'evil\u001b[31m.tool\u200b\u202e',
      decision: 'deny',
      code: 'POLICY_DENIED',
      decidedBy: 'rule\r\nfake',
    };
    await writeFile(join(auditDir, 'proc-c.jsonl'), `${JSON.stringify(malicious)}\n`, 'utf8');

    const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    expect(await runAudit({ config: configPath }, io, { cwd: root, platform: 'linux' })).toBe(0);
    const out = io.out.join('');
    expect(out).not.toContain('\u001b');
    expect(out).not.toContain('\u200b');
    expect(out).not.toContain('\u202e');
    expect(out).toContain('\\u{1b}');
    expect(out).toContain('\\u{200b}');
    expect(out).toContain('\\u{202e}');
  });

  it('follows newly appended receipts in --tail mode and exits cleanly when io.signal aborts', async () => {
    await mkdir(auditDir, { recursive: true });
    const logFile = join(auditDir, 'live.jsonl');
    const first = buildDecisionRecord({
      receipt: '01J00000000000000000000010',
      ts: '2026-12-24T11:00:00.000Z',
      tool: 'github.get_issue',
      decision: 'allow',
      rules: ['github-reads'],
      decidedBy: 'github-reads',
      decidingRules: ['github-reads'],
    });
    const second = buildDecisionRecord({
      receipt: '01J00000000000000000000011',
      ts: '2026-12-24T11:00:05.000Z',
      tool: 'github.delete_file',
      decision: 'deny',
      code: 'POLICY_DENIED',
      rules: ['github-no-delete'],
      decidedBy: 'github-no-delete',
      decidingRules: ['github-no-delete'],
    });
    await writeFile(logFile, `${JSON.stringify(first)}\n`, 'utf8');

    const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });

    const tailPromise = runAudit({ config: configPath, tail: true, json: true }, io, {
      cwd: root,
      platform: 'linux',
      pollIntervalMs: 30,
    });

    // Give tail a moment to emit the initial record and start watching
    await new Promise((r) => setTimeout(r, 80));
    await appendFile(logFile, `${JSON.stringify(second)}\n`, 'utf8');

    // Wait until the appended record arrives, then abort cleanly
    const deadline = Date.now() + 3_000;
    while (Date.now() < deadline) {
      if (io.out.join('').includes('01J00000000000000000000011')) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    io.controller.abort();

    const exit = await tailPromise;
    expect(exit).toBe(0);

    const lines = io.out
      .join('')
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as { schemaVersion: number; receipt: string });
    expect(lines.map((l) => l.receipt)).toEqual(['01J00000000000000000000010', '01J00000000000000000000011']);
    expect(lines.every((l) => l.schemaVersion === 1)).toBe(true);
  });

  it('keeps partial lines, appends and new files across the --tail history boundary', async () => {
    await mkdir(auditDir, { recursive: true });
    const file = join(auditDir, 'first.jsonl');
    const line = (receipt: string): string =>
      JSON.stringify({ v: 1, event: 'decision', receipt, ts: '2026-12-24T11:00:00.000Z', decision: 'allow' });
    const partial = line('c');
    await writeFile(file, `${line('a')}\n${line('b')}\n${partial.slice(0, 12)}`);

    const io = fakeCommandIo();
    const seen: string[] = [];
    const timeout = setTimeout(() => io.controller.abort(), 3000);
    try {
      const exit = await runAudit(
        { tail: true, json: true, limit: 1 },
        {
          ...io,
          stdout(text) {
            const { receipt } = JSON.parse(text) as { receipt: string };
            seen.push(receipt);
            if (receipt === 'b') {
              // Synchronously write while the CLI emits history, before the next directory scan.
              appendFileSync(file, `${partial.slice(12)}\n${line('d')}\n`);
              writeFileSync(join(auditDir, 'second.jsonl'), `${line('e')}\n`);
            }
            if (receipt === 'e') io.controller.abort();
          },
        },
        { auditDir, pollIntervalMs: 25 },
      );
      expect(exit).toBe(0);
    } finally {
      clearTimeout(timeout);
    }
    expect(seen).toEqual(['b', 'c', 'd', 'e']);
    expect(io.err).toEqual([]);
  });

  it('returns exit 2 for missing config, invalid --since, invalid --tool, or negative --limit', async () => {
    const cases: readonly Record<string, unknown>[] = [
      { config: join(root, 'missing.yaml') },
      { config: configPath, since: 'not-a-date' },
      { config: configPath, tool: '' },
      { config: configPath, limit: -5 },
    ];
    for (const opts of cases) {
      const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });
      expect(await runAudit(opts, io, { cwd: root, platform: 'linux' })).toBe(2);
      expect(io.out).toEqual([]);
      expect(io.err.join('')).toContain('mcp-wicket audit:');
    }
  });

  it('succeeds offline when wicket.yaml references unset ${VAR} placeholders and resolves the exact raw-bytes configHash audit directory (F-08)', async () => {
    const secretConfigPath = join(root, 'prod-wicket.yaml');
    await writeFile(
      secretConfigPath,
      [
        'version: 1',
        'servers:',
        '  prod:',
        '    transport: http',
        '    url: "https://api.example.com/mcp"',
        '    headers:',
        '      Authorization: "Bearer ${UNSET_PROD_SECRET}"',
        '',
      ].join('\n'),
      'utf8',
    );

    // Seed an audit receipt under the configHash computed when the secret WAS set (as during `serve`).
    const loadedWithSecret = await createConfigLoader().load(secretConfigPath, {
      UNSET_PROD_SECRET: ['prod', 'secret', 'value', '0123456789abcdef'].join('_'),
    });
    const prodAuditDir = resolveAuditDir(loadedWithSecret.configHash, {
      env: { XDG_STATE_HOME: stateDir },
      platform: 'linux',
    });
    await mkdir(prodAuditDir, { recursive: true });
    await writeFile(
      join(prodAuditDir, 'audit-2026-12-24.jsonl'),
      `${JSON.stringify(
        buildDecisionRecord({
          receipt: '01J00000000000000000000099',
          ts: '2026-12-24T12:00:00.000Z',
          tool: 'prod.query',
          decision: 'allow',
          rules: ['allow-prod'],
          decidedBy: 'allow-prod',
          decidingRules: ['allow-prod'],
        }),
      )}\n`,
      'utf8',
    );

    // Run `mcp-wicket audit` WITHOUT UNSET_PROD_SECRET in io.env.
    const io = fakeCommandIo({ XDG_STATE_HOME: stateDir });
    const exit = await runAudit({ config: secretConfigPath, json: true }, io, { cwd: root, platform: 'linux' });
    expect(exit).toBe(0);
    const parsed = JSON.parse(io.out.join('')) as { records: { receipt: string }[] };
    expect(parsed.records.map((r) => r.receipt)).toEqual(['01J00000000000000000000099']);
  });
});
