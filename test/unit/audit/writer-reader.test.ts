/** Audit writer, HMAC digest, JSONL rotation, permissions, reader, filters, and tailing (design 4.8, 6.10). */
import { appendFile, chmod, lstat, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  AuditWriteError,
  buildConfirmStateRejectedRecord,
  buildDecisionRecord,
  buildOutcomeRecord,
  canonicalJsonForDigest,
  computeArgsDigest,
  CONFIRM_OUTCOME_CODES,
  createAuditWriter,
  formatAuditRecord,
  isConfirmOutcomeCode,
  isDeniedRecord,
  loadOrCreateHmacKey,
  MAX_AUDIT_ARG_STRING_CHARS,
  MAX_AUDIT_LINE_BYTES,
  normalizeConfigHashSegment,
  parseAuditLine,
  parseSince,
  readAuditRecords,
  ReceiptIdGenerator,
  resolveAuditDir,
  resolveHmacKeyPath,
  resolveStateDir,
  summarizeAuditRecords,
  tailAuditRecords,
} from '../../../src/audit/index.ts';
import type { AuditRecord } from '../../../src/contracts/ports.ts';
import type { Json } from '../../../src/contracts/types.ts';
import { createRedactor } from '../../../src/redaction/index.ts';

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'wicket-audit-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop();
    if (d !== undefined) {
      // Restore permissions in case a test made a directory read-only.
      await chmod(d, 0o700).catch(() => undefined);
      await rm(d, { recursive: true, force: true });
    }
  }
});

describe('state paths and receipt IDs', () => {
  it('resolves Linux XDG_STATE_HOME, default Linux state dir, and macOS Application Support', () => {
    expect(resolveStateDir({ platform: 'linux', env: { XDG_STATE_HOME: '/var/state' }, home: '/home/u' })).toBe(
      '/var/state/mcp-wicket',
    );
    expect(resolveStateDir({ platform: 'linux', env: {}, home: '/home/u' })).toBe('/home/u/.local/state/mcp-wicket');
    expect(resolveStateDir({ platform: 'darwin', env: {}, home: '/Users/u' })).toBe(
      '/Users/u/Library/Application Support/mcp-wicket',
    );
    expect(resolveAuditDir('sha256:abcdef0123', { platform: 'linux', env: { XDG_STATE_HOME: '/state' } })).toBe(
      '/state/mcp-wicket/abcdef0123/audit',
    );
    expect(resolveHmacKeyPath({ platform: 'linux', env: { XDG_STATE_HOME: '/state' } })).toBe(
      '/state/mcp-wicket/hmac.key',
    );
  });

  it('rejects path traversal in configHash', () => {
    expect(() => normalizeConfigHashSegment('../etc')).toThrow(AuditWriteError);
    expect(() => normalizeConfigHashSegment('sha256:a/b')).toThrow(AuditWriteError);
    expect(normalizeConfigHashSegment('sha256:deadbeef')).toBe('deadbeef');
  });

  it('generates 26-char Crockford Base32 ULIDs that sort monotonically', () => {
    const gen = new ReceiptIdGenerator();
    const ids = [gen.next(1700000000000), gen.next(1700000000000), gen.next(1700000000000), gen.next(1700000000001)];
    for (const id of ids) {
      expect(id).toMatch(/^[0-9A-HJKMNP-TV-Z]{26}$/);
    }
    expect([...ids].sort()).toEqual(ids);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe('HMAC key and argsDigest', () => {
  it('creates a 0600 key once, reuses it, and computes order-independent hmac-sha256 digests', async () => {
    const dir = await makeTempDir();
    const keyPath = join(dir, 'state', 'hmac.key');

    const [k1, k2, k3] = await Promise.all([
      loadOrCreateHmacKey(keyPath),
      loadOrCreateHmacKey(keyPath),
      loadOrCreateHmacKey(keyPath),
    ]);
    expect(k1.length).toBe(32);
    expect(k1.equals(k2)).toBe(true);
    expect(k1.equals(k3)).toBe(true);

    const keyStat = await lstat(keyPath);
    expect(keyStat.mode & 0o777).toBe(0o600);
    const parentStat = await lstat(join(dir, 'state'));
    expect(parentStat.mode & 0o777).toBe(0o700);

    const d1 = computeArgsDigest({ b: 2, a: 1, nested: { y: true, x: 'ok' } }, k1);
    const d2 = computeArgsDigest({ nested: { x: 'ok', y: true }, a: 1, b: 2 }, k1);
    expect(d1).toMatch(/^hmac-sha256:[0-9a-f]{64}$/);
    expect(d1).toBe(d2);
  });
});

describe('FileAuditWriter round-trip, redaction, truncation, rotation, and security', () => {
  it('writes decision, outcome, and confirm_state_rejected records with 0700/0600 perms', async () => {
    const dir = await makeTempDir();
    const auditDir = join(dir, 'audit');
    const hmacKeyPath = join(dir, 'hmac.key');
    const fakeTok = ['tok', 'audit', '987654321'].join('-');
    const redactor = createRedactor({
      configuredValues: [{ server: 'gh', setting: 'env', name: 'GH_TOKEN', variables: ['GH_TOKEN'], value: fakeTok }],
    });

    const writer = createAuditWriter({ auditDir, hmacKeyPath, redactor });
    const receipt1 = writer.newReceiptId();
    const longArg = 'x'.repeat(400);

    await writer.write(
      buildDecisionRecord({
        receipt: receipt1,
        ts: '2026-12-24T10:15:02.114Z',
        tool: 'github.create_pull_request',
        decision: 'allow',
        rules: ['github-draft-prs'],
        decidedBy: 'github-draft-prs',
        decidingRules: ['github-draft-prs'],
        args: { body: longArg, token: fakeTok, password: 'plain-secret-value' },
        confirm: 'client_accepted',
        policy: 'sha256:aa31',
        definition: 'sha256:91af',
        client: { name: 'example-client', version: '1.0' },
        evalMs: 0.4,
      }),
    );

    // Defensively strip any raw result fields accidentally placed on outcome record.
    const outcomeWithRaw = {
      ...buildOutcomeRecord({
        receipt: receipt1,
        ts: '2026-12-24T10:15:02.526Z',
        status: 'ok',
        durationMs: 412,
        resultBytes: 1830,
        redactions: [{ type: 'jwt', count: 1 }],
        unscanned: false,
      }),
      result: 'must-never-be-stored',
      content: [{ type: 'text', text: 'must-never-be-stored' }],
    } as AuditRecord;
    await writer.write(outcomeWithRaw);

    const receipt2 = writer.newReceiptId();
    const rejectedWithArgs = {
      ...buildConfirmStateRejectedRecord({
        receipt: receipt2,
        ts: '2026-12-24T10:16:00.000Z',
        reason: 'expired',
        tool: 'github.delete_repo',
      }),
      args: { repo: 'must-be-stripped' },
    } as AuditRecord;
    await writer.write(rejectedWithArgs);

    const filePath = writer.currentFilePath;
    expect(filePath).toBeDefined();
    await writer.close();

    const dirStat = await lstat(auditDir);
    expect(dirStat.mode & 0o777).toBe(0o700);
    const fileStat = await lstat(filePath as string);
    expect(fileStat.mode & 0o777).toBe(0o600);

    const rawFile = await readFile(filePath as string, 'utf8');
    expect(rawFile).not.toContain(fakeTok);
    expect(rawFile).not.toContain('plain-secret-value');
    expect(rawFile).not.toContain('must-never-be-stored');
    expect(rawFile).not.toContain('must-be-stripped');

    const read = await readAuditRecords(auditDir);
    expect(read.malformedLines).toBe(0);
    expect(read.filesRead).toBe(1);
    expect(read.records).toHaveLength(3);

    const dec = read.records[0];
    expect(dec?.event).toBe('decision');
    expect(dec?.['argsDigest']).toMatch(/^hmac-sha256:[0-9a-f]{64}$/);
    const storedArgs = dec?.['args'] as Record<string, unknown>;
    expect(typeof storedArgs['body']).toBe('string');
    expect((storedArgs['body'] as string).length).toBe(MAX_AUDIT_ARG_STRING_CHARS);
    expect(storedArgs['token']).toBe('[REDACTED:known-value]');
    expect(storedArgs['password']).toBe('[REDACTED:sensitive-key]');

    const out = read.records[1];
    expect(out?.event).toBe('outcome');
    expect(out?.['result']).toBeUndefined();
    expect(out?.['content']).toBeUndefined();
    expect(out?.['resultBytes']).toBe(1830);

    const rej = read.records[2];
    expect(rej?.event).toBe('confirm_state_rejected');
    expect(rej?.['args']).toBeUndefined();
    expect(rej?.['reason']).toBe('expired');
  });

  it('omits args when audit.arguments is none while keeping argsDigest', async () => {
    const dir = await makeTempDir();
    const auditDir = join(dir, 'audit');
    const hmacKeyPath = join(dir, 'hmac.key');

    const writer = createAuditWriter({
      auditDir,
      hmacKeyPath,
      config: { arguments: 'none' },
    });
    const digest = await writer.digestArgs({ owner: 'acme', repo: 'web' });
    await writer.write(
      buildDecisionRecord({
        receipt: writer.newReceiptId(),
        tool: 'github.get_issue',
        decision: 'allow',
        rules: ['r1'],
        decidedBy: 'r1',
        decidingRules: ['r1'],
        args: { owner: 'acme', repo: 'web' },
      }),
    );
    await writer.close();

    const { records } = await readAuditRecords(auditDir);
    expect(records).toHaveLength(1);
    expect(records[0]?.['args']).toBeUndefined();
    expect(records[0]?.['argsDigest']).toBe(digest);
  });

  it('validates exact confirmation answer codes and rejects invalid wording', async () => {
    for (const code of CONFIRM_OUTCOME_CODES) {
      expect(isConfirmOutcomeCode(code)).toBe(true);
    }
    expect(isConfirmOutcomeCode('approved by a human')).toBe(false);

    const dir = await makeTempDir();
    const writer = createAuditWriter({ auditDir: join(dir, 'audit'), hmacKeyPath: join(dir, 'hmac.key') });
    await expect(
      writer.write({
        v: 1,
        event: 'decision',
        receipt: writer.newReceiptId(),
        ts: new Date().toISOString(),
        tool: 'a.b',
        decision: 'allow',
        confirm: 'approved by a human',
      }),
    ).rejects.toThrow(AuditWriteError);
    await writer.close();
  });

  it('rotates files at maxFileBytes and prunes beyond maxFiles without interleaving another process', async () => {
    const dir = await makeTempDir();
    const auditDir = join(dir, 'audit');
    const hmacKeyPath = join(dir, 'hmac.key');

    const writerA = createAuditWriter({
      auditDir,
      hmacKeyPath,
      config: { maxFileBytes: 300, maxFiles: 2 },
      processTag: 'procA',
    });
    const writerB = createAuditWriter({
      auditDir,
      hmacKeyPath,
      processTag: 'procB',
    });

    for (let i = 0; i < 6; i += 1) {
      await writerA.write(
        buildDecisionRecord({
          receipt: writerA.newReceiptId(),
          ts: `2026-12-24T10:00:0${String(i)}.000Z`,
          tool: 'files.read_file',
          decision: 'allow',
          rules: ['file-access'],
          decidedBy: 'file-access',
          decidingRules: ['file-access'],
          args: { path: `/work/site/file-${String(i)}.txt` },
        }),
      );
    }
    await writerB.write(
      buildDecisionRecord({
        receipt: writerB.newReceiptId(),
        ts: '2026-12-24T10:00:03.500Z',
        tool: 'github.get_issue',
        decision: 'deny',
        code: 'POLICY_DENIED',
        rules: ['deny-all'],
        decidedBy: 'deny-all',
        decidingRules: ['deny-all'],
      }),
    );

    await writerA.close();
    await writerB.close();

    const files = (await readdir(auditDir)).filter((f) => f.endsWith('.jsonl'));
    const procAFiles = files.filter((f) => f.includes('procA'));
    const procBFiles = files.filter((f) => f.includes('procB'));
    expect(procAFiles.length).toBeLessThanOrEqual(2);
    expect(procBFiles.length).toBe(1);

    const { records } = await readAuditRecords(auditDir);
    expect(records.some((r) => r['tool'] === 'github.get_issue')).toBe(true);
    // Verify chronological ordering across merged process files.
    for (let i = 1; i < records.length; i += 1) {
      expect(Date.parse(records[i - 1]?.ts ?? '')).toBeLessThanOrEqual(Date.parse(records[i]?.ts ?? ''));
    }
  });

  it('rejects unwritable audit directories cleanly so pipeline denies with AUDIT_UNAVAILABLE', async () => {
    const dir = await makeTempDir();
    const blocked = join(dir, 'readonly');
    await mkdir(blocked, { mode: 0o500 });
    const auditDir = join(blocked, 'nested-audit');
    const writer = createAuditWriter({ auditDir, hmacKeyPath: join(dir, 'hmac.key') });

    await expect(
      writer.write(
        buildDecisionRecord({
          receipt: writer.newReceiptId(),
          tool: 'files.read_file',
          decision: 'allow',
          rules: ['r'],
          decidedBy: 'r',
          decidingRules: ['r'],
        }),
      ),
    ).rejects.toThrow(AuditWriteError);
    await writer.close();
  });
});

describe('audit reader, filtering, summaries, formatting, and tailing', () => {
  it('merges files, counts malformed lines, filters by denied/tool/since/limit, and summarizes', async () => {
    const dir = await makeTempDir();
    const auditDir = join(dir, 'audit');
    await mkdir(auditDir, { mode: 0o700 });

    const r1 = buildDecisionRecord({
      receipt: '01JG0000000000000000000001',
      ts: '2026-12-24T09:00:00.000Z',
      tool: 'github.get_issue',
      decision: 'allow',
      rules: ['gh-read'],
      decidedBy: 'gh-read',
      decidingRules: ['gh-read'],
    });
    const r2 = buildDecisionRecord({
      receipt: '01JG0000000000000000000002',
      ts: '2026-12-24T10:00:00.000Z',
      tool: 'github.delete_repo',
      decision: 'deny',
      code: 'POLICY_DENIED',
      rules: ['gh-no-del'],
      decidedBy: 'gh-no-del',
      decidingRules: ['gh-no-del'],
    });
    const r3 = buildOutcomeRecord({
      receipt: '01JG0000000000000000000001',
      ts: '2026-12-24T09:00:01.000Z',
      status: 'ok',
      durationMs: 120,
      resultBytes: 512,
      redactions: [{ type: 'github-token', count: 2 }],
    });
    const r4 = buildConfirmStateRejectedRecord({
      receipt: '01JG0000000000000000000003',
      ts: '2026-12-24T10:05:00.000Z',
      reason: 'invalid_signature',
      tool: 'warehouse.query',
    });

    await writeFile(
      join(auditDir, 'proc1.jsonl'),
      `${JSON.stringify(r2)}\nnot-valid-json\n{"v":2,"event":"decision"}\n${JSON.stringify(r1)}\n`,
      'utf8',
    );
    await writeFile(join(auditDir, 'proc2.jsonl'), `${JSON.stringify(r4)}\n${JSON.stringify(r3)}\n`, 'utf8');
    // Symlinked jsonl file inside auditDir must be ignored by reader.
    const external = join(dir, 'outside.jsonl');
    await writeFile(external, `${JSON.stringify(r1)}\n`, 'utf8');
    await symlink(external, join(auditDir, 'evil-link.jsonl'));

    const all = await readAuditRecords(auditDir);
    expect(all.filesRead).toBe(2);
    expect(all.malformedLines).toBe(2);
    expect(all.records.map((r) => r.ts)).toEqual([r1.ts, r3.ts, r2.ts, r4.ts]);

    const denied = await readAuditRecords(auditDir, { deniedOnly: true });
    expect(denied.records.map((r) => r.receipt)).toEqual([r2.receipt, r4.receipt]);
    expect(isDeniedRecord(r1)).toBe(false);
    expect(isDeniedRecord(r2)).toBe(true);
    expect(isDeniedRecord(r4)).toBe(true);

    const ghOnly = await readAuditRecords(auditDir, { tool: 'github.*' });
    expect(ghOnly.records.map((r) => r['tool'])).toEqual(['github.get_issue', 'github.delete_repo']);

    const nowMs = Date.parse('2026-12-24T10:10:00.000Z');
    const recent = await readAuditRecords(auditDir, { since: '30m', nowMs });
    expect(recent.records.map((r) => r.receipt)).toEqual([r2.receipt, r4.receipt]);

    const limited = await readAuditRecords(auditDir, { limit: 2 });
    expect(limited.records.map((r) => r.receipt)).toEqual([r2.receipt, r4.receipt]);

    const summary = summarizeAuditRecords(all.records);
    expect(summary).toEqual({
      total: 4,
      decisions: 2,
      outcomes: 1,
      confirmStateRejected: 1,
      denied: 2,
      byDecision: { allow: 1, confirm: 0, deny: 1 },
      byStatus: { ok: 1 },
      redactions: [{ type: 'github-token', count: 2 }],
    });

    expect(parseAuditLine('{"v":1,"event":"decision","receipt":"r","ts":"2026-01-01T00:00:00Z"}')).toBeDefined();
    expect(parseAuditLine('[]')).toBeUndefined();
    expect(parseSince('2026-12-24T10:00:00.000Z')).toBe(Date.parse('2026-12-24T10:00:00.000Z'));
    expect(() => parseSince('not-a-duration')).toThrow();
  });

  it('escapes terminal control and invisible characters in formatAuditRecord', () => {
    const hostile = buildConfirmStateRejectedRecord({
      receipt: '01JG0000000000000000000099',
      ts: '2026-12-24T10:00:00.000Z',
      tool: 'srv.tool',
      reason: 'bad\x1b[2J\r\n\u202espoof',
    });
    const line = formatAuditRecord(hostile);
    expect(line).not.toContain('\x1b');
    expect(line).not.toContain('\r');
    expect(line).not.toContain('\n');
    expect(line).toContain('\\u{1b}[2J\\u{d}\\u{a}\\u{202e}spoof');
  });

  it('tails new receipts written after starting and stops on AbortSignal', async () => {
    const dir = await makeTempDir();
    const auditDir = join(dir, 'audit');
    const hmacKeyPath = join(dir, 'hmac.key');
    const writer = createAuditWriter({ auditDir, hmacKeyPath });

    // Write an initial record before tailing starts.
    await writer.write(
      buildDecisionRecord({
        receipt: writer.newReceiptId(),
        tool: 'files.read_file',
        decision: 'allow',
        rules: ['r1'],
        decidedBy: 'r1',
        decidingRules: ['r1'],
      }),
    );

    const controller = new AbortController();
    const seen: AuditRecord[] = [];
    const tailPromise = tailAuditRecords(
      auditDir,
      (rec) => {
        seen.push(rec);
        if (seen.length >= 2) controller.abort();
      },
      { signal: controller.signal, pollIntervalMs: 30 },
    );

    // Give the tailer a tick to initialize offsets, then append two new records.
    await new Promise((r) => setTimeout(r, 60));
    const idA = writer.newReceiptId();
    const idB = writer.newReceiptId();
    await writer.write(
      buildDecisionRecord({
        receipt: idA,
        tool: 'github.get_issue',
        decision: 'allow',
        rules: ['r2'],
        decidedBy: 'r2',
        decidingRules: ['r2'],
      }),
    );
    await writer.write(
      buildOutcomeRecord({
        receipt: idA,
        status: 'ok',
        durationMs: 15,
        resultBytes: 100,
      }),
    );
    await writer.write(
      buildConfirmStateRejectedRecord({
        receipt: idB,
        reason: 'replayed_nonce',
      }),
    );

    await tailPromise;
    await writer.close();
    expect(seen.length).toBeGreaterThanOrEqual(2);
    expect(seen[0]?.receipt).toBe(idA);
  });

  it('skips undefined object properties and rejects cycles in canonicalJsonForDigest while allowing shared DAG nodes', () => {
    const withUndef = { b: 2, a: undefined as unknown as Json, c: [1, undefined as unknown as Json] };
    expect(canonicalJsonForDigest(withUndef)).toBe('{"b":2,"c":[1,null]}');

    const shared = { x: 1, a: 2 };
    expect(canonicalJsonForDigest([shared, shared])).toBe('[{"a":2,"x":1},{"a":2,"x":1}]');

    const cyclic: Record<string, Json> = {};
    cyclic['self'] = cyclic;
    expect(() => canonicalJsonForDigest(cyclic)).toThrow(TypeError);
  });

  it('preserves multi-byte UTF-8 characters split across writes and chunk boundaries in tailAuditRecords', async () => {
    const dir = await makeTempDir();
    const auditDir = join(dir, 'audit');
    await mkdir(auditDir, { mode: 0o700 });

    const logFile = join(auditDir, 'utf8-split.jsonl');
    await writeFile(logFile, '', 'utf8');

    const emojiText = 'deploy \u{1f680} caf\u00e9 \u65e5\u672c\u8a9e';
    const record = buildConfirmStateRejectedRecord({
      receipt: '01JG0000000000000000000101',
      ts: '2026-12-24T12:00:00.000Z',
      tool: 'srv.op',
      reason: emojiText,
    });
    const fullBytes = Buffer.from(`${JSON.stringify(record)}\n`, 'utf8');
    // Find the 4-byte UTF-8 sequence for U+1F680 (F0 9F 9A 80) and split right in the middle of it.
    const rocketOffset = fullBytes.indexOf(Buffer.from([0xf0, 0x9f, 0x9a, 0x80]));
    expect(rocketOffset).toBeGreaterThan(0);
    const splitPoint = rocketOffset + 2;

    const controller = new AbortController();
    const seen: AuditRecord[] = [];
    const tailPromise = tailAuditRecords(
      auditDir,
      (rec) => {
        seen.push(rec);
        controller.abort();
      },
      { signal: controller.signal, pollIntervalMs: 25, fromStart: true },
    );

    await appendFile(logFile, fullBytes.subarray(0, splitPoint));
    // Wait long enough for at least one poll to read the partial UTF-8 bytes.
    await new Promise((r) => setTimeout(r, 70));
    await appendFile(logFile, fullBytes.subarray(splitPoint));

    await tailPromise;
    expect(seen).toHaveLength(1);
    expect(seen[0]?.['reason']).toBe(emojiText);
    expect(String(seen[0]?.['reason'])).not.toContain('\ufffd');
  });

  it('discards oversized single lines as malformed in readAuditRecords and tailAuditRecords while keeping valid lines', async () => {
    const dir = await makeTempDir();
    const auditDir = join(dir, 'audit');
    await mkdir(auditDir, { mode: 0o700 });

    const goodBefore = buildConfirmStateRejectedRecord({
      receipt: '01JG0000000000000000000201',
      ts: '2026-12-24T12:00:00.000Z',
      reason: 'before',
    });
    const goodAfter = buildConfirmStateRejectedRecord({
      receipt: '01JG0000000000000000000202',
      ts: '2026-12-24T12:00:01.000Z',
      reason: 'after',
    });
    const oversizedLine = `{"v":1,"event":"confirm_state_rejected","receipt":"big","ts":"2026-12-24T12:00:00.500Z","reason":"${'x'.repeat(MAX_AUDIT_LINE_BYTES + 128)}"}`;
    const logFile = join(auditDir, 'oversized.jsonl');
    await writeFile(logFile, `${JSON.stringify(goodBefore)}\n${oversizedLine}\n${JSON.stringify(goodAfter)}\n`, 'utf8');

    const res = await readAuditRecords(auditDir);
    expect(res.filesRead).toBe(1);
    expect(res.malformedLines).toBe(1);
    expect(res.records.map((r) => r.receipt)).toEqual([goodBefore.receipt, goodAfter.receipt]);

    const controller = new AbortController();
    const tailed: AuditRecord[] = [];
    let tailMalformed = 0;
    await tailAuditRecords(
      auditDir,
      (rec) => {
        tailed.push(rec);
        if (tailed.length >= 2) controller.abort();
      },
      {
        signal: controller.signal,
        pollIntervalMs: 25,
        fromStart: true,
        onMalformed: (count) => {
          tailMalformed += count;
        },
      },
    );
    expect(tailMalformed).toBe(1);
    expect(tailed.map((r) => r.receipt)).toEqual([goodBefore.receipt, goodAfter.receipt]);
  });

  it('handles prototype-colliding status names like toString and __proto__ safely in summarizeAuditRecords', () => {
    const records: AuditRecord[] = [
      { v: 1, event: 'outcome', receipt: 'r1', ts: '2026-12-24T10:00:00.000Z', status: 'toString' },
      { v: 1, event: 'outcome', receipt: 'r2', ts: '2026-12-24T10:00:01.000Z', status: 'toString' },
      { v: 1, event: 'outcome', receipt: 'r3', ts: '2026-12-24T10:00:02.000Z', status: '__proto__' },
      { v: 1, event: 'outcome', receipt: 'r4', ts: '2026-12-24T10:00:03.000Z', status: 'ok' },
    ];
    const summary = summarizeAuditRecords(records);
    expect(summary.outcomes).toBe(4);
    expect(summary.byStatus['toString']).toBe(2);
    expect(summary.byStatus['ok']).toBe(1);
    expect(Object.hasOwn(summary.byStatus, '__proto__')).toBe(true);
    expect(Object.getOwnPropertyDescriptor(summary.byStatus, '__proto__')?.value).toBe(1);
    expect(Object.getPrototypeOf(summary.byStatus)).toBe(Object.prototype);
  });
});
