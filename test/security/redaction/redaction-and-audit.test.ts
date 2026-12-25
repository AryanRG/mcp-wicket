/**
 * Security suite for secret redaction and audit receipt integrity (design 6.9, 6.10, 6.12, 8.2).
 * All fake secrets are constructed at runtime from parts.
 */
import { execFileSync } from 'node:child_process';
import { lstat, mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  AuditWriteError,
  buildDecisionRecord,
  canonicalJsonForDigest,
  createAuditWriter,
  ensureSecureDir,
  formatAuditRecord,
  loadOrCreateHmacKey,
  readAuditRecords,
  truncateAuditJsonStrings,
} from '../../../src/audit/index.ts';
import type { ConfiguredValue, RuleConfig } from '../../../src/contracts/config.ts';
import type { CanonicalToolId, Json, JsonObject, UpstreamResult } from '../../../src/contracts/types.ts';
import { createRedactor } from '../../../src/redaction/index.ts';

const TOOL = (id: string): CanonicalToolId => id as CanonicalToolId;

const tempDirs: string[] = [];
async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'wicket-sec-redaction-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop();
    if (d !== undefined) await rm(d, { recursive: true, force: true });
  }
});

/** Runtime secret builders (no realistic tokens committed in source). */
function buildTestSecrets() {
  const knownUrlPass = ['p@ss', 'W/rd:42!'].join('');
  const knownBasicPass = ['basic', 'Pass', '887766'].join('_');
  const knownBasicPair = ['svc', knownBasicPass].join(':');
  const knownBasicData = Buffer.from(knownBasicPair, 'utf8').toString('base64');
  const knownBearer = ['wk', 'bearer', '99aabbccdd'].join('-');
  const ghToken = ['ghp', '_'].join('') + 'XyZ123456789'.repeat(3);
  const awsKey = ['AK', 'IA'].join('') + '0123456789ABCDEF';
  const stripeKey = ['sk', 'live'].join('_') + '_' + '99887766554433221100aabb';
  const pemBody = ['MIIEvQIBADANBgkqhkiG9w0B', 'AQEFAASCBKcwggSjAgEAAoIBAQC'].join('');
  const pem = [
    ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' '),
    pemBody,
    ['-----END', 'PRIVATE', 'KEY-----'].join(' '),
  ].join('\n');
  const jwt = [
    Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' }), 'utf8').toString('base64url'),
    Buffer.from(JSON.stringify({ sub: 'sec-test' }), 'utf8').toString('base64url'),
    Buffer.from('sig-data-1234567890', 'utf8').toString('base64url'),
  ].join('.');
  return {
    knownUrlPass,
    knownBasicPass,
    knownBasicPair,
    knownBasicData,
    knownBearer,
    ghToken,
    awsKey,
    stripeKey,
    pem,
    pemBody,
    jwt,
  };
}

describe('security: every detector on every surface (design 6.9, 8.2)', () => {
  const s = buildTestSecrets();
  const configuredValues: ConfiguredValue[] = [
    {
      server: 'db',
      setting: 'env',
      name: 'DATABASE_URL',
      variables: ['DATABASE_URL'],
      value: `postgres://admin:${encodeURIComponent(s.knownUrlPass)}@db.internal:5432/app`,
    },
    {
      server: 'legacy',
      setting: 'header',
      name: 'Authorization',
      variables: ['LEGACY_AUTH'],
      value: `Basic ${s.knownBasicData}`,
    },
    {
      server: 'api',
      setting: 'header',
      name: 'Authorization',
      variables: ['API_TOKEN'],
      value: `Bearer ${s.knownBearer}`,
    },
    { server: 'app', setting: 'env', name: 'NODE_ENV', variables: ['NODE_ENV'], value: 'production' },
    { server: 'app', setting: 'env', name: 'HOST', variables: ['HOST'], value: 'localhost' },
    { server: 'api', setting: 'header', name: 'Content-Type', variables: ['CT'], value: 'application/json' },
  ];

  const redactor = createRedactor({ configuredValues });

  it('redacts known values, URL passwords, Basic creds, and known formats across all UpstreamResult surfaces', () => {
    const raw: UpstreamResult = {
      content: [
        { type: 'text', text: `gh=${s.ghToken} pem=${s.pem}` },
        {
          type: 'resource',
          resource: {
            uri: `postgres://u:${encodeURIComponent(s.knownUrlPass)}@host/db`,
            text: `jwt=${s.jwt} basic=${s.knownBasicPass}`,
          },
          annotations: { note: `aws=${s.awsKey}` },
        },
        {
          type: 'resource_link',
          uri: `https://example.com/${s.knownBearer}`,
          name: `n-${s.stripeKey}`,
          title: `t-${s.knownBasicData}`,
          description: `d-${s.knownBasicPair}`,
        },
      ],
      structuredContent: {
        [`k-${s.knownBearer}`]: `v-${s.ghToken}`,
        nested: { deep: s.knownUrlPass },
      },
      _meta: {
        [`m-${s.awsKey}`]: `mv-${s.jwt}`,
      },
    };

    const out = redactor.result(TOOL('api.fetch'), raw);
    expect(out.unscanned).toBe(false);
    expect(out.found.length).toBeGreaterThan(0);

    const serialized = JSON.stringify(out.value);
    for (const secretStr of [
      s.knownUrlPass,
      encodeURIComponent(s.knownUrlPass),
      s.knownBasicPass,
      s.knownBasicPair,
      s.knownBasicData,
      s.knownBearer,
      s.ghToken,
      s.awsKey,
      s.stripeKey,
      s.jwt,
      s.pemBody,
    ]) {
      expect(serialized, `secret leaked in result surface`).not.toContain(secretStr);
    }
  });

  it('redacts Base64, Base64URL, and upper/lower/mixed percent-encoded known values', () => {
    const pct = encodeURIComponent(s.knownUrlPass);
    const pctUpper = pct.replace(/%[0-9a-fA-F]{2}/g, (m) => m.toUpperCase());
    const pctLower = pct.replace(/%[0-9a-fA-F]{2}/g, (m) => m.toLowerCase());
    const pctMixed = pct.replace(
      /%([0-9a-fA-F])([0-9a-fA-F])/g,
      (_m, a: string, b: string) => `%${a.toLowerCase()}${b.toUpperCase()}`,
    );
    const variants = [
      s.knownUrlPass,
      pctUpper,
      pctLower,
      pctMixed,
      Buffer.from(s.knownUrlPass, 'utf8').toString('base64'),
      Buffer.from(s.knownUrlPass, 'utf8').toString('base64url'),
      Buffer.from(s.knownBearer, 'utf8').toString('base64'),
      Buffer.from(s.knownBearer, 'utf8').toString('base64url'),
    ];
    for (const variant of variants) {
      const res = redactor.result(TOOL('api.fetch'), {
        content: [{ type: 'text', text: `leaked=${variant}` }],
      });
      expect(res.found).toEqual([{ type: 'known-value', count: 1 }]);
      expect(res.value.content[0]?.['text']).toBe('leaked=[REDACTED:known-value]');
    }
  });

  it('redacts progress messages and JSON-RPC error message + data without leaking secrets or terminal escapes', () => {
    const prog = redactor.progress(TOOL('api.fetch'), {
      progress: 1,
      total: 2,
      message: `loading ${s.knownBearer}\x1b[31m\u202e\rinjected`,
    });
    expect(prog.value.message).not.toContain(s.knownBearer);
    expect(prog.value.message).not.toContain('\x1b');
    expect(prog.value.message).not.toContain('\u202e');
    expect(prog.value.message).not.toContain('\r');

    const err = redactor.error(TOOL('api.fetch'), {
      message: `upstream failed with ${s.ghToken} and ${s.knownUrlPass}`,
      data: { [`err_${s.awsKey}`]: `body ${s.jwt}` },
    });
    expect(err.value.message).not.toContain(s.ghToken);
    expect(err.value.message).not.toContain(s.knownUrlPass);
    const dataJson = JSON.stringify(err.value.data);
    expect(dataJson).not.toContain(s.awsKey);
    expect(dataJson).not.toContain(s.jwt);
  });

  it('produces zero findings for benign config values and leaves clean text byte-for-byte unchanged', () => {
    const clean = 'Running production service on localhost with Content-Type application/json.';
    const t = redactor.text(clean);
    expect(t.found).toEqual([]);
    expect(t.value).toBe(clean);

    const r = redactor.result(TOOL('api.fetch'), {
      content: [{ type: 'text', text: clean }],
    });
    expect(r.found).toEqual([]);
    expect(r.value.content[0]?.['text']).toBe(clean);
  });

  it('runs catastrophic custom redact patterns in linear time via RE2JS (no ReDoS)', () => {
    const rules: RuleConfig[] = [
      {
        id: 'catastrophic',
        effect: 'redact',
        tools: ['api.fetch'],
        patterns: [{ name: 'bomb', regex: '(a+)+b' }],
      },
    ];
    const customRedactor = createRedactor({ rules });
    const hostileInput = `${'a'.repeat(50_000)}!`;
    const start = performance.now();
    const res = customRedactor.result(TOOL('api.fetch'), {
      content: [{ type: 'text', text: hostileInput }],
    });
    expect(performance.now() - start).toBeLessThan(5000);
    expect(res.found).toEqual([]);
    expect(res.value.content[0]?.['text']).toBe(hostileInput);
  });

  it('does not pollute Object.prototype when redacting __proto__ keys', () => {
    const payload = JSON.parse(`{"__proto__":{"polluted":"${s.knownBearer}"}}`) as JsonObject;
    const res = redactor.args(payload);
    expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
    expect(JSON.stringify(res.value)).not.toContain(s.knownBearer);
  });

  it('handles depth-5000 nested JSON across redactor and audit walkers without stack overflow', () => {
    const depth = 5000;
    const leafValue = `${'a'.repeat(300)}-${s.knownBearer}`;
    const root: Record<string, Json> = {};
    let cursor: Record<string, Json> = root;
    for (let i = 0; i < depth; i += 1) {
      const next: Record<string, Json> = {};
      cursor['n'] = next;
      cursor = next;
    }
    cursor['leaf'] = leafValue;

    const foundInArgs = redactor.findInArgs(root);
    expect(foundInArgs).toEqual([{ type: 'known-value', count: 1 }]);

    const redactedArgs = redactor.args(root);
    expect(redactedArgs.found).toEqual([{ type: 'known-value', count: 1 }]);
    let checkCursor: Json = redactedArgs.value;
    for (let i = 0; i < depth; i += 1) {
      checkCursor = (checkCursor as JsonObject)['n'] as Json;
    }
    const redactedLeaf = (checkCursor as JsonObject)['leaf'];
    expect(typeof redactedLeaf).toBe('string');
    expect(redactedLeaf).not.toContain(s.knownBearer);
    expect(redactedLeaf).toContain('[REDACTED:known-value]');

    const redactedResult = redactor.result(TOOL('api.fetch'), {
      content: [{ type: 'text', text: 'ok' }],
      structuredContent: root,
    });
    expect(redactedResult.found).toEqual([{ type: 'known-value', count: 1 }]);

    const canonical = canonicalJsonForDigest(root);
    expect(canonical.startsWith('{"n":{"n":')).toBe(true);
    expect(canonical.endsWith('}')).toBe(true);

    const truncated = truncateAuditJsonStrings(redactedArgs.value, 64);
    let truncCursor: Json = truncated;
    for (let i = 0; i < depth; i += 1) {
      truncCursor = (truncCursor as JsonObject)['n'] as Json;
    }
    expect(String((truncCursor as JsonObject)['leaf']).length).toBe(64);
  });
});

describe('security: audit symlink refusal, permissions, and failure propagation (design 6.10)', () => {
  it('refuses a symlinked audit directory', async () => {
    const dir = await makeTempDir();
    const realTarget = join(dir, 'real-target');
    const linkAudit = join(dir, 'audit-link');
    await mkdir(realTarget, { mode: 0o700 });
    await symlink(realTarget, linkAudit);

    const writer = createAuditWriter({ auditDir: linkAudit, hmacKeyPath: join(dir, 'hmac.key') });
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

  it('refuses a symlinked HMAC key file', async () => {
    const dir = await makeTempDir();
    const realFile = join(dir, 'real.key');
    const linkKey = join(dir, 'hmac.key');
    await writeFile(realFile, `${'a'.repeat(64)}\n`, 'utf8');
    await symlink(realFile, linkKey);

    await expect(loadOrCreateHmacKey(linkKey)).rejects.toThrow(AuditWriteError);
  });

  it('refuses a pre-planted symlink at the target JSONL audit file via O_NOFOLLOW', async () => {
    const dir = await makeTempDir();
    const auditDir = join(dir, 'audit');
    await mkdir(auditDir, { mode: 0o700 });

    // Create a writer with a predictable tag, then plant a symlink at its next sequence filename.
    const writer = createAuditWriter({
      auditDir,
      hmacKeyPath: join(dir, 'hmac.key'),
      config: { maxFileBytes: 256 },
      processTag: 'symtest',
    });

    await writer.write(
      buildDecisionRecord({
        receipt: writer.newReceiptId(),
        tool: 'files.read_file',
        decision: 'allow',
        rules: ['r'],
        decidedBy: 'r',
        decidingRules: ['r'],
        args: { path: '/work/site/a.txt' },
      }),
    );

    const firstFile = writer.currentFilePath as string;
    const nextFile = firstFile.replace('-0001.jsonl', '-0002.jsonl');
    const victim = join(dir, 'victim.txt');
    await writeFile(victim, 'untouched', 'utf8');
    await symlink(victim, nextFile);

    await expect(
      writer.write(
        buildDecisionRecord({
          receipt: writer.newReceiptId(),
          tool: 'files.read_file',
          decision: 'allow',
          rules: ['r'],
          decidedBy: 'r',
          decidingRules: ['r'],
          args: { path: '/work/site/' + 'b'.repeat(200) },
        }),
      ),
    ).rejects.toThrow(AuditWriteError);
    await writer.close();
  });

  it('enforces 0700 directory and 0600 file permissions and escapes terminal control sequences in output', async () => {
    const dir = await makeTempDir();
    const auditDir = join(dir, 'deep', 'audit');
    const hmacKeyPath = join(dir, 'deep', 'hmac.key');
    const writer = createAuditWriter({ auditDir, hmacKeyPath });

    const rec = buildDecisionRecord({
      receipt: writer.newReceiptId(),
      tool: 'srv.op',
      decision: 'deny',
      code: 'POLICY_DENIED',
      rules: ['r'],
      decidedBy: 'rule\x1b[31m-evil',
      decidingRules: ['r'],
      args: { target: 'demo' },
    });
    await writer.write(rec);
    const filePath = writer.currentFilePath as string;
    await writer.close();

    expect((await lstat(auditDir)).mode & 0o777).toBe(0o700);
    expect((await lstat(filePath)).mode & 0o777).toBe(0o600);
    expect((await lstat(hmacKeyPath)).mode & 0o777).toBe(0o600);

    const { records } = await readAuditRecords(auditDir);
    expect(records).toHaveLength(1);
    const formatted = formatAuditRecord(records[0] as NonNullable<(typeof records)[0]>);
    expect(formatted).not.toContain('\x1b');
    expect(formatted).toContain('\\u{1b}[31m');
  });

  it('refuses symlinked parent directories for both non-existent and existing targets', async () => {
    const dir = await makeTempDir();
    const realParent = join(dir, 'real-parent');
    await mkdir(realParent, { mode: 0o700 });
    await mkdir(join(realParent, 'existing-audit'), { mode: 0o700 });

    const linkParent = join(dir, 'link-parent');
    await symlink(realParent, linkParent);

    await expect(ensureSecureDir(join(linkParent, 'new-audit'))).rejects.toThrow(AuditWriteError);
    await expect(ensureSecureDir(join(linkParent, 'existing-audit'))).rejects.toThrow(AuditWriteError);
  });

  it('rejects oversized HMAC key files and non-regular FIFO files without blocking', async () => {
    const dir = await makeTempDir();
    const bigKey = join(dir, 'big-hmac.key');
    await writeFile(bigKey, 'a'.repeat(2048), 'utf8');
    await expect(loadOrCreateHmacKey(bigKey)).rejects.toThrow(AuditWriteError);

    if (process.platform !== 'win32') {
      const fifoKey = join(dir, 'fifo.key');
      execFileSync('mkfifo', [fifoKey]);
      await expect(loadOrCreateHmacKey(fifoKey)).rejects.toThrow(AuditWriteError);

      const auditDir = join(dir, 'audit-fifo');
      await mkdir(auditDir, { mode: 0o700 });
      const fifoLog = join(auditDir, 'pipe.jsonl');
      execFileSync('mkfifo', [fifoLog]);
      const readRes = await readAuditRecords(auditDir);
      expect(readRes.filesRead).toBe(0);
      expect(readRes.records).toEqual([]);
    }
  });
});
