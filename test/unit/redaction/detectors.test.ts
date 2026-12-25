/** Secret detectors: known formats, high entropy, and custom RE2JS redact rules (design 6.9). */
import { describe, expect, it } from 'vitest';

import type { RuleConfig } from '../../../src/contracts/config.ts';
import type { CanonicalToolId } from '../../../src/contracts/types.ts';
import { PatternError } from '../../../src/policy/safe-regex.ts';
import {
  applySpans,
  compileCustomRedactRules,
  createRedactor,
  detectorsForTool,
  findHighEntropySpans,
  isDecodableJwt,
  KNOWN_FORMAT_DETECTORS,
  resolveSpans,
  runPatternDetector,
  shannonEntropy,
} from '../../../src/redaction/index.ts';
import type { MatchSpan } from '../../../src/redaction/index.ts';

const TOOL = (id: string): CanonicalToolId => id as CanonicalToolId;

/** Runtime fake secret builders so no realistic credentials exist in source. */
const fake = {
  pemKey: (): string =>
    [
      ['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' '),
      ['MIIEowIBAAKCAQEA', '0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7'].join(''),
      ['-----END', 'RSA', 'PRIVATE', 'KEY-----'].join(' '),
    ].join('\n'),
  truncatedPemKey: (): string =>
    [
      ['-----BEGIN', 'OPENSSH', 'PRIVATE', 'KEY-----'].join(' '),
      ['b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB'].join(''),
    ].join('\n'),
  jwt: (header: Record<string, unknown> = { alg: 'HS256', typ: 'JWT' }): string => {
    const h = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
    const p = Buffer.from(JSON.stringify({ sub: 'user-1', iat: 1700000000 }), 'utf8').toString('base64url');
    const s = Buffer.from('signature-bytes-0123456789abcdef', 'utf8').toString('base64url');
    return [h, p, s].join('.');
  },
  githubClassic: (): string => ['ghp', '_'].join('') + 'a1B2c3D4e5F6'.repeat(3),
  githubFineGrained: (): string => ['github', 'pat', '11AA'].join('_') + 'BbCcDdEeFfGgHhIiJjKkLl',
  gitlab: (): string => ['glpat', '-'].join('') + 'AbCdEfGhIj1234567890',
  awsAccessKey: (): string => ['AK', 'IA'].join('') + 'IOSFODNN7EXAMPLE',
  gcpApiKey: (): string => ['AI', 'za'].join('') + 'SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe',
  googleOauth: (): string => ['ya29', '.'].join('') + 'a0AfH6SMBxYz1234567890AbCdEf',
  slackBot: (): string => ['xox', 'b'].join('') + '-' + ['1234567890', '9876543210', 'AbCdEfGhIjKlMnOpQrSt'].join('-'),
  stripeLive: (): string => ['sk', 'live'].join('_') + '_' + '51AbCdEfGhIjKlMnOpQrStUvWx',
  stripeWebhook: (): string => ['whsec', '_'].join('') + 'AbCdEfGhIjKlMnOpQrStUvWxYz01',
  openaiProj: (): string => ['sk', 'proj'].join('-') + '-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz012345',
  anthropic: (): string => ['sk', 'ant', 'api03'].join('-') + '-' + 'AbCdEfGhIjKlMnOpQrStUvWxYz012345',
  npm: (): string => ['npm', '_'].join('') + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
  huggingface: (): string => ['hf', '_'].join('') + 'AbCdEfGhIjKlMnOpQrStUvWxYz012345',
  sendgrid: (): string => ['SG', 'aBcDeFgHiJkLmNoPqRsTuV', '0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0123456'].join('.'),
  linear: (): string => ['lin', 'api'].join('_') + '_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz012345',
  supabase: (): string => ['sbp', '_'].join('') + '0123456789abcdef'.repeat(2) + '01234567',
  urlWithCreds: (): string => ['postgres://', 'svc_user', ':', 's3cr3tP@ss', '@db.internal:5432/prod'].join(''),
  bearer: (): string => ['Bearer ', 'tok_9a8b7c6d5e4f3a2b1c0d'].join(''),
  basic: (): string =>
    ['Basic ', Buffer.from(['admin', ':', 'superpass123'].join(''), 'utf8').toString('base64')].join(''),
  highEntropy: (): string => '9aB2cD4eF6gH8iJ0kL1mN3oP5qR7sT9uV2wX4yZ6',
};

function scanKnownFormats(input: string): { text: string; counts: Map<string, number> } {
  const spans: MatchSpan[] = [];
  for (const d of KNOWN_FORMAT_DETECTORS) runPatternDetector(input, d, spans);
  const counts = new Map<string, number>();
  const text = applySpans(input, spans, counts);
  return { text, counts };
}

describe('known-format detectors', () => {
  it.each([
    ['private-key (PEM)', fake.pemKey(), 'private-key'],
    ['private-key (truncated)', fake.truncatedPemKey(), 'private-key'],
    ['jwt', fake.jwt(), 'jwt'],
    ['github-token (classic)', fake.githubClassic(), 'github-token'],
    ['github-token (fine-grained)', fake.githubFineGrained(), 'github-token'],
    ['gitlab-token', fake.gitlab(), 'gitlab-token'],
    ['aws-access-key', fake.awsAccessKey(), 'aws-access-key'],
    ['gcp-api-key', fake.gcpApiKey(), 'gcp-api-key'],
    ['google-oauth', fake.googleOauth(), 'google-oauth'],
    ['slack-token', fake.slackBot(), 'slack-token'],
    ['stripe-key (live)', fake.stripeLive(), 'stripe-key'],
    ['stripe-key (webhook)', fake.stripeWebhook(), 'stripe-key'],
    ['openai-key', fake.openaiProj(), 'openai-key'],
    ['anthropic-key', fake.anthropic(), 'anthropic-key'],
    ['npm-token', fake.npm(), 'npm-token'],
    ['huggingface-token', fake.huggingface(), 'huggingface-token'],
    ['sendgrid-key', fake.sendgrid(), 'sendgrid-key'],
    ['linear-key', fake.linear(), 'linear-key'],
    ['supabase-key', fake.supabase(), 'supabase-key'],
    ['url-credential', fake.urlWithCreds(), 'url-credential'],
    ['bearer-token', fake.bearer(), 'bearer-token'],
    ['basic-auth', fake.basic(), 'basic-auth'],
  ])('detects %s', (_label, secretValue, expectedType) => {
    const input = `prefix ${secretValue} suffix`;
    const { text, counts } = scanKnownFormats(input);
    expect(counts.get(expectedType)).toBe(1);
    expect(text).toContain(`[REDACTED:${expectedType}]`);
    expect(text).not.toContain(
      secretValue.includes('://') ? 's3cr3tP@ss' : secretValue.replace(/^(Bearer|Basic) /, ''),
    );
  });

  it('only flags JWTs with a decodable JSON object header', () => {
    expect(isDecodableJwt(fake.jwt())).toBe(true);
    expect(isDecodableJwt('notbase64header.payloadpart.signaturepart')).toBe(false);
    const badHeader = Buffer.from('not-json', 'utf8').toString('base64url');
    expect(isDecodableJwt(`${badHeader}.cGF5bG9hZA.c2lnbmF0dXJl`)).toBe(false);
    const noJwtKeys = Buffer.from(JSON.stringify({ foo: 'bar' }), 'utf8').toString('base64url');
    expect(isDecodableJwt(`${noJwtKeys}.cGF5bG9hZA.c2lnbmF0dXJl`)).toBe(false);

    const { text, counts } = scanKnownFormats('version 12345678.abcdefgh.ijklmnop is stable');
    expect(counts.size).toBe(0);
    expect(text).toBe('version 12345678.abcdefgh.ijklmnop is stable');
  });

  it('does not false-positive on English prose with Bearer or Basic', () => {
    const prose = 'The bearer certificate and Bearer Token explain Basic authentication. Read the Bearer Certificate.';
    const { text, counts } = scanKnownFormats(prose);
    expect(counts.size).toBe(0);
    expect(text).toBe(prose);
    expect(scanKnownFormats(`${fake.bearer()}.`).counts.get('bearer-token')).toBe(1);
  });

  it('gives specific provider tokens priority over generic bearer-token', () => {
    const gh = fake.githubClassic();
    const { text, counts } = scanKnownFormats(`Authorization: Bearer ${gh}`);
    expect(text).toBe('Authorization: Bearer [REDACTED:github-token]');
    expect(counts.get('github-token')).toBe(1);
    expect(counts.get('bearer-token')).toBeUndefined();
  });

  it('gives anthropic-key priority over generic openai-key', () => {
    const ant = fake.anthropic();
    const { text, counts } = scanKnownFormats(`key=${ant}`);
    expect(text).toBe('key=[REDACTED:anthropic-key]');
    expect(counts.get('anthropic-key')).toBe(1);
    expect(counts.get('openai-key')).toBeUndefined();
  });

  it('redacts full url-credential including @ inside password and long SQLAlchemy schemes', () => {
    const basicUrl = `prefix ${fake.urlWithCreds()} suffix`;
    const basicOut = scanKnownFormats(basicUrl);
    expect(basicOut.text).toBe('prefix postgres://[REDACTED:url-credential]@db.internal:5432/prod suffix');
    expect(basicOut.counts.get('url-credential')).toBe(1);

    const pwWithAt = ['x', '@', 'RealSecret', 'Password'].join('');
    const longSchemeUrl = [
      'postgresql+psycopg2://',
      'svc_admin',
      ':',
      pwWithAt,
      '@db.prod.internal:5432/app?sslmode=require',
    ].join('');
    const longOut = scanKnownFormats(`dsn=${longSchemeUrl}`);
    expect(longOut.text).toBe(
      'dsn=postgresql+psycopg2://[REDACTED:url-credential]@db.prod.internal:5432/app?sslmode=require',
    );
    expect(longOut.text).not.toContain('RealSecret');
    expect(longOut.text).not.toContain('Password');
    expect(longOut.counts.get('url-credential')).toBe(1);

    const asyncSchemeUrl = ['postgresql+asyncpg://', 'reader', ':', pwWithAt, '@db.local/main'].join('');
    const asyncOut = scanKnownFormats(asyncSchemeUrl);
    expect(asyncOut.text).toBe('postgresql+asyncpg://[REDACTED:url-credential]@db.local/main');

    // Non-credential URLs with @ in path/query/fragment must not false-positive.
    const benignUrls = ['https://example.com:8080/path?email=user@host.com', 'https://example.com:8080#section@top'];
    for (const url of benignUrls) {
      const res = scanKnownFormats(url);
      expect(res.text).toBe(url);
      expect(res.counts.size).toBe(0);
    }
  });

  it('merges overlapping spans without leaking enclosing PEM keys, URL passwords, or partial known values', () => {
    // 1. Known-value inside a PEM private key must not leak the rest of the PEM body.
    const innerSecret = ['0Z3VS5JJ', 'cds3xfn/'].join('');
    const pem = fake.pemKey();
    expect(pem).toContain(innerSecret);
    const pemRedactor = createRedactor({
      configuredValues: [
        { server: 's', setting: 'env', name: 'INNER_SECRET', variables: ['INNER_SECRET'], value: innerSecret },
      ],
    });
    const pemRes = pemRedactor.text(`key:\n${pem}\ndone`);
    expect(pemRes.value).toBe('key:\n[REDACTED:known-value]\ndone');
    expect(pemRes.value).not.toContain('BEGIN');
    expect(pemRes.value).not.toContain('MIIEowIBAAKCAQEA');
    expect(pemRes.value).not.toContain('END');

    // 2. AWS or GitHub token used as URL username must still redact the URL password.
    const urlPass = ['TopSecret', 'Pass99'].join('');
    const awsUrl = `postgres://${fake.awsAccessKey()}:${urlPass}@db.internal:5432/prod`;
    const awsRes = scanKnownFormats(awsUrl);
    expect(awsRes.text).toBe('postgres://[REDACTED:aws-access-key]@db.internal:5432/prod');
    expect(awsRes.text).not.toContain(urlPass);

    const ghUrl = `https://${fake.githubClassic()}:${urlPass}@git.internal/org/repo.git`;
    const ghRes = scanKnownFormats(ghUrl);
    expect(ghRes.text).toBe('https://[REDACTED:github-token]@git.internal/org/repo.git');
    expect(ghRes.text).not.toContain(urlPass);

    // 3. Partially overlapping known values merge completely so neither side leaks.
    const leftVal = ['abcdefgh', '1234'].join('');
    const rightVal = ['1234', 'ijklmnop'].join('');
    const overlapRedactor = createRedactor({
      configuredValues: [
        { server: 's', setting: 'env', name: 'SECRET_A', variables: ['SECRET_A'], value: leftVal },
        { server: 's', setting: 'env', name: 'SECRET_B', variables: ['SECRET_B'], value: rightVal },
      ],
    });
    const overlapRes = overlapRedactor.text('prefix abcdefgh1234ijklmnop suffix');
    expect(overlapRes.value).toBe('prefix [REDACTED:known-value] suffix');
    expect(overlapRes.value).not.toContain('abcdefgh');
    expect(overlapRes.value).not.toContain('ijklmnop');

    // 4. Adjacent spans (candidate.start === current.end) stay separate.
    const adjacent = resolveSpans([
      { start: 0, end: 5, type: 'a', priority: 10 },
      { start: 5, end: 10, type: 'b', priority: 10 },
    ]);
    expect(adjacent).toEqual([
      { start: 0, end: 5, type: 'a', priority: 10 },
      { start: 5, end: 10, type: 'b', priority: 10 },
    ]);
  });

  it('resolves 50,000 spans in O(M log M) time without quadratic blowup', () => {
    const spans: MatchSpan[] = [];
    for (let i = 0; i < 50_000; i += 1) {
      const start = i * 4;
      spans.push({ start, end: start + 2, type: 'known-value', priority: 100 });
    }
    const t0 = performance.now();
    const resolved = resolveSpans(spans);
    const elapsedMs = performance.now() - t0;
    expect(resolved).toHaveLength(50_000);
    expect(elapsedMs).toBeLessThan(2000);
  });
});

describe('high-entropy detector', () => {
  it('flags 32+ char high-entropy tokens and path segments', () => {
    const token = fake.highEntropy();
    expect(shannonEntropy(token)).toBeGreaterThan(4.5);

    const spans: MatchSpan[] = [];
    findHighEntropySpans(`secret=${token}`, spans);
    expect(spans).toHaveLength(1);
    expect(spans[0]?.type).toBe('high-entropy');

    const pathSpans: MatchSpan[] = [];
    findHighEntropySpans(`https://example.com/api/v1/${token}`, pathSpans);
    expect(pathSpans).toHaveLength(1);
  });

  it('does not flag commit hashes, SHA-256 digests, UUIDs, short strings, or file paths', () => {
    const safeInputs = [
      'commit 0123456789abcdef0123456789abcdef01234567',
      'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      'id 550e8400-e29b-41d4-a716-446655440000',
      'path /usr/local/lib/node_modules/mcp-wicket/dist/bin.js',
      'short Ab3Cd5Ef7Gh9',
      'identifier this_is_a_very_long_configuration_variable_name',
    ];
    for (const input of safeInputs) {
      const spans: MatchSpan[] = [];
      findHighEntropySpans(input, spans);
      expect(spans, `unexpected entropy match in: ${input}`).toHaveLength(0);
    }
  });

  it('honors secrets.entropy modes: off, audit (default), and all', () => {
    const token = fake.highEntropy();
    const offRedactor = createRedactor({ secrets: { entropy: 'off', ignoreEnv: [] } });
    const auditRedactor = createRedactor({ secrets: { entropy: 'audit', ignoreEnv: [] } });
    const allRedactor = createRedactor({ secrets: { entropy: 'all', ignoreEnv: [] } });

    expect(offRedactor.text(token).found).toEqual([]);
    expect(offRedactor.result(TOOL('db.query'), { content: [{ type: 'text', text: token }] }).found).toEqual([]);

    expect(auditRedactor.text(token).value).toBe('[REDACTED:high-entropy]');
    expect(auditRedactor.args({ note: token }).value['note']).toBe('[REDACTED:high-entropy]');
    expect(auditRedactor.result(TOOL('db.query'), { content: [{ type: 'text', text: token }] }).found).toEqual([]);
    expect(auditRedactor.findInArgs({ note: token })).toEqual([]);

    expect(
      allRedactor.result(TOOL('db.query'), { content: [{ type: 'text', text: token }] }).value.content[0]?.['text'],
    ).toBe('[REDACTED:high-entropy]');
    expect(allRedactor.findInArgs({ note: token })).toEqual([{ type: 'high-entropy', count: 1 }]);
  });
});

describe('custom redact rules (RE2JS)', () => {
  it('scopes custom patterns by exact tool selector and runs in linear time', () => {
    const rules: RuleConfig[] = [
      {
        id: 'hide-emails',
        effect: 'redact',
        tools: ['warehouse.query', 'warehouse.export_*'],
        patterns: [{ name: 'email', regex: '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}' }],
      },
    ];
    const compiled = compileCustomRedactRules(rules);
    expect(detectorsForTool(compiled, 'warehouse.query')).toHaveLength(1);
    expect(detectorsForTool(compiled, 'warehouse.export_csv')).toHaveLength(1);
    expect(detectorsForTool(compiled, 'warehouse.QUERY')).toHaveLength(0);
    expect(detectorsForTool(compiled, 'github.get_issue')).toHaveLength(0);

    const redactor = createRedactor({ rules });
    const matched = redactor.result(TOOL('warehouse.query'), {
      content: [{ type: 'text', text: 'Contact alice@example.com or bob@acme.org' }],
    });
    expect(matched.value.content[0]?.['text']).toBe('Contact [REDACTED:email] or [REDACTED:email]');
    expect(matched.found).toEqual([{ type: 'email', count: 2 }]);

    const unmatched = redactor.result(TOOL('github.get_issue'), {
      content: [{ type: 'text', text: 'Contact alice@example.com' }],
    });
    expect(unmatched.value.content[0]?.['text']).toBe('Contact alice@example.com');
    expect(unmatched.found).toEqual([]);
  });

  it('rejects unsupported RE2 constructs and patterns matching empty string', () => {
    const badRules: RuleConfig[][] = [
      [{ id: 'empty', effect: 'redact', tools: ['a.b'], patterns: [{ name: 'e', regex: 'a*' }] }],
      [{ id: 'backref', effect: 'redact', tools: ['a.b'], patterns: [{ name: 'b', regex: '(a+)\\1' }] }],
      [{ id: 'lookahead', effect: 'redact', tools: ['a.b'], patterns: [{ name: 'l', regex: '(?=a)a' }] }],
    ];
    for (const rules of badRules) {
      expect(() => compileCustomRedactRules(rules)).toThrow(PatternError);
    }
  });
});
