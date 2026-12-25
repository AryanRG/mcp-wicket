/** Known-value extraction, sensitive/benign naming, sub-parts and encoding variants (design 6.9). */
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { createConfigLoader } from '../../../src/config/index.ts';
import type { ConfiguredValue } from '../../../src/contracts/config.ts';
import {
  buildKnownValuesIndex,
  configuredValuesFromConfig,
  deriveSubparts,
  isBenignEnvName,
  isBenignHeaderName,
  isSensitiveName,
  resolveSpans,
  splitNameParts,
} from '../../../src/redaction/index.ts';
import { httpServer, makeConfig, stdioServer } from '../../fakes/config.ts';

function secret(label: string, suffix = '9x7z5v3n'): string {
  return ['sec', label, suffix].join('-');
}

describe('name classification', () => {
  it('splits identifiers on _, -, ., case changes, and digits', () => {
    expect(splitNameParts('X-API-Key')).toEqual(['x', 'api', 'key']);
    expect(splitNameParts('apiKey')).toEqual(['api', 'key']);
    expect(splitNameParts('APIKey')).toEqual(['api', 'key']);
    expect(splitNameParts('x_auth_header')).toEqual(['x', 'auth', 'header']);
    expect(splitNameParts('S3Key')).toEqual(['s', '3', 'key']);
  });

  it.each([
    'GITHUB_TOKEN',
    'api_secret',
    'DB_PASSWORD',
    'dbPass',
    'GOOGLE_APPLICATION_CREDENTIALS',
    'Authorization',
    'Cookie',
    'Set-Cookie',
    'APIKEY',
    'apiKey',
    'X-API-Key',
    'APIKey',
    'X-Auth-User',
    'authHeader',
    'primary_key',
    'key1',
    'auth0',
  ])('classifies %s as sensitive', (name) => {
    expect(isSensitiveName(name)).toBe(true);
  });

  it.each([
    'NODE_ENV',
    'REGION',
    'MONKEY',
    'AUTHOR',
    'KEYBOARD',
    'Content-Type',
    'Accept',
    'Accept-Language',
    'User-Agent',
    'HOST',
    'PORT',
    'LOG_LEVEL',
  ])('does not classify %s as sensitive', (name) => {
    expect(isSensitiveName(name)).toBe(false);
  });

  it('recognizes benign environment and header names', () => {
    for (const name of [
      'NODE_ENV',
      'TZ',
      'LANG',
      'LC_ALL',
      'LC_CTYPE',
      'PATH',
      'HOME',
      'USER',
      'LOGNAME',
      'SHELL',
      'TERM',
      'TMPDIR',
      'PWD',
      'HOST',
      'HOSTNAME',
      'PORT',
      'LOG_LEVEL',
    ]) {
      expect(isBenignEnvName(name)).toBe(true);
    }
    expect(isBenignEnvName('DATABASE_URL')).toBe(false);

    for (const header of ['Accept', 'accept-language', 'CONTENT-TYPE', 'User-Agent']) {
      expect(isBenignHeaderName(header)).toBe(true);
    }
    expect(isBenignHeaderName('X-Custom')).toBe(false);
  });
});

describe('known-values registration rules', () => {
  it('registers literal values under sensitive names but ignores literal benign/non-sensitive values', () => {
    const litToken = secret('literal');
    const litOther = secret('plain');
    const values: ConfiguredValue[] = [
      { server: 'gh', setting: 'env', name: 'GITHUB_TOKEN', variables: [], value: litToken },
      { server: 'gh', setting: 'env', name: 'NODE_ENV', variables: [], value: 'production' },
      { server: 'gh', setting: 'env', name: 'APP_NAME', variables: [], value: litOther },
    ];

    const index = buildKnownValuesIndex(values);
    expect(index.findSpans(`leaked ${litToken}`)).toHaveLength(1);
    expect(index.findSpans('running in production')).toHaveLength(0);
    expect(index.findSpans(`name ${litOther}`)).toHaveLength(0);
    expect(index.registeredNames).toContain('gh.env.GITHUB_TOKEN');
    // Registered names never contain secret values.
    expect(index.registeredNames.join(',')).not.toContain(litToken);
  });

  it('registers ${VAR}-expanded values when neither variable nor setting is benign', () => {
    const customExpanded = secret('expanded');
    const benignVarVal = secret('from-host');
    const benignHeaderVal = secret('from-ct');

    const values: ConfiguredValue[] = [
      { server: 'db', setting: 'env', name: 'CUSTOM_CONN', variables: ['MY_CONN_STR'], value: customExpanded },
      { server: 'db', setting: 'env', name: 'CUSTOM_HOST', variables: ['HOST'], value: benignVarVal },
      { server: 'api', setting: 'header', name: 'Content-Type', variables: ['MY_CT'], value: benignHeaderVal },
    ];

    const index = buildKnownValuesIndex(values);
    expect(index.findSpans(`conn=${customExpanded}`)).toHaveLength(1);
    expect(index.findSpans(`host=${benignVarVal}`)).toHaveLength(0);
    expect(index.findSpans(`ct=${benignHeaderVal}`)).toHaveLength(0);
    expect(index.registeredNames).toEqual(['MY_CONN_STR']);
  });

  it('sensitive name always wins over benign name', () => {
    const tok1 = secret('win1');
    const tok2 = secret('win2');
    const values: ConfiguredValue[] = [
      { server: 'app', setting: 'env', name: 'NODE_ENV', variables: ['APP_SECRET_TOKEN'], value: tok1 },
      { server: 'api', setting: 'header', name: 'User-Agent', variables: ['SERVICE_API_KEY'], value: tok2 },
    ];

    const index = buildKnownValuesIndex(values);
    expect(index.findSpans(`a=${tok1} b=${tok2}`)).toHaveLength(2);
    expect(index.registeredNames).toContain('APP_SECRET_TOKEN');
    expect(index.registeredNames).toContain('SERVICE_API_KEY');
  });

  it('respects secrets.ignore_env', () => {
    const regionVal = 'us-east-1-custom';
    const realSecret = secret('keep');
    const values: ConfiguredValue[] = [
      { server: 'aws', setting: 'env', name: 'AWS_REGION', variables: ['REGION'], value: regionVal },
      { server: 'aws', setting: 'env', name: 'PUBLIC_KEY', variables: ['PUBLIC_KEY'], value: 'pub-key-12345678' },
      { server: 'aws', setting: 'env', name: 'API_TOKEN', variables: ['API_TOKEN'], value: realSecret },
    ];

    const index = buildKnownValuesIndex(values, { ignoreEnv: ['REGION', 'PUBLIC_KEY'] });
    expect(index.findSpans(regionVal)).toHaveLength(0);
    expect(index.findSpans('pub-key-12345678')).toHaveLength(0);
    expect(index.findSpans(realSecret)).toHaveLength(1);
    expect(index.registeredNames).not.toContain('REGION');
    expect(index.registeredNames).not.toContain('PUBLIC_KEY');
    expect(index.registeredNames).toContain('API_TOKEN');
  });

  it('skips values under 8 chars and common words, emitting warnings without leaking values', () => {
    const values: ConfiguredValue[] = [
      { server: 'app', setting: 'env', name: 'SHORT_TOKEN', variables: ['SHORT_TOKEN'], value: 'tiny123' },
      { server: 'app', setting: 'env', name: 'COMMON_SECRET', variables: ['COMMON_SECRET'], value: 'production' },
      { server: 'app', setting: 'env', name: 'LOCAL_PASS', variables: [], value: 'localhost' },
      { server: 'app', setting: 'header', name: 'X-Api-Key', variables: [], value: 'application/json' },
    ];

    const index = buildKnownValuesIndex(values);
    expect(index.literals).toHaveLength(0);
    expect(index.warnings.length).toBeGreaterThanOrEqual(4);
    const joined = index.warnings.join('\n');
    expect(joined).toContain('SHORT_TOKEN');
    expect(joined).toContain('COMMON_SECRET');
    expect(joined).toContain('app.env.LOCAL_PASS');
    expect(joined).toContain('app.header.X-Api-Key');
    // Values must never appear in warnings.
    expect(joined).not.toContain('tiny123');
    expect(joined).not.toContain('production');
    expect(joined).not.toContain('localhost');
    expect(joined).not.toContain('application/json');
  });
});

describe('sub-part derivation and encoding variants', () => {
  it('derives URL passwords (raw + percent-decoded) and sensitive query params', () => {
    const decodedPass = ['p@ss', 'w/rd:99!'].join('');
    const encodedPass = encodeURIComponent(decodedPass);
    const queryKey = secret('qkey');
    const url = `postgres://alice:${encodedPass}@db.internal:5432/app?api_key=${queryKey}&page=1`;

    const subparts = deriveSubparts(url);
    expect(subparts).toContain(encodedPass);
    expect(subparts).toContain(decodedPass);
    expect(subparts).toContain(queryKey);
    expect(subparts).not.toContain('1');

    const index = buildKnownValuesIndex([
      { server: 'db', setting: 'env', name: 'DATABASE_URL', variables: ['DATABASE_URL'], value: url },
    ]);
    const upperHex = encodedPass.replace(/%[0-9a-fA-F]{2}/g, (m) => m.toUpperCase());
    const lowerHex = encodedPass.replace(/%[0-9a-fA-F]{2}/g, (m) => m.toLowerCase());
    expect(resolveSpans(index.findSpans(`raw pass: ${decodedPass}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`enc pass upper: ${upperHex}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`enc pass lower: ${lowerHex}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`query leak: ${queryKey}`))).toHaveLength(1);
  });

  it('derives Bearer token and Basic auth data, decoded pair, and password', () => {
    const bearerTok = secret('bearer');
    const basicPass = secret('basicpw');
    const pair = `svcuser:${basicPass}`;
    const basicData = Buffer.from(pair, 'utf8').toString('base64');

    const index = buildKnownValuesIndex([
      { server: 'api', setting: 'header', name: 'Authorization', variables: ['TOK'], value: `Bearer ${bearerTok}` },
      { server: 'legacy', setting: 'header', name: 'Authorization', variables: [], value: `Basic ${basicData}` },
    ]);

    expect(resolveSpans(index.findSpans(`token=${bearerTok}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`b64=${basicData}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`pair=${pair}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`pw=${basicPass}`))).toHaveLength(1);
  });

  it('matches raw, mixed-case percent-encoded, standard Base64, and unpadded Base64URL forms', () => {
    const raw = ['k+e/y', '=val?99&!'].join('');
    const index = buildKnownValuesIndex([
      { server: 's', setting: 'env', name: 'MY_SECRET', variables: ['MY_SECRET'], value: raw },
    ]);

    const pctUpper = encodeURIComponent(raw);
    const pctLower = pctUpper.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
    const pctMixed = pctUpper.replace(
      /%([0-9A-F])([0-9A-F])/g,
      (_m, a: string, b: string) => `%${a.toLowerCase()}${b.toUpperCase()}`,
    );
    const b64 = Buffer.from(raw, 'utf8').toString('base64');
    const b64url = Buffer.from(raw, 'utf8').toString('base64url');

    expect(resolveSpans(index.findSpans(`raw: ${raw}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`pctU: ${pctUpper}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`pctL: ${pctLower}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`pctM: ${pctMixed}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`b64: ${b64}`))).toHaveLength(1);
    expect(resolveSpans(index.findSpans(`b64url: ${b64url}`))).toHaveLength(1);
  });

  it('extracts configuredValues from WicketConfig directly', () => {
    const tok = secret('fromcfg');
    const cfg = makeConfig({
      servers: [
        httpServer('api', {
          url: 'https://api.example.com/mcp',
          headers: { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' },
        }),
        stdioServer('db', {
          env: { NODE_ENV: 'production', DB_PASS: secret('dbpass') },
          args: ['--api-key', secret('argkey')],
        }),
      ],
    });
    const cvs = configuredValuesFromConfig(cfg);
    const index = buildKnownValuesIndex(cvs);
    expect(index.findSpans(`leak ${tok}`)).toHaveLength(1);
    expect(index.findSpans(`leak ${secret('dbpass')}`)).toHaveLength(1);
    expect(index.findSpans(`leak ${secret('argkey')}`)).toHaveLength(1);
    expect(index.findSpans('production application/json')).toHaveLength(0);
  });

  it('does not throw URIError when a programmatic caller supplies an unpaired surrogate', () => {
    const loneSurrogateSecret = ['sec', '\ud800', 'unpaired99'].join('-');
    const index = buildKnownValuesIndex([
      { server: 's', setting: 'env', name: 'MY_SECRET', variables: ['MY_SECRET'], value: loneSurrogateSecret },
    ]);
    expect(index.findSpans(`raw=${loneSurrogateSecret}`)).toHaveLength(1);
  });
});

describe('integration with ConfigLoader', () => {
  const dirs: string[] = [];

  afterEach(async () => {
    while (dirs.length > 0) {
      const d = dirs.pop();
      if (d !== undefined) await rm(d, { recursive: true, force: true });
    }
  });

  it('registers expanded secrets from loaded wicket.yaml while ignoring NODE_ENV and ignore_env', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'wicket-kv-'));
    dirs.push(dir);
    const yamlPath = join(dir, 'wicket.yaml');
    await writeFile(
      yamlPath,
      [
        'version: 1',
        'secrets:',
        '  ignore_env: [REGION]',
        'servers:',
        '  api:',
        '    transport: http',
        '    url: https://api.example.com/mcp',
        '    headers:',
        '      Authorization: "Bearer ${API_TOKEN}"',
        '      Content-Type: "${CT}"',
        '  worker:',
        '    transport: stdio',
        '    command: node',
        '    args: ["server.js"]',
        '    env:',
        '      NODE_ENV: "${NODE_ENV}"',
        '      AWS_REGION: "${REGION}"',
        '      DATABASE_URL: "${DB_URL}"',
        '',
      ].join('\n'),
      'utf8',
    );

    const apiToken = secret('apitok');
    const dbPass = secret('dbpw');
    const loaded = await createConfigLoader().load(yamlPath, {
      API_TOKEN: apiToken,
      CT: 'application/json',
      NODE_ENV: 'production',
      REGION: 'eu-central-1',
      DB_URL: `postgres://svc:${dbPass}@db.internal/app`,
    });

    const index = buildKnownValuesIndex(loaded.configuredValues, { ignoreEnv: loaded.config.secrets.ignoreEnv });
    expect(index.findSpans(`header: ${apiToken}`)).toHaveLength(1);
    expect(index.findSpans(`pass: ${dbPass}`)).toHaveLength(1);
    expect(index.findSpans('production eu-central-1 application/json')).toHaveLength(0);
    expect(index.registeredNames).toContain('API_TOKEN');
    expect(index.registeredNames).toContain('DB_URL');
    expect(index.registeredNames).not.toContain('NODE_ENV');
    expect(index.registeredNames).not.toContain('REGION');
  });
});
