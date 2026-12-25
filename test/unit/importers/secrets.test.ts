/**
 * Unit tests for secret extraction in `mcp-wicket init` (design 4.4).
 *
 * All fake secrets are constructed at runtime from parts.
 */
import { describe, expect, it } from 'vitest';

import { extractSecrets, type ImportedServerEntry } from '../../../src/importers/index.ts';

function fakeSecret(prefix: string, body: string): string {
  return [prefix, body, '9182736455'].join('_');
}

function fakePrefixToken(head: string, tail: string): string {
  return `${head}${tail}`;
}

function entry(id: string, server: ImportedServerEntry['server']): ImportedServerEntry {
  return {
    rawName: id,
    id,
    server,
    sourcePath: '/tmp/test.json',
    scope: 'project',
  };
}

describe('extractSecrets', () => {
  it('preserves existing ${VAR} and ${VAR:-default} references and normalizes ${env:VAR}', () => {
    const result = extractSecrets([
      entry('github', {
        transport: 'http',
        url: 'https://mcp.example.com/${ENDPOINT:-v1}',
        headers: {
          Authorization: 'Bearer ${GITHUB_TOKEN}',
          'X-Workspace': '${env:WORKSPACE_ID}',
        },
        hasOAuthSettings: false,
      }),
      entry('local', {
        transport: 'stdio',
        command: 'npx',
        args: ['-y', 'srv@1.0.0', '--token', '${LOCAL_TOKEN}'],
        env: {
          EXISTING: '${EXISTING_VAR}',
          FALLBACK: '${OPTIONAL_VAR:-fallback}',
          VSCODE: '${env:VSCODE_SECRET}',
        },
      }),
    ]);

    expect(result.extractedEnv).toEqual({});
    expect(result.flagged).toEqual([]);
    expect(result.servers[0]?.server).toEqual({
      transport: 'http',
      url: 'https://mcp.example.com/${ENDPOINT:-v1}',
      headers: {
        Authorization: 'Bearer ${GITHUB_TOKEN}',
        'X-Workspace': '${WORKSPACE_ID}',
      },
      hasOAuthSettings: false,
    });
    expect(result.servers[1]?.server).toEqual({
      transport: 'stdio',
      command: 'npx',
      args: ['-y', 'srv@1.0.0', '--token', '${LOCAL_TOKEN}'],
      env: {
        EXISTING: '${EXISTING_VAR}',
        FALLBACK: '${OPTIONAL_VAR:-fallback}',
        VSCODE: '${VSCODE_SECRET}',
      },
    });
    expect(result.requiredVars).toEqual([
      'ENDPOINT',
      'EXISTING_VAR',
      'GITHUB_TOKEN',
      'LOCAL_TOKEN',
      'OPTIONAL_VAR',
      'VSCODE_SECRET',
      'WORKSPACE_ID',
    ]);
  });

  it('replaces every literal env and header value with ${NAME} references', () => {
    const dbPass = fakeSecret('pg', 'pass');
    const apiKey = fakeSecret('api', 'key');
    const bearer = fakeSecret('br', 'tok');

    const result = extractSecrets([
      entry('db', {
        transport: 'stdio',
        command: 'npx',
        args: ['-y', 'pg-mcp@1.0.0'],
        env: {
          NODE_ENV: 'production',
          DB_PASS: dbPass,
        },
      }),
      entry('api', {
        transport: 'http',
        url: 'https://api.example.com/mcp',
        headers: {
          Authorization: `Bearer ${bearer}`,
          'X-Api-Key': apiKey,
        },
        hasOAuthSettings: false,
      }),
    ]);

    const serialized = JSON.stringify(result.servers);
    expect(serialized).not.toContain('production');
    expect(serialized).not.toContain(dbPass);
    expect(serialized).not.toContain(apiKey);
    expect(serialized).not.toContain(bearer);

    expect(result.servers[0]?.server).toEqual({
      transport: 'stdio',
      command: 'npx',
      args: ['-y', 'pg-mcp@1.0.0'],
      env: {
        NODE_ENV: '${NODE_ENV}',
        DB_PASS: '${DB_PASS}',
      },
    });
    expect(result.servers[1]?.server).toEqual({
      transport: 'http',
      url: 'https://api.example.com/mcp',
      headers: {
        Authorization: 'Bearer ${AUTHORIZATION_TOKEN}',
        'X-Api-Key': '${X_API_KEY}',
      },
      hasOAuthSettings: false,
    });
    expect(result.extractedEnv).toEqual({
      AUTHORIZATION_TOKEN: bearer,
      DB_PASS: dbPass,
      NODE_ENV: 'production',
      X_API_KEY: apiKey,
    });
  });

  it('extracts and flags URL userinfo passwords and credential query parameters', () => {
    const urlPass = fakeSecret('url', 'pwd');
    const queryKey = fakeSecret('q', 'secret');
    const argDbPass = fakeSecret('db', 'pwd');

    const result = extractSecrets([
      entry('remote', {
        transport: 'http',
        url: `https://alice:${urlPass}@mcp.example.com/v1?mode=read&api_key=${queryKey}`,
        headers: {},
        hasOAuthSettings: false,
      }),
      entry('warehouse', {
        transport: 'stdio',
        command: 'npx',
        args: ['-y', 'postgres-mcp@1.0.0', `postgres://reader:${argDbPass}@db.internal:5432/analytics`],
        env: {},
      }),
    ]);

    const serialized = JSON.stringify(result.servers);
    expect(serialized).not.toContain(urlPass);
    expect(serialized).not.toContain(queryKey);
    expect(serialized).not.toContain(argDbPass);

    expect(result.servers[0]?.server).toEqual({
      transport: 'http',
      url: 'https://alice:${URL_PASSWORD}@mcp.example.com/v1?mode=read&api_key=${API_KEY}',
      headers: {},
      hasOAuthSettings: false,
    });
    expect(result.servers[1]?.server).toEqual({
      transport: 'stdio',
      command: 'npx',
      args: ['-y', 'postgres-mcp@1.0.0', 'postgres://reader:${ARG_URL_PASSWORD}@db.internal:5432/analytics'],
      env: {},
    });

    expect(result.flagged).toHaveLength(3);
    expect(result.flagged.map((f) => `${f.serverId}:${f.location}:${f.varName}`)).toEqual([
      'remote:url:URL_PASSWORD',
      'remote:url:API_KEY',
      'warehouse:arg:ARG_URL_PASSWORD',
    ]);
    // Flagged metadata must never contain secret values.
    expect(JSON.stringify(result.flagged)).not.toContain(urlPass);
    expect(JSON.stringify(result.flagged)).not.toContain(queryKey);
    expect(JSON.stringify(result.flagged)).not.toContain(argDbPass);
  });

  it('extracts and flags credential-like arguments (flags, headers, Bearer, known tokens) without touching normal args', () => {
    const flagTok = fakeSecret('flag', 'val');
    const inlineKey = fakeSecret('inline', 'val');
    const headerBearer = fakeSecret('hdr', 'val');
    const knownGh = fakePrefixToken('ghp_', 'a1B2c3D4e5F6g7H8i9J0k1L2');

    const result = extractSecrets([
      entry('cli', {
        transport: 'stdio',
        command: 'npx',
        args: [
          '-y',
          '@scope/tool@2.0.0',
          '/work/site',
          '--port',
          '8080',
          '--token',
          flagTok,
          `--api-key=${inlineKey}`,
          '-H',
          `Authorization: Bearer ${headerBearer}`,
          knownGh,
        ],
        env: {},
      }),
    ]);

    const serialized = JSON.stringify(result.servers);
    expect(serialized).not.toContain(flagTok);
    expect(serialized).not.toContain(inlineKey);
    expect(serialized).not.toContain(headerBearer);
    expect(serialized).not.toContain(knownGh);

    expect(result.servers[0]?.server).toEqual({
      transport: 'stdio',
      command: 'npx',
      args: [
        '-y',
        '@scope/tool@2.0.0',
        '/work/site',
        '--port',
        '8080',
        '--token',
        '${TOKEN}',
        '--api-key=${API_KEY}',
        '-H',
        'Authorization: Bearer ${AUTHORIZATION_TOKEN}',
        '${API_TOKEN}',
      ],
      env: {},
    });
    expect(result.flagged).toHaveLength(4);
    expect(result.extractedEnv).toEqual({
      API_KEY: inlineKey,
      API_TOKEN: knownGh,
      AUTHORIZATION_TOKEN: headerBearer,
      TOKEN: flagTok,
    });
  });

  it('prefixes variable names with server ID when two servers use the same name with different values', () => {
    const tokenA = fakeSecret('alpha', 'one');
    const tokenB = fakeSecret('beta', 'two');
    const shared = fakeSecret('shared', 'same');

    const result = extractSecrets([
      entry('alpha-srv', {
        transport: 'stdio',
        command: 'node',
        args: ['a.js'],
        env: { API_TOKEN: tokenA, SHARED_KEY: shared },
      }),
      entry('beta-srv', {
        transport: 'stdio',
        command: 'node',
        args: ['b.js'],
        env: { API_TOKEN: tokenB, SHARED_KEY: shared },
      }),
    ]);

    expect(result.servers[0]?.server).toMatchObject({
      env: { API_TOKEN: '${ALPHA_SRV_API_TOKEN}', SHARED_KEY: '${SHARED_KEY}' },
    });
    expect(result.servers[1]?.server).toMatchObject({
      env: { API_TOKEN: '${BETA_SRV_API_TOKEN}', SHARED_KEY: '${SHARED_KEY}' },
    });
    expect(result.extractedEnv).toEqual({
      ALPHA_SRV_API_TOKEN: tokenA,
      BETA_SRV_API_TOKEN: tokenB,
      SHARED_KEY: shared,
    });
  });

  it('prefixes a literal variable when another server already references that name via ${VAR}', () => {
    const literal = fakeSecret('lit', 'only');

    const result = extractSecrets([
      entry('one', {
        transport: 'stdio',
        command: 'node',
        args: ['one.js'],
        env: { TOKEN: '${TOKEN}' },
      }),
      entry('two', {
        transport: 'stdio',
        command: 'node',
        args: ['two.js'],
        env: { TOKEN: literal },
      }),
    ]);

    expect(result.servers[0]?.server).toMatchObject({ env: { TOKEN: '${TOKEN}' } });
    expect(result.servers[1]?.server).toMatchObject({ env: { TOKEN: '${TWO_TOKEN}' } });
    expect(result.extractedEnv).toEqual({ TWO_TOKEN: literal });
  });
});
