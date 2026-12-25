/**
 * Unit tests for src/cli/compose.ts (Milestone A4).
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { DefinitionCache } from '../../../src/catalog/index.ts';
import {
  composeLockRuntime,
  composeServeRuntime,
  createStderrLogger,
  resolveComposePaths,
} from '../../../src/cli/compose.ts';
import { createConfigLoader } from '../../../src/config/index.ts';
import { buildPinnedServer, createDefinitionHasher, createPinStore } from '../../../src/integrity/index.ts';
import { SurfaceBuilder } from '../../../src/proxy/index.ts';
import { createRedactor } from '../../../src/redaction/index.ts';
import { fakeCommandIo } from '../../fakes/index.ts';

const temps: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  temps.push(dir);
  return dir;
}

afterEach(() => {
  while (temps.length > 0) {
    const dir = temps.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

describe('createStderrLogger', () => {
  it('writes strictly to stderr, filters by level, redacts secrets, and escapes control characters', () => {
    const lines: string[] = [];
    const secretValue = ['compose', 'logger', 'secret', '9a8b7c6d5e'].join('_');
    const redactor = createRedactor({
      configuredValues: [
        {
          server: 'demo',
          setting: 'env',
          name: 'API_TOKEN',
          variables: ['API_TOKEN'],
          value: secretValue,
        },
      ],
    });
    const logger = createStderrLogger((text) => lines.push(text), 'warn');
    logger.attachRedactor(redactor);

    logger.log('debug', 'debug hidden');
    logger.log('info', 'info hidden');
    logger.log('warn', `leaked ${secretValue}\x1b[31m`, { raw: secretValue });
    logger.log('error', 'fatal error');

    expect(lines).toHaveLength(2);
    expect(lines[0]).toContain('mcp-wicket [warn]');
    expect(lines[0]).not.toContain(secretValue);
    expect(lines[0]).toContain('[REDACTED:');
    expect(lines[0]).not.toContain('\x1b');
    expect(lines[0]).toContain('\\u{1b}');
    expect(lines[1]).toContain('mcp-wicket [error] fatal error');
  });
});

describe('resolveComposePaths', () => {
  it('resolves isolated state, definition cache, era cache, audit, hmac key, and lockfile paths', async () => {
    const dir = makeTempDir('wicket-compose-paths-');
    const stateDir = join(dir, 'state');
    const configPath = join(dir, 'wicket.yaml');
    writeFileSync(
      configPath,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        '    command: node',
        '    args: ["demo.js"]',
        '',
      ].join('\n'),
    );
    const loaded = await createConfigLoader().load(configPath, {});
    const paths = resolveComposePaths(loaded, { env: {} }, { cwd: dir, stateDir });

    expect(paths.lockfilePath).toBe(join(dir, 'wicket.lock.json'));
    expect(paths.cacheDir).toBe(join(stateDir, 'definitions'));
    expect(paths.hmacKeyPath).toBe(join(stateDir, 'hmac.key'));
    expect(paths.auditDir).toBe(join(paths.configStateDir, 'audit'));
    expect(paths.eraCachePath).toBe(join(paths.configStateDir, 'era-cache.json'));
  });
});

describe('composeServeRuntime', () => {
  it('hydrates verified cached definitions for surface.expose tools before SurfaceBuilder freezes search tools', async () => {
    const dir = makeTempDir('wicket-compose-expose-');
    const stateDir = join(dir, 'state');
    const secretVal = ['compose', 'test', 'secret', '0123456789abcdef'].join('_');
    const configPath = join(dir, 'wicket.yaml');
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
        '    command: node',
        '    args: ["demo.js"]',
        '    env:',
        '      DEMO_API_TOKEN: "${DEMO_API_TOKEN}"',
        'rules:',
        '  - id: allow-echo',
        '    effect: allow',
        '    tools: ["demo.echo"]',
        '  - id: unmatched-typo',
        '    effect: deny',
        '    tools: ["demo.does_not_exist"]',
        '',
      ].join('\n'),
    );

    const io = fakeCommandIo({ DEMO_API_TOKEN: secretVal });
    const loaded = await createConfigLoader().load(configPath, io.env);
    const hasher = createDefinitionHasher();

    const echoDef = {
      name: 'echo',
      description: 'Echo text back verbatim.',
      inputSchema: {
        type: 'object',
        properties: { text: { type: 'string' } },
        required: ['text'],
      },
    };
    const demoServer = loaded.config.servers.get('demo');
    if (demoServer === undefined) throw new Error('missing demo server');

    const pinnedServer = buildPinnedServer({ config: demoServer, tools: [echoDef] }, hasher);
    const pinStore = createPinStore(new Map([['demo', pinnedServer]]));

    // Pre-populate verified cache just as `mcp-wicket lock` does.
    const cacheDir = join(stateDir, 'definitions');
    const cache = new DefinitionCache({ cacheDir, hasher });
    cache.put(echoDef);

    const runtime = composeServeRuntime({
      loaded,
      pinStore,
      io,
      paths: { cwd: dir, stateDir },
    });

    try {
      const surface = new SurfaceBuilder(runtime.proxyDeps.surface, runtime.proxyDeps.catalog);
      const listed = surface.listTools();
      const exposedEcho = listed.find((t) => t.name === 'demo__echo');
      expect(exposedEcho).toBeDefined();
      // Must be the real pinned cached definition, NOT the fallback "(definition loading)" placeholder.
      expect(exposedEcho?.description).toBe('Echo text back verbatim.');
      expect(exposedEcho?.inputSchema).toEqual(echoDef.inputSchema);

      // Stdout stays completely empty; stderr logs secret variable names (not values!) and unmatched selector warning.
      expect(io.out).toEqual([]);
      const stderrText = io.err.join('');
      expect(stderrText).toContain('DEMO_API_TOKEN');
      expect(stderrText).not.toContain(secretVal);
      expect(stderrText).toContain('matched no tools in lockfile');
      expect(stderrText).toContain('unmatched-typo');
    } finally {
      await runtime.close();
      // Calling close() a second time is idempotent and safe.
      await runtime.close();
    }
  });

  it('composes lock runtime cleanly and closes deterministically', async () => {
    const dir = makeTempDir('wicket-compose-lock-');
    const stateDir = join(dir, 'state');
    const configPath = join(dir, 'wicket.yaml');
    writeFileSync(
      configPath,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        '    command: node',
        '    args: ["demo.js"]',
        '',
      ].join('\n'),
    );
    const io = fakeCommandIo();
    const loaded = await createConfigLoader().load(configPath, io.env);
    const runtime = composeLockRuntime({ loaded, io, paths: { cwd: dir, stateDir } });
    expect(runtime.upstreamManager.serverIds()).toEqual(['demo']);
    await runtime.close();
    await runtime.close();
  });

  it('ignores whitespace-only HOME env and registers WICKET_HTTP_TOKEN in redactor for HTTP mode', async () => {
    const dir = makeTempDir('wicket-compose-home-token-');
    const stateDir = join(dir, 'state');
    const configPath = join(dir, 'wicket.yaml');
    writeFileSync(
      configPath,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        '    command: node',
        '    args: ["demo.js"]',
        '',
      ].join('\n'),
    );

    const loaded = await createConfigLoader().load(configPath, {});
    const pathsWithBlankHome = resolveComposePaths(loaded, { env: { HOME: '   ' } }, { cwd: dir, platform: 'darwin' });
    expect(pathsWithBlankHome.stateRootDir).not.toContain(join(dir, '   '));

    const httpToken = ['compose', 'http', 'token', '0123456789abcdef0123456789abcdef'].join('_');
    const io = fakeCommandIo({ WICKET_HTTP_TOKEN: httpToken });
    const pinStore = createPinStore(new Map());
    const runtime = composeServeRuntime({
      loaded,
      pinStore,
      io,
      httpToken,
      paths: { cwd: dir, stateDir },
    });
    try {
      expect(runtime.redactor.registeredSecretNames).toContain('WICKET_HTTP_TOKEN');
      const scrubbed = runtime.redactor.text(`leaked ${httpToken}`).value;
      expect(scrubbed).not.toContain(httpToken);
      expect(scrubbed).toContain('[REDACTED:');
    } finally {
      await runtime.close();
    }
  });
});
