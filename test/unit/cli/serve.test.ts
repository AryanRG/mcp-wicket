/**
 * Unit and integration tests for `mcp-wicket serve` (src/cli/serve.ts, Milestone A4).
 */
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { afterEach, describe, expect, it } from 'vitest';

import { runLock } from '../../../src/cli/lock.ts';
import { runServe } from '../../../src/cli/serve.ts';
import type { WicketHttpServerHandle } from '../../../src/proxy/index.ts';
import { fakeCommandIo } from '../../fakes/index.ts';

const BASIC_STDIO = fileURLToPath(new URL('../../fixtures/servers/basic-stdio.ts', import.meta.url));
const CRASHING = fileURLToPath(new URL('../../fixtures/servers/crashing.ts', import.meta.url));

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

function writeConfig(dir: string, yaml: string): string {
  const path = join(dir, 'wicket.yaml');
  writeFileSync(path, yaml, 'utf8');
  return path;
}

describe('runServe startup validation and exit codes', () => {
  it('returns 2 on missing or short WICKET_HTTP_TOKEN in HTTP mode without printing the token', async () => {
    const shortToken = ['short', 'tok', '12345'].join('-');
    const ioMissing = fakeCommandIo({});
    expect(await runServe({ config: 'wicket.yaml', transport: 'http', port: 0 }, ioMissing)).toBe(2);
    expect(ioMissing.err.join('')).toContain('WICKET_HTTP_TOKEN');
    expect(ioMissing.out).toEqual([]);

    const ioShort = fakeCommandIo({ WICKET_HTTP_TOKEN: shortToken });
    expect(await runServe({ config: 'wicket.yaml', transport: 'http', port: 0 }, ioShort)).toBe(2);
    expect(ioShort.err.join('')).toContain('at least 32 characters');
    expect(ioShort.err.join('')).not.toContain(shortToken);
    expect(ioShort.out).toEqual([]);
  });

  it('returns 2 for invalid transport, port, surface, or logLevel options', async () => {
    const io1 = fakeCommandIo();
    expect(await runServe({ config: 'wicket.yaml', transport: 'tcp' }, io1)).toBe(2);
    const io2 = fakeCommandIo();
    expect(await runServe({ config: 'wicket.yaml', port: 70000 }, io2)).toBe(2);
    const io3 = fakeCommandIo();
    expect(await runServe({ config: 'wicket.yaml', surface: 'other' }, io3)).toBe(2);
    const io4 = fakeCommandIo();
    expect(await runServe({ config: 'wicket.yaml', logLevel: 'trace' }, io4)).toBe(2);
  });

  it('returns 4 when lockfile is missing (lock.required: true), symlinked, or corrupted', async () => {
    const dir = makeTempDir('wicket-serve-lock-');
    const stateDir = join(dir, 'state');
    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}]`,
        '',
      ].join('\n'),
    );

    const ioMissing = fakeCommandIo();
    expect(await runServe({ config: configPath }, ioMissing, { paths: { cwd: dir, stateDir } })).toBe(4);
    expect(ioMissing.err.join('')).toContain('mcp-wicket lock');
    expect(ioMissing.out).toEqual([]);

    writeFileSync(join(dir, 'wicket.lock.json'), '{not valid json', 'utf8');
    const ioCorrupt = fakeCommandIo();
    expect(await runServe({ config: configPath }, ioCorrupt, { paths: { cwd: dir, stateDir } })).toBe(4);
    expect(ioCorrupt.err.join('')).toContain('INVALID_FORMAT');

    rmSync(join(dir, 'wicket.lock.json'));
    const realFile = join(dir, 'other.json');
    writeFileSync(realFile, '{"lockfileVersion":1,"servers":{}}\n');
    symlinkSync(realFile, join(dir, 'wicket.lock.json'));
    const ioSymlink = fakeCommandIo();
    expect(await runServe({ config: configPath }, ioSymlink, { paths: { cwd: dir, stateDir } })).toBe(4);
    expect(ioSymlink.err.join('')).toContain('SYMLINK');
  });

  it('returns 4 when a required server launch hash differs from the lockfile', async () => {
    const dir = makeTempDir('wicket-serve-req-launch-');
    const stateDir = join(dir, 'state');
    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        '    required: true',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}]`,
        '',
      ].join('\n'),
    );

    const ioLock = fakeCommandIo();
    expect(await runLock({ config: configPath, yes: true }, ioLock, { paths: { cwd: dir, stateDir } })).toBe(0);

    // Change launch args without re-locking.
    writeConfig(
      dir,
      [
        'version: 1',
        'servers:',
        '  demo:',
        '    transport: stdio',
        '    required: true',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}, "--extra"]`,
        '',
      ].join('\n'),
    );

    const ioServe = fakeCommandIo();
    expect(await runServe({ config: configPath }, ioServe, { paths: { cwd: dir, stateDir } })).toBe(4);
    expect(ioServe.err.join('')).toContain('launch settings for required server "demo" changed');
  });

  it.each(['eager', 'lazy'])('returns 3 when a required %s upstream fails during discovery', async (start) => {
    const dir = makeTempDir('wicket-serve-req-fail-');
    const stateDir = join(dir, 'state');
    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'unsafe: true',
        'lock:',
        '  required: false',
        'servers:',
        '  broken:',
        '    transport: stdio',
        `    start: ${start}`,
        '    required: true',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(CRASHING)}]`,
        '    env:',
        '      VARIANT: before-connect',
        '',
      ].join('\n'),
    );

    const input = new PassThrough();
    const output = new PassThrough();
    const io = fakeCommandIo();
    const code = await runServe({ config: configPath, transport: 'stdio' }, io, {
      paths: { cwd: dir, stateDir },
      input,
      output,
      upstreamOptions: { probeTimeoutMs: 1_000 },
    });
    expect(code).toBe(3);
    expect(io.err.join('')).toContain('required upstream "broken" failed to start');
    expect(io.out).toEqual([]);
  });
});

describe('runServe HTTP loopback mode', () => {
  it.each(['direct', 'search'])('serves real %s schemas over authenticated loopback HTTP', async (mode) => {
    const dir = makeTempDir('wicket-serve-http-');
    const stateDir = join(dir, 'state');
    const configPath = writeConfig(
      dir,
      [
        'version: 1',
        'surface:',
        `  mode: ${mode}`,
        ...(mode === 'search' ? ['  expose: [demo.add]'] : []),
        'servers:',
        '  demo:',
        '    transport: stdio',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(BASIC_STDIO)}]`,
        'rules:',
        '  - id: allow-add',
        '    effect: allow',
        '    tools: ["demo.add"]',
        '  - id: deny-echo',
        '    effect: deny',
        '    tools: ["demo.echo"]',
        '',
      ].join('\n'),
    );

    const ioLock = fakeCommandIo();
    expect(await runLock({ config: configPath, yes: true }, ioLock, { paths: { cwd: dir, stateDir } })).toBe(0);

    const token = ['wicket', 'http', 'test', 'token', '0123456789abcdef0123456789abcdef'].join('_');
    const io = fakeCommandIo({ WICKET_HTTP_TOKEN: token });

    let resolveHandle: (h: WicketHttpServerHandle) => void = () => undefined;
    const handleReady = new Promise<WicketHttpServerHandle>((r) => {
      resolveHandle = r;
    });

    const servePromise = runServe({ config: configPath, transport: 'http', port: 0 }, io, {
      // Force a cache miss for search so the first list must wait for the live definition.
      paths: { cwd: dir, stateDir, ...(mode === 'search' ? { cacheDir: join(dir, 'cold-cache') } : {}) },
      onHttpListening: (handle) => resolveHandle(handle),
    });

    const handle = await handleReady;
    try {
      expect(handle.host).toBe('127.0.0.1');
      expect(io.err.join('')).toContain(handle.url.toString());
      expect(io.err.join('')).not.toContain(token);
      expect(io.out).toEqual([]);

      // Unauthenticated request is rejected with 401.
      const unauth = await fetch(handle.url, { method: 'POST', body: '{}' });
      expect(unauth.status).toBe(401);

      // Authenticated MCP client lists tools and invokes allowed tool.
      const client = new Client({ name: 'unit-http-client', version: '1.0.0' });
      const transport = new StreamableHTTPClientTransport(handle.url, {
        requestInit: {
          headers: { Authorization: `Bearer ${token}` },
        },
      });
      await client.connect(transport);
      try {
        const listed = await client.listTools();
        const names = listed.tools.map((t) => t.name);
        expect(names).toContain('demo__add');
        expect(names).toContain('wicket_status');
        expect(names).not.toContain('demo__echo');
        expect(listed.tools.find((tool) => tool.name === 'demo__add')).toMatchObject({
          description: 'Add two numbers.',
          inputSchema: { required: ['a', 'b'] },
        });

        const result = await client.callTool({ name: 'demo__add', arguments: { a: 7, b: 8 } });
        expect(result.isError).not.toBe(true);
        expect(result.structuredContent).toEqual({ sum: 15 });
      } finally {
        await client.close();
      }
    } finally {
      io.controller.abort();
    }

    const code = await servePromise;
    expect(code).toBe(0);
    expect(io.err.join('')).not.toContain(token);
  });

  it('exits 3 on the first lazy connection failure even when all definitions were cached', async () => {
    const dir = makeTempDir('wicket-serve-lazy-');
    const paths = { cwd: dir, stateDir: join(dir, 'state') };
    const config = writeConfig(
      dir,
      [
        'version: 1',
        'surface: { mode: direct }',
        'servers:',
        '  broken:',
        '    transport: stdio',
        '    required: true',
        `    command: ${JSON.stringify(process.execPath)}`,
        `    args: [${JSON.stringify(CRASHING)}]`,
        '    env: { VARIANT: "${TEST_VARIANT}" }',
        'rules:',
        '  - { id: allow-write, effect: allow, tools: [broken.write_item] }',
        '',
      ].join('\n'),
    );
    const lockIo = fakeCommandIo({ TEST_VARIANT: 'during-call' });
    expect(await runLock({ config, yes: true }, lockIo, { paths })).toBe(0);
    const token = ['test', 'required', 'lazy', 'upstream', '0123456789abcdef'].join('_');
    const io = fakeCommandIo({ TEST_VARIANT: 'before-connect', WICKET_HTTP_TOKEN: token });
    let listening: (handle: WicketHttpServerHandle) => void = () => undefined;
    const ready = new Promise<WicketHttpServerHandle>((resolve) => {
      listening = resolve;
    });
    const serving = runServe({ config, transport: 'http', port: 0 }, io, { paths, onHttpListening: listening });
    const client = new Client({ name: 'lazy-client', version: '1.0.0' });
    try {
      const handle = await ready;
      await client.connect(
        new StreamableHTTPClientTransport(handle.url, {
          requestInit: { headers: { Authorization: `Bearer ${token}` } },
        }),
      );
      expect((await client.listTools()).tools.map((tool) => tool.name)).toContain('broken__write_item');
      // Shutdown can close the HTTP response before the client receives the refusal.
      await client.callTool({ name: 'broken__write_item', arguments: { value: 'test' } }).catch(() => undefined);
      expect(await serving).toBe(3);
      expect(io.err.join('')).toContain('required upstream "broken" failed to start');
    } finally {
      io.controller.abort();
      await client.close();
      await serving;
    }
  });
});
