/**
 * End-to-end checks of the built CLI (design 8.2), plus an SDK client
 * handshake against the basic-stdio fixture. The handshake proves that the
 * fixture and the client setup work. It does not go through the wicket proxy,
 * which arrives with `serve` in A4.
 */
import { fileURLToPath } from 'node:url';

import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { beforeAll, describe, expect, it } from 'vitest';

import { ensureBuilt, runCli } from '../helpers/built-cli.ts';

const STUBS = ['budget'] as const;
const BASIC_STDIO = fileURLToPath(new URL('../fixtures/servers/basic-stdio.ts', import.meta.url));

beforeAll(() => {
  ensureBuilt();
}, 120_000);

describe('built CLI', () => {
  it('--version prints 0.0.0 and exits 0', async () => {
    const result = await runCli(['--version']);
    expect(result.code).toBe(0);
    expect(result.stdout.toString('utf8').trim()).toBe('0.0.0');
  });

  it.each(STUBS)('%s exits 70 with the stub message', async (name) => {
    const result = await runCli([name]);
    expect(result.code).toBe(70);
    expect(result.stderr).toBe(`mcp-wicket ${name}: not implemented yet\n`);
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
