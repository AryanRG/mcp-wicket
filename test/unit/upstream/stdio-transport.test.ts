/**
 * Unit tests for WicketStdioTransport (design 5.2, 5.7, 5.8).
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { Client } from '@modelcontextprotocol/client';
import { afterAll, describe, expect, it } from 'vitest';

import {
  WicketStdioTransport,
  escapeControlChars,
  groupAlive,
  minimalChildEnv,
} from '../../../src/upstream/stdio-transport.ts';
import { FakeRedactor } from '../../fakes/redaction.ts';
import { FakeLogger } from '../../fakes/runtime.ts';
import { FIXTURES_DIR, pidAlive, waitUntil } from './helpers.ts';

const workDir = mkdtempSync(join(tmpdir(), 'wicket-stdio-test-'));
afterAll(() => rmSync(workDir, { recursive: true, force: true }));

describe('WicketStdioTransport', () => {
  it('passes only the minimal environment plus configured variables', () => {
    const fakeSecret = ['secret', 'other', 'server', 'val'].join('_');
    const env = minimalChildEnv(
      { CUSTOM_ALLOWED: 'yes', PATH: '/custom/bin' },
      {
        HOME: '/home/tester',
        PATH: '/usr/bin',
        USER: 'tester',
        OTHER_SERVER_TOKEN: fakeSecret,
        AWS_SECRET_ACCESS_KEY: fakeSecret,
      },
    );
    expect(env['HOME']).toBe('/home/tester');
    expect(env['USER']).toBe('tester');
    expect(env['PATH']).toBe('/custom/bin');
    expect(env['CUSTOM_ALLOWED']).toBe('yes');
    expect(env['OTHER_SERVER_TOKEN']).toBeUndefined();
    expect(env['AWS_SECRET_ACCESS_KEY']).toBeUndefined();
  });

  it('escapes control characters and invisible Unicode for safe logging', () => {
    expect(escapeControlChars('\x1b[31mred\x1b[0m\u200b\u202e\n')).toBe('\\u001b[31mred\\u001b[0m\\u200b\\u202e\\n');
  });

  it('drops banners and invalid JSON, buffers partial lines, isolates env, and redacts stderr', async () => {
    const logger = new FakeLogger();
    const fakeSecret = ['tok', 'noisy', '998877665544'].join('_');
    const otherSecret = ['tok', 'sibling', '11223344'].join('_');
    const redactor = new FakeRedactor([fakeSecret]);

    const transport = new WicketStdioTransport({
      serverId: 'noisy',
      command: process.execPath,
      args: [join(FIXTURES_DIR, 'noisy-stdio.ts')],
      env: { ALLOWED_CHILD_VAR: 'visible' },
      baseEnv: { ...process.env, LEAKED_PARENT_TOKEN: otherSecret },
      stdinGraceMs: 200,
      termGraceMs: 200,
      logger,
      redactor,
    });

    const client = new Client({ name: 'test-client', version: '0.0.0' }, { versionNegotiation: { mode: 'legacy' } });
    await client.connect(transport);
    try {
      expect(transport.pid).not.toBeNull();
      expect(transport.stderr).not.toBeNull();

      const echo = await client.callTool({ name: 'echo', arguments: { text: 'hello-noisy' } });
      expect(echo.content).toEqual([{ type: 'text', text: 'hello-noisy' }]);

      const envResult = await client.callTool({ name: 'dump_env_keys', arguments: {} });
      const envText = (envResult.content as { text: string }[])[0]?.text ?? '[]';
      const childKeys = JSON.parse(envText) as string[];
      expect(childKeys).toContain('ALLOWED_CHILD_VAR');
      expect(childKeys).not.toContain('LEAKED_PARENT_TOKEN');

      expect(transport.droppedNonJsonLines).toBeGreaterThanOrEqual(5);

      const stderrLogs = logger.lines.filter((line) => line.message === 'upstream stderr');
      expect(stderrLogs.length).toBeGreaterThanOrEqual(1);
      for (const line of stderrLogs) {
        expect(line.level).toBe('debug');
        const text = String(line.fields?.['text'] ?? '');
        expect(text).not.toContain(fakeSecret);
        expect(text).toContain('[REDACTED:known-value]');
        expect(text).not.toContain('\x1b');
      }

      const droppedLogs = logger.lines.filter((line) => line.message.includes('dropped non-JSON'));
      expect(droppedLogs.length).toBeGreaterThanOrEqual(1);
      expect(droppedLogs.every((line) => line.level === 'debug')).toBe(true);
    } finally {
      const pgid = transport.pid;
      await client.close().catch(() => undefined);
      await transport.close();
      if (pgid !== null) expect(groupAlive(pgid)).toBe(false);
    }
  });

  it('closes only the offending upstream when a stdout message exceeds maxMessageBytes', async () => {
    const logger = new FakeLogger();
    const transport = new WicketStdioTransport({
      serverId: 'noisy-big',
      command: process.execPath,
      args: [join(FIXTURES_DIR, 'noisy-stdio.ts')],
      env: { OVERSIZED_BYTES: '16384' },
      maxMessageBytes: 4096,
      stdinGraceMs: 200,
      termGraceMs: 200,
      logger,
    });

    const sibling = new WicketStdioTransport({
      serverId: 'sibling',
      command: process.execPath,
      args: [join(FIXTURES_DIR, 'noisy-stdio.ts')],
      stdinGraceMs: 200,
      termGraceMs: 200,
    });

    const client = new Client({ name: 'big', version: '0' }, { versionNegotiation: { mode: 'legacy' } });
    const siblingClient = new Client({ name: 'sib', version: '0' }, { versionNegotiation: { mode: 'legacy' } });
    await client.connect(transport);
    await siblingClient.connect(sibling);

    const offendingPgid = transport.pid;
    try {
      await expect(client.callTool({ name: 'emit_oversized', arguments: {} })).rejects.toThrow();
      await waitUntil(() => transport.isClosed, 3_000);
      if (offendingPgid !== null) {
        await waitUntil(() => !groupAlive(offendingPgid), 3_000);
        expect(groupAlive(offendingPgid)).toBe(false);
      }

      // Sibling upstream remains unaffected and responsive.
      const sibRes = await siblingClient.callTool({ name: 'echo', arguments: { text: 'still-ok' } });
      expect(sibRes.content).toEqual([{ type: 'text', text: 'still-ok' }]);
      expect(logger.lines.some((line) => line.message.includes('exceeded size limit'))).toBe(true);
    } finally {
      await client.close().catch(() => undefined);
      await transport.close();
      await siblingClient.close().catch(() => undefined);
      await sibling.close();
    }
  });

  it('kills stubborn child and grandchild processes via process-group SIGKILL', async () => {
    const childPidFile = join(workDir, 'stubborn-child.pid');
    const grandchildPidFile = join(workDir, 'stubborn-grandchild.pid');

    const transport = new WicketStdioTransport({
      serverId: 'stubborn',
      command: process.execPath,
      args: [join(FIXTURES_DIR, 'stubborn.ts')],
      env: {
        CHILD_PID_FILE: childPidFile,
        GRANDCHILD_PID_FILE: grandchildPidFile,
      },
      stdinGraceMs: 150,
      termGraceMs: 150,
      killWaitMs: 2_000,
    });

    const client = new Client({ name: 'test-stubborn', version: '0' }, { versionNegotiation: { mode: 'legacy' } });
    await client.connect(transport);

    const pgid = transport.pid;
    expect(pgid).not.toBeNull();
    const res = await client.callTool({ name: 'echo', arguments: { text: 'alive' } });
    expect(res.content).toEqual([{ type: 'text', text: 'alive' }]);

    await waitUntil(() => {
      try {
        return readFileSync(grandchildPidFile, 'utf8').trim() !== '';
      } catch {
        return false;
      }
    });
    const childPid = Number(readFileSync(childPidFile, 'utf8').trim());
    const grandchildPid = Number(readFileSync(grandchildPidFile, 'utf8').trim());
    expect(pidAlive(childPid)).toBe(true);
    expect(pidAlive(grandchildPid)).toBe(true);

    await transport.close();
    await client.close().catch(() => undefined);

    expect(transport.isClosed).toBe(true);
    if (pgid !== null) expect(groupAlive(pgid)).toBe(false);
    expect(pidAlive(childPid)).toBe(false);
    expect(pidAlive(grandchildPid)).toBe(false);
  });

  it('rejects cleanly on spawn error for a nonexistent executable', async () => {
    const transport = new WicketStdioTransport({
      serverId: 'missing',
      command: '/nonexistent/mcp-wicket-binary-does-not-exist',
    });
    await expect(transport.start()).rejects.toThrow();
    expect(transport.isClosed).toBe(true);
  });

  it('writes zero stray bytes to parent stdout while connecting and calling noisy-stdio', async () => {
    const { spawnSync } = await import('node:child_process');
    const { writeFileSync } = await import('node:fs');
    const { pathToFileURL } = await import('node:url');
    const clientUrl = import.meta.resolve('@modelcontextprotocol/client');
    const transportUrl = pathToFileURL(join(FIXTURES_DIR, '../../../src/upstream/stdio-transport.ts')).href;
    const noisyFixture = join(FIXTURES_DIR, 'noisy-stdio.ts');
    const runner = join(workDir, 'zero-stdout-check.mts');
    writeFileSync(
      runner,
      [
        `import { Client } from ${JSON.stringify(clientUrl)};`,
        `import { WicketStdioTransport } from ${JSON.stringify(transportUrl)};`,
        `const transport = new WicketStdioTransport({`,
        `  serverId: 'noisy',`,
        `  command: process.execPath,`,
        `  args: [${JSON.stringify(noisyFixture)}],`,
        `  stdinGraceMs: 150,`,
        `  termGraceMs: 150,`,
        `});`,
        `const client = new Client({ name: 'zero-stdout', version: '0.0.0' }, { versionNegotiation: { mode: 'legacy' } });`,
        `try {`,
        `  await client.connect(transport);`,
        `  const res = await client.callTool({ name: 'echo', arguments: { text: 'clean' } });`,
        `  const first = (res.content as { text?: string }[])[0];`,
        `  if (first?.text !== 'clean') process.exit(3);`,
        `} finally {`,
        `  await client.close().catch(() => undefined);`,
        `  await transport.close();`,
        `}`,
      ].join('\n'),
    );
    const result = spawnSync(process.execPath, [runner], { encoding: 'utf8', timeout: 15_000 });
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(0);
    expect(result.stdout).toBe('');
  });

  it('redacts dropped non-JSON stdout lines before slicing debug previews to 256 chars', async () => {
    const logger = new FakeLogger();
    const boundarySecret = ['boundary', 'secret', 'token', '998877665544'].join('_');
    const redactor = new FakeRedactor([boundarySecret]);
    const scriptPath = join(workDir, 'boundary-banner.mjs');
    writeFileSync(
      scriptPath,
      [
        `const pad = 'A'.repeat(248);`,
        `process.stdout.write(pad + ${JSON.stringify(boundarySecret)} + '\\n');`,
        `process.stdin.resume();`,
      ].join('\n'),
    );

    const transport = new WicketStdioTransport({
      serverId: 'boundary',
      command: process.execPath,
      args: [scriptPath],
      stdinGraceMs: 100,
      termGraceMs: 100,
      logger,
      redactor,
    });

    await transport.start();
    try {
      await waitUntil(() => transport.droppedNonJsonLines >= 1, 2_000);
      const droppedLog = logger.lines.find((line) => line.message.includes('dropped non-JSON'));
      expect(droppedLog).toBeDefined();
      const preview = String(droppedLog?.fields?.['preview'] ?? '');
      expect(preview.length).toBeLessThanOrEqual(256);
      expect(preview).not.toContain('boundary_');
      expect(preview).not.toContain(boundarySecret);
      expect(preview).toContain('[REDACT');
    } finally {
      await transport.close();
    }
  });

  it('discards overlong unterminated stderr continuations so secrets straddling byte 4096 never leak (F-09)', async () => {
    const logger = new FakeLogger();
    const secretPrefix = 'straddle_prefix_';
    const secretTail = ['tail', 'secret', 'value', 'abcdef0123456789'].join('_');
    const fullSecret = `${secretPrefix}${secretTail}`;
    const redactor = new FakeRedactor([fullSecret]);
    const scriptPath = join(workDir, 'overlong-stderr.mjs');
    writeFileSync(
      scriptPath,
      [
        `const pad = 'X'.repeat(4090);`,
        `process.stderr.write(pad + ${JSON.stringify(secretPrefix)});`,
        `setTimeout(() => {`,
        `  process.stderr.write(${JSON.stringify(secretTail)} + ' still_overlong\\nnormal_after_nl\\n');`,
        `}, 40);`,
        `process.stdin.resume();`,
      ].join('\n'),
    );

    const transport = new WicketStdioTransport({
      serverId: 'overlong-stderr',
      command: process.execPath,
      args: [scriptPath],
      stdinGraceMs: 100,
      termGraceMs: 100,
      logger,
      redactor,
    });

    await transport.start();
    try {
      await waitUntil(
        () =>
          logger.lines.some(
            (line) => line.message === 'upstream stderr' && line.fields?.['text'] === 'normal_after_nl',
          ),
        3_000,
      );
      const stderrTexts = logger.lines
        .filter((line) => line.message === 'upstream stderr')
        .map((line) => String(line.fields?.['text'] ?? ''));

      // The truncated first 4,096-byte prefix and the subsequent line after \n are logged;
      // the continuation holding secretTail is discarded completely.
      expect(stderrTexts).toContain('normal_after_nl');
      expect(stderrTexts.join('\n')).not.toContain(fullSecret);
      expect(stderrTexts.join('\n')).not.toContain(secretTail);
      expect(stderrTexts.join('\n')).not.toContain('still_overlong');
    } finally {
      await transport.close();
    }
  });
});
