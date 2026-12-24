/**
 * Spike 3 (design 8.5): the disposable-child probe classifies `exits-on-probe`,
 * a silent legacy server and a modern server with wicket's transport. A fresh
 * child then connects with `prior`, and no probe process survives.
 */
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { connectWithPrior, probeEra } from './support/era-probe.ts';
import { groupAlive } from './support/group-stdio-transport.ts';
import type { GroupStdioOptions } from './support/group-stdio-transport.ts';

const FIXTURES = join(import.meta.dirname, '..', 'fixtures', 'servers');
const work = mkdtempSync(join(tmpdir(), 'wicket-spike3-'));

afterAll(() => {
  rmSync(work, { recursive: true, force: true });
});

function exitsOnProbe(variant: string, extra: Record<string, string> = {}): GroupStdioOptions {
  return {
    command: process.execPath,
    args: [join(FIXTURES, 'exits-on-probe.ts')],
    env: { VARIANT: variant, ...extra },
  };
}

const basicStdio: GroupStdioOptions = { command: process.execPath, args: [join(FIXTURES, 'basic-stdio.ts')] };

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

describe('spike 3: disposable-child era probe', () => {
  it('classifies a modern server as modern and connects a fresh child with prior', async () => {
    const result = await probeEra(basicStdio, 2000);
    expect(result.outcome.ok).toBe(true);
    if (!result.outcome.ok) return;
    expect(result.outcome.verdict.kind).toBe('modern');
    expect(result.outcome.reason).toBe('discover');
    expect(result.pgid).not.toBeNull();
    expect(groupAlive(result.pgid ?? 0)).toBe(false);

    const session = await connectWithPrior(basicStdio, result.outcome.verdict);
    try {
      expect(session.client.getDiscoverResult()).toBeDefined();
      const list = await session.client.listTools();
      expect(list.tools.map((tool) => tool.name)).toContain('echo');
      const call = await session.client.callTool({ name: 'echo', arguments: { text: 'hi' } });
      expect(call.content).toEqual([{ type: 'text', text: 'hi' }]);
    } finally {
      await session.client.close();
      await session.transport.close();
    }
  });

  it('classifies exits-on-probe as provisional legacy and confirms it with a fresh child', async () => {
    const record = join(work, 'exit.jsonl');
    const result = await probeEra(exitsOnProbe('exit', { FIXTURE_RECORD: record }), 2000);
    expect(result.outcome).toMatchObject({ ok: true, verdict: { kind: 'legacy' } });
    if (!result.outcome.ok) return;
    console.info(`[spike3] exits-on-probe reason=${result.outcome.reason}`);
    expect(groupAlive(result.pgid ?? 0)).toBe(false);
    const probeMethods = readFileSync(record, 'utf8')
      .trim()
      .split('\n')
      .map((line) => (JSON.parse(line) as { method: string }).method);
    console.info(`[spike3] exits-on-probe saw methods during probe: ${probeMethods.join(',')}`);

    const session = await connectWithPrior(exitsOnProbe('exit'), result.outcome.verdict);
    try {
      expect(session.client.getDiscoverResult()).toBeUndefined();
      const call = await session.client.callTool({ name: 'echo', arguments: { text: 'legacy' } });
      expect(call.content).toEqual([{ type: 'text', text: 'legacy' }]);
    } finally {
      await session.client.close();
      await session.transport.close();
    }
  });

  it('classifies a silent legacy server as legacy after the probe timeout', async () => {
    const started = Date.now();
    const result = await probeEra(exitsOnProbe('silent'), 1000);
    const elapsed = Date.now() - started;
    expect(result.outcome).toMatchObject({ ok: true, verdict: { kind: 'legacy' } });
    if (!result.outcome.ok) return;
    console.info(`[spike3] silent reason=${result.outcome.reason} elapsedMs=${elapsed}`);
    expect(groupAlive(result.pgid ?? 0)).toBe(false);

    const session = await connectWithPrior(exitsOnProbe('silent'), result.outcome.verdict);
    try {
      const list = await session.client.listTools();
      expect(list.tools.map((tool) => tool.name)).toEqual(['echo']);
    } finally {
      await session.client.close();
      await session.transport.close();
    }
  });

  it('kills a grandchild of the probe child with the process group', async () => {
    const pidFile = join(work, 'grandchild.pid');
    const result = await probeEra(exitsOnProbe('grandchild', { GRANDCHILD_PID_FILE: pidFile }), 2000);
    expect(result.outcome).toMatchObject({ ok: true, verdict: { kind: 'legacy' } });
    const grandchild = Number(readFileSync(pidFile, 'utf8'));
    expect(grandchild).toBeGreaterThan(0);
    expect(pidAlive(grandchild)).toBe(false);
    expect(groupAlive(result.pgid ?? 0)).toBe(false);
  });

  it('gives a legacy verdict for crash-on-initialize, which the fresh session then fails to confirm', async () => {
    const result = await probeEra(exitsOnProbe('crash-on-initialize'), 2000);
    expect(groupAlive(result.pgid ?? 0)).toBe(false);
    console.info(`[spike3] crash-on-initialize probe outcome=${JSON.stringify(result.outcome)}`);
    if (result.outcome.ok) {
      expect(result.outcome.verdict.kind).toBe('legacy');
      // The verdict is provisional. The session handshake must fail, so it is never cached.
      await expect(connectWithPrior(exitsOnProbe('crash-on-initialize'), result.outcome.verdict)).rejects.toThrow();
    }
  });

  it('treats a spawn failure as an error, not an era', async () => {
    const result = await probeEra({ command: join(work, 'does-not-exist') }, 1000);
    expect(result.outcome.ok).toBe(false);
  });
});
