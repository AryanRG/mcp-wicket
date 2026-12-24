/**
 * Stdout guard (design 5.8). A child process installs the guard, then tries
 * every common way to print. Only the protocol stream may reach fd 1.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { afterAll, describe, expect, it } from 'vitest';

const GUARD = fileURLToPath(new URL('../../../src/proxy/stdout-guard.ts', import.meta.url));
const PROTOCOL_LINE = '{"jsonrpc":"2.0","method":"notifications/test"}\n';

const dir = mkdtempSync(join(tmpdir(), 'wicket-guard-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function runChild(body: string): { stdout: string; stderr: string; status: number | null } {
  const script = join(dir, `child-${Math.random().toString(36).slice(2)}.mts`);
  writeFileSync(
    script,
    `import { installStdoutGuard, isStdoutGuardInstalled, protocolStdout, saveStdoutWrite } from ${JSON.stringify(
      pathToFileURL(GUARD).href,
    )};\n${body}\n`,
  );
  const result = spawnSync(process.execPath, [script], { encoding: 'utf8', timeout: 15_000 });
  if (result.error !== undefined) throw result.error;
  return { stdout: result.stdout, stderr: result.stderr, status: result.status };
}

describe('stdout guard', () => {
  it('sends console and process.stdout.write to stderr, and protocol bytes to stdout', () => {
    const result = runChild(`
saveStdoutWrite();
installStdoutGuard();
if (!isStdoutGuardInstalled()) process.exit(9);
console.log('noise-log');
console.info('noise-info');
console.debug('noise-debug');
console.warn('noise-warn');
console.table([{ a: 1 }]);
process.stdout.write('noise-write\\n');
const out = protocolStdout();
out.end(${JSON.stringify(PROTOCOL_LINE)});
`);
    expect(result.status).toBe(0);
    expect(result.stdout).toBe(PROTOCOL_LINE);
    for (const noise of ['noise-log', 'noise-info', 'noise-debug', 'noise-warn', 'noise-write']) {
      expect(result.stderr).toContain(noise);
    }
  });

  it('is idempotent', () => {
    const result = runChild(`
installStdoutGuard();
installStdoutGuard();
console.log('noise');
protocolStdout().end(${JSON.stringify(PROTOCOL_LINE)});
`);
    expect(result.status).toBe(0);
    expect(result.stdout).toBe(PROTOCOL_LINE);
    expect(result.stderr).toContain('noise');
  });

  it('leaves stdout alone when the guard is not installed', () => {
    const result = runChild(`
if (isStdoutGuardInstalled()) process.exit(9);
console.log('plain');
`);
    expect(result.status).toBe(0);
    expect(result.stdout).toBe('plain\n');
  });
});
