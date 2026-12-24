/**
 * Shared helpers for spikes that talk to the `basic-http` fixture.
 */
import { spawn } from 'node:child_process';
import type { ChildProcessWithoutNullStreams } from 'node:child_process';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

export const FIXTURES = join(import.meta.dirname, '..', '..', 'fixtures', 'servers');

export interface HttpFixture {
  url: URL;
  child: ChildProcessWithoutNullStreams;
  stop(): Promise<void>;
}

export async function startBasicHttp(env: Record<string, string> = {}): Promise<HttpFixture> {
  const child = spawn(process.execPath, [join(FIXTURES, 'basic-http.ts')], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { PATH: process.env['PATH'] ?? '', ...env },
  });
  child.stderr.resume();
  const port = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('basic-http did not start')), 15_000);
    child.once('exit', (code) => reject(new Error(`basic-http exited with ${String(code)}`)));
    createInterface({ input: child.stdout }).once('line', (line) => {
      clearTimeout(timer);
      resolve((JSON.parse(line) as { port: number }).port);
    });
  });
  return {
    url: new URL(`http://127.0.0.1:${port}/mcp`),
    child,
    stop: () =>
      new Promise((resolve) => {
        if (child.exitCode !== null) {
          resolve();
          return;
        }
        child.once('exit', () => resolve());
        child.kill('SIGTERM');
        setTimeout(() => child.kill('SIGKILL'), 2000).unref();
      }),
  };
}
