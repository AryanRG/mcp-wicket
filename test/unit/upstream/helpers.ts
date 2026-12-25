/** Shared helpers for test/unit/upstream/ tests. */
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

import type { HttpServerConfig, StdioServerConfig } from '../../../src/contracts/config.ts';
import type { CanonicalToolId, CatalogTool, ToolDefinition } from '../../../src/contracts/types.ts';

export const FIXTURES_DIR = fileURLToPath(new URL('../../fixtures/servers', import.meta.url));

export interface RunningHttpFixture {
  readonly url: string;
  readonly port: number;
  readonly child: ChildProcess;
  stop(): Promise<void>;
}

/** Spawns an HTTP fixture script that prints {"port":<n>} on stdout. */
export async function startHttpFixture(
  scriptName: string,
  env: Record<string, string> = {},
): Promise<RunningHttpFixture> {
  const child = spawn(process.execPath, [join(FIXTURES_DIR, scriptName)], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, ...env },
  });

  const stderrChunks: string[] = [];
  child.stderr.on('data', (chunk: Buffer) => stderrChunks.push(chunk.toString('utf8')));

  const port = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for ${scriptName} port. stderr: ${stderrChunks.join('')}`));
    }, 10_000);
    const lines = createInterface({ input: child.stdout });
    lines.once('line', (line) => {
      clearTimeout(timer);
      lines.close();
      try {
        const parsed = JSON.parse(line) as { port: number };
        resolve(parsed.port);
      } catch (error) {
        reject(new Error(`Bad port line from ${scriptName}: ${line} (${String(error)})`));
      }
    });
    child.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`${scriptName} exited early with code ${String(code)}. stderr: ${stderrChunks.join('')}`));
    });
  });

  const stop = async (): Promise<void> => {
    if (child.exitCode !== null || child.killed) return;
    await new Promise<void>((resolve) => {
      const killTimer = setTimeout(() => {
        child.kill('SIGKILL');
      }, 2_000);
      killTimer.unref();
      child.once('close', () => {
        clearTimeout(killTimer);
        resolve();
      });
      child.kill('SIGTERM');
    });
  };

  return {
    url: `http://127.0.0.1:${port}`,
    port,
    child,
    stop,
  };
}

export function stdioConfig(
  id: string,
  scriptName: string,
  overrides: Partial<StdioServerConfig> = {},
): StdioServerConfig {
  const args = overrides.args ?? [join(FIXTURES_DIR, scriptName)];
  const env = overrides.env ?? {};
  return {
    id,
    transport: 'stdio',
    command: overrides.command ?? process.execPath,
    args,
    env,
    unexpanded: { args, envNames: Object.keys(env).sort() },
    start: overrides.start ?? 'lazy',
    required: overrides.required ?? false,
    connectTimeoutMs: overrides.connectTimeoutMs ?? 10_000,
    callTimeoutMs: overrides.callTimeoutMs ?? 10_000,
    idleTimeoutMs: overrides.idleTimeoutMs ?? null,
    allowUnknownArguments: overrides.allowUnknownArguments ?? false,
    ...(overrides.summary !== undefined ? { summary: overrides.summary } : {}),
  };
}

export function httpConfig(id: string, url: string, overrides: Partial<HttpServerConfig> = {}): HttpServerConfig {
  const headers = overrides.headers ?? {};
  return {
    id,
    transport: 'http',
    url,
    headers,
    unexpanded: { url, headerNames: Object.keys(headers).sort() },
    start: overrides.start ?? 'lazy',
    required: overrides.required ?? false,
    connectTimeoutMs: overrides.connectTimeoutMs ?? 10_000,
    callTimeoutMs: overrides.callTimeoutMs ?? 10_000,
    idleTimeoutMs: overrides.idleTimeoutMs ?? null,
    allowUnknownArguments: overrides.allowUnknownArguments ?? false,
    ...(overrides.summary !== undefined ? { summary: overrides.summary } : {}),
  };
}

export function catalogTool(server: string, definition: ToolDefinition, definitionHash = 'sha256:test'): CatalogTool {
  return {
    id: `${server}.${definition.name}` as CanonicalToolId,
    server,
    definition,
    definitionHash,
    state: 'available',
    allowUnknownArguments: false,
  };
}

export function readRecordedJsonl<T = Record<string, unknown>>(filePath: string): T[] {
  if (!existsSync(filePath)) return [];
  const raw = readFileSync(filePath, 'utf8').trim();
  if (raw === '') return [];
  return raw.split('\n').map((line) => JSON.parse(line) as T);
}

export function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

export async function waitUntil(predicate: () => boolean, timeoutMs = 5_000, intervalMs = 20): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  if (!predicate()) {
    throw new Error(`Condition not met within ${timeoutMs}ms`);
  }
}
