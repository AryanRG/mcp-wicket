/**
 * Spike prototype of wicket's stdio transport (design 5.2). Not production
 * code: A1 builds the real one in src/upstream/. It exists so spikes 3 and 4
 * test the SDK against the transport shape wicket will use.
 *
 * - Spawns the child detached, in its own process group, with no shell.
 * - Passes a minimal environment plus configured values.
 * - Exposes `pid` and `stderr`, which the SDK uses to detect a stdio transport.
 * - Closes by ending stdin, then SIGTERM to the group, then SIGKILL to the group.
 */
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import type { Readable } from 'node:stream';

import { ReadBuffer, serializeMessage } from '@modelcontextprotocol/client';
import type { JSONRPCMessage, Transport } from '@modelcontextprotocol/client';

const BASE_ENV_KEYS = ['HOME', 'LOGNAME', 'PATH', 'SHELL', 'TERM', 'USER', 'TMPDIR'];

export interface GroupStdioOptions {
  command: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  /** Wait after ending stdin before SIGTERM. */
  stdinGraceMs?: number;
  /** Wait after SIGTERM before SIGKILL. */
  termGraceMs?: number;
}

function minimalEnv(extra: Record<string, string> | undefined): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of BASE_ENV_KEYS) {
    const value = process.env[key];
    if (value !== undefined) env[key] = value;
  }
  return { ...env, ...extra };
}

/** True if any process in the group still exists. */
export function groupAlive(pgid: number): boolean {
  try {
    process.kill(-pgid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

function signalGroup(pgid: number, signal: NodeJS.Signals): void {
  try {
    process.kill(-pgid, signal);
  } catch {
    // The group is already gone.
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForGroupExit(pgid: number, ms: number): Promise<boolean> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (!groupAlive(pgid)) return true;
    await delay(20);
  }
  return !groupAlive(pgid);
}

export class GroupStdioTransport implements Transport {
  onclose?: (() => void) | undefined;
  onerror?: ((error: Error) => void) | undefined;
  onmessage?: (<T extends JSONRPCMessage>(message: T) => void) | undefined;

  private readonly options: GroupStdioOptions;
  private child: ChildProcess | undefined;
  private readonly buffer = new ReadBuffer();
  private closed = false;
  private closing: Promise<void> | undefined;

  constructor(options: GroupStdioOptions) {
    this.options = options;
  }

  get pid(): number | null {
    return this.child?.pid ?? null;
  }

  /** True once the child's pipes closed or close() finished. */
  get isClosed(): boolean {
    return this.closed;
  }

  get stderr(): Readable | null {
    return this.child?.stderr ?? null;
  }

  start(): Promise<void> {
    if (this.child !== undefined) throw new Error('GroupStdioTransport already started');
    return new Promise((resolve, reject) => {
      const child = spawn(this.options.command, this.options.args ?? [], {
        detached: true,
        shell: false,
        stdio: ['pipe', 'pipe', 'pipe'],
        env: minimalEnv(this.options.env),
        ...(this.options.cwd !== undefined ? { cwd: this.options.cwd } : {}),
      });
      this.child = child;
      child.once('error', (error) => {
        reject(error);
        this.onerror?.(error);
      });
      child.once('spawn', () => resolve());
      child.stdout.on('data', (chunk: Buffer) => {
        this.buffer.append(chunk);
        for (;;) {
          let message: JSONRPCMessage | null;
          try {
            message = this.buffer.readMessage();
          } catch (error) {
            this.onerror?.(error as Error);
            continue;
          }
          if (message === null) break;
          this.onmessage?.(message);
        }
      });
      child.stderr.resume();
      child.stdin.on('error', (error) => this.onerror?.(error));
      child.once('close', () => {
        this.markClosed();
      });
    });
  }

  send(message: JSONRPCMessage): Promise<void> {
    const stdin = this.child?.stdin;
    if (stdin === undefined || stdin === null || this.closed || stdin.destroyed) {
      return Promise.reject(new Error('Not connected'));
    }
    return new Promise((resolve, reject) => {
      stdin.write(serializeMessage(message), (error) => {
        if (error) reject(error);
        else resolve();
      });
    });
  }

  close(): Promise<void> {
    this.closing ??= this.stop();
    return this.closing;
  }

  private async stop(): Promise<void> {
    const child = this.child;
    const pgid = child?.pid;
    if (child !== undefined && pgid !== undefined) {
      child.stdin?.end();
      if (!(await waitForGroupExit(pgid, this.options.stdinGraceMs ?? 500))) {
        signalGroup(pgid, 'SIGTERM');
        if (!(await waitForGroupExit(pgid, this.options.termGraceMs ?? 500))) {
          signalGroup(pgid, 'SIGKILL');
          await waitForGroupExit(pgid, 2000);
        }
      }
    }
    this.markClosed();
  }

  private markClosed(): void {
    if (this.closed) return;
    this.closed = true;
    this.buffer.clear();
    this.onclose?.();
  }
}
