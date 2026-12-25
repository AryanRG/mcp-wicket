/**
 * Wicket's stdio client transport (design 5.2, 5.7, 5.8).
 *
 * - Spawns without a shell, detached in its own POSIX process group.
 * - Passes only minimal safe environment variables plus configured values.
 * - Exposes `pid` and `stderr`, which the MCP SDK uses to detect stdio.
 * - Drops non-JSON stdout lines with redacted debug logging.
 * - Closes this upstream only if a message exceeds maxMessageBytes.
 * - Drains stderr with redaction, escaping, and debug-level logging.
 * - Shuts down the whole process group: close stdin, SIGTERM, SIGKILL.
 */
import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import type { Readable } from 'node:stream';

import { deserializeMessage, serializeMessage } from '@modelcontextprotocol/client';
import type { JSONRPCMessage, Transport } from '@modelcontextprotocol/client';

import type { Logger, Redactor } from '../contracts/ports.js';

export const BASE_ENV_KEYS = ['HOME', 'LOGNAME', 'PATH', 'SHELL', 'TERM', 'USER', 'TMPDIR'] as const;

export const DEFAULT_MAX_MESSAGE_BYTES = 10 * 1024 * 1024;
export const DEFAULT_STDIN_GRACE_MS = 2_000;
export const DEFAULT_TERM_GRACE_MS = 2_000;
export const DEFAULT_KILL_WAIT_MS = 2_000;

const MAX_STDERR_LINE_BYTES = 4_096;
const MAX_DEBUG_PREVIEW_CHARS = 256;

export interface StdioTransportOptions {
  readonly serverId: string;
  readonly command: string;
  readonly args?: readonly string[];
  readonly env?: Readonly<Record<string, string>>;
  readonly baseEnv?: Readonly<Record<string, string | undefined>>;
  readonly cwd?: string;
  readonly maxMessageBytes?: number;
  readonly stdinGraceMs?: number;
  readonly termGraceMs?: number;
  readonly killWaitMs?: number;
  readonly logger?: Logger;
  readonly redactor?: Redactor;
}

/** Escapes ASCII/C1 control characters and invisible Unicode for safe logging. */
export function escapeControlChars(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0x09) {
      out += '\\t';
    } else if (code === 0x0a) {
      out += '\\n';
    } else if (code === 0x0d) {
      out += '\\r';
    } else if (
      code <= 0x1f ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x200b ||
      code === 0x200c ||
      code === 0x200d ||
      code === 0x200e ||
      code === 0x200f ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069) ||
      code === 0xfeff
    ) {
      out += `\\u${code.toString(16).padStart(4, '0')}`;
    } else {
      out += text.charAt(i);
    }
  }
  return out;
}

/** Builds the minimal child environment specified in design 5.7. */
export function minimalChildEnv(
  extra?: Readonly<Record<string, string>>,
  baseEnv: Readonly<Record<string, string | undefined>> = process.env,
): Record<string, string> {
  const env: Record<string, string> = {};
  for (const key of BASE_ENV_KEYS) {
    const value = baseEnv[key];
    if (value !== undefined) env[key] = value;
  }
  if (extra !== undefined) {
    for (const [key, value] of Object.entries(extra)) {
      env[key] = value;
    }
  }
  return env;
}

/** True if any process in the POSIX process group still exists. */
export function groupAlive(pgid: number): boolean {
  if (!Number.isInteger(pgid) || pgid <= 0) return false;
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
    // The process group has already exited.
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

async function waitForGroupExit(pgid: number, ms: number): Promise<boolean> {
  if (!groupAlive(pgid)) return true;
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    await delay(20);
    if (!groupAlive(pgid)) return true;
  }
  return !groupAlive(pgid);
}

export class WicketStdioTransport implements Transport {
  onclose?: (() => void) | undefined;
  onerror?: ((error: Error) => void) | undefined;
  onmessage?: (<T extends JSONRPCMessage>(message: T) => void) | undefined;

  private readonly options: StdioTransportOptions;
  private readonly maxMessageBytes: number;
  private child: ChildProcess | undefined;
  private childExited = false;
  private exitResolvers: (() => void)[] = [];
  private stdoutChunks: Buffer[] = [];
  private stdoutBufferedBytes = 0;
  private stderrBuffer = '';
  private discardingOverlongLine = false;
  private closed = false;
  private stopping = false;
  private closing: Promise<void> | undefined;
  private droppedCount = 0;

  constructor(options: StdioTransportOptions) {
    this.options = options;
    this.maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
  }

  /** Direct child PID, which is also the POSIX process group ID. */
  get pid(): number | null {
    return this.child?.pid ?? null;
  }

  /** Child stderr stream; required by the SDK to identify a stdio transport. */
  get stderr(): Readable | null {
    return this.child?.stderr ?? null;
  }

  /** True once the child process closed or close() finished. */
  get isClosed(): boolean {
    return this.closed;
  }

  /** True once the child process has emitted exit, error, or close. */
  get hasChildExited(): boolean {
    return this.childExited;
  }

  /** Count of non-JSON stdout lines dropped on this transport. */
  get droppedNonJsonLines(): number {
    return this.droppedCount;
  }

  start(): Promise<void> {
    if (this.child !== undefined) {
      return Promise.reject(new Error('WicketStdioTransport already started'));
    }
    return new Promise((resolve, reject) => {
      let settled = false;
      const child = spawn(this.options.command, [...(this.options.args ?? [])], {
        detached: true,
        shell: false,
        stdio: ['pipe', 'pipe', 'pipe'],
        env: minimalChildEnv(this.options.env, this.options.baseEnv),
        ...(this.options.cwd !== undefined ? { cwd: this.options.cwd } : {}),
      });
      this.child = child;

      child.once('error', (error) => {
        this.markChildExited();
        if (!settled) {
          settled = true;
          reject(error);
        }
        this.onerror?.(error);
        this.markClosed();
      });

      child.once('spawn', () => {
        if (this.stopping || this.closed) {
          if (child.pid !== undefined) signalGroup(child.pid, 'SIGKILL');
          if (!settled) {
            settled = true;
            reject(new Error('WicketStdioTransport closed before spawn completed'));
          }
          return;
        }
        if (!settled) {
          settled = true;
          resolve();
        }
      });

      child.stdout.on('data', (chunk: Buffer) => {
        this.handleStdoutChunk(chunk);
      });

      child.stderr.on('data', (chunk: Buffer) => {
        this.handleStderrChunk(chunk);
      });
      child.stderr.once('end', () => {
        this.flushStderr();
      });

      child.stdin.on('error', (error) => {
        const code = (error as NodeJS.ErrnoException).code;
        if (this.stopping && (code === 'EPIPE' || code === 'ERR_STREAM_DESTROYED')) return;
        this.onerror?.(error);
      });

      child.once('exit', () => {
        this.markChildExited();
      });

      child.once('close', () => {
        this.markChildExited();
        this.markClosed();
      });
    });
  }

  send(message: JSONRPCMessage): Promise<void> {
    const stdin = this.child?.stdin;
    if (stdin === undefined || stdin === null || this.closed || this.stopping || stdin.destroyed) {
      return Promise.reject(new Error('Upstream stdio transport is not connected'));
    }
    const serialized = serializeMessage(message);
    return new Promise((resolve, reject) => {
      stdin.write(serialized, (error) => {
        if (error) reject(error);
        else resolve();
      });
    });
  }

  close(): Promise<void> {
    this.closing ??= this.stop();
    return this.closing;
  }

  private handleStdoutChunk(chunk: Buffer): void {
    if (this.closed || this.stopping) return;

    let offset = 0;
    while (offset < chunk.length) {
      const nlIndex = chunk.indexOf(0x0a, offset);
      if (nlIndex === -1) {
        const tail = chunk.subarray(offset);
        this.stdoutChunks.push(tail);
        this.stdoutBufferedBytes += tail.length;
        if (this.stdoutBufferedBytes > this.maxMessageBytes) {
          this.handleOversizedMessage(this.stdoutBufferedBytes);
        }
        return;
      }

      const segment = chunk.subarray(offset, nlIndex);
      const totalBytes = this.stdoutBufferedBytes + segment.length;
      if (totalBytes > this.maxMessageBytes) {
        this.handleOversizedMessage(totalBytes);
        return;
      }

      let lineBuf: Buffer;
      if (this.stdoutChunks.length === 0) {
        lineBuf = segment;
      } else {
        this.stdoutChunks.push(segment);
        lineBuf = Buffer.concat(this.stdoutChunks, totalBytes);
        this.stdoutChunks = [];
        this.stdoutBufferedBytes = 0;
      }

      offset = nlIndex + 1;

      if (lineBuf.length > 0 && lineBuf[lineBuf.length - 1] === 0x0d) {
        lineBuf = lineBuf.subarray(0, lineBuf.length - 1);
      }
      if (lineBuf.length === 0) continue;

      this.processStdoutLine(lineBuf.toString('utf8'));
      if (this.closed || this.stopping) return;
    }
  }

  private handleOversizedMessage(bytes: number): void {
    this.stdoutChunks = [];
    this.stdoutBufferedBytes = 0;
    const error = new Error(
      `Upstream "${this.options.serverId}" message exceeded size limit (${bytes} > ${this.maxMessageBytes} bytes)`,
    );
    this.options.logger?.log('warn', 'upstream message exceeded size limit', {
      server: this.options.serverId,
      bytes,
      limit: this.maxMessageBytes,
    });
    this.onerror?.(error);
    void this.close();
  }

  private processStdoutLine(line: string): void {
    if (line.trim() === '') return;
    let message: JSONRPCMessage;
    try {
      message = deserializeMessage(line);
    } catch {
      this.droppedCount += 1;
      const bounded = line.length > MAX_STDERR_LINE_BYTES ? line.slice(0, MAX_STDERR_LINE_BYTES) : line;
      const redacted = this.options.redactor !== undefined ? this.options.redactor.text(bounded).value : bounded;
      const preview = redacted.length > MAX_DEBUG_PREVIEW_CHARS ? redacted.slice(0, MAX_DEBUG_PREVIEW_CHARS) : redacted;
      this.options.logger?.log('debug', 'dropped non-JSON stdout line from upstream', {
        server: this.options.serverId,
        droppedCount: this.droppedCount,
        preview: escapeControlChars(preview),
      });
      return;
    }
    this.onmessage?.(message);
  }

  private handleStderrChunk(chunk: Buffer): void {
    let text = chunk.toString('utf8');
    while (text.length > 0) {
      if (this.discardingOverlongLine) {
        const nlIndex = text.indexOf('\n');
        if (nlIndex === -1) return;
        this.discardingOverlongLine = false;
        text = text.slice(nlIndex + 1);
        continue;
      }

      const nlIndex = text.indexOf('\n');
      if (nlIndex !== -1) {
        const segment = text.slice(0, nlIndex);
        text = text.slice(nlIndex + 1);
        if (this.stderrBuffer.length + segment.length > MAX_STDERR_LINE_BYTES) {
          const remaining = Math.max(0, MAX_STDERR_LINE_BYTES - this.stderrBuffer.length);
          let line = this.stderrBuffer + segment.slice(0, remaining);
          this.stderrBuffer = '';
          if (line.endsWith('\r')) line = line.slice(0, -1);
          this.logStderrLine(line);
        } else {
          let line = this.stderrBuffer + segment;
          this.stderrBuffer = '';
          if (line.endsWith('\r')) line = line.slice(0, -1);
          this.logStderrLine(line);
        }
        continue;
      }

      if (this.stderrBuffer.length + text.length > MAX_STDERR_LINE_BYTES) {
        const remaining = Math.max(0, MAX_STDERR_LINE_BYTES - this.stderrBuffer.length);
        const prefix = this.stderrBuffer + text.slice(0, remaining);
        this.stderrBuffer = '';
        this.discardingOverlongLine = true;
        this.logStderrLine(prefix);
        return;
      }

      this.stderrBuffer += text;
      return;
    }
  }

  private flushStderr(): void {
    if (!this.discardingOverlongLine && this.stderrBuffer.length > 0) {
      this.logStderrLine(this.stderrBuffer);
    }
    this.stderrBuffer = '';
    this.discardingOverlongLine = false;
  }

  private logStderrLine(line: string): void {
    if (line.length === 0) return;
    const bounded = line.length > MAX_STDERR_LINE_BYTES ? line.slice(0, MAX_STDERR_LINE_BYTES) : line;
    const redacted = this.options.redactor !== undefined ? this.options.redactor.text(bounded).value : bounded;
    this.options.logger?.log('debug', 'upstream stderr', {
      server: this.options.serverId,
      text: escapeControlChars(redacted),
    });
  }

  private markChildExited(): void {
    if (this.childExited) return;
    this.childExited = true;
    const resolvers = this.exitResolvers;
    this.exitResolvers = [];
    for (const resolve of resolvers) resolve();
  }

  private waitForChildExit(ms: number): Promise<void> {
    if (this.childExited || this.child === undefined) return Promise.resolve();
    return new Promise((resolve) => {
      const timer = setTimeout(resolve, ms);
      this.exitResolvers.push(() => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  private async stop(): Promise<void> {
    this.stopping = true;
    const child = this.child;
    const pgid = child?.pid;
    if (child !== undefined && pgid !== undefined) {
      try {
        child.stdin?.end();
      } catch {
        // Ignore already-closed stdin.
      }
      const stdinGraceMs = this.options.stdinGraceMs ?? DEFAULT_STDIN_GRACE_MS;
      const termGraceMs = this.options.termGraceMs ?? DEFAULT_TERM_GRACE_MS;
      const killWaitMs = this.options.killWaitMs ?? DEFAULT_KILL_WAIT_MS;

      if (!(await waitForGroupExit(pgid, stdinGraceMs))) {
        signalGroup(pgid, 'SIGTERM');
        if (!(await waitForGroupExit(pgid, termGraceMs))) {
          signalGroup(pgid, 'SIGKILL');
          await waitForGroupExit(pgid, killWaitMs);
        }
      }
      await this.waitForChildExit(500);
      child.stdout?.destroy();
      child.stderr?.destroy();
    }
    this.markClosed();
  }

  private markClosed(): void {
    if (this.closed) return;
    this.closed = true;
    this.stdoutChunks = [];
    this.stdoutBufferedBytes = 0;
    this.flushStderr();
    this.onclose?.();
  }
}
