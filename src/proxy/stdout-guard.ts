/**
 * Keeps stdout clean in stdio mode (design 5.8).
 *
 * This module is one of two that may touch process.stdout and console.
 * It imports only Node built-ins, so bin.ts can load it before anything else.
 */
import { Writable } from 'node:stream';

type WriteFn = typeof process.stdout.write;

const CONSOLE_METHODS = ['log', 'info', 'debug', 'warn', 'error', 'trace', 'dir', 'dirxml', 'table', 'group'] as const;

let savedWrite: WriteFn | undefined;
let installed = false;

/** Saves the real stdout write function. Call this before importing anything else. */
export function saveStdoutWrite(): void {
  if (savedWrite === undefined) {
    savedWrite = process.stdout.write.bind(process.stdout) as WriteFn;
  }
}

/**
 * Redirects process.stdout.write and console.* to stderr.
 * After this call, only the stream from protocolStdout() reaches fd 1.
 */
export function installStdoutGuard(): void {
  saveStdoutWrite();
  if (installed) return;
  installed = true;
  const toStderr = process.stderr.write.bind(process.stderr) as WriteFn;
  process.stdout.write = toStderr;
  const errorConsole = new console.Console({ stdout: process.stderr, stderr: process.stderr });
  for (const method of CONSOLE_METHODS) {
    const replacement = errorConsole[method].bind(errorConsole) as (...args: unknown[]) => void;
    (console as unknown as Record<string, unknown>)[method] = replacement;
  }
}

export function isStdoutGuardInstalled(): boolean {
  return installed;
}

/**
 * A dedicated writable stream over the saved stdout write function.
 * The SDK's StdioServerTransport gets this stream through serveStdio's
 * transport option, so MCP messages still reach fd 1 after the guard is on.
 */
export function protocolStdout(): Writable {
  saveStdoutWrite();
  const write = savedWrite as WriteFn;
  return new Writable({
    write(chunk: Buffer | string, _encoding, callback): void {
      write(chunk, (error?: Error | null) => callback(error ?? null));
    },
  });
}
