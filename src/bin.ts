#!/usr/bin/env node
/**
 * CLI entry (design 5.8). This module is one of two that may touch stdout.
 *
 * The stdout guard module imports only Node built-ins. It saves the real
 * stdout write function before the CLI and its dependencies are loaded
 * through a dynamic import.
 */
import { installStdoutGuard, saveStdoutWrite } from './proxy/stdout-guard.js';

saveStdoutWrite();

const argv = process.argv.slice(2);
// Guard every serve invocation. For HTTP serving stdout is unused anyway,
// so guarding it too is only stricter.
if (argv.find((arg) => !arg.startsWith('-')) === 'serve') {
  installStdoutGuard();
}

const controller = new AbortController();
let interrupted: 130 | 143 | undefined;
const SHUTDOWN_GRACE_MS = 5000;

function onSignal(code: 130 | 143): void {
  if (interrupted !== undefined) return;
  interrupted = code;
  controller.abort();
  // Commands get a bounded time to clean up (design 5.7), then the process exits.
  setTimeout(() => process.exit(code), SHUTDOWN_GRACE_MS).unref();
}
process.once('SIGINT', () => onSignal(130));
process.once('SIGTERM', () => onSignal(143));

const { main } = await import('./cli/index.js');
const code = await main(argv, {
  // After installStdoutGuard, process.stdout.write already points at stderr.
  stdout: (text) => void process.stdout.write(text),
  stderr: (text) => void process.stderr.write(text),
  env: process.env,
  isTty: process.stdout.isTTY === true,
  signal: controller.signal,
});
process.exitCode = interrupted ?? code;
