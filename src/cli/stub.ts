/**
 * Shared helper for M0 command stubs. Each stub prints one line to stderr
 * and exits 70 (design 4.2 and 7.1).
 */
import type { CommandIo, CommandModule, ExitCode } from '../contracts/cli.js';
import { commandSpec, moduleOptions, type CommandName } from './options.js';

export const STUB_EXIT: ExitCode = 70;

export function stubCommand(name: CommandName): CommandModule {
  return {
    name,
    summary: commandSpec(name).summary,
    options: moduleOptions(name),
    run(_options: Readonly<Record<string, unknown>>, io: CommandIo): Promise<ExitCode> {
      io.stderr(`mcp-wicket ${name}: not implemented yet\n`);
      return Promise.resolve(STUB_EXIT);
    },
  };
}
