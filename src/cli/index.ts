/**
 * Registers all six commands (design 7.1, "CLI stubs").
 * SHARED, frozen after M0. Later milestones replace only the body of their
 * own command file. Command modules are loaded with dynamic imports, so a
 * command's dependencies load only when that command runs.
 */
import { Command, CommanderError, InvalidArgumentError, Option } from 'commander';

import type { CommandIo, CommandModule, ExitCode } from '../contracts/cli.js';
import { VERSION } from '../version.js';
import { COMMAND_SPECS, type CommandName, type OptionSpec } from './options.js';

type Loader = () => Promise<CommandModule>;

/** One dynamic import per command. */
export const COMMAND_LOADERS: Readonly<Record<CommandName, Loader>> = {
  serve: async () => (await import('./serve.js')).command,
  init: async () => (await import('./init.js')).command,
  lock: async () => (await import('./lock.js')).command,
  test: async () => (await import('./test.js')).command,
  budget: async () => (await import('./budget.js')).command,
  audit: async () => (await import('./audit.js')).command,
};

function parseInteger(value: string): number {
  if (!/^[0-9]{1,15}$/.test(value)) {
    throw new InvalidArgumentError('expected a non-negative integer');
  }
  return Number(value);
}

function collect(value: string, previous: unknown): string[] {
  return Array.isArray(previous) ? [...(previous as string[]), value] : [value];
}

function buildOption(spec: OptionSpec): Option {
  const option = new Option(spec.flags, spec.description);
  if (spec.choices !== undefined) option.choices([...spec.choices]);
  if (spec.integer === true) option.argParser(parseInteger);
  if (spec.repeatable === true) option.argParser(collect);
  if (spec.defaultValue !== undefined) option.default(spec.defaultValue);
  if (spec.conflicts !== undefined) option.conflicts([...spec.conflicts]);
  return option;
}

/** Builds the commander program. Exposed for the contract test. */
export function createProgram(io: CommandIo, setExit: (code: ExitCode) => void): Command {
  const program = new Command();
  program
    .name('mcp-wicket')
    .description('Unit-tested permissions for MCP tools.')
    .version(VERSION, '-V, --version', 'print the version')
    .exitOverride()
    .configureOutput({ writeOut: io.stdout, writeErr: io.stderr });

  for (const spec of COMMAND_SPECS) {
    const sub = program.command(spec.name).description(spec.summary).exitOverride();
    for (const option of spec.options) sub.addOption(buildOption(option));
    sub.action(async (options: Record<string, unknown>) => {
      const module = await COMMAND_LOADERS[spec.name]();
      setExit(await module.run(Object.freeze({ ...options }), io));
    });
  }
  return program;
}

/** Runs the CLI and returns the process exit code (design 4.2). */
export async function main(argv: readonly string[], io: CommandIo): Promise<ExitCode> {
  let exit: ExitCode = 0;
  const program = createProgram(io, (code) => {
    exit = code;
  });
  try {
    await program.parseAsync([...argv], { from: 'user' });
    return exit;
  } catch (error) {
    if (error instanceof CommanderError) {
      if (error.code === 'commander.helpDisplayed' || error.code === 'commander.version') return 0;
      // Unknown commands and options, bad values, a missing command: invalid usage.
      return 2;
    }
    io.stderr(`mcp-wicket: internal error: ${error instanceof Error ? error.name : 'unknown'}\n`);
    return 70;
  }
}
