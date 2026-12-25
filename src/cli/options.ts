/**
 * Options for all six commands, from design section 4.
 * SHARED, frozen after M0 together with cli/index.ts. Command files reuse
 * these lists for CommandModule.options, so the two never drift apart.
 */
import type { CommandModule } from '../contracts/cli.js';

export type CommandName = CommandModule['name'];

export interface OptionSpec {
  readonly flags: string;
  readonly description: string;
  readonly repeatable?: boolean;
  readonly choices?: readonly string[];
  readonly defaultValue?: string | number;
  /** Parse the value as a non-negative integer. Invalid input is a usage error (exit 2). */
  readonly integer?: boolean;
  /** Attribute names of options that cannot be combined with this one. */
  readonly conflicts?: readonly string[];
}

export interface CommandSpec {
  readonly name: CommandName;
  readonly summary: string;
  readonly options: readonly OptionSpec[];
}

const CONFIG: OptionSpec = {
  flags: '--config <path>',
  description: 'path to wicket.yaml',
  defaultValue: 'wicket.yaml',
};
const JSON_OUTPUT: OptionSpec = { flags: '--json', description: 'print machine-readable JSON with a schemaVersion' };
const SURFACE_CHOICES = ['search', 'direct'] as const;

export const COMMAND_SPECS: readonly CommandSpec[] = [
  {
    name: 'serve',
    summary: 'Run the proxy for one MCP client',
    options: [
      CONFIG,
      {
        flags: '--transport <transport>',
        description: 'client transport',
        choices: ['stdio', 'http'],
        defaultValue: 'stdio',
      },
      { flags: '--surface <mode>', description: 'tool surface, overrides config', choices: SURFACE_CHOICES },
      { flags: '--port <port>', description: 'HTTP port on 127.0.0.1 (HTTP only)', defaultValue: 7717, integer: true },
      { flags: '--headless', description: 'confirm rules always deny' },
      { flags: '--log-level <level>', description: 'stderr log level', choices: ['error', 'warn', 'info', 'debug'] },
    ],
  },
  {
    name: 'init',
    summary: 'Generate wicket.yaml from an existing client config',
    options: [
      { flags: '--config <path>', description: 'alias for --output' },
      {
        flags: '--from <source>',
        description: 'client config to import',
        choices: ['claude', 'cursor', 'codex', 'json'],
        conflicts: ['restore'],
      },
      { flags: '--input <path>', description: 'input file; required for json, overrides discovery otherwise' },
      { flags: '--output <path>', description: 'output file (default: wicket.yaml)' },
      { flags: '--write', description: 'write wicket.yaml (otherwise a dry run)' },
      { flags: '--install', description: 'also update the client config; implies --write' },
      { flags: '--force', description: 'replace an existing wicket.yaml after a backup' },
      { flags: '--surface <mode>', description: 'tool surface for the generated file', choices: SURFACE_CHOICES },
      { flags: '--restore <backup-file>', description: 'restore a client config from a backup', conflicts: ['from'] },
    ],
  },
  {
    name: 'lock',
    summary: 'Pin upstream tool definitions in the lockfile',
    options: [
      CONFIG,
      {
        flags: '--check',
        description: 'exit 1 on drift and leave the lockfile unchanged. Probes can refresh the local protocol cache',
      },
      { flags: '--accept <target>', description: 'approve changes for server or server.tool', repeatable: true },
      { flags: '--yes', description: 'approve everything shown; required without a TTY' },
      JSON_OUTPUT,
    ],
  },
  {
    name: 'test',
    summary: 'Run policy tests offline',
    options: [
      CONFIG,
      { flags: '--suite <path>', description: 'policy test suite file', conflicts: ['tool', 'args'] },
      { flags: '--require-coverage', description: 'fail when a rule is not matched by any case' },
      { flags: '--require-schemas', description: 'fail when a schema check is skipped' },
      JSON_OUTPUT,
      { flags: '--tool <id>', description: 'canonical tool ID for a single call', conflicts: ['suite'] },
      { flags: '--args <json>', description: 'arguments as JSON, or @file', conflicts: ['suite'] },
    ],
  },
  {
    name: 'budget',
    summary: 'Measure tool-definition token cost per surface',
    options: [
      CONFIG,
      { flags: '--calls <n>', description: 'number of tool lookups to model', defaultValue: 3, integer: true },
      { flags: '--by-tool', description: 'show cost per tool' },
      { flags: '--fail-over <tokens>', description: 'exit 1 when the start cost exceeds this', integer: true },
      JSON_OUTPUT,
    ],
  },
  {
    name: 'audit',
    summary: 'Read local receipts',
    options: [
      CONFIG,
      { flags: '--tail', description: 'follow new receipts' },
      { flags: '--denied', description: 'show denials only' },
      { flags: '--tool <glob>', description: 'filter by tool glob' },
      { flags: '--since <when>', description: 'duration or ISO time' },
      { flags: '--limit <n>', description: 'maximum number of receipts', defaultValue: 50, integer: true },
      JSON_OUTPUT,
    ],
  },
];

export function commandSpec(name: CommandName): CommandSpec {
  const spec = COMMAND_SPECS.find((candidate) => candidate.name === name);
  if (spec === undefined) throw new Error(`unknown command spec: ${name}`);
  return spec;
}

/** The CommandModule.options view of a spec. */
export function moduleOptions(name: CommandName): CommandModule['options'] {
  return commandSpec(name).options.map((option) => ({
    flags: option.flags,
    description: option.description,
    ...(option.repeatable === true ? { repeatable: true } : {}),
  }));
}
