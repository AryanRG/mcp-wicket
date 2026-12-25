/**
 * CLI contract (design 4 and 7.1): the six commands, their flags, the stub
 * behavior and the usage exit codes.
 */
import { describe, expect, it } from 'vitest';

import { COMMAND_LOADERS, createProgram, main } from '../../src/cli/index.ts';
import { COMMAND_SPECS, moduleOptions, type CommandName } from '../../src/cli/options.ts';
import { VERSION } from '../../src/version.ts';
import { fakeCommandIo } from '../fakes/index.ts';

const NAMES: readonly CommandName[] = ['serve', 'init', 'lock', 'test', 'budget', 'audit'];

/** Long flags per command, copied from design sections 4.1 and 4.3 to 4.8. */
const DESIGN_FLAGS: Readonly<Record<CommandName, readonly string[]>> = {
  serve: ['--config', '--transport', '--surface', '--port', '--headless', '--log-level'],
  init: ['--config', '--from', '--input', '--output', '--write', '--install', '--force', '--surface', '--restore'],
  lock: ['--config', '--check', '--accept', '--yes', '--json'],
  test: ['--config', '--suite', '--require-coverage', '--require-schemas', '--json', '--tool', '--args'],
  budget: ['--config', '--calls', '--by-tool', '--fail-over', '--json'],
  audit: ['--config', '--tail', '--denied', '--tool', '--since', '--limit', '--json'],
};

function longFlag(flags: string): string {
  const long = flags.split(/[ ,|]+/).find((part) => part.startsWith('--'));
  if (long === undefined) throw new Error(`no long flag in ${flags}`);
  return long;
}

function program() {
  return createProgram(fakeCommandIo(), () => undefined);
}

function subcommand(name: CommandName) {
  const sub = program().commands.find((command) => command.name() === name);
  if (sub === undefined) throw new Error(`missing command ${name}`);
  return sub;
}

describe('command registry', () => {
  it('registers exactly the six commands', () => {
    expect(
      program()
        .commands.map((command) => command.name())
        .sort(),
    ).toEqual([...NAMES].sort());
    expect(COMMAND_SPECS.map((spec) => spec.name).sort()).toEqual([...NAMES].sort());
    expect(Object.keys(COMMAND_LOADERS).sort()).toEqual([...NAMES].sort());
  });

  it.each(NAMES)('%s registers every flag from the design and nothing else', (name) => {
    const registered = subcommand(name)
      .options.map((option) => option.long)
      .filter((long): long is string => long !== undefined)
      .sort();
    expect(registered).toEqual([...DESIGN_FLAGS[name]].sort());
  });

  it.each(NAMES)('%s matches COMMAND_SPECS', (name) => {
    const spec = COMMAND_SPECS.find((candidate) => candidate.name === name);
    const fromSpec = (spec?.options ?? []).map((option) => longFlag(option.flags)).sort();
    expect(fromSpec).toEqual([...DESIGN_FLAGS[name]].sort());
  });

  it.each(NAMES)('%s module exposes the same name and options as its spec', async (name) => {
    const module = await COMMAND_LOADERS[name]();
    expect(module.name).toBe(name);
    expect(module.options).toEqual(moduleOptions(name));
  });

  it('marks --accept as repeatable', () => {
    const accept = moduleOptions('lock').find((option) => option.flags.startsWith('--accept'));
    expect(accept?.repeatable).toBe(true);
  });

  it('has no token flag for serve, because arguments are visible in process lists (design 4.3)', () => {
    const longs = subcommand('serve').options.map((option) => option.long ?? '');
    expect(longs.some((long) => long.includes('token'))).toBe(false);
  });
});

describe('main', () => {
  it('serve with a missing config returns 2 with a helpful error on stderr and zero stdout', async () => {
    const io = fakeCommandIo();
    expect(await main(['serve', '--config', 'nonexistent-wicket.yaml'], io)).toBe(2);
    expect(io.err.join('')).toContain('mcp-wicket serve:');
    expect(io.out).toEqual([]);
  });

  it('lock with a missing config returns 2 with a helpful error on stderr and zero stdout', async () => {
    const io = fakeCommandIo();
    expect(await main(['lock', '--config', 'nonexistent-wicket.yaml'], io)).toBe(2);
    expect(io.err.join('')).toContain('mcp-wicket lock:');
    expect(io.out).toEqual([]);
  });

  it('init without --from or --restore returns 2 with a helpful usage error on stderr', async () => {
    const io = fakeCommandIo();
    expect(await main(['init'], io)).toBe(2);
    expect(io.err.join('')).toContain('mcp-wicket init:');
    expect(io.err.join('')).toContain('--from');
    expect(io.out).toEqual([]);
  });

  it('test without --suite or --tool returns 2 with a helpful usage error on stderr', async () => {
    const io = fakeCommandIo();
    expect(await main(['test'], io)).toBe(2);
    expect(io.err.join('')).toContain('mcp-wicket test:');
    expect(io.err.join('')).toContain('--suite');
    expect(io.out).toEqual([]);
  });

  it('audit with a missing config returns 2 with a helpful error on stderr', async () => {
    const io = fakeCommandIo();
    expect(await main(['audit', '--config', 'nonexistent-wicket.yaml'], io)).toBe(2);
    expect(io.err.join('')).toContain('mcp-wicket audit:');
    expect(io.out).toEqual([]);
  });

  it('budget with a missing config returns 2 with a helpful error on stderr and zero stdout', async () => {
    const io = fakeCommandIo();
    expect(await main(['budget', '--config', 'nonexistent-wicket.yaml'], io)).toBe(2);
    expect(io.err.join('')).toContain('mcp-wicket budget:');
    expect(io.out).toEqual([]);
  });

  it('accepts all documented options on budget', async () => {
    const io = fakeCommandIo();
    const argv = [
      'budget',
      '--config',
      'nonexistent-x.yaml',
      '--calls',
      '5',
      '--by-tool',
      '--fail-over',
      '1000',
      '--json',
    ];
    expect(await main(argv, io)).toBe(2);
    expect(io.err.join('')).toContain('mcp-wicket budget:');
    expect(io.out).toEqual([]);
  });

  it('accepts repeatable --accept options on lock', async () => {
    const io = fakeCommandIo();
    const argv = ['lock', '--config', 'nonexistent-wicket.yaml', '--accept', 'a', '--accept', 'b.c', '--yes', '--json'];
    expect(await main(argv, io)).toBe(2);
    expect(io.err.join('')).toContain('mcp-wicket lock:');
  });

  it('--version prints the version and returns 0', async () => {
    const io = fakeCommandIo();
    expect(await main(['--version'], io)).toBe(0);
    expect(io.out.join('').trim()).toBe(VERSION);
  });

  it('--help returns 0 and lists every command', async () => {
    const io = fakeCommandIo();
    expect(await main(['--help'], io)).toBe(0);
    const help = io.out.join('');
    for (const name of NAMES) expect(help).toContain(name);
  });

  it.each(NAMES)('%s --help returns 0', async (name) => {
    const io = fakeCommandIo();
    expect(await main([name, '--help'], io)).toBe(0);
    expect(io.out.join('')).toContain(name);
  });

  it.each([
    ['no command', []],
    ['an unknown command', ['frobnicate']],
    ['an unknown option', ['lock', '--no-such-option']],
    ['a near-miss command name', ['Serve']],
    ['a bad choice', ['serve', '--transport', 'tcp']],
    ['a bad integer', ['audit', '--limit', 'ten']],
    ['a negative integer', ['budget', '--calls', '-1']],
    ['a missing option value', ['serve', '--config']],
  ])('%s returns 2', async (_label, argv) => {
    const io = fakeCommandIo();
    expect(await main(argv, io)).toBe(2);
    expect(io.err.join('').length).toBeGreaterThan(0);
  });

  it.each([
    ['init --from with --restore', ['init', '--from', 'claude', '--restore', 'backup.json']],
    ['test --suite with --tool', ['test', '--suite', 's.yaml', '--tool', 'a.b']],
    ['test --suite with --args', ['test', '--suite', 's.yaml', '--args', '{}']],
  ])('conflicting options %s return 2', async (_label, argv) => {
    const io = fakeCommandIo();
    expect(await main(argv, io)).toBe(2);
    expect(io.err.join('')).toContain('cannot be used with');
  });
});
