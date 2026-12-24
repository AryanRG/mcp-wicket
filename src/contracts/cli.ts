/**
 * CLI command contract and exit codes.
 * Frozen after M0 (docs/design.md sections 4.2 and 7.1).
 */

export type ExitCode = 0 | 1 | 2 | 3 | 4 | 70 | 130 | 143;

export interface CommandIo {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly isTty: boolean;
  readonly signal: AbortSignal;
}

export interface CommandModule {
  readonly name: 'serve' | 'init' | 'lock' | 'test' | 'budget' | 'audit';
  readonly summary: string;
  readonly options: readonly { readonly flags: string; readonly description: string; readonly repeatable?: boolean }[];
  run(options: Readonly<Record<string, unknown>>, io: CommandIo): Promise<ExitCode>;
}
