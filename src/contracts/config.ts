/**
 * Config interfaces. No runtime code.
 * Frozen after M0 (docs/design.md section 7.1).
 */
import type { Decision, Json } from './types.js';

export type ServerConfig = StdioServerConfig | HttpServerConfig;

interface ServerCommon {
  readonly id: string;
  readonly start: 'lazy' | 'eager';
  readonly required: boolean;
  readonly connectTimeoutMs: number;
  readonly callTimeoutMs: number;
  readonly idleTimeoutMs: number | null;
  readonly summary?: string;
  readonly allowUnknownArguments: boolean;
}

export interface StdioServerConfig extends ServerCommon {
  readonly transport: 'stdio';
  readonly command: string;
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
  /** Values before ${VAR} expansion. The launch hash uses only these. */
  readonly unexpanded: { readonly args: readonly string[]; readonly envNames: readonly string[] };
}

export interface HttpServerConfig extends ServerCommon {
  readonly transport: 'http';
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly unexpanded: { readonly url: string; readonly headerNames: readonly string[] };
}

export interface SurfaceConfig {
  readonly mode: 'search' | 'direct';
  readonly expose: readonly string[];
  readonly searchLimit: number;
}

export interface LockConfig {
  readonly file: string;
  readonly required: boolean;
  readonly onChange: 'block' | 'warn';
  readonly refreshMs: number;
}

export interface ConfirmConfig {
  readonly unavailable: 'deny' | 'allow';
  readonly timeoutMs: number;
}

export interface SecretsConfig {
  readonly input: 'deny' | 'confirm' | 'allow';
  readonly results: 'redact' | 'deny' | 'allow';
  readonly entropy: 'off' | 'audit' | 'all';
  readonly ignoreEnv: readonly string[];
}

export interface AuditConfig {
  readonly arguments: 'redacted' | 'none';
  readonly onFailure: 'deny' | 'continue';
  readonly maxFileBytes: number;
  readonly maxFiles: number;
}

export interface LimitsConfig {
  readonly maxArgumentBytes: number;
  readonly maxResultBytes: number;
  readonly maxConcurrentCalls: number;
  readonly maxArrayItems: number;
  readonly maxObjectKeys: number;
}

export interface FsPathCheck {
  readonly within: readonly string[];
  readonly base?: string;
  readonly excludeGlobs: readonly string[];
  readonly resolveSymlinks: boolean;
}

/** An omitted key stays undefined, because its meaning depends on the rule's effect. */
export interface UrlCheck {
  readonly schemes?: readonly string[];
  readonly hosts?: readonly string[];
  readonly ports?: readonly number[] | 'any';
}

export interface SqlCheck {
  readonly dialect: 'postgres';
  readonly mode: 'read_only';
  readonly allowFunctions: readonly string[];
  readonly allowShow: boolean;
  readonly maxBytes: number;
}

export type Scalar = string | number | boolean | null;

export type Operator =
  | { readonly op: 'equals' | 'not_equals'; readonly value: Scalar }
  | { readonly op: 'in' | 'not_in'; readonly values: readonly Scalar[] }
  | { readonly op: 'glob' | 'not_glob' | 'regex' | 'not_regex'; readonly pattern: string }
  | { readonly op: 'range'; readonly min?: number; readonly max?: number }
  | { readonly op: 'max_length'; readonly value: number }
  | { readonly op: 'exists'; readonly value: boolean }
  | { readonly op: 'fs_path'; readonly check: FsPathCheck }
  | { readonly op: 'url'; readonly check: UrlCheck }
  | { readonly op: 'sql'; readonly check: SqlCheck };

export interface ConditionConfig {
  readonly path: string;
  readonly optional: boolean;
  readonly allowEmpty: boolean;
  readonly operator: Operator;
}

interface RuleCommon {
  readonly id: string;
  /** Never empty. */
  readonly tools: readonly string[];
  readonly reason?: string;
}

export type RuleConfig =
  | (RuleCommon & { readonly effect: 'allow' | 'deny' | 'require'; readonly when?: readonly ConditionConfig[] })
  | (RuleCommon & {
      readonly effect: 'confirm';
      readonly when?: readonly ConditionConfig[];
      readonly remember: 'none' | 'session';
    })
  | (RuleCommon & {
      readonly effect: 'redact';
      readonly patterns: readonly { readonly name: string; readonly regex: string }[];
    });

export interface WicketConfig {
  readonly version: 1;
  readonly unsafe: boolean;
  readonly surface: SurfaceConfig;
  readonly servers: ReadonlyMap<string, ServerConfig>;
  readonly defaults: { readonly action: Decision; readonly remember: 'none' | 'session' };
  readonly lock: LockConfig;
  readonly confirm: ConfirmConfig;
  readonly secrets: SecretsConfig;
  readonly audit: AuditConfig;
  readonly limits: LimitsConfig;
  readonly rules: readonly RuleConfig[];
}

/** A configured value and where it came from. Never logged. */
export interface ConfiguredValue {
  readonly server: string;
  readonly setting: 'env' | 'header' | 'url' | 'arg';
  readonly name: string;
  readonly variables: readonly string[];
  readonly value: string;
}

export interface LoadedConfig {
  readonly config: WicketConfig;
  readonly path: string;
  /** Hash of the unexpanded file. Names the state directory. */
  readonly configHash: string;
  readonly configuredValues: readonly ConfiguredValue[];
  readonly warnings: readonly string[];
}

export interface ConfigLoadOptions {
  /**
   * When true, unset `${VAR}` placeholders do not fail loading (used by offline
   * commands such as `test` and `audit`). Placeholder syntax is still validated
   * strictly and `configHash` still hashes the exact raw YAML bytes.
   */
  readonly allowUnsetEnv?: boolean;
}

export interface ConfigLoader {
  load(
    path: string,
    env: Readonly<Record<string, string | undefined>>,
    options?: ConfigLoadOptions,
  ): Promise<LoadedConfig>;
  /** Validates and formats a new file for init. Input uses the YAML key names. */
  render(file: { readonly [k: string]: Json }, comments: Readonly<Record<string, string>>): string;
}
