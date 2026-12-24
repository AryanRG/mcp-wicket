import type { CommandIo } from '../../src/contracts/cli.ts';
import type {
  ConfigLoader,
  HttpServerConfig,
  LoadedConfig,
  RuleConfig,
  ServerConfig,
  StdioServerConfig,
  WicketConfig,
} from '../../src/contracts/config.ts';
import type { Json } from '../../src/contracts/types.ts';

export function stdioServer(
  id: string,
  overrides: Partial<Omit<StdioServerConfig, 'transport'>> = {},
): StdioServerConfig {
  const args = overrides.args ?? [];
  const env = overrides.env ?? {};
  return {
    id,
    transport: 'stdio',
    command: 'node',
    args,
    env,
    unexpanded: { args, envNames: Object.keys(env).sort() },
    start: 'lazy',
    required: false,
    connectTimeoutMs: 30_000,
    callTimeoutMs: 300_000,
    idleTimeoutMs: null,
    allowUnknownArguments: false,
    ...overrides,
  };
}

export function httpServer(id: string, overrides: Partial<Omit<HttpServerConfig, 'transport'>> = {}): HttpServerConfig {
  const url = overrides.url ?? 'http://127.0.0.1:1/mcp';
  const headers = overrides.headers ?? {};
  return {
    id,
    transport: 'http',
    url,
    headers,
    unexpanded: { url, headerNames: Object.keys(headers).sort() },
    start: 'lazy',
    required: false,
    connectTimeoutMs: 30_000,
    callTimeoutMs: 300_000,
    idleTimeoutMs: null,
    allowUnknownArguments: false,
    ...overrides,
  };
}

/** A config with the safe defaults from design 4.9. */
export function makeConfig(
  overrides: Partial<Omit<WicketConfig, 'servers' | 'rules'>> & {
    servers?: readonly ServerConfig[];
    rules?: readonly RuleConfig[];
  } = {},
): WicketConfig {
  const { servers = [], rules = [], ...rest } = overrides;
  return {
    version: 1,
    unsafe: false,
    surface: { mode: 'search', expose: [], searchLimit: 8 },
    servers: new Map(servers.map((s) => [s.id, s])),
    defaults: { action: 'confirm', remember: 'session' },
    lock: { file: 'wicket.lock.json', required: true, onChange: 'block', refreshMs: 600_000 },
    confirm: { unavailable: 'deny', timeoutMs: 300_000 },
    secrets: { input: 'confirm', results: 'redact', entropy: 'audit', ignoreEnv: [] },
    audit: { arguments: 'redacted', onFailure: 'deny', maxFileBytes: 10 * 1024 * 1024, maxFiles: 10 },
    limits: {
      maxArgumentBytes: 1024 * 1024,
      maxResultBytes: 10 * 1024 * 1024,
      maxConcurrentCalls: 16,
      maxArrayItems: 10_000,
      maxObjectKeys: 1000,
    },
    rules,
    ...rest,
  };
}

/** ConfigLoader fake that serves preloaded configs by path. */
export class FakeConfigLoader implements ConfigLoader {
  readonly loads: string[] = [];
  readonly renders: { file: { readonly [k: string]: Json }; comments: Readonly<Record<string, string>> }[] = [];
  private readonly configs = new Map<string, LoadedConfig>();

  set(path: string, config: WicketConfig, extra: Partial<Omit<LoadedConfig, 'config' | 'path'>> = {}): void {
    this.configs.set(path, {
      config,
      path,
      configHash: 'sha256:fake-config',
      configuredValues: [],
      warnings: [],
      ...extra,
    });
  }

  load(path: string, _env: Readonly<Record<string, string | undefined>>): Promise<LoadedConfig> {
    this.loads.push(path);
    const loaded = this.configs.get(path);
    return loaded === undefined ? Promise.reject(new Error(`no fake config at ${path}`)) : Promise.resolve(loaded);
  }

  render(file: { readonly [k: string]: Json }, comments: Readonly<Record<string, string>>): string {
    this.renders.push({ file, comments });
    return `${JSON.stringify(file, null, 2)}\n`;
  }
}

export interface FakeIo extends CommandIo {
  readonly out: string[];
  readonly err: string[];
  readonly controller: AbortController;
}

export function fakeCommandIo(env: Readonly<Record<string, string | undefined>> = {}, isTty = false): FakeIo {
  const out: string[] = [];
  const err: string[] = [];
  const controller = new AbortController();
  return {
    out,
    err,
    controller,
    stdout: (text) => void out.push(text),
    stderr: (text) => void err.push(text),
    env,
    isTty,
    signal: controller.signal,
  };
}
