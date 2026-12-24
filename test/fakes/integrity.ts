import { createHash } from 'node:crypto';

import type { ServerConfig } from '../../src/contracts/config.ts';
import type {
  DefinitionHasher,
  LiveServer,
  LockChange,
  Lockfile,
  PinnedServer,
  PinnedTool,
  PinStore,
  SchemaValidator,
} from '../../src/contracts/ports.ts';
import type { CatalogTool, Json, JsonObject, ToolDefinition } from '../../src/contracts/types.ts';

/** Sorted-key JSON. Good enough for fakes; the real hasher implements RFC 8785 (B3). */
export function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableJson(v)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function sha256(text: string): string {
  return `sha256:${createHash('sha256').update(text).digest('hex')}`;
}

export class FakeDefinitionHasher implements DefinitionHasher {
  definition(def: ToolDefinition): string {
    return sha256(stableJson(def));
  }

  launch(server: ServerConfig): string {
    const launch =
      server.transport === 'stdio'
        ? { transport: 'stdio', command: server.command, ...server.unexpanded }
        : { transport: 'http', ...server.unexpanded };
    return sha256(stableJson(launch));
  }

  text(value: string): string {
    return sha256(value);
  }
}

export class FakePinStore implements PinStore {
  protected readonly servers = new Map<string, PinnedServer>();

  constructor(servers: Readonly<Record<string, PinnedServer>> = {}) {
    for (const [id, server] of Object.entries(servers)) this.servers.set(id, server);
  }

  /** Pins the given definitions with the given hasher. */
  static from(
    hasher: DefinitionHasher,
    entries: Readonly<Record<string, { launch?: string; tools: readonly ToolDefinition[] }>>,
  ): FakePinStore {
    const store = new FakePinStore();
    for (const [id, entry] of Object.entries(entries)) {
      const tools = new Map<string, PinnedTool>();
      for (const def of entry.tools) {
        tools.set(def.name, {
          definition: hasher.definition(def),
          ...(def.description !== undefined ? { description: hasher.text(def.description) } : {}),
          inputSchema: hasher.text(stableJson(def.inputSchema)),
        });
      }
      store.servers.set(id, { launch: entry.launch ?? 'sha256:fake-launch', tools });
    }
    return store;
  }

  server(id: string): PinnedServer | undefined {
    return this.servers.get(id);
  }
}

/** Lockfile fake: diffs by definition hash, records writes, never touches disk. */
export class FakeLockfile extends FakePinStore implements Lockfile {
  readonly writes: (readonly LockChange[])[] = [];
  private readonly hasher: DefinitionHasher;

  constructor(
    hasher: DefinitionHasher = new FakeDefinitionHasher(),
    servers: Readonly<Record<string, PinnedServer>> = {},
  ) {
    super(servers);
    this.hasher = hasher;
  }

  diff(live: ReadonlyMap<string, LiveServer>): readonly LockChange[] {
    const changes: LockChange[] = [];
    for (const [id, server] of [...live].sort(([a], [b]) => (a < b ? -1 : 1))) {
      const pinned = this.servers.get(id);
      const launch = this.hasher.launch(server.config);
      if (pinned !== undefined && pinned.launch !== launch) {
        changes.push({ server: id, kind: 'launch', display: `${id}: launch settings changed`, warnings: [] });
      }
      const seen = new Set<string>();
      for (const tool of server.tools) {
        seen.add(tool.name);
        const pin = pinned?.tools.get(tool.name);
        if (pin === undefined) {
          changes.push({ server: id, tool: tool.name, kind: 'added', display: `+ ${id}.${tool.name}`, warnings: [] });
        } else if (pin.definition !== this.hasher.definition(tool)) {
          changes.push({ server: id, tool: tool.name, kind: 'changed', display: `~ ${id}.${tool.name}`, warnings: [] });
        }
      }
      for (const name of pinned?.tools.keys() ?? []) {
        if (!seen.has(name)) {
          changes.push({ server: id, tool: name, kind: 'removed', display: `- ${id}.${name}`, warnings: [] });
        }
      }
    }
    return changes;
  }

  write(accepted: readonly LockChange[]): Promise<void> {
    this.writes.push(accepted);
    return Promise.resolve();
  }
}

export type ValidationScript = (tool: CatalogTool, args: JsonObject) => { ok: true } | { ok: false; message: string };

/**
 * SchemaValidator fake. Accepts by default; tests that need schema behavior
 * script it. `check` rejects schemas marked with "x-fake-invalid".
 */
export class FakeSchemaValidator implements SchemaValidator {
  readonly inputChecks: { tool: string; args: JsonObject }[] = [];
  private script: ValidationScript = () => ({ ok: true });
  private outputOk = true;

  validateWith(script: ValidationScript): void {
    this.script = script;
  }

  setOutputValid(ok: boolean): void {
    this.outputOk = ok;
  }

  check(schema: JsonObject): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
    return schema['x-fake-invalid'] === true ? { ok: false, reason: 'marked invalid by test' } : { ok: true };
  }

  validateInput(
    tool: CatalogTool,
    args: JsonObject,
  ): { readonly ok: true } | { readonly ok: false; readonly message: string } {
    this.inputChecks.push({ tool: tool.id, args });
    return this.script(tool, args);
  }

  validateOutput(_tool: CatalogTool, _value: Json): boolean {
    return this.outputOk;
  }
}
