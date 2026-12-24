import { WicketError } from '../../src/contracts/errors.ts';
import type { Catalog, VerifiedPin } from '../../src/contracts/ports.ts';
import type { CanonicalToolId, CatalogTool, ToolDefinition } from '../../src/contracts/types.ts';

/** Test-only constructor for the branded ID. Production IDs come from catalog/names.ts. */
export function toolId(id: string): CanonicalToolId {
  return id as CanonicalToolId;
}

export function catalogTool(
  id: string,
  overrides: Partial<Omit<CatalogTool, 'id'>> & { definition?: ToolDefinition } = {},
): CatalogTool {
  const dot = id.indexOf('.');
  const server = dot === -1 ? id : id.slice(0, dot);
  const name = dot === -1 ? id : id.slice(dot + 1);
  return {
    id: toolId(id),
    server,
    definition: { name, inputSchema: { type: 'object' } },
    definitionHash: `sha256:fake-${id}`,
    state: 'available',
    allowUnknownArguments: false,
    ...overrides,
  };
}

export type EnsureVerifiedBehavior =
  { readonly kind: 'ok' } | { readonly kind: 'error'; readonly error: WicketError } | { readonly kind: 'hang' };

/**
 * In-memory Catalog. Exact-match lookups only, like the real one.
 * Records every ensureVerified call so tests can assert that no server started.
 */
export class FakeCatalog implements Catalog {
  readonly ensureVerifiedCalls: CanonicalToolId[] = [];
  generation = 1;
  private readonly tools = new Map<string, CatalogTool>();
  private readonly exposed = new Map<string, string>();
  private readonly behaviors = new Map<string, EnsureVerifiedBehavior>();
  private readonly listeners = new Set<() => void>();

  constructor(tools: readonly CatalogTool[] = [], exposed: Readonly<Record<string, string>> = {}) {
    for (const tool of tools) this.tools.set(tool.id, tool);
    for (const [name, id] of Object.entries(exposed)) this.exposed.set(name, id);
  }

  add(tool: CatalogTool, exposedName?: string): void {
    this.tools.set(tool.id, tool);
    if (exposedName !== undefined) this.exposed.set(exposedName, tool.id);
    this.emit();
  }

  quarantine(id: string, reason: NonNullable<CatalogTool['quarantineReason']> = 'changed'): void {
    const tool = this.tools.get(id);
    if (tool === undefined) throw new Error(`no such tool: ${id}`);
    this.tools.set(id, { ...tool, state: 'quarantined', quarantineReason: reason });
    this.emit();
  }

  setEnsureVerified(id: string, behavior: EnsureVerifiedBehavior): void {
    this.behaviors.set(id, behavior);
  }

  resolveExposed(name: string): CatalogTool | undefined {
    const id = this.exposed.get(name);
    return id === undefined ? undefined : this.tools.get(id);
  }

  resolveCanonical(id: string): CatalogTool | undefined {
    return this.tools.get(id);
  }

  ensureVerified(tool: CanonicalToolId, signal: AbortSignal): Promise<VerifiedPin> {
    this.ensureVerifiedCalls.push(tool);
    const entry = this.tools.get(tool);
    if (entry === undefined) return Promise.reject(new WicketError('UNKNOWN_TOOL', 'unknown tool'));
    if (entry.state === 'quarantined') {
      return Promise.reject(new WicketError('TOOL_QUARANTINED', 'tool is quarantined'));
    }
    const behavior = this.behaviors.get(tool) ?? { kind: 'ok' };
    if (behavior.kind === 'error') return Promise.reject(behavior.error);
    if (behavior.kind === 'hang') {
      return new Promise((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(new WicketError('UPSTREAM_UNAVAILABLE', 'aborted')), {
          once: true,
        });
      });
    }
    return Promise.resolve({ tool, definitionHash: entry.definitionHash, generation: this.generation });
  }

  list(): readonly CatalogTool[] {
    return [...this.tools.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  }

  onVisibleChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(): void {
    for (const listener of this.listeners) listener();
  }
}
