import { WicketError } from '../../src/contracts/errors.ts';
import type { UpstreamCaller, VerifiedPin } from '../../src/contracts/ports.ts';
import type { CatalogTool, JsonObject, ProgressUpdate, UpstreamResult } from '../../src/contracts/types.ts';

export interface RecordedCall {
  readonly tool: string;
  readonly args: JsonObject;
  readonly pin: VerifiedPin;
}

export type UpstreamResponder = (
  tool: CatalogTool,
  args: JsonObject,
  emitProgress: (p: ProgressUpdate) => void,
) => UpstreamResult | Promise<UpstreamResult>;

/**
 * Records every call that would reach an upstream. Denial tests assert
 * `calls.length === 0` (AGENTS.md).
 */
export class FakeUpstreamCaller implements UpstreamCaller {
  readonly calls: RecordedCall[] = [];
  /** Calls refused before sending because the pin was stale. Not counted in `calls`. */
  readonly refusedStale: RecordedCall[] = [];
  private responder: UpstreamResponder = () => ({ content: [{ type: 'text', text: 'ok' }] });

  private readonly currentGeneration: () => number;

  /** @param currentGeneration returns the live connection generation, usually FakeCatalog.generation. */
  constructor(currentGeneration: () => number = () => 1) {
    this.currentGeneration = currentGeneration;
  }

  respondWith(responder: UpstreamResponder): void {
    this.responder = responder;
  }

  failWith(error: WicketError): void {
    this.responder = () => {
      throw error;
    };
  }

  async call(
    tool: CatalogTool,
    args: JsonObject,
    opts: {
      readonly pin: VerifiedPin;
      readonly signal: AbortSignal;
      readonly onProgress?: (p: ProgressUpdate) => void;
    },
  ): Promise<UpstreamResult> {
    const record = { tool: tool.id, args, pin: opts.pin };
    if (opts.pin.generation !== this.currentGeneration() || opts.pin.tool !== tool.id) {
      this.refusedStale.push(record);
      throw new WicketError('TOOL_QUARANTINED', 'pin is no longer current');
    }
    if (opts.signal.aborted) throw new WicketError('UPSTREAM_UNAVAILABLE', 'aborted before sending');
    this.calls.push(record);
    return this.responder(tool, args, (p) => opts.onProgress?.(p));
  }
}
