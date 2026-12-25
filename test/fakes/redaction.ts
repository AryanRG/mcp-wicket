import type { ConfiguredValue } from '../../src/contracts/config.ts';
import type { Redacted, RedactionCount, RedactOptions, Redactor, RedactorFactory } from '../../src/contracts/ports.ts';
import type { CanonicalToolId, Json, JsonObject, ProgressUpdate, UpstreamResult } from '../../src/contracts/types.ts';

const MARK = '[REDACTED:known-value]';

/**
 * Redactor fake: replaces exact known values with a marker in every string,
 * including object keys. Real detectors arrive in B4.
 */
export class FakeRedactor implements Redactor {
  readonly calls: { method: string; tool?: string }[] = [];
  private readonly known: readonly string[];

  constructor(knownValues: readonly string[] = []) {
    this.known = knownValues.filter((v) => v.length > 0);
  }

  private scrub(value: string, counter: { n: number }): string {
    let out = value;
    for (const secret of this.known) {
      const parts = out.split(secret);
      counter.n += parts.length - 1;
      out = parts.join(MARK);
    }
    return out;
  }

  private walk(value: Json, counter: { n: number }): Json {
    if (typeof value === 'string') return this.scrub(value, counter);
    if (Array.isArray(value)) return value.map((item: Json) => this.walk(item, counter));
    if (value !== null && typeof value === 'object') {
      const out: Record<string, Json> = {};
      for (const [k, v] of Object.entries(value)) out[this.scrub(k, counter)] = this.walk(v, counter);
      return out;
    }
    return value;
  }

  private wrap<T>(value: T, n: number, unscanned = false): Redacted<T> {
    return { value, found: n > 0 ? [{ type: 'known-value', count: n }] : [], unscanned };
  }

  text(value: string): Redacted<string> {
    this.calls.push({ method: 'text' });
    const counter = { n: 0 };
    return this.wrap(this.scrub(value, counter), counter.n);
  }

  args(value: JsonObject): Redacted<JsonObject> {
    this.calls.push({ method: 'args' });
    const counter = { n: 0 };
    return this.wrap(this.walk(value, counter) as JsonObject, counter.n);
  }

  result(tool: CanonicalToolId, value: UpstreamResult, options?: RedactOptions): Redacted<UpstreamResult> {
    this.calls.push({ method: 'result', tool });
    const hasBinary = value.content.some((item) => item['type'] === 'image' || item['type'] === 'audio');
    if (options?.customRulesOnly === true) {
      return this.wrap(value, 0, hasBinary);
    }
    const counter = { n: 0 };
    const redacted = this.walk(value as unknown as Json, counter) as unknown as UpstreamResult;
    return this.wrap(redacted, counter.n, hasBinary);
  }

  progress(tool: CanonicalToolId, value: ProgressUpdate, options?: RedactOptions): Redacted<ProgressUpdate> {
    this.calls.push({ method: 'progress', tool });
    if (options?.customRulesOnly === true) {
      return this.wrap(value, 0);
    }
    const counter = { n: 0 };
    const message = value.message === undefined ? undefined : this.scrub(value.message, counter);
    return this.wrap({ ...value, ...(message !== undefined ? { message } : {}) }, counter.n);
  }

  error(tool: CanonicalToolId, value: { message: string; data?: Json }): Redacted<{ message: string; data?: Json }> {
    this.calls.push({ method: 'error', tool });
    const counter = { n: 0 };
    const message = this.scrub(value.message, counter);
    const out: { message: string; data?: Json } = { message };
    if (value.data !== undefined) out.data = this.walk(value.data, counter);
    return this.wrap(out, counter.n);
  }

  findInArgs(value: JsonObject): readonly RedactionCount[] {
    this.calls.push({ method: 'findInArgs' });
    const counter = { n: 0 };
    this.walk(value, counter);
    return counter.n > 0 ? [{ type: 'known-value', count: counter.n }] : [];
  }
}

export const fakeRedactorFactory: RedactorFactory = (values: readonly ConfiguredValue[]) =>
  new FakeRedactor(values.map((v) => v.value));
