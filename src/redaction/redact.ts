/**
 * Implements the `Redactor` port across every upstream and local surface (design 6.9).
 *
 * Surfaces covered:
 * - text() and args() for logs, approval dialogs, and audit receipts (known values, known formats,
 *   sensitive keys, entropy unless off, and control/invisible character escaping)
 * - result() for text, structuredContent (values and keys), embedded resources (uri, text),
 *   resource links (uri, name, title, description), _meta, annotations, and binary unscanned marking
 * - progress() for message redaction and control/invisible character escaping
 * - error() for message (capped at 2,000 chars) and data (included only if <= 8 KiB)
 * - findInArgs() for pipeline step 6 without mutating arguments
 */
import type { ConfiguredValue, RuleConfig, SecretsConfig, WicketConfig } from '../contracts/config.js';
import type { Redacted, RedactionCount, RedactOptions, Redactor, RedactorFactory } from '../contracts/ports.js';
import type { CanonicalToolId, Json, JsonObject, ProgressUpdate, UpstreamResult } from '../contracts/types.js';
import {
  applySpans,
  compileCustomRedactRules,
  detectorsForTool,
  findHighEntropySpans,
  KNOWN_FORMAT_DETECTORS,
  PRIORITY_KNOWN_VALUE,
  resolveSpans,
  runPatternDetector,
} from './detectors.js';
import type { CompiledCustomRedactRule, PatternDetector } from './detectors.js';
import { buildKnownValuesIndex, configuredValuesFromConfig, isSensitiveName } from './known-values.js';
import type { KnownValuesIndex, MatchSpan } from './known-values.js';

/** Maximum character length of a redacted upstream JSON-RPC error message (design 6.9). */
export const MAX_ERROR_MESSAGE_CHARS = 2000;
/** Maximum serialized UTF-8 byte size of redacted upstream JSON-RPC error `data` (design 6.9). */
export const MAX_ERROR_DATA_BYTES = 8 * 1024;

const CONTROL_OR_INVISIBLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Surrogate}]/gu;

/** Escapes control, format/invisible, line/paragraph separator, and lone surrogate characters. */
export function escapeControlAndInvisible(
  text: string,
  options: { readonly preserveNewlinesAndTabs?: boolean } = {},
): string {
  const preserve = options.preserveNewlinesAndTabs === true;
  return text.replace(CONTROL_OR_INVISIBLE, (ch) => {
    const cp = ch.codePointAt(0) ?? 0;
    if (preserve && (cp === 0x09 || cp === 0x0a)) return ch;
    return `\\u{${cp.toString(16)}}`;
  });
}

/** Truncates a string to at most `maxChars` UTF-16 code units without splitting a surrogate pair. */
export function truncateCodeUnits(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  if (maxChars <= 0) return '';
  const last = text.charCodeAt(maxChars - 1);
  const end = last >= 0xd800 && last <= 0xdbff ? maxChars - 1 : maxChars;
  return text.slice(0, end);
}

function isJsonArray(value: Json | undefined): value is readonly Json[] {
  return Array.isArray(value);
}

function isJsonObject(value: Json | undefined): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function setOwnJsonProp(target: Record<string, Json>, key: string, value: Json): void {
  if (key === '__proto__') {
    Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true });
  } else {
    target[key] = value;
  }
}

function countsToSortedArray(counts: ReadonlyMap<string, number>): readonly RedactionCount[] {
  if (counts.size === 0) return [];
  return [...counts.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([type, count]) => ({ type, count }));
}

/** True if `mimeType` specifies a non-textual binary type (excluding text/*, JSON, and XML). */
function isNonTextualMimeType(mimeType: string): boolean {
  const semi = mimeType.indexOf(';');
  const essence = (semi === -1 ? mimeType : mimeType.slice(0, semi)).trim().toLowerCase();
  if (essence === '') return false;
  if (essence.startsWith('text/')) return false;
  if (essence === 'application/json' || essence.endsWith('+json')) return false;
  if (essence === 'application/xml' || essence.endsWith('+xml')) return false;
  return true;
}

export interface RedactorOptions {
  readonly configuredValues?: readonly ConfiguredValue[];
  readonly secrets?: Pick<SecretsConfig, 'entropy' | 'ignoreEnv'>;
  readonly rules?: readonly RuleConfig[];
}

export interface WicketRedactor extends Redactor {
  /** Deduplicated sorted names of variables/settings treated as known secrets (never values). */
  readonly registeredSecretNames: readonly string[];
  /** Startup warnings for sensitive values skipped due to short length or common-word filtering. */
  readonly warnings: readonly string[];
}

interface ScanMode {
  readonly customDetectors: readonly PatternDetector[];
  readonly useBuiltIns: boolean;
  readonly useEntropy: boolean;
  readonly useSensitiveKeys: boolean;
  readonly escapeControl: boolean;
}

class RedactorImpl implements WicketRedactor {
  readonly registeredSecretNames: readonly string[];
  readonly warnings: readonly string[];
  readonly #knownValues: KnownValuesIndex;
  readonly #customRules: readonly CompiledCustomRedactRule[];
  readonly #entropyMode: SecretsConfig['entropy'];

  constructor(
    knownValues: KnownValuesIndex,
    customRules: readonly CompiledCustomRedactRule[],
    entropyMode: SecretsConfig['entropy'],
  ) {
    this.#knownValues = knownValues;
    this.#customRules = customRules;
    this.#entropyMode = entropyMode;
    this.registeredSecretNames = knownValues.registeredNames;
    this.warnings = knownValues.warnings;
  }

  #findSpans(input: string, mode: ScanMode): MatchSpan[] {
    if (input.length === 0) return [];
    const spans: MatchSpan[] = mode.useBuiltIns ? this.#knownValues.findSpans(input, PRIORITY_KNOWN_VALUE) : [];
    if (mode.useBuiltIns) {
      for (const detector of KNOWN_FORMAT_DETECTORS) {
        runPatternDetector(input, detector, spans);
      }
    }
    for (const detector of mode.customDetectors) {
      runPatternDetector(input, detector, spans);
    }
    if (mode.useEntropy) {
      findHighEntropySpans(input, spans);
    }
    return spans;
  }

  #scrubString(input: string, mode: ScanMode, counts: Map<string, number>): string {
    const spans = this.#findSpans(input, mode);
    let out = applySpans(input, spans, counts);
    if (mode.escapeControl) {
      out = escapeControlAndInvisible(out, { preserveNewlinesAndTabs: true });
    }
    return out;
  }

  #scrubSensitiveValue(input: string, mode: ScanMode, counts: Map<string, number>): string {
    if (input.length === 0) return input;
    if (/^\[REDACTED:[A-Za-z0-9._-]+\]$/.test(input)) return input;
    const spans = this.#findSpans(input, mode);
    if (spans.length > 0) {
      const resolved = resolveSpans(spans);
      const first = resolved[0];
      if (resolved.length === 1 && first !== undefined && first.start === 0 && first.end === input.length) {
        counts.set(first.type, (counts.get(first.type) ?? 0) + 1);
        return `[REDACTED:${first.type}]`;
      }
    }
    counts.set('sensitive-key', (counts.get('sensitive-key') ?? 0) + 1);
    return '[REDACTED:sensitive-key]';
  }

  #walkJson(root: Json, mode: ScanMode, counts: Map<string, number>): Json {
    if (typeof root === 'string') {
      return this.#scrubString(root, mode, counts);
    }
    if (typeof root !== 'object' || root === null) {
      return root;
    }

    type WalkFrame =
      | {
          readonly kind: 'array';
          readonly source: readonly Json[];
          readonly target: Json[];
          readonly sensitiveStrings: boolean;
          index: number;
        }
      | {
          readonly kind: 'object';
          readonly source: JsonObject;
          readonly entries: readonly (readonly [string, Json])[];
          readonly target: Record<string, Json>;
          index: number;
        };

    const active = new WeakSet<object>();
    const stack: WalkFrame[] = [];
    let rootOut: Json;

    if (isJsonArray(root)) {
      const target: Json[] = new Array<Json>(root.length);
      active.add(root);
      stack.push({ kind: 'array', source: root, target, sensitiveStrings: false, index: 0 });
      rootOut = target;
    } else if (isJsonObject(root)) {
      const target: Record<string, Json> = {};
      active.add(root);
      stack.push({ kind: 'object', source: root, entries: Object.entries(root), target, index: 0 });
      rootOut = target;
    } else {
      return root;
    }

    while (stack.length > 0) {
      const frame = stack[stack.length - 1];
      if (frame === undefined) break;

      if (frame.kind === 'array') {
        if (frame.index >= frame.source.length) {
          stack.pop();
          active.delete(frame.source);
          continue;
        }
        const idx = frame.index;
        frame.index += 1;
        const item = frame.source[idx] as Json;
        if (typeof item === 'string') {
          frame.target[idx] = frame.sensitiveStrings
            ? this.#scrubSensitiveValue(item, mode, counts)
            : this.#scrubString(item, mode, counts);
        } else if (isJsonArray(item)) {
          if (active.has(item)) throw new TypeError('Converting circular structure to JSON');
          active.add(item);
          const childTarget: Json[] = new Array<Json>(item.length);
          frame.target[idx] = childTarget;
          stack.push({ kind: 'array', source: item, target: childTarget, sensitiveStrings: false, index: 0 });
        } else if (isJsonObject(item)) {
          if (active.has(item)) throw new TypeError('Converting circular structure to JSON');
          active.add(item);
          const childTarget: Record<string, Json> = {};
          frame.target[idx] = childTarget;
          stack.push({ kind: 'object', source: item, entries: Object.entries(item), target: childTarget, index: 0 });
        } else {
          frame.target[idx] = item;
        }
      } else {
        if (frame.index >= frame.entries.length) {
          stack.pop();
          active.delete(frame.source);
          continue;
        }
        const entry = frame.entries[frame.index];
        frame.index += 1;
        if (entry === undefined) continue;
        const [rawKey, rawVal] = entry;
        const redactedKey = this.#scrubString(rawKey, mode, counts);
        const isSensitive = mode.useSensitiveKeys && isSensitiveName(rawKey);

        if (typeof rawVal === 'string') {
          const scrubbed = isSensitive
            ? this.#scrubSensitiveValue(rawVal, mode, counts)
            : this.#scrubString(rawVal, mode, counts);
          setOwnJsonProp(frame.target, redactedKey, scrubbed);
        } else if (isJsonArray(rawVal)) {
          if (active.has(rawVal)) throw new TypeError('Converting circular structure to JSON');
          active.add(rawVal);
          const childTarget: Json[] = new Array<Json>(rawVal.length);
          setOwnJsonProp(frame.target, redactedKey, childTarget);
          stack.push({ kind: 'array', source: rawVal, target: childTarget, sensitiveStrings: isSensitive, index: 0 });
        } else if (isJsonObject(rawVal)) {
          if (active.has(rawVal)) throw new TypeError('Converting circular structure to JSON');
          active.add(rawVal);
          const childTarget: Record<string, Json> = {};
          setOwnJsonProp(frame.target, redactedKey, childTarget);
          stack.push({
            kind: 'object',
            source: rawVal,
            entries: Object.entries(rawVal),
            target: childTarget,
            index: 0,
          });
        } else {
          setOwnJsonProp(frame.target, redactedKey, rawVal);
        }
      }
    }

    return rootOut;
  }

  #scanJsonOnly(root: Json, mode: ScanMode, counts: Map<string, number>): void {
    const scanString = (text: string): void => {
      const spans = this.#findSpans(text, mode);
      if (spans.length === 0) return;
      for (const span of resolveSpans(spans)) {
        counts.set(span.type, (counts.get(span.type) ?? 0) + 1);
      }
    };

    if (typeof root === 'string') {
      scanString(root);
      return;
    }
    if (typeof root !== 'object' || root === null) {
      return;
    }

    type ScanFrame =
      | { readonly kind: 'array'; readonly source: readonly Json[]; index: number }
      | {
          readonly kind: 'object';
          readonly source: JsonObject;
          readonly entries: readonly (readonly [string, Json])[];
          index: number;
        };

    const active = new WeakSet<object>();
    const stack: ScanFrame[] = [];
    if (isJsonArray(root)) {
      active.add(root);
      stack.push({ kind: 'array', source: root, index: 0 });
    } else if (isJsonObject(root)) {
      active.add(root);
      stack.push({ kind: 'object', source: root, entries: Object.entries(root), index: 0 });
    } else {
      return;
    }

    while (stack.length > 0) {
      const frame = stack[stack.length - 1];
      if (frame === undefined) break;

      if (frame.kind === 'array') {
        if (frame.index >= frame.source.length) {
          stack.pop();
          active.delete(frame.source);
          continue;
        }
        const item = frame.source[frame.index] as Json;
        frame.index += 1;
        if (typeof item === 'string') {
          scanString(item);
        } else if (Array.isArray(item)) {
          if (active.has(item)) throw new TypeError('Converting circular structure to JSON');
          active.add(item);
          stack.push({ kind: 'array', source: item, index: 0 });
        } else if (isJsonObject(item)) {
          if (active.has(item)) throw new TypeError('Converting circular structure to JSON');
          active.add(item);
          stack.push({ kind: 'object', source: item, entries: Object.entries(item), index: 0 });
        }
      } else {
        if (frame.index >= frame.entries.length) {
          stack.pop();
          active.delete(frame.source);
          continue;
        }
        const entry = frame.entries[frame.index];
        frame.index += 1;
        if (entry === undefined) continue;
        const [rawKey, rawVal] = entry;
        scanString(rawKey);
        if (typeof rawVal === 'string') {
          scanString(rawVal);
        } else if (Array.isArray(rawVal)) {
          if (active.has(rawVal)) throw new TypeError('Converting circular structure to JSON');
          active.add(rawVal);
          stack.push({ kind: 'array', source: rawVal, index: 0 });
        } else if (isJsonObject(rawVal)) {
          if (active.has(rawVal)) throw new TypeError('Converting circular structure to JSON');
          active.add(rawVal);
          stack.push({ kind: 'object', source: rawVal, entries: Object.entries(rawVal), index: 0 });
        }
      }
    }
  }

  #redactContentItem(
    item: JsonObject,
    mode: ScanMode,
    counts: Map<string, number>,
  ): { readonly item: JsonObject; readonly unscanned: boolean } {
    const type = typeof item.type === 'string' ? item.type : '';
    let unscanned = false;
    const out: Record<string, Json> = {};

    if (type === 'image' || type === 'audio') {
      unscanned = true;
      for (const [rawKey, rawVal] of Object.entries(item)) {
        if (rawKey === 'data' && typeof rawVal === 'string') {
          // Do not scan binary image/audio bytes.
          setOwnJsonProp(out, rawKey, rawVal);
          continue;
        }
        const key = this.#scrubString(rawKey, mode, counts);
        setOwnJsonProp(out, key, this.#walkJson(rawVal, mode, counts));
      }
      return { item: out, unscanned };
    }

    if (type === 'resource') {
      for (const [rawKey, rawVal] of Object.entries(item)) {
        if (rawKey === 'resource' && isJsonObject(rawVal)) {
          const resOut: Record<string, Json> = {};
          for (const [rk, rv] of Object.entries(rawVal)) {
            if (rk === 'blob' && typeof rv === 'string') {
              unscanned = true;
              setOwnJsonProp(resOut, rk, rv);
              continue;
            }
            const redactedRk = this.#scrubString(rk, mode, counts);
            setOwnJsonProp(resOut, redactedRk, this.#walkJson(rv, mode, counts));
          }
          setOwnJsonProp(out, rawKey, resOut);
          continue;
        }
        const key = this.#scrubString(rawKey, mode, counts);
        setOwnJsonProp(out, key, this.#walkJson(rawVal, mode, counts));
      }
      return { item: out, unscanned };
    }

    if (type === 'text' || type === 'resource_link') {
      for (const [rawKey, rawVal] of Object.entries(item)) {
        const key = this.#scrubString(rawKey, mode, counts);
        setOwnJsonProp(out, key, this.#walkJson(rawVal, mode, counts));
      }
      return { item: out, unscanned: false };
    }

    // Unknown or future content item type: treat string `blob` as unscanned binary, and treat
    // string `data` as unscanned binary only when a non-textual `mimeType` is present.
    const rawMime = item['mimeType'];
    const hasNonTextualMime = typeof rawMime === 'string' && isNonTextualMimeType(rawMime);
    for (const [rawKey, rawVal] of Object.entries(item)) {
      if (rawKey === 'blob' && typeof rawVal === 'string') {
        unscanned = true;
        setOwnJsonProp(out, rawKey, rawVal);
        continue;
      }
      if (rawKey === 'data' && typeof rawVal === 'string' && hasNonTextualMime) {
        unscanned = true;
        setOwnJsonProp(out, rawKey, rawVal);
        continue;
      }
      const key = this.#scrubString(rawKey, mode, counts);
      setOwnJsonProp(out, key, this.#walkJson(rawVal, mode, counts));
    }
    return { item: out, unscanned };
  }

  #toolMode(tool: CanonicalToolId, options?: RedactOptions): ScanMode {
    const customRulesOnly = options?.customRulesOnly === true;
    return {
      customDetectors: detectorsForTool(this.#customRules, tool),
      useBuiltIns: !customRulesOnly,
      useEntropy: !customRulesOnly && this.#entropyMode === 'all',
      useSensitiveKeys: false,
      escapeControl: false,
    };
  }

  text(value: string): Redacted<string> {
    const counts = new Map<string, number>();
    const mode: ScanMode = {
      customDetectors: [],
      useBuiltIns: true,
      useEntropy: this.#entropyMode !== 'off',
      useSensitiveKeys: false,
      escapeControl: true,
    };
    const scrubbed = this.#scrubString(value, mode, counts);
    return {
      value: scrubbed,
      found: countsToSortedArray(counts),
      unscanned: false,
    };
  }

  args(value: JsonObject): Redacted<JsonObject> {
    const counts = new Map<string, number>();
    const mode: ScanMode = {
      customDetectors: [],
      useBuiltIns: true,
      useEntropy: this.#entropyMode !== 'off',
      useSensitiveKeys: true,
      escapeControl: true,
    };
    const scrubbed = this.#walkJson(value, mode, counts) as JsonObject;
    return {
      value: scrubbed,
      found: countsToSortedArray(counts),
      unscanned: false,
    };
  }

  result(tool: CanonicalToolId, value: UpstreamResult, options?: RedactOptions): Redacted<UpstreamResult> {
    const counts = new Map<string, number>();
    const mode = this.#toolMode(tool, options);
    let unscanned = false;

    const content: JsonObject[] = [];
    for (const item of value.content) {
      const redactedItem = this.#redactContentItem(item, mode, counts);
      content.push(redactedItem.item);
      if (redactedItem.unscanned) unscanned = true;
    }

    const structuredContent =
      value.structuredContent === undefined ? undefined : this.#walkJson(value.structuredContent, mode, counts);
    const meta = value._meta === undefined ? undefined : (this.#walkJson(value._meta, mode, counts) as JsonObject);

    const out: UpstreamResult = {
      content,
      ...(structuredContent === undefined ? {} : { structuredContent }),
      ...(value.isError === undefined ? {} : { isError: value.isError }),
      ...(meta === undefined ? {} : { _meta: meta }),
    };

    return {
      value: out,
      found: countsToSortedArray(counts),
      unscanned,
    };
  }

  progress(tool: CanonicalToolId, value: ProgressUpdate, options?: RedactOptions): Redacted<ProgressUpdate> {
    const counts = new Map<string, number>();
    const mode = this.#toolMode(tool, options);

    let message: string | undefined;
    if (value.message !== undefined) {
      const scrubbed = this.#scrubString(value.message, mode, counts);
      message = escapeControlAndInvisible(scrubbed, { preserveNewlinesAndTabs: false });
    }

    const out: ProgressUpdate = {
      progress: value.progress,
      ...(value.total === undefined ? {} : { total: value.total }),
      ...(message === undefined ? {} : { message }),
    };

    return {
      value: out,
      found: countsToSortedArray(counts),
      unscanned: false,
    };
  }

  error(tool: CanonicalToolId, value: { message: string; data?: Json }): Redacted<{ message: string; data?: Json }> {
    const counts = new Map<string, number>();
    const mode = this.#toolMode(tool);

    const scrubbedMessage = this.#scrubString(value.message, mode, counts);
    const cappedMessage = truncateCodeUnits(scrubbedMessage, MAX_ERROR_MESSAGE_CHARS);

    let includedData: Json | undefined;
    if (value.data !== undefined) {
      const scrubbedData = this.#walkJson(value.data, mode, counts);
      const serialized = JSON.stringify(scrubbedData);
      if (serialized !== undefined && Buffer.byteLength(serialized, 'utf8') <= MAX_ERROR_DATA_BYTES) {
        includedData = scrubbedData;
      }
    }

    return {
      value: {
        message: cappedMessage,
        ...(includedData === undefined ? {} : { data: includedData }),
      },
      found: countsToSortedArray(counts),
      unscanned: false,
    };
  }

  findInArgs(value: JsonObject): readonly RedactionCount[] {
    const counts = new Map<string, number>();
    const mode: ScanMode = {
      customDetectors: [],
      useBuiltIns: true,
      useEntropy: this.#entropyMode === 'all',
      useSensitiveKeys: false,
      escapeControl: false,
    };
    this.#scanJsonOnly(value, mode, counts);
    return countsToSortedArray(counts);
  }
}

/** Creates a configured `WicketRedactor` implementing the `Redactor` port. */
export function createRedactor(options: RedactorOptions = {}): WicketRedactor {
  const ignoreEnv = options.secrets?.ignoreEnv ?? [];
  const entropyMode = options.secrets?.entropy ?? 'audit';
  const knownValues = buildKnownValuesIndex(options.configuredValues ?? [], { ignoreEnv });
  const customRules = compileCustomRedactRules(options.rules ?? []);
  return new RedactorImpl(knownValues, customRules, entropyMode);
}

/**
 * Convenience helper to construct a `WicketRedactor` directly from a `WicketConfig`
 * (optionally using `LoadedConfig.configuredValues` when available).
 */
export function createRedactorFromConfig(
  config: WicketConfig,
  configuredValues?: readonly ConfiguredValue[],
): WicketRedactor {
  return createRedactor({
    configuredValues: configuredValues ?? configuredValuesFromConfig(config),
    secrets: config.secrets,
    rules: config.rules,
  });
}

/** Returns a `RedactorFactory` matching `src/contracts/ports.ts` bound to config settings and rules. */
export function createRedactorFactory(config: Pick<WicketConfig, 'secrets' | 'rules'>): RedactorFactory {
  return (values: readonly ConfiguredValue[]) =>
    createRedactor({
      configuredValues: values,
      secrets: config.secrets,
      rules: config.rules,
    });
}
