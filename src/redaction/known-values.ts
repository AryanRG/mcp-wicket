/**
 * Extracts and compiles known secret values from configured server settings (design 6.9).
 *
 * Only values under sensitive names or expanded from non-benign `${VAR}` references are registered,
 * so benign configuration such as `NODE_ENV: production` produces zero findings.
 * Never logs or includes raw secret values in warnings or metadata.
 */
import { RE2JS } from 're2js';

import { parseTemplate } from '../config/env.js';
import type { ConfiguredValue, WicketConfig } from '../contracts/config.js';

/** Minimum character length for any registered secret part. */
export const MIN_KNOWN_SECRET_LENGTH = 8;

const SENSITIVE_SUBSTRINGS = ['token', 'secret', 'pass', 'cred', 'authorization', 'cookie', 'apikey'] as const;

const SENSITIVE_PARTS = new Set(['key', 'auth']);

const BENIGN_ENV_NAMES = new Set([
  'NODE_ENV',
  'TZ',
  'LANG',
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'TERM',
  'TMPDIR',
  'PWD',
  'HOST',
  'HOSTNAME',
  'PORT',
  'LOG_LEVEL',
]);

const BENIGN_HEADER_NAMES = new Set(['accept', 'accept-language', 'content-type', 'user-agent']);

/** Built-in common words that must not be registered as known secrets (design 6.9). */
const COMMON_WORDS = new Set([
  'production',
  'development',
  'staging',
  'localhost',
  'application/json',
  'text/plain',
  'text/html',
  'application/octet-stream',
  'application/x-www-form-urlencoded',
  'multipart/form-data',
  'undefined',
  'password',
  'changeme',
  'anonymous',
  '127.0.0.1',
  '0.0.0.0',
  'utf-8',
  'en-us',
  'keep-alive',
  'no-cache',
  'authorization',
  'bearer',
  'default',
  'example',
  'testing',
]);

/** Span found in a scanned string. */
export interface MatchSpan {
  readonly start: number;
  readonly end: number;
  readonly type: string;
  readonly priority: number;
}

/** Compiled matcher for known secret values, plus startup diagnostics (names only, never values). */
export interface KnownValuesIndex {
  /** Literal variants (raw, standard Base64, unpadded Base64URL), longest first. */
  readonly literals: readonly string[];
  /** Case-insensitive-hex percent-encoded matchers compiled with RE2JS. */
  readonly percentMatchers: readonly RE2JS[];
  /** Deduplicated sorted names of variables/settings treated as secrets (never values). */
  readonly registeredNames: readonly string[];
  /** Startup warnings for sensitive values skipped due to length or common-word filtering. */
  readonly warnings: readonly string[];
  /** Finds all matches of known values in `input` without mutating it. */
  findSpans(input: string, priority?: number): MatchSpan[];
}

export interface KnownValuesOptions {
  readonly ignoreEnv?: readonly string[];
}

/** Splits an identifier into lowercase parts on `_`, `-`, `.`, spaces, and case or digit boundaries. */
export function splitNameParts(name: string): string[] {
  const parts: string[] = [];
  let current = '';

  const flush = (): void => {
    if (current.length > 0) {
      parts.push(current.toLowerCase());
      current = '';
    }
  };

  for (let i = 0; i < name.length; i += 1) {
    const ch = name.charAt(i);
    if (ch === '_' || ch === '-' || ch === '.' || ch === ' ' || ch === '/' || ch === ':') {
      flush();
      continue;
    }
    const prev = i > 0 ? name.charAt(i - 1) : '';
    const next = i + 1 < name.length ? name.charAt(i + 1) : '';
    const isUpper = ch >= 'A' && ch <= 'Z';
    const isLower = ch >= 'a' && ch <= 'z';
    const isDigit = ch >= '0' && ch <= '9';
    const prevUpper = prev >= 'A' && prev <= 'Z';
    const prevLower = prev >= 'a' && prev <= 'z';
    const prevDigit = prev >= '0' && prev <= '9';
    const nextLower = next >= 'a' && next <= 'z';

    if (current.length > 0) {
      if (isUpper && (prevLower || prevDigit)) {
        flush();
      } else if (isUpper && prevUpper && nextLower) {
        flush();
      } else if (isDigit && (prevLower || prevUpper)) {
        flush();
      } else if (isLower && prevDigit) {
        flush();
      }
    }
    current += ch;
  }
  flush();
  return parts;
}

/**
 * True if a setting, header, query parameter, or variable name is sensitive (design 6.9).
 * Matches substrings `token`, `secret`, `pass`, `cred`, `authorization`, `cookie`, `apikey`,
 * or parts equal to `key` or `auth`.
 */
export function isSensitiveName(name: string): boolean {
  const lower = name.toLowerCase();
  for (const needle of SENSITIVE_SUBSTRINGS) {
    if (lower.includes(needle)) return true;
  }
  const parts = splitNameParts(name);
  for (const part of parts) {
    if (SENSITIVE_PARTS.has(part)) return true;
  }
  return false;
}

/** True if an environment variable name is in the built-in benign list (design 6.9). */
export function isBenignEnvName(name: string): boolean {
  const upper = name.toUpperCase();
  return BENIGN_ENV_NAMES.has(upper) || upper.startsWith('LC_');
}

/** True if a header name is in the built-in benign list (design 6.9). */
export function isBenignHeaderName(name: string): boolean {
  return BENIGN_HEADER_NAMES.has(name.toLowerCase());
}

function isBenignSetting(setting: ConfiguredValue['setting'], name: string): boolean {
  if (setting === 'env') return isBenignEnvName(name);
  if (setting === 'header') return isBenignHeaderName(name);
  return false;
}

function safeDecodeURIComponent(value: string): string | undefined {
  try {
    return decodeURIComponent(value);
  } catch {
    return undefined;
  }
}

function decodeBase64Flexible(encoded: string): string | undefined {
  const normalized = encoded.replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) return undefined;
  const remainder = normalized.length % 4;
  if (remainder === 1) return undefined;
  const padded = remainder === 0 ? normalized : normalized + '='.repeat(4 - remainder);
  try {
    const buf = Buffer.from(padded, 'base64');
    if (buf.length === 0) return undefined;
    const text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
    return text;
  } catch {
    return undefined;
  }
}

/** Extracts URL passwords (raw + percent-decoded) and sensitive query parameter values. */
function deriveUrlSubparts(value: string): string[] {
  if (!value.includes('://')) return [];
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return [];
  }
  const parts: string[] = [];
  if (parsed.password !== '') {
    parts.push(parsed.password);
    const decoded = safeDecodeURIComponent(parsed.password);
    if (decoded !== undefined && decoded !== parsed.password) {
      parts.push(decoded);
    }
  }
  // Inspect both raw query pairs and decoded searchParams so raw encoded values are also caught.
  const rawQuery = parsed.search.startsWith('?') ? parsed.search.slice(1) : '';
  if (rawQuery !== '') {
    for (const pair of rawQuery.split('&')) {
      if (pair === '') continue;
      const eq = pair.indexOf('=');
      if (eq === -1) continue;
      const rawKey = pair.slice(0, eq);
      const rawVal = pair.slice(eq + 1);
      const decodedKey = safeDecodeURIComponent(rawKey.replace(/\+/g, ' ')) ?? rawKey;
      if (!isSensitiveName(decodedKey) && !isSensitiveName(rawKey)) continue;
      if (rawVal !== '') parts.push(rawVal);
      const decodedVal = safeDecodeURIComponent(rawVal.replace(/\+/g, ' '));
      if (decodedVal !== undefined && decodedVal !== '' && decodedVal !== rawVal) {
        parts.push(decodedVal);
      }
    }
  }
  return parts;
}

/** Derives sub-parts that can leak independently from a registered value (design 6.9). */
export function deriveSubparts(value: string): string[] {
  const derived: string[] = [];
  const trimmed = value.trim();

  // URL credentials and sensitive query params.
  for (const part of deriveUrlSubparts(trimmed)) {
    derived.push(part);
  }

  // Bearer <token>
  const bearerMatch = /^bearer[ \t]+(\S.*)$/i.exec(trimmed);
  if (bearerMatch?.[1] !== undefined) {
    const token = bearerMatch[1].trim();
    if (token !== '') derived.push(token);
  }

  // Basic <data> -> <data>, decoded user:password, and password
  const basicMatch = /^basic[ \t]+(\S+)$/i.exec(trimmed);
  if (basicMatch?.[1] !== undefined) {
    const data = basicMatch[1].trim();
    if (data !== '') {
      derived.push(data);
      const decoded = decodeBase64Flexible(data);
      if (decoded !== undefined) {
        const colon = decoded.indexOf(':');
        if (colon !== -1) {
          derived.push(decoded);
          const password = decoded.slice(colon + 1);
          if (password !== '') derived.push(password);
        }
      }
    }
  }

  return derived;
}

const RFC3986_EXTRA_ENCODE: Readonly<Record<string, string>> = {
  '!': '%21',
  "'": '%27',
  '(': '%28',
  ')': '%29',
  '*': '%2[Aa]',
};

/**
 * Builds an RE2JS pattern matching the percent-encoded form of `part` with hex digits in either
 * case. Returns undefined if `part` has no characters that percent-encoding changes.
 */
function buildPercentEncodedPattern(part: string): RE2JS | undefined {
  let encoded: string;
  try {
    encoded = encodeURIComponent(part);
  } catch {
    return undefined;
  }
  const hasExtra = /[!'()*]/.test(encoded);
  if (encoded === part && !hasExtra) return undefined;

  let pattern = '';
  let i = 0;
  while (i < encoded.length) {
    const ch = encoded.charAt(i);
    if (ch === '%' && i + 2 < encoded.length) {
      const h1 = encoded.charAt(i + 1);
      const h2 = encoded.charAt(i + 2);
      pattern += `%${hexCharPattern(h1)}${hexCharPattern(h2)}`;
      i += 3;
      continue;
    }
    const extra = RFC3986_EXTRA_ENCODE[ch];
    if (extra !== undefined) {
      pattern += `(?:${RE2JS.quote(ch)}|${extra})`;
      i += 1;
      continue;
    }
    pattern += RE2JS.quote(ch);
    i += 1;
  }

  try {
    return RE2JS.compile(pattern);
  } catch {
    return undefined;
  }
}

function hexCharPattern(ch: string): string {
  const lower = ch.toLowerCase();
  const upper = ch.toUpperCase();
  return lower === upper ? ch : `[${upper}${lower}]`;
}

function describeSetting(cv: ConfiguredValue): string {
  if (cv.setting === 'url') return `${cv.server}.url`;
  return `${cv.server}.${cv.setting}.${cv.name}`;
}

function findAllSubstringSpans(input: string, needle: string, priority: number, out: MatchSpan[]): void {
  if (needle.length === 0 || needle.length > input.length) return;
  let pos = 0;
  while (pos <= input.length - needle.length) {
    const found = input.indexOf(needle, pos);
    if (found === -1) break;
    out.push({ start: found, end: found + needle.length, type: 'known-value', priority });
    pos = found + needle.length;
  }
}

function findAllRe2Spans(input: string, re: RE2JS, priority: number, out: MatchSpan[]): void {
  const matcher = re.matcher(input);
  let pos = 0;
  while (pos < input.length && matcher.find(pos)) {
    const start = matcher.start();
    const end = matcher.end();
    if (end > start) {
      out.push({ start, end, type: 'known-value', priority });
      pos = end;
    } else {
      pos = start + 1;
    }
  }
}

/**
 * Extracts `ConfiguredValue` entries directly from a `WicketConfig` when `LoadedConfig.configuredValues`
 * is not available (for example in unit tests or programmatic config construction).
 */
export function configuredValuesFromConfig(config: WicketConfig): readonly ConfiguredValue[] {
  const values: ConfiguredValue[] = [];
  for (const [serverId, server] of config.servers.entries()) {
    if (server.transport === 'http') {
      const urlVars = extractTemplateVarNames(server.unexpanded.url);
      values.push({
        server: serverId,
        setting: 'url',
        name: 'url',
        variables: urlVars,
        value: server.url,
      });
      for (const [headerName, headerVal] of Object.entries(server.headers)) {
        values.push({
          server: serverId,
          setting: 'header',
          name: headerName,
          variables: [],
          value: headerVal,
        });
      }
    } else {
      for (const [envName, envVal] of Object.entries(server.env)) {
        values.push({
          server: serverId,
          setting: 'env',
          name: envName,
          variables: [],
          value: envVal,
        });
      }
      for (let i = 0; i < server.args.length; i += 1) {
        const argVal = server.args[i] ?? '';
        const unexpandedArg = server.unexpanded.args[i] ?? argVal;
        const vars = extractTemplateVarNames(unexpandedArg);
        const assignment = /^--?([^\s=$-][^\s=$]*)=/.exec(unexpandedArg);
        if (assignment?.[1] !== undefined) {
          values.push({
            server: serverId,
            setting: 'arg',
            name: assignment[1],
            variables: vars,
            value: argVal.slice(assignment[0].length),
          });
        } else {
          const prevArg = server.unexpanded.args[i - 1] ?? '';
          const flag = /^(?:--(?=[^-])|-(?=[^-]$))([^\s=$]+)$/.exec(prevArg)?.[1];
          const name = flag !== undefined && !unexpandedArg.startsWith('-') ? flag : String(i);
          values.push({
            server: serverId,
            setting: 'arg',
            name,
            variables: vars,
            value: argVal,
          });
        }
      }
    }
  }
  return values;
}

function extractTemplateVarNames(template: string): readonly string[] {
  try {
    const names = new Set<string>();
    for (const part of parseTemplate(template)) {
      if (part.kind === 'variable') names.add(part.name);
    }
    return [...names];
  } catch {
    return [];
  }
}

/**
 * Builds the known-values index from `ConfiguredValue` entries (design 6.9).
 *
 * Sensitive names always win over benign names. `${VAR}`-expanded values are registered when
 * neither variable nor setting is benign, unless excluded by `ignoreEnv`.
 */
export function buildKnownValuesIndex(
  configuredValues: readonly ConfiguredValue[],
  options: KnownValuesOptions = {},
): KnownValuesIndex {
  const ignoreEnv = new Set(options.ignoreEnv ?? []);
  const registeredParts = new Set<string>();
  const registeredNames = new Set<string>();
  const warningSet = new Set<string>();

  const tryRegisterPart = (part: string, sensitiveLabel: string | undefined): boolean => {
    if (part.length === 0) return false;
    if (part.length < MIN_KNOWN_SECRET_LENGTH) {
      if (sensitiveLabel !== undefined) {
        warningSet.add(
          `secret "${sensitiveLabel}" was skipped because its value is shorter than ${String(MIN_KNOWN_SECRET_LENGTH)} characters`,
        );
      }
      return false;
    }
    if (COMMON_WORDS.has(part.toLowerCase())) {
      if (sensitiveLabel !== undefined) {
        warningSet.add(`secret "${sensitiveLabel}" was skipped because its value is a common word`);
      }
      return false;
    }
    registeredParts.add(part);
    return true;
  };

  for (const cv of configuredValues) {
    // If an env setting itself is explicitly listed in ignore_env and has no non-ignored variables, skip it.
    if (cv.setting === 'env' && ignoreEnv.has(cv.name) && cv.variables.every((v) => ignoreEnv.has(v))) {
      continue;
    }

    const activeVars = cv.variables.filter((v) => !ignoreEnv.has(v));
    const settingIsSensitive = !(cv.setting === 'env' && ignoreEnv.has(cv.name)) && isSensitiveName(cv.name);
    const sensitiveVars = activeVars.filter((v) => isSensitiveName(v));
    const hasSensitiveName = settingIsSensitive || sensitiveVars.length > 0;

    const settingIsBenign = isBenignSetting(cv.setting, cv.name);
    const nonBenignVars = activeVars.filter((v) => !isBenignEnvName(v));
    const qualifiesViaExpansion = !settingIsBenign && nonBenignVars.length > 0;

    if (!hasSensitiveName && !qualifiesViaExpansion) {
      // Literal non-sensitive values are not registered as a whole,
      // but embedded URL passwords and sensitive query parameters are still protected.
      const urlSensitiveParts = deriveUrlSubparts(cv.value.trim());
      if (urlSensitiveParts.length > 0) {
        const label = describeSetting(cv);
        let registeredAny = false;
        for (const sub of urlSensitiveParts) {
          if (tryRegisterPart(sub, label)) registeredAny = true;
        }
        if (registeredAny) registeredNames.add(label);
      }
      continue;
    }

    const label =
      sensitiveVars.length > 0
        ? sensitiveVars[0]
        : activeVars.length > 0 && !settingIsSensitive
          ? activeVars[0]
          : describeSetting(cv);

    const sensitiveWarnLabel = hasSensitiveName ? label : undefined;

    let anyRegistered = false;
    if (tryRegisterPart(cv.value, sensitiveWarnLabel)) {
      anyRegistered = true;
    }

    for (const sub of deriveSubparts(cv.value)) {
      // Avoid noisy duplicate warnings for subparts when full value already warned,
      // but still warn if a derived password under a sensitive setting is too short.
      const subWarnLabel = sub === cv.value ? undefined : sensitiveWarnLabel;
      if (tryRegisterPart(sub, subWarnLabel)) {
        anyRegistered = true;
      }
    }

    if (anyRegistered) {
      if (activeVars.length > 0) {
        for (const v of activeVars) {
          if (isSensitiveName(v) || (!settingIsBenign && !isBenignEnvName(v))) {
            registeredNames.add(v);
          }
        }
      }
      if (activeVars.length === 0 || settingIsSensitive) {
        registeredNames.add(describeSetting(cv));
      }
    }
  }

  const literalSet = new Set<string>();
  const percentMatchers: RE2JS[] = [];
  const seenPercentSources = new Set<string>();

  for (const part of registeredParts) {
    // 1. Raw form
    literalSet.add(part);

    // 2. Percent-encoded form (case-insensitive hex digits via RE2JS)
    const percentPattern = buildPercentEncodedPattern(part);
    if (percentPattern !== undefined) {
      const source = percentPattern.pattern();
      if (!seenPercentSources.has(source)) {
        seenPercentSources.add(source);
        percentMatchers.push(percentPattern);
      }
    }

    // 3. Standard Base64
    const b64 = Buffer.from(part, 'utf8').toString('base64');
    if (b64.length >= MIN_KNOWN_SECRET_LENGTH) {
      literalSet.add(b64);
    }

    // 4. Unpadded Base64URL
    const b64url = Buffer.from(part, 'utf8').toString('base64url');
    if (b64url.length >= MIN_KNOWN_SECRET_LENGTH) {
      literalSet.add(b64url);
    }
  }

  // Sort longest first so full secrets win ties cleanly before subparts.
  const literals = Object.freeze([...literalSet].sort((a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0)));
  const sortedNames = Object.freeze([...registeredNames].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
  const warnings = Object.freeze([...warningSet]);

  return Object.freeze({
    literals,
    percentMatchers: Object.freeze(percentMatchers),
    registeredNames: sortedNames,
    warnings,
    findSpans(input: string, priority = 100): MatchSpan[] {
      if (input.length < MIN_KNOWN_SECRET_LENGTH || (literals.length === 0 && percentMatchers.length === 0)) {
        return [];
      }
      const spans: MatchSpan[] = [];
      for (const literal of literals) {
        findAllSubstringSpans(input, literal, priority, spans);
      }
      for (const re of percentMatchers) {
        findAllRe2Spans(input, re, priority, spans);
      }
      return spans;
    },
  });
}
