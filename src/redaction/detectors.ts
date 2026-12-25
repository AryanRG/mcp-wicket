/**
 * Secret detectors using RE2JS and linear-time string scans (design 6.9).
 *
 * Never uses native `RegExp` on patterns from config or untrusted input.
 * Custom `redact` rules are validated through `policy/safe-regex.ts` and executed with RE2JS.
 */
import { RE2JS } from 're2js';

import type { RuleConfig } from '../contracts/config.js';
import { compileSearchPattern, compileToolSelector, fullMatch, PatternError, search } from '../policy/safe-regex.js';
import type { PolicyPattern } from '../policy/safe-regex.js';
import type { MatchSpan } from './known-values.js';

export const PRIORITY_KNOWN_VALUE = 100;
export const PRIORITY_PRIVATE_KEY = 95;
export const PRIORITY_PREFIXED_HIGH = 91;
export const PRIORITY_PREFIXED = 90;
export const PRIORITY_JWT = 85;
export const PRIORITY_CUSTOM = 80;
export const PRIORITY_URL_CREDENTIAL = 70;
export const PRIORITY_AUTH_SCHEME = 60;
export const PRIORITY_ENTROPY = 30;

/** Minimum length for high-entropy secret detection (design 6.9). */
export const MIN_ENTROPY_LENGTH = 32;
/** Shannon entropy threshold in bits per character. Excludes hex (max 4.0) and typical prose. */
export const ENTROPY_THRESHOLD = 4.5;

export interface PatternDetector {
  readonly type: string;
  readonly priority: number;
  readonly regex: RE2JS;
  /** Capture group index whose span is redacted (0 = whole match). */
  readonly group: number;
  /** Optional semantic validator to eliminate false positives. */
  readonly validate?: (matched: string) => boolean;
}

export interface CompiledCustomRedactRule {
  readonly id: string;
  readonly selectors: readonly PolicyPattern[];
  readonly detectors: readonly PatternDetector[];
}

function isPlainJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Validates that a candidate JWT has a base64url-decodable JSON object header with alg/typ/enc. */
export function isDecodableJwt(candidate: string): boolean {
  const parts = candidate.split('.');
  if (parts.length !== 3) return false;
  const headerPart = parts[0];
  const payloadPart = parts[1];
  if (headerPart === undefined || payloadPart === undefined || headerPart.length < 4 || payloadPart.length < 4) {
    return false;
  }
  try {
    const raw = Buffer.from(headerPart, 'base64url');
    const text = new TextDecoder('utf-8', { fatal: true }).decode(raw);
    const parsed: unknown = JSON.parse(text);
    if (!isPlainJsonObject(parsed)) return false;
    return typeof parsed.alg === 'string' || typeof parsed.typ === 'string' || typeof parsed.enc === 'string';
  } catch {
    return false;
  }
}

/** Filters out plain English words after "Bearer " (such as "Bearer token" or "Bearer certificate"). */
function isLikelyBearerToken(match: string): boolean {
  if (match.startsWith('[REDACTED:') || match.length < 8) return false;
  // A period can end a sentence. Keep internal dots and the full redaction span.
  let end = match.length;
  while (end > 0 && match[end - 1] === '.') end -= 1;
  if (end === 0) return true;
  const token = match.slice(0, end);
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSymbol = false;
  for (let i = 0; i < token.length; i += 1) {
    const c = token.charCodeAt(i);
    if (c >= 97 && c <= 122) hasLower = true;
    else if (c >= 65 && c <= 90) hasUpper = true;
    else if (c >= 48 && c <= 57) hasDigit = true;
    else hasSymbol = true;
  }
  if (hasDigit || hasSymbol) return true;
  // Reject plain single-case or TitleCase English words like "certificate" or "Token".
  if (hasUpper && hasLower) {
    const rest = token.slice(1);
    const onlyInitialCap = rest === rest.toLowerCase();
    return !onlyInitialCap;
  }
  // All-uppercase token of sufficient length (e.g. opaque bearer key).
  return hasUpper && token.length >= 20;
}

/** Validates that a Basic auth credential decodes cleanly as UTF-8 `user:password` with non-empty password. */
function isValidBasicCredential(encoded: string): boolean {
  const normalized = encoded.replace(/-/g, '+').replace(/_/g, '/');
  const rem = normalized.length % 4;
  if (rem === 1) return false;
  const padded = rem === 0 ? normalized : normalized + '='.repeat(4 - rem);
  try {
    const bytes = Buffer.from(padded, 'base64');
    if (bytes.length < 3) return false;
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    const colon = text.indexOf(':');
    if (colon === -1 || colon === text.length - 1) return false;
    // Reject control characters that indicate random non-text bytes.
    for (let i = 0; i < text.length; i += 1) {
      const code = text.charCodeAt(i);
      if (code < 0x20 || code === 0x7f) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** Validates URL credentials (skip already-redacted markers). */
function isValidUrlCredential(creds: string): boolean {
  return !creds.startsWith('[REDACTED:') && !creds.includes('[REDACTED:');
}

/**
 * Built-in known-format detectors compiled once with RE2JS (design 6.9).
 * Covers private keys, prefixed provider tokens, JWTs, URL credentials, Bearer and Basic auth.
 */
export const KNOWN_FORMAT_DETECTORS: readonly PatternDetector[] = Object.freeze([
  // Private key PEM blocks (complete and truncated).
  {
    type: 'private-key',
    priority: PRIORITY_PRIVATE_KEY,
    regex: RE2JS.compile(
      '-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----',
    ),
    group: 0,
  },
  {
    type: 'private-key',
    priority: PRIORITY_PRIVATE_KEY - 1,
    regex: RE2JS.compile('-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\\r\\n]+[A-Za-z0-9+/=\\r\\n]{20,}'),
    group: 0,
  },

  // Anthropic keys (higher priority than generic sk- OpenAI keys).
  {
    type: 'anthropic-key',
    priority: PRIORITY_PREFIXED_HIGH,
    regex: RE2JS.compile('(?:^|[^A-Za-z0-9])(sk-ant-[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])'),
    group: 1,
  },

  // OpenAI keys.
  {
    type: 'openai-key',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile(
      '(?:^|[^A-Za-z0-9])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|sk-[A-Za-z0-9_-]{32,})(?:$|[^A-Za-z0-9_-])',
    ),
    group: 1,
  },

  // GitHub tokens (classic, OAuth, user/server, refresh, fine-grained PAT).
  {
    type: 'github-token',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile(
      '(?:^|[^A-Za-z0-9])((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})(?:$|[^A-Za-z0-9_])',
    ),
    group: 1,
  },

  // GitLab tokens.
  {
    type: 'gitlab-token',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile('(?:^|[^A-Za-z0-9])((?:glpat|glrt|gldt|glptt)-[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])'),
    group: 1,
  },

  // AWS access key IDs (exact 20 chars).
  {
    type: 'aws-access-key',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile(
      '(?:^|[^A-Za-z0-9])((?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{16})(?:$|[^A-Za-z0-9])',
    ),
    group: 1,
  },

  // Google Cloud API keys and OAuth tokens.
  {
    type: 'gcp-api-key',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile('(?:^|[^A-Za-z0-9])(AIza[0-9A-Za-z_-]{35})(?:$|[^A-Za-z0-9_-])'),
    group: 1,
  },
  {
    type: 'google-oauth',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile('(?:^|[^A-Za-z0-9])(ya29\\.[0-9A-Za-z_-]{20,})(?:$|[^A-Za-z0-9_-])'),
    group: 1,
  },

  // Slack tokens.
  {
    type: 'slack-token',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile(
      '(?:^|[^A-Za-z0-9])(xox[baprs]-[0-9A-Za-z-]{10,}|xapp-[0-9]-[A-Za-z0-9]+-[0-9]+-[A-Za-z0-9]+)(?:$|[^A-Za-z0-9_-])',
    ),
    group: 1,
  },

  // Stripe keys and webhook secrets.
  {
    type: 'stripe-key',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile(
      '(?:^|[^A-Za-z0-9])((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}|whsec_[0-9A-Za-z]{24,})(?:$|[^A-Za-z0-9])',
    ),
    group: 1,
  },

  // npm, PyPI, Hugging Face, SendGrid, Linear, Supabase tokens.
  {
    type: 'npm-token',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile('(?:^|[^A-Za-z0-9])(npm_[A-Za-z0-9]{36})(?:$|[^A-Za-z0-9])'),
    group: 1,
  },
  {
    type: 'pypi-token',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile('(?:^|[^A-Za-z0-9])(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,})(?:$|[^A-Za-z0-9_-])'),
    group: 1,
  },
  {
    type: 'huggingface-token',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile('(?:^|[^A-Za-z0-9])(hf_[A-Za-z0-9]{30,})(?:$|[^A-Za-z0-9])'),
    group: 1,
  },
  {
    type: 'sendgrid-key',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile('(?:^|[^A-Za-z0-9])(SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43})(?:$|[^A-Za-z0-9_-])'),
    group: 1,
  },
  {
    type: 'linear-key',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile('(?:^|[^A-Za-z0-9])(lin_api_[A-Za-z0-9]{30,})(?:$|[^A-Za-z0-9])'),
    group: 1,
  },
  {
    type: 'supabase-key',
    priority: PRIORITY_PREFIXED,
    regex: RE2JS.compile('(?:^|[^A-Za-z0-9])(sbp_[a-f0-9]{40})(?:$|[^A-Za-z0-9])'),
    group: 1,
  },

  // JWTs with a decodable JSON header (matches both eyJ... after punctuation like `-`/`_` and general base64url headers).
  {
    type: 'jwt',
    priority: PRIORITY_JWT,
    regex: RE2JS.compile(
      '(?:^|[^A-Za-z0-9])(eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*)(?:$|[^A-Za-z0-9_-])',
    ),
    group: 1,
    validate: isDecodableJwt,
  },
  {
    type: 'jwt',
    priority: PRIORITY_JWT - 1,
    regex: RE2JS.compile(
      '(?:^|[^A-Za-z0-9_-])([A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*)(?:$|[^A-Za-z0-9_-])',
    ),
    group: 1,
    validate: isDecodableJwt,
  },

  // URL credentials (scheme://user:password@host).
  {
    type: 'url-credential',
    priority: PRIORITY_URL_CREDENTIAL,
    regex: RE2JS.compile(
      '[A-Za-z][A-Za-z0-9+.-]{1,31}://([^/\\s?:@"\'<>`\\\\#]*:[^/\\s?"\'<>`\\\\#]+)@[^\\s/@?"\'<>`\\\\#]+',
    ),
    group: 1,
    validate: isValidUrlCredential,
  },

  // Bearer tokens.
  {
    type: 'bearer-token',
    priority: PRIORITY_AUTH_SCHEME,
    regex: RE2JS.compile('(?i:\\bbearer)[ \\t]+([A-Za-z0-9._~+/-]{8,}=*)'),
    group: 1,
    validate: isLikelyBearerToken,
  },

  // Basic auth credentials.
  {
    type: 'basic-auth',
    priority: PRIORITY_AUTH_SCHEME,
    regex: RE2JS.compile('(?i:\\bbasic)[ \\t]+([A-Za-z0-9+/_-]{8,}={0,2})'),
    group: 1,
    validate: isValidBasicCredential,
  },
]);

/** Runs one RE2JS pattern detector across `input`, appending every valid match span. */
export function runPatternDetector(input: string, detector: PatternDetector, out: MatchSpan[]): void {
  const matcher = detector.regex.matcher(input);
  let pos = 0;
  while (pos < input.length && matcher.find(pos)) {
    const matchStart = matcher.start(0);
    const matchEnd = matcher.end(0);
    const start = detector.group === 0 ? matchStart : matcher.start(detector.group);
    const end = detector.group === 0 ? matchEnd : matcher.end(detector.group);
    if (start >= 0 && end > start) {
      const slice = input.slice(start, end);
      if (detector.validate === undefined || detector.validate(slice)) {
        out.push({ start, end, type: detector.type, priority: detector.priority });
      }
      // Advance to the end of the captured secret so adjacent boundary chars can start the next match.
      pos = end;
    } else {
      pos = Math.max(pos + 1, matchEnd);
    }
  }
}

/** Computes Shannon entropy (bits per character) of `token`. */
export function shannonEntropy(token: string): number {
  if (token.length === 0) return 0;
  const counts = new Map<number, number>();
  for (let i = 0; i < token.length; i += 1) {
    const code = token.charCodeAt(i);
    counts.set(code, (counts.get(code) ?? 0) + 1);
  }
  let entropy = 0;
  const len = token.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isEntropyTokenChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 43 || // +
    code === 47 || // /
    code === 61 || // =
    code === 95 || // _
    code === 45 // -
  );
}

function isHighEntropyCandidate(token: string): boolean {
  if (token.length < MIN_ENTROPY_LENGTH) return false;
  let hasUpper = false;
  let hasLower = false;
  let hasDigit = false;
  let hasSlash = false;
  for (let i = 0; i < token.length; i += 1) {
    const c = token.charCodeAt(i);
    if (c >= 65 && c <= 90) hasUpper = true;
    else if (c >= 97 && c <= 122) hasLower = true;
    else if (c >= 48 && c <= 57) hasDigit = true;
    else if (c === 47) hasSlash = true;
  }
  // Require character-class diversity so single-case identifiers and file paths do not trigger.
  const classCount = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0);
  if (classCount < 2) return false;
  // File paths starting with "/" are not secrets unless they look like base64 without leading slash.
  if (hasSlash && token.startsWith('/')) return false;
  return shannonEntropy(token) >= ENTROPY_THRESHOLD;
}

/** Linear-time scanner for high-entropy strings of >= 32 chars (design 6.9). */
export function findHighEntropySpans(input: string, out: MatchSpan[]): void {
  if (input.length < MIN_ENTROPY_LENGTH) return;
  let i = 0;
  while (i < input.length) {
    if (!isEntropyTokenChar(input.charCodeAt(i))) {
      i += 1;
      continue;
    }
    const start = i;
    while (i < input.length && isEntropyTokenChar(input.charCodeAt(i))) {
      i += 1;
    }
    const end = i;
    if (end - start < MIN_ENTROPY_LENGTH) continue;

    const token = input.slice(start, end);
    if (isHighEntropyCandidate(token)) {
      out.push({ start, end, type: 'high-entropy', priority: PRIORITY_ENTROPY });
      continue;
    }
    // If a slash-delimited path contains a high-entropy segment (for example a token in a URL path),
    // scan each segment individually.
    if (token.includes('/')) {
      let segStart = start;
      for (let j = start; j <= end; j += 1) {
        if (j === end || input.charCodeAt(j) === 47) {
          if (j - segStart >= MIN_ENTROPY_LENGTH) {
            const seg = input.slice(segStart, j);
            if (isHighEntropyCandidate(seg)) {
              out.push({ start: segStart, end: j, type: 'high-entropy', priority: PRIORITY_ENTROPY });
            }
          }
          segStart = j + 1;
        }
      }
    }
  }
}

/**
 * Compiles custom `redact` rules from config using `policy/safe-regex.ts` validation and RE2JS.
 * Rejects patterns that are invalid or match an empty string.
 */
export function compileCustomRedactRules(rules: readonly RuleConfig[]): readonly CompiledCustomRedactRule[] {
  const compiled: CompiledCustomRedactRule[] = [];
  for (const rule of rules) {
    if (rule.effect !== 'redact') continue;
    const selectors = rule.tools.map((selector) => compileToolSelector(selector));
    const detectors: PatternDetector[] = [];
    for (const pattern of rule.patterns) {
      // Validate syntax, length and escapes via the shared safe-regex validator.
      const checked = compileSearchPattern(pattern.regex);
      if (search(checked, '')) {
        throw new PatternError(`redact rule "${rule.id}" pattern "${pattern.name}" must not match an empty string`);
      }
      const translated = RE2JS.translateRegExp(pattern.regex);
      const regex = RE2JS.compile(translated);
      detectors.push({
        type: pattern.name,
        priority: PRIORITY_CUSTOM,
        regex,
        group: 0,
      });
    }
    compiled.push(
      Object.freeze({
        id: rule.id,
        selectors: Object.freeze(selectors),
        detectors: Object.freeze(detectors),
      }),
    );
  }
  return Object.freeze(compiled);
}

/** Returns all custom pattern detectors whose tool selector matches `tool` exactly. */
export function detectorsForTool(
  customRules: readonly CompiledCustomRedactRule[],
  tool: string,
): readonly PatternDetector[] {
  if (customRules.length === 0) return [];
  const active: PatternDetector[] = [];
  for (const rule of customRules) {
    if (rule.selectors.some((selector) => fullMatch(selector, tool) === 'match')) {
      for (const detector of rule.detectors) {
        active.push(detector);
      }
    }
  }
  return active;
}

/**
 * Resolves overlapping spans in O(M log M) time using a sweep-line merge.
 * Overlapping spans (`candidate.start < current.end`) are merged so enclosing or partially
 * overlapping secrets never leak remaining bytes; adjacent spans (`candidate.start === current.end`)
 * remain separate. Each merged span keeps the highest-priority `type`, tie-breaking by longest
 * original span, earliest start, and lexicographical `type`.
 */
export function resolveSpans(spans: readonly MatchSpan[]): MatchSpan[] {
  if (spans.length <= 1) return spans.slice();
  const ordered = spans.toSorted(
    (a, b) =>
      a.start - b.start || b.end - a.end || b.priority - a.priority || (a.type < b.type ? -1 : a.type > b.type ? 1 : 0),
  );
  const first = ordered[0];
  if (first === undefined) return [];

  const merged: MatchSpan[] = [];
  let curStart = first.start;
  let curEnd = first.end;
  let winPriority = first.priority;
  let winLen = first.end - first.start;
  let winStart = first.start;
  let winType = first.type;

  for (let i = 1; i < ordered.length; i += 1) {
    const candidate = ordered[i];
    if (candidate === undefined) continue;
    if (candidate.start < curEnd) {
      if (candidate.end > curEnd) curEnd = candidate.end;
      const candLen = candidate.end - candidate.start;
      const isBetter =
        candidate.priority !== winPriority
          ? candidate.priority > winPriority
          : candLen !== winLen
            ? candLen > winLen
            : candidate.start !== winStart
              ? candidate.start < winStart
              : candidate.type < winType;
      if (isBetter) {
        winPriority = candidate.priority;
        winLen = candLen;
        winStart = candidate.start;
        winType = candidate.type;
      }
    } else {
      merged.push({ start: curStart, end: curEnd, type: winType, priority: winPriority });
      curStart = candidate.start;
      curEnd = candidate.end;
      winPriority = candidate.priority;
      winLen = candidate.end - candidate.start;
      winStart = candidate.start;
      winType = candidate.type;
    }
  }
  merged.push({ start: curStart, end: curEnd, type: winType, priority: winPriority });
  return merged;
}

/** Applies resolved non-overlapping spans to `input` using `[REDACTED:<type>]` markers. */
export function applySpans(input: string, spans: readonly MatchSpan[], counts: Map<string, number>): string {
  if (spans.length === 0) return input;
  const resolved = resolveSpans(spans);
  let out = '';
  let cursor = 0;
  for (const span of resolved) {
    if (span.start > cursor) out += input.slice(cursor, span.start);
    out += `[REDACTED:${span.type}]`;
    counts.set(span.type, (counts.get(span.type) ?? 0) + 1);
    cursor = span.end;
  }
  if (cursor < input.length) out += input.slice(cursor);
  return out;
}
