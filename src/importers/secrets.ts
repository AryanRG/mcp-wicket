/**
 * Secret extraction for `mcp-wicket init` (design 4.4).
 *
 * Rules:
 * 1. Existing `${VAR}` / `${VAR:-default}` references are preserved (along with
 *    template-only separators and `Bearer|Basic|Token ${VAR}` headers).
 * 2. Every literal `env` and header value (including literal segments mixed with
 *    `${VAR}`) becomes a `${NAME}` reference.
 * 3. Literals that look like credentials in `args` or URLs (including mixed
 *    literal + `${VAR}` values) are replaced and flagged.
 * 4. If two servers use the same variable name with different values, or if an
 *    extracted name collides with any existing `${VAR}` reference, names are
 *    prefixed with the server ID and disambiguated.
 * 5. Extracted literal values and their originating source paths are returned
 *    separately for `--install` and are never embedded in generated YAML or
 *    printed in dry-run output.
 */
import { escapeControl, type ImportedServer, type ImportedServerEntry } from './json.js';

const PURE_TEMPLATE = /^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}$/;
const ANY_TEMPLATE = /\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}/g;
const ENV_PREFIX_TEMPLATE = /\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}/g;
const AUTH_SCHEME_PREFIX = /^(Bearer|Basic|Token)(\s+)([\s\S]+)$/i;
const BEARER_LITERAL = /^(Bearer)\s+(\S+)$/i;
const BASIC_LITERAL = /^(Basic)\s+([A-Za-z0-9+/=_-]{8,})$/i;
const TEMPLATE_ONLY_SEPARATOR = /^[\s:;,/.|-]*$/;
const STRUCTURAL_DELIM_LEAD = /^([\s:;,/]+)/;
const STRUCTURAL_DELIM_TRAIL = /([\s:;,/]+)$/;
const KEY_VALUE_PART = /^([A-Za-z_][A-Za-z0-9_.-]*)(\s*=\s*)([\s\S]*)$/;

const SENSITIVE_FLAG_NAMES = new Set([
  'token',
  'api-key',
  'apikey',
  'api_key',
  'api-token',
  'api_token',
  'secret',
  'secret-key',
  'secret_key',
  'password',
  'passwd',
  'pass',
  'auth',
  'auth-token',
  'auth_token',
  'auth-key',
  'auth_key',
  'access-token',
  'access_token',
  'access-key',
  'access_key',
  'bearer',
  'bearer-token',
  'bearer_token',
  'pat',
  'private-key',
  'private_key',
  'client-secret',
  'client_secret',
  'key',
  'session-token',
  'session_token',
]);

const SENSITIVE_FLAG_SUFFIX =
  /(?:^|[-_])(?:token|api[-_]?key|api[-_]?token|secret(?:[-_]?key)?|password|passwd|pass|auth(?:[-_]?(?:token|key))?|access[-_]?(?:token|key)|bearer(?:[-_]?token)?|pat|private[-_]?key|client[-_]?secret|session[-_]?token|credential|credentials|jwt)$/i;

const SENSITIVE_QUERY_KEYS = new Set([
  'api_key',
  'apikey',
  'api-key',
  'token',
  'access_token',
  'access-token',
  'auth_token',
  'auth-token',
  'key',
  'secret',
  'password',
  'passwd',
  'pass',
  'auth',
  'client_secret',
  'client-secret',
  'sig',
  'signature',
  'x-api-key',
  'bearer',
  'pat',
  'jwt',
  'session_token',
  'private_key',
]);

const SENSITIVE_QUERY_SUFFIX =
  /(?:^|[-_])(?:token|api[-_]?key|api[-_]?token|secret(?:[-_]?key)?|password|passwd|pass|auth(?:[-_]?(?:token|key))?|access[-_]?(?:token|key)|bearer(?:[-_]?token)?|pat|private[-_]?key|client[-_]?secret|session[-_]?token|credential|credentials|jwt|sig|signature)$/i;

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-token',
  'x-api-token',
  'x-secret',
  'private-token',
  'cookie',
]);

const SENSITIVE_ENV_KEY_PATTERN =
  /(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|AUTH|BEARER|CREDENTIAL|PRIVATE_?KEY|ACCESS_?KEY)$/i;

/** Known credential prefixes and formats. Built as patterns only, never real tokens. */
const KNOWN_TOKEN_PATTERNS: readonly RegExp[] = [
  /^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}$/,
  /^github_pat_[A-Za-z0-9_]{16,}$/,
  /^sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}$/,
  /^sk_(?:live|test)_[A-Za-z0-9]{12,}$/,
  /^xox[baprs]-[A-Za-z0-9-]{10,}$/,
  /^AKIA[0-9A-Z]{16}$/,
  /^glpat-[A-Za-z0-9_-]{12,}$/,
  /^npm_[A-Za-z0-9]{16,}$/,
  /^pypi-[A-Za-z0-9_-]{16,}$/,
  /^hf_[A-Za-z0-9]{16,}$/,
  /^AIza[0-9A-Za-z_-]{35}$/,
  /^eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
];

export interface FlaggedCredential {
  readonly serverId: string;
  readonly location: 'arg' | 'url';
  readonly varName: string;
  readonly description: string;
}

export interface SecretExtractionResult {
  readonly servers: readonly ImportedServerEntry[];
  /** Extracted literal values keyed by final variable name. Only for `--install` client env. */
  readonly extractedEnv: Readonly<Record<string, string>>;
  /** Sorted originating source paths per extracted variable name (for cross-scope isolation on `--install`). */
  readonly extractedVarSources: Readonly<Record<string, readonly string[]>>;
  /** Sorted list of all variable names required (extracted + preserved references). Names only. */
  readonly requiredVars: readonly string[];
  /** Sorted list of variable names created from literal extraction. Names only. */
  readonly extractedVarNames: readonly string[];
  /** Credentials detected and extracted from args or URLs. Contains no secret values. */
  readonly flagged: readonly FlaggedCredential[];
}

interface ExtractionSite {
  readonly serverId: string;
  readonly sourcePath: string;
  readonly location: 'env' | 'header' | 'arg' | 'url';
  readonly baseVarName: string;
  readonly value: string;
  readonly flagged: boolean;
  readonly description: string;
  readonly apply: (finalVarName: string) => void;
}

interface MixedExtractionOptions {
  readonly serverId: string;
  readonly sourcePath: string;
  readonly location: 'env' | 'header' | 'arg' | 'url';
  readonly baseVarName: string;
  readonly flagged: boolean;
  readonly description: string;
  readonly allowAuthScheme: boolean;
  readonly allowKeyValueList: boolean;
}

function normalizeEnvSyntax(value: string): string {
  return value.replace(ENV_PREFIX_TEMPLATE, (_match, name: string) => `\${${name}}`);
}

function isPureTemplate(value: string): boolean {
  return PURE_TEMPLATE.test(value);
}

function collectTemplateVars(value: string): string[] {
  const vars: string[] = [];
  ANY_TEMPLATE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = ANY_TEMPLATE.exec(value)) !== null) {
    if (match[1] !== undefined) vars.push(match[1]);
  }
  return vars;
}

/**
 * Returns true only when `value` contains at least one `${VAR}` / `${VAR:-default}`
 * reference and everything outside those references consists solely of safe
 * template separators (plus an optional leading `Bearer|Basic|Token ` auth scheme
 * when `allowAuthScheme` is true).
 */
function isTemplateOnly(value: string, allowAuthScheme: boolean): boolean {
  if (collectTemplateVars(value).length === 0) return false;
  let body = value;
  if (allowAuthScheme) {
    const scheme = AUTH_SCHEME_PREFIX.exec(body);
    if (scheme?.[3] !== undefined) {
      body = scheme[3];
    }
  }
  const remainder = body.replace(ANY_TEMPLATE, '');
  return TEMPLATE_ONLY_SEPARATOR.test(remainder);
}

function normalizeCamelToLower(name: string): string {
  return name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
}

function sanitizeVarName(raw: string, fallbackPrefix: string): string {
  let cleaned = raw
    .toUpperCase()
    .replace(/[^A-Z0-9_]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '');
  if (cleaned === '') {
    return `${fallbackPrefix}_VALUE`;
  }
  if (!/^[A-Z_]/.test(cleaned)) {
    cleaned = `${fallbackPrefix}_${cleaned}`;
  }
  return cleaned;
}

function serverPrefix(serverId: string): string {
  return sanitizeVarName(serverId, 'SERVER');
}

function looksLikeKnownToken(value: string): boolean {
  if (value === '' || isPureTemplate(value)) return false;
  return KNOWN_TOKEN_PATTERNS.some((pattern) => pattern.test(value));
}

function isSensitiveFlag(name: string): boolean {
  const lower = name.toLowerCase();
  if (SENSITIVE_FLAG_NAMES.has(lower)) return true;
  return SENSITIVE_FLAG_SUFFIX.test(normalizeCamelToLower(name));
}

function isSensitiveQueryKey(name: string): boolean {
  const lower = name.toLowerCase();
  if (SENSITIVE_QUERY_KEYS.has(lower)) return true;
  return SENSITIVE_QUERY_SUFFIX.test(normalizeCamelToLower(name));
}

/**
 * Extracts literal chunks from a string containing `${VAR}` templates while
 * preserving template spans and pure structural separators.
 */
function extractChunkLiterals(
  body: string,
  baseVarName: string,
  opts: MixedExtractionOptions,
  sites: ExtractionSite[],
  onChange: (nextBody: string) => void,
): boolean {
  const pieces: string[] = [];
  let cursor = 0;
  let foundAny = false;

  const pushLiteral = (literal: string): void => {
    if (literal === '') return;
    if (TEMPLATE_ONLY_SEPARATOR.test(literal)) {
      pieces.push(literal);
      return;
    }
    const leadMatch = STRUCTURAL_DELIM_LEAD.exec(literal);
    const lead = leadMatch?.[1] ?? '';
    const afterLead = literal.slice(lead.length);
    const trailMatch = STRUCTURAL_DELIM_TRAIL.exec(afterLead);
    const trail = trailMatch?.[1] ?? '';
    const core = afterLead.slice(0, afterLead.length - trail.length);

    if (core === '') {
      pieces.push(literal);
      return;
    }
    if (lead !== '') pieces.push(lead);
    const slotIndex = pieces.length;
    pieces.push(core);
    if (trail !== '') pieces.push(trail);
    foundAny = true;
    sites.push({
      serverId: opts.serverId,
      sourcePath: opts.sourcePath,
      location: opts.location,
      baseVarName,
      value: core,
      flagged: opts.flagged,
      description: opts.description,
      apply: (varName) => {
        pieces[slotIndex] = `\${${varName}}`;
        onChange(pieces.join(''));
      },
    });
  };

  ANY_TEMPLATE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = ANY_TEMPLATE.exec(body)) !== null) {
    if (match.index > cursor) {
      pushLiteral(body.slice(cursor, match.index));
    }
    pieces.push(match[0]);
    cursor = match.index + match[0].length;
  }
  if (cursor < body.length) {
    pushLiteral(body.slice(cursor));
  }

  if (foundAny) {
    onChange(pieces.join(''));
  }
  return foundAny;
}

/**
 * Extracts literal segments from a value that mixes `${VAR}` references with
 * literal text (for example `Basic ${USER}:real_password`, `secret_prefix_${ENV}`,
 * `session=real_secret; region=${REGION}`, or `Host=${HOST};Password=real_secret`).
 */
function extractMixedValue(
  value: string,
  opts: MixedExtractionOptions,
  sites: ExtractionSite[],
  onChange: (nextValue: string) => void,
): boolean {
  if (isTemplateOnly(value, opts.allowAuthScheme)) return false;

  let schemePrefix = '';
  let body = value;
  if (opts.allowAuthScheme) {
    const scheme = AUTH_SCHEME_PREFIX.exec(value);
    if (scheme?.[1] !== undefined && scheme[2] !== undefined && scheme[3] !== undefined) {
      schemePrefix = `${scheme[1]}${scheme[2]}`;
      body = scheme[3];
    }
  }

  // Handle semicolon-delimited `key=value` lists (such as Cookie headers or DSN strings).
  if (opts.allowKeyValueList && body.includes(';') && body.includes('=')) {
    const tokens = body.split(/(;\s*)/);
    let allKeyValue = true;
    let pairCount = 0;
    for (let i = 0; i < tokens.length; i += 2) {
      const part = tokens[i] ?? '';
      if (part === '') continue;
      if (!KEY_VALUE_PART.test(part)) {
        allKeyValue = false;
        break;
      }
      pairCount += 1;
    }

    if (allKeyValue && pairCount > 0) {
      const pieces = [...tokens];
      let foundAny = false;
      for (let i = 0; i < tokens.length; i += 2) {
        const part = tokens[i] ?? '';
        if (part === '') continue;
        const parsed = KEY_VALUE_PART.exec(part);
        if (parsed?.[1] === undefined || parsed[2] === undefined || parsed[3] === undefined) continue;
        const partKey = parsed[1];
        const eq = parsed[2];
        const partVal = parsed[3];
        if (partVal === '' || isTemplateOnly(partVal, false)) continue;

        const partBase = sanitizeVarName(`${opts.baseVarName}_${partKey}`, opts.baseVarName);
        const pieceIdx = i;
        if (collectTemplateVars(partVal).length === 0) {
          foundAny = true;
          sites.push({
            serverId: opts.serverId,
            sourcePath: opts.sourcePath,
            location: opts.location,
            baseVarName: partBase,
            value: partVal,
            flagged: opts.flagged,
            description: opts.description,
            apply: (varName) => {
              pieces[pieceIdx] = `${partKey}${eq}\${${varName}}`;
              onChange(`${schemePrefix}${pieces.join('')}`);
            },
          });
        } else if (
          extractChunkLiterals(partVal, partBase, opts, sites, (nextPartVal) => {
            pieces[pieceIdx] = `${partKey}${eq}${nextPartVal}`;
            onChange(`${schemePrefix}${pieces.join('')}`);
          })
        ) {
          foundAny = true;
        }
      }
      if (foundAny) {
        onChange(`${schemePrefix}${pieces.join('')}`);
      }
      return foundAny;
    }
  }

  return extractChunkLiterals(body, opts.baseVarName, opts, sites, (nextBody) => {
    onChange(`${schemePrefix}${nextBody}`);
  });
}

/**
 * Replaces URL userinfo passwords and credential-like query parameter values
 * (including mixed literal + `${VAR}` values) without re-encoding `${VAR}` placeholders.
 */
function scanUrlCredentials(
  rawUrl: string,
  serverId: string,
  sourcePath: string,
  location: 'url' | 'arg',
  sites: ExtractionSite[],
  onChange: (nextUrl: string) => void,
): boolean {
  const schemeSep = rawUrl.indexOf('://');
  if (schemeSep <= 0) return false;
  const scheme = rawUrl.slice(0, schemeSep);
  if (!/^[A-Za-z][A-Za-z0-9+.-]*$/.test(scheme)) return false;

  const afterScheme = schemeSep + 3;
  // Find authority end: first '/', '?', or '#' after '://'
  let authEnd = rawUrl.length;
  for (let i = afterScheme; i < rawUrl.length; i += 1) {
    const ch = rawUrl[i];
    if (ch === '/' || ch === '?' || ch === '#') {
      authEnd = i;
      break;
    }
  }

  // Split URL into mutable pieces so multiple replacements inside one URL compose cleanly.
  const pieces: string[] = [];
  let cursor = 0;
  let foundAny = false;

  const authority = rawUrl.slice(afterScheme, authEnd);
  const atIndex = authority.lastIndexOf('@');
  if (atIndex !== -1) {
    const userinfoStart = afterScheme;
    const userinfoEnd = afterScheme + atIndex;
    const userinfo = rawUrl.slice(userinfoStart, userinfoEnd);
    const colonIndex = userinfo.indexOf(':');
    if (colonIndex !== -1) {
      const passwordStart = userinfoStart + colonIndex + 1;
      const password = rawUrl.slice(passwordStart, userinfoEnd);
      if (password !== '' && !isTemplateOnly(password, false)) {
        pieces.push(rawUrl.slice(cursor, passwordStart));
        const slotIndex = pieces.length;
        pieces.push(password);
        cursor = userinfoEnd;
        const baseVarName = location === 'url' ? 'URL_PASSWORD' : 'ARG_URL_PASSWORD';
        if (collectTemplateVars(password).length === 0) {
          foundAny = true;
          sites.push({
            serverId,
            sourcePath,
            location,
            baseVarName,
            value: password,
            flagged: true,
            description: 'URL userinfo password',
            apply: (varName) => {
              pieces[slotIndex] = `\${${varName}}`;
              onChange(pieces.join(''));
            },
          });
        } else if (
          extractMixedValue(
            password,
            {
              serverId,
              sourcePath,
              location,
              baseVarName,
              flagged: true,
              description: 'URL userinfo password',
              allowAuthScheme: false,
              allowKeyValueList: false,
            },
            sites,
            (nextPass) => {
              pieces[slotIndex] = nextPass;
              onChange(pieces.join(''));
            },
          )
        ) {
          foundAny = true;
        }
      }
    } else if (looksLikeKnownToken(userinfo)) {
      pieces.push(rawUrl.slice(cursor, userinfoStart));
      const slotIndex = pieces.length;
      pieces.push(userinfo);
      cursor = userinfoEnd;
      foundAny = true;
      sites.push({
        serverId,
        sourcePath,
        location,
        baseVarName: location === 'url' ? 'URL_TOKEN' : 'ARG_URL_TOKEN',
        value: userinfo,
        flagged: true,
        description: 'URL userinfo credential',
        apply: (varName) => {
          pieces[slotIndex] = `\${${varName}}`;
          onChange(pieces.join(''));
        },
      });
    }
  }

  const queryIndex = rawUrl.indexOf('?', authEnd);
  if (queryIndex !== -1) {
    const hashIndex = rawUrl.indexOf('#', queryIndex);
    const queryEnd = hashIndex === -1 ? rawUrl.length : hashIndex;
    let paramStart = queryIndex + 1;
    while (paramStart < queryEnd) {
      const ampIndex = rawUrl.indexOf('&', paramStart);
      const paramEnd = ampIndex === -1 || ampIndex > queryEnd ? queryEnd : ampIndex;
      const eqIndex = rawUrl.indexOf('=', paramStart);
      if (eqIndex !== -1 && eqIndex < paramEnd) {
        const key = rawUrl.slice(paramStart, eqIndex);
        const valStart = eqIndex + 1;
        const val = rawUrl.slice(valStart, paramEnd);
        if (val !== '' && !isTemplateOnly(val, false) && (isSensitiveQueryKey(key) || looksLikeKnownToken(val))) {
          const safeKey = escapeControl(key);
          const baseVarName = sanitizeVarName(key, 'URL');
          const description = `URL query parameter "${safeKey}"`;
          pieces.push(rawUrl.slice(cursor, valStart));
          const slotIndex = pieces.length;
          pieces.push(val);
          cursor = paramEnd;
          if (collectTemplateVars(val).length === 0) {
            foundAny = true;
            sites.push({
              serverId,
              sourcePath,
              location,
              baseVarName,
              value: val,
              flagged: true,
              description,
              apply: (varName) => {
                pieces[slotIndex] = `\${${varName}}`;
                onChange(pieces.join(''));
              },
            });
          } else if (
            extractMixedValue(
              val,
              {
                serverId,
                sourcePath,
                location,
                baseVarName,
                flagged: true,
                description,
                allowAuthScheme: false,
                allowKeyValueList: false,
              },
              sites,
              (nextVal) => {
                pieces[slotIndex] = nextVal;
                onChange(pieces.join(''));
              },
            )
          ) {
            foundAny = true;
          }
        }
      }
      paramStart = paramEnd + 1;
    }
  }

  if (foundAny) {
    pieces.push(rawUrl.slice(cursor));
    onChange(pieces.join(''));
  }
  return foundAny;
}

function scanHeaderArg(
  rawHeader: string,
  prefix: string,
  serverId: string,
  sourcePath: string,
  sites: ExtractionSite[],
  onChange: (nextArg: string) => void,
): boolean {
  const colonIndex = rawHeader.indexOf(':');
  if (colonIndex <= 0) return false;
  const headerName = rawHeader.slice(0, colonIndex).trim();
  const rest = rawHeader.slice(colonIndex + 1);
  const leadingSpace = /^\s*/.exec(rest)?.[0] ?? '';
  const headerValue = rest.slice(leadingSpace.length);
  if (headerValue === '' || isTemplateOnly(headerValue, true)) return false;

  const hasAuthSchemeMixed = collectTemplateVars(headerValue).length > 0 && /^(?:Bearer|Basic)\s+\S/i.test(headerValue);
  const sensitive =
    SENSITIVE_HEADER_NAMES.has(headerName.toLowerCase()) ||
    isSensitiveFlag(headerName) ||
    looksLikeKnownToken(headerValue) ||
    BEARER_LITERAL.test(headerValue) ||
    BASIC_LITERAL.test(headerValue) ||
    hasAuthSchemeMixed;
  if (!sensitive) return false;

  const safeHeaderName = escapeControl(headerName);
  const description = `credential in header argument "${safeHeaderName}"`;

  if (collectTemplateVars(headerValue).length > 0) {
    return extractMixedValue(
      headerValue,
      {
        serverId,
        sourcePath,
        location: 'arg',
        baseVarName: sanitizeVarName(headerName, 'HEADER'),
        flagged: true,
        description,
        allowAuthScheme: true,
        allowKeyValueList: true,
      },
      sites,
      (nextVal) => {
        onChange(`${prefix}${headerName}:${leadingSpace}${nextVal}`);
      },
    );
  }

  const bearer = BEARER_LITERAL.exec(headerValue);
  if (bearer?.[1] !== undefined && bearer[2] !== undefined) {
    const scheme = bearer[1];
    const token = bearer[2];
    sites.push({
      serverId,
      sourcePath,
      location: 'arg',
      baseVarName:
        headerName.toLowerCase() === 'authorization' ? 'AUTHORIZATION_TOKEN' : sanitizeVarName(headerName, 'HEADER'),
      value: token,
      flagged: true,
      description,
      apply: (varName) => {
        onChange(`${prefix}${headerName}:${leadingSpace}${scheme} \${${varName}}`);
      },
    });
    return true;
  }

  const basic = BASIC_LITERAL.exec(headerValue);
  if (basic?.[1] !== undefined && basic[2] !== undefined) {
    const scheme = basic[1];
    const token = basic[2];
    sites.push({
      serverId,
      sourcePath,
      location: 'arg',
      baseVarName:
        headerName.toLowerCase() === 'authorization' ? 'AUTHORIZATION_TOKEN' : sanitizeVarName(headerName, 'HEADER'),
      value: token,
      flagged: true,
      description,
      apply: (varName) => {
        onChange(`${prefix}${headerName}:${leadingSpace}${scheme} \${${varName}}`);
      },
    });
    return true;
  }

  sites.push({
    serverId,
    sourcePath,
    location: 'arg',
    baseVarName: sanitizeVarName(headerName, 'HEADER'),
    value: headerValue,
    flagged: true,
    description,
    apply: (varName) => {
      onChange(`${prefix}${headerName}:${leadingSpace}\${${varName}}`);
    },
  });
  return true;
}

function scanEnvAssignmentArg(
  rawAssignment: string,
  prefix: string,
  serverId: string,
  sourcePath: string,
  sites: ExtractionSite[],
  onChange: (nextArg: string) => void,
): boolean {
  const eqIndex = rawAssignment.indexOf('=');
  if (eqIndex <= 0) return false;
  const name = rawAssignment.slice(0, eqIndex);
  const val = rawAssignment.slice(eqIndex + 1);
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return false;
  if (val === '' || isTemplateOnly(val, true)) return false;
  if (!SENSITIVE_ENV_KEY_PATTERN.test(name) && !looksLikeKnownToken(val)) return false;

  const baseVarName = sanitizeVarName(name, 'ARG');
  const description = `credential in argument "${escapeControl(name)}=..."`;

  if (collectTemplateVars(val).length > 0) {
    return extractMixedValue(
      val,
      {
        serverId,
        sourcePath,
        location: 'arg',
        baseVarName,
        flagged: true,
        description,
        allowAuthScheme: true,
        allowKeyValueList: true,
      },
      sites,
      (nextVal) => {
        onChange(`${prefix}${name}=${nextVal}`);
      },
    );
  }

  sites.push({
    serverId,
    sourcePath,
    location: 'arg',
    baseVarName,
    value: val,
    flagged: true,
    description,
    apply: (varName) => {
      onChange(`${prefix}${name}=\${${varName}}`);
    },
  });
  return true;
}

function scanArgs(
  args: string[],
  serverId: string,
  sourcePath: string,
  sites: ExtractionSite[],
  existingVarsByServer: Map<string, Set<string>>,
): void {
  const serverVars = existingVarsByServer.get(serverId) ?? new Set<string>();
  existingVarsByServer.set(serverId, serverVars);

  for (let i = 0; i < args.length; i += 1) {
    const rawArg = normalizeEnvSyntax(args[i] ?? '');
    args[i] = rawArg;
    for (const v of collectTemplateVars(rawArg)) serverVars.add(v);

    const prev = i > 0 ? args[i - 1] : undefined;

    // 1. Value following `-H` / `--header`
    if (prev === '-H' || prev === '--header') {
      const idx = i;
      if (
        scanHeaderArg(rawArg, '', serverId, sourcePath, sites, (next) => {
          args[idx] = next;
        })
      ) {
        continue;
      }
    }

    // 2. Value following `-e` / `--env`
    if (prev === '-e' || prev === '--env') {
      const idx = i;
      if (
        scanEnvAssignmentArg(rawArg, '', serverId, sourcePath, sites, (next) => {
          args[idx] = next;
        })
      ) {
        continue;
      }
    }

    // 3. Value following a credential flag (e.g. `--token <value>`, `--github-token <value>`)
    if (prev !== undefined) {
      const prevFlagMatch = /^--([A-Za-z0-9_-]+)$/.exec(prev);
      if (
        prevFlagMatch?.[1] !== undefined &&
        isSensitiveFlag(prevFlagMatch[1]) &&
        !rawArg.startsWith('-') &&
        rawArg !== '' &&
        !isTemplateOnly(rawArg, true)
      ) {
        const idx = i;
        const flagName = prevFlagMatch[1];
        const description = `credential passed to --${escapeControl(flagName)}`;
        if (collectTemplateVars(rawArg).length > 0) {
          if (
            extractMixedValue(
              rawArg,
              {
                serverId,
                sourcePath,
                location: 'arg',
                baseVarName: sanitizeVarName(flagName, 'ARG'),
                flagged: true,
                description,
                allowAuthScheme: true,
                allowKeyValueList: false,
              },
              sites,
              (next) => {
                args[idx] = next;
              },
            )
          ) {
            continue;
          }
        }
        const bearer = BEARER_LITERAL.exec(rawArg);
        if (bearer?.[1] !== undefined && bearer[2] !== undefined) {
          const scheme = bearer[1];
          const token = bearer[2];
          sites.push({
            serverId,
            sourcePath,
            location: 'arg',
            baseVarName: sanitizeVarName(flagName, 'ARG'),
            value: token,
            flagged: true,
            description,
            apply: (varName) => {
              args[idx] = `${scheme} \${${varName}}`;
            },
          });
          continue;
        }
        sites.push({
          serverId,
          sourcePath,
          location: 'arg',
          baseVarName: sanitizeVarName(flagName, 'ARG'),
          value: rawArg,
          flagged: true,
          description,
          apply: (varName) => {
            args[idx] = `\${${varName}}`;
          },
        });
        continue;
      }
    }

    // 4. Inline flag assignment: `--flag=value` or `-H=Header: value` or `-e=KEY=VAL`
    const inlineFlag = /^(--?([A-Za-z0-9_-]+)=)([\s\S]*)$/.exec(rawArg);
    if (inlineFlag?.[1] !== undefined && inlineFlag[2] !== undefined && inlineFlag[3] !== undefined) {
      const flagPrefix = inlineFlag[1];
      const flagName = inlineFlag[2];
      const flagValue = inlineFlag[3];
      const idx = i;

      if (flagName === 'header' || flagPrefix === '-H=') {
        if (
          scanHeaderArg(flagValue, flagPrefix, serverId, sourcePath, sites, (next) => {
            args[idx] = next;
          })
        ) {
          continue;
        }
      }
      if (flagName === 'env' || flagPrefix === '-e=') {
        if (
          scanEnvAssignmentArg(flagValue, flagPrefix, serverId, sourcePath, sites, (next) => {
            args[idx] = next;
          })
        ) {
          continue;
        }
      }
      if (isSensitiveFlag(flagName) && flagValue !== '' && !isTemplateOnly(flagValue, true)) {
        const description = `credential in ${escapeControl(flagPrefix)}...`;
        if (collectTemplateVars(flagValue).length > 0) {
          if (
            extractMixedValue(
              flagValue,
              {
                serverId,
                sourcePath,
                location: 'arg',
                baseVarName: sanitizeVarName(flagName, 'ARG'),
                flagged: true,
                description,
                allowAuthScheme: true,
                allowKeyValueList: false,
              },
              sites,
              (next) => {
                args[idx] = `${flagPrefix}${next}`;
              },
            )
          ) {
            continue;
          }
        }
        const bearer = BEARER_LITERAL.exec(flagValue);
        if (bearer?.[1] !== undefined && bearer[2] !== undefined) {
          const scheme = bearer[1];
          const token = bearer[2];
          sites.push({
            serverId,
            sourcePath,
            location: 'arg',
            baseVarName: sanitizeVarName(flagName, 'ARG'),
            value: token,
            flagged: true,
            description,
            apply: (varName) => {
              args[idx] = `${flagPrefix}${scheme} \${${varName}}`;
            },
          });
          continue;
        }
        sites.push({
          serverId,
          sourcePath,
          location: 'arg',
          baseVarName: sanitizeVarName(flagName, 'ARG'),
          value: flagValue,
          flagged: true,
          description,
          apply: (varName) => {
            args[idx] = `${flagPrefix}\${${varName}}`;
          },
        });
        continue;
      }
      if (
        flagValue.includes('://') &&
        scanUrlCredentials(flagValue, serverId, sourcePath, 'arg', sites, (nextUrl) => {
          args[idx] = `${flagPrefix}${nextUrl}`;
        })
      ) {
        continue;
      }
      if (looksLikeKnownToken(flagValue)) {
        sites.push({
          serverId,
          sourcePath,
          location: 'arg',
          baseVarName: sanitizeVarName(flagName, 'ARG'),
          value: flagValue,
          flagged: true,
          description: `credential token in ${escapeControl(flagPrefix)}...`,
          apply: (varName) => {
            args[idx] = `${flagPrefix}\${${varName}}`;
          },
        });
        continue;
      }
      continue;
    }

    // 5. Standalone URL inside an argument (e.g. database connection string)
    if (rawArg.includes('://')) {
      const idx = i;
      if (
        scanUrlCredentials(rawArg, serverId, sourcePath, 'arg', sites, (nextUrl) => {
          args[idx] = nextUrl;
        })
      ) {
        continue;
      }
    }

    // 6. Standalone `Bearer <token>` or `Basic <credentials>` (pure literal or mixed)
    if (
      collectTemplateVars(rawArg).length > 0 &&
      /^(?:Bearer|Basic)\s+\S/i.test(rawArg) &&
      !isTemplateOnly(rawArg, true)
    ) {
      const idx = i;
      const isBearer = /^Bearer\s/i.test(rawArg);
      if (
        extractMixedValue(
          rawArg,
          {
            serverId,
            sourcePath,
            location: 'arg',
            baseVarName: isBearer ? 'BEARER_TOKEN' : 'BASIC_AUTH',
            flagged: true,
            description: isBearer ? 'Bearer token in arguments' : 'Basic auth credential in arguments',
            allowAuthScheme: true,
            allowKeyValueList: false,
          },
          sites,
          (next) => {
            args[idx] = next;
          },
        )
      ) {
        continue;
      }
    }

    const standaloneBearer = BEARER_LITERAL.exec(rawArg);
    if (
      standaloneBearer?.[1] !== undefined &&
      standaloneBearer[2] !== undefined &&
      collectTemplateVars(standaloneBearer[2]).length === 0
    ) {
      const idx = i;
      const scheme = standaloneBearer[1];
      const token = standaloneBearer[2];
      sites.push({
        serverId,
        sourcePath,
        location: 'arg',
        baseVarName: 'BEARER_TOKEN',
        value: token,
        flagged: true,
        description: 'Bearer token in arguments',
        apply: (varName) => {
          args[idx] = `${scheme} \${${varName}}`;
        },
      });
      continue;
    }

    const standaloneBasic = BASIC_LITERAL.exec(rawArg);
    if (
      standaloneBasic?.[1] !== undefined &&
      standaloneBasic[2] !== undefined &&
      collectTemplateVars(standaloneBasic[2]).length === 0
    ) {
      const idx = i;
      const scheme = standaloneBasic[1];
      const token = standaloneBasic[2];
      sites.push({
        serverId,
        sourcePath,
        location: 'arg',
        baseVarName: 'BASIC_AUTH',
        value: token,
        flagged: true,
        description: 'Basic auth credential in arguments',
        apply: (varName) => {
          args[idx] = `${scheme} \${${varName}}`;
        },
      });
      continue;
    }

    // 7. Bare `KEY=VALUE` credential assignment
    {
      const idx = i;
      if (
        scanEnvAssignmentArg(rawArg, '', serverId, sourcePath, sites, (next) => {
          args[idx] = next;
        })
      ) {
        continue;
      }
    }

    // 8. Standalone known-format token
    if (looksLikeKnownToken(rawArg)) {
      const idx = i;
      sites.push({
        serverId,
        sourcePath,
        location: 'arg',
        baseVarName: 'API_TOKEN',
        value: rawArg,
        flagged: true,
        description: 'credential-like token in arguments',
        apply: (varName) => {
          args[idx] = `\${${varName}}`;
        },
      });
    }
  }
}

/**
 * Extracts all literal env/header values and credential-like arg/URL literals
 * from imported servers so generated YAML never contains literal secrets.
 */
export function extractSecrets(entries: readonly ImportedServerEntry[]): SecretExtractionResult {
  const sites: ExtractionSite[] = [];
  const existingVarsByServer = new Map<string, Set<string>>();

  // Mutable working copies built in pass 1, frozen after pass 2.
  const working: {
    readonly entry: ImportedServerEntry;
    server: ImportedServer;
  }[] = [];

  for (const entry of entries) {
    const serverVars = new Set<string>();
    existingVarsByServer.set(entry.id, serverVars);

    if (entry.server.transport === 'stdio') {
      const args = [...entry.server.args];
      const env: Record<string, string> = {};

      for (const [key, rawVal] of Object.entries(entry.server.env)) {
        const val = normalizeEnvSyntax(rawVal);
        for (const v of collectTemplateVars(val)) serverVars.add(v);

        if (isTemplateOnly(val, false)) {
          env[key] = val;
          continue;
        }
        if (collectTemplateVars(val).length > 0) {
          env[key] = val;
          extractMixedValue(
            val,
            {
              serverId: entry.id,
              sourcePath: entry.sourcePath,
              location: 'env',
              baseVarName: sanitizeVarName(key, 'ENV'),
              flagged: false,
              description: `environment variable "${escapeControl(key)}"`,
              allowAuthScheme: false,
              allowKeyValueList: true,
            },
            sites,
            (nextVal) => {
              env[key] = nextVal;
            },
          );
          continue;
        }

        // Pure literal env value: always extract to ${NAME}.
        env[key] = val;
        sites.push({
          serverId: entry.id,
          sourcePath: entry.sourcePath,
          location: 'env',
          baseVarName: sanitizeVarName(key, 'ENV'),
          value: val,
          flagged: false,
          description: `environment variable "${escapeControl(key)}"`,
          apply: (varName) => {
            env[key] = `\${${varName}}`;
          },
        });
      }

      scanArgs(args, entry.id, entry.sourcePath, sites, existingVarsByServer);
      working.push({
        entry,
        server: {
          transport: 'stdio',
          command: entry.server.command,
          args,
          env,
        },
      });
    } else {
      const url = normalizeEnvSyntax(entry.server.url);
      for (const v of collectTemplateVars(url)) serverVars.add(v);

      const headers: Record<string, string> = {};
      const httpBox: { url: string } = { url };

      scanUrlCredentials(url, entry.id, entry.sourcePath, 'url', sites, (nextUrl) => {
        httpBox.url = nextUrl;
      });

      for (const [headerName, rawVal] of Object.entries(entry.server.headers)) {
        const val = normalizeEnvSyntax(rawVal);
        for (const v of collectTemplateVars(val)) serverVars.add(v);

        if (isTemplateOnly(val, true)) {
          headers[headerName] = val;
          continue;
        }
        if (collectTemplateVars(val).length > 0) {
          headers[headerName] = val;
          extractMixedValue(
            val,
            {
              serverId: entry.id,
              sourcePath: entry.sourcePath,
              location: 'header',
              baseVarName: sanitizeVarName(headerName, 'HEADER'),
              flagged: false,
              description: `header "${escapeControl(headerName)}"`,
              allowAuthScheme: true,
              allowKeyValueList: true,
            },
            sites,
            (nextVal) => {
              headers[headerName] = nextVal;
            },
          );
          continue;
        }

        // Pure literal header value: always extract to ${NAME}.
        headers[headerName] = val;
        const bearer = headerName.toLowerCase() === 'authorization' ? BEARER_LITERAL.exec(val) : null;
        if (bearer?.[1] !== undefined && bearer[2] !== undefined) {
          const scheme = bearer[1];
          const token = bearer[2];
          sites.push({
            serverId: entry.id,
            sourcePath: entry.sourcePath,
            location: 'header',
            baseVarName: 'AUTHORIZATION_TOKEN',
            value: token,
            flagged: false,
            description: 'Authorization header token',
            apply: (varName) => {
              headers[headerName] = `${scheme} \${${varName}}`;
            },
          });
        } else {
          sites.push({
            serverId: entry.id,
            sourcePath: entry.sourcePath,
            location: 'header',
            baseVarName: sanitizeVarName(headerName, 'HEADER'),
            value: val,
            flagged: false,
            description: `header "${escapeControl(headerName)}"`,
            apply: (varName) => {
              headers[headerName] = `\${${varName}}`;
            },
          });
        }
      }

      working.push({
        entry,
        get server(): ImportedServer {
          return {
            transport: 'http',
            url: httpBox.url,
            headers,
            hasOAuthSettings: entry.server.transport === 'http' ? entry.server.hasOAuthSettings : false,
          };
        },
      });
    }
  }

  // Pass 2: Resolve variable name collisions across all servers and existing `${VAR}` references.
  const allExistingVars = new Set<string>();
  for (const vars of existingVarsByServer.values()) {
    for (const v of vars) allExistingVars.add(v);
  }

  const byBase = new Map<string, ExtractionSite[]>();
  for (const site of sites) {
    const list = byBase.get(site.baseVarName) ?? [];
    list.push(site);
    byBase.set(site.baseVarName, list);
  }

  const baseNeedsPrefix = new Set<string>();
  for (const [baseName, group] of byBase.entries()) {
    const distinctValues = new Set(group.map((site) => site.value));
    if (distinctValues.size > 1 || allExistingVars.has(baseName)) {
      baseNeedsPrefix.add(baseName);
    }
  }

  const assignedValues = new Map<string, string>();
  const assignedSources = new Map<string, Set<string>>();
  const flagged: FlaggedCredential[] = [];

  for (const site of sites) {
    const candidateBase = baseNeedsPrefix.has(site.baseVarName)
      ? `${serverPrefix(site.serverId)}_${site.baseVarName}`
      : site.baseVarName;

    let finalName = candidateBase;
    let suffix = 2;
    while (
      allExistingVars.has(finalName) ||
      (assignedValues.has(finalName) && assignedValues.get(finalName) !== site.value)
    ) {
      finalName = `${candidateBase}_${String(suffix)}`;
      suffix += 1;
    }

    assignedValues.set(finalName, site.value);
    const sources = assignedSources.get(finalName) ?? new Set<string>();
    sources.add(site.sourcePath);
    assignedSources.set(finalName, sources);
    site.apply(finalName);

    if (site.flagged) {
      flagged.push({
        serverId: site.serverId,
        location: site.location === 'url' ? 'url' : 'arg',
        varName: finalName,
        description: site.description,
      });
    }
  }

  const extractedVarNames = [...assignedValues.keys()].sort();
  const extractedEnv: Record<string, string> = {};
  const extractedVarSources: Record<string, readonly string[]> = {};
  for (const name of extractedVarNames) {
    const val = assignedValues.get(name);
    if (val !== undefined) extractedEnv[name] = val;
    const sources = assignedSources.get(name);
    if (sources !== undefined) extractedVarSources[name] = [...sources].sort();
  }

  const allVars = new Set<string>(extractedVarNames);
  for (const v of allExistingVars) allVars.add(v);
  const requiredVars = [...allVars].sort();

  const servers: ImportedServerEntry[] = working.map((item) => ({
    ...item.entry,
    server: item.server,
  }));

  return {
    servers,
    extractedEnv,
    extractedVarSources,
    requiredVars,
    extractedVarNames,
    flagged,
  };
}
