/**
 * Secret extraction for `mcp-wicket init` (design 4.4).
 *
 * Rules:
 * 1. Existing `${VAR}` / `${VAR:-default}` references are preserved.
 * 2. Every literal `env` and header value becomes a `${NAME}` reference.
 * 3. Literals that look like credentials in `args` or URLs are replaced and flagged.
 * 4. If two servers use the same variable name with different values, names are
 *    prefixed with the server ID.
 * 5. Extracted literal values are returned separately for `--install` and are never
 *    embedded in generated YAML or printed in dry-run output.
 */
import type { ImportedServer, ImportedServerEntry } from './json.js';

const PURE_TEMPLATE = /^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}$/;
const ANY_TEMPLATE = /\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}/g;
const ENV_PREFIX_TEMPLATE = /\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}/g;
const BEARER_TEMPLATE = /^(Bearer|Basic|Token)\s+\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}$/i;
const BEARER_LITERAL = /^(Bearer)\s+(\S+)$/i;
const BASIC_LITERAL = /^(Basic)\s+([A-Za-z0-9+/=_-]{8,})$/i;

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
  /** Sorted list of all variable names required (extracted + preserved references). Names only. */
  readonly requiredVars: readonly string[];
  /** Sorted list of variable names created from literal extraction. Names only. */
  readonly extractedVarNames: readonly string[];
  /** Credentials detected and extracted from args or URLs. Contains no secret values. */
  readonly flagged: readonly FlaggedCredential[];
}

interface ExtractionSite {
  readonly serverId: string;
  readonly location: 'env' | 'header' | 'arg' | 'url';
  readonly baseVarName: string;
  readonly value: string;
  readonly flagged: boolean;
  readonly description: string;
  readonly apply: (finalVarName: string) => void;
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
  return SENSITIVE_FLAG_NAMES.has(name.toLowerCase());
}

/**
 * Replaces URL userinfo passwords and credential-like query parameter values
 * without re-encoding `${VAR}` placeholders.
 */
function scanUrlCredentials(
  rawUrl: string,
  serverId: string,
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
      if (password !== '' && !isPureTemplate(password) && collectTemplateVars(password).length === 0) {
        pieces.push(rawUrl.slice(cursor, passwordStart));
        const slotIndex = pieces.length;
        pieces.push(password);
        cursor = userinfoEnd;
        foundAny = true;
        sites.push({
          serverId,
          location,
          baseVarName: location === 'url' ? 'URL_PASSWORD' : 'ARG_URL_PASSWORD',
          value: password,
          flagged: true,
          description: 'URL userinfo password',
          apply: (varName) => {
            pieces[slotIndex] = `\${${varName}}`;
            onChange(pieces.join(''));
          },
        });
      }
    } else if (looksLikeKnownToken(userinfo)) {
      pieces.push(rawUrl.slice(cursor, userinfoStart));
      const slotIndex = pieces.length;
      pieces.push(userinfo);
      cursor = userinfoEnd;
      foundAny = true;
      sites.push({
        serverId,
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
        if (
          val !== '' &&
          !isPureTemplate(val) &&
          collectTemplateVars(val).length === 0 &&
          (SENSITIVE_QUERY_KEYS.has(key.toLowerCase()) || looksLikeKnownToken(val))
        ) {
          pieces.push(rawUrl.slice(cursor, valStart));
          const slotIndex = pieces.length;
          pieces.push(val);
          cursor = paramEnd;
          foundAny = true;
          sites.push({
            serverId,
            location,
            baseVarName: sanitizeVarName(key, 'URL'),
            value: val,
            flagged: true,
            description: `URL query parameter "${key}"`,
            apply: (varName) => {
              pieces[slotIndex] = `\${${varName}}`;
              onChange(pieces.join(''));
            },
          });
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
  sites: ExtractionSite[],
  onChange: (nextArg: string) => void,
): boolean {
  const colonIndex = rawHeader.indexOf(':');
  if (colonIndex <= 0) return false;
  const headerName = rawHeader.slice(0, colonIndex).trim();
  const rest = rawHeader.slice(colonIndex + 1);
  const leadingSpace = /^\s*/.exec(rest)?.[0] ?? '';
  const headerValue = rest.slice(leadingSpace.length);
  if (headerValue === '' || isPureTemplate(headerValue) || BEARER_TEMPLATE.test(headerValue)) return false;

  const sensitive = SENSITIVE_HEADER_NAMES.has(headerName.toLowerCase()) || looksLikeKnownToken(headerValue);
  if (!sensitive) return false;

  const bearer = BEARER_LITERAL.exec(headerValue);
  if (bearer?.[1] !== undefined && bearer[2] !== undefined && collectTemplateVars(bearer[2]).length === 0) {
    const scheme = bearer[1];
    const token = bearer[2];
    sites.push({
      serverId,
      location: 'arg',
      baseVarName:
        headerName.toLowerCase() === 'authorization' ? 'AUTHORIZATION_TOKEN' : sanitizeVarName(headerName, 'HEADER'),
      value: token,
      flagged: true,
      description: `credential in header argument "${headerName}"`,
      apply: (varName) => {
        onChange(`${prefix}${headerName}:${leadingSpace}${scheme} \${${varName}}`);
      },
    });
    return true;
  }

  if (collectTemplateVars(headerValue).length > 0) return false;
  sites.push({
    serverId,
    location: 'arg',
    baseVarName: sanitizeVarName(headerName, 'HEADER'),
    value: headerValue,
    flagged: true,
    description: `credential in header argument "${headerName}"`,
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
  sites: ExtractionSite[],
  onChange: (nextArg: string) => void,
): boolean {
  const eqIndex = rawAssignment.indexOf('=');
  if (eqIndex <= 0) return false;
  const name = rawAssignment.slice(0, eqIndex);
  const val = rawAssignment.slice(eqIndex + 1);
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return false;
  if (val === '' || isPureTemplate(val) || collectTemplateVars(val).length > 0) return false;
  if (!SENSITIVE_ENV_KEY_PATTERN.test(name) && !looksLikeKnownToken(val)) return false;

  sites.push({
    serverId,
    location: 'arg',
    baseVarName: sanitizeVarName(name, 'ARG'),
    value: val,
    flagged: true,
    description: `credential in argument "${name}=..."`,
    apply: (varName) => {
      onChange(`${prefix}${name}=\${${varName}}`);
    },
  });
  return true;
}

function scanArgs(
  args: string[],
  serverId: string,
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
        scanHeaderArg(rawArg, '', serverId, sites, (next) => {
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
        scanEnvAssignmentArg(rawArg, '', serverId, sites, (next) => {
          args[idx] = next;
        })
      ) {
        continue;
      }
    }

    // 3. Value following a credential flag (e.g. `--token <value>`, `--api-key <value>`)
    if (prev !== undefined) {
      const prevFlagMatch = /^--([A-Za-z0-9_-]+)$/.exec(prev);
      if (
        prevFlagMatch?.[1] !== undefined &&
        isSensitiveFlag(prevFlagMatch[1]) &&
        !rawArg.startsWith('-') &&
        rawArg !== '' &&
        !isPureTemplate(rawArg) &&
        !BEARER_TEMPLATE.test(rawArg)
      ) {
        const idx = i;
        const flagName = prevFlagMatch[1];
        const bearer = BEARER_LITERAL.exec(rawArg);
        if (bearer?.[1] !== undefined && bearer[2] !== undefined && collectTemplateVars(bearer[2]).length === 0) {
          const scheme = bearer[1];
          const token = bearer[2];
          sites.push({
            serverId,
            location: 'arg',
            baseVarName: sanitizeVarName(flagName, 'ARG'),
            value: token,
            flagged: true,
            description: `credential passed to --${flagName}`,
            apply: (varName) => {
              args[idx] = `${scheme} \${${varName}}`;
            },
          });
          continue;
        }
        if (collectTemplateVars(rawArg).length === 0) {
          sites.push({
            serverId,
            location: 'arg',
            baseVarName: sanitizeVarName(flagName, 'ARG'),
            value: rawArg,
            flagged: true,
            description: `credential passed to --${flagName}`,
            apply: (varName) => {
              args[idx] = `\${${varName}}`;
            },
          });
          continue;
        }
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
          scanHeaderArg(flagValue, flagPrefix, serverId, sites, (next) => {
            args[idx] = next;
          })
        ) {
          continue;
        }
      }
      if (flagName === 'env' || flagPrefix === '-e=') {
        if (
          scanEnvAssignmentArg(flagValue, flagPrefix, serverId, sites, (next) => {
            args[idx] = next;
          })
        ) {
          continue;
        }
      }
      if (
        isSensitiveFlag(flagName) &&
        flagValue !== '' &&
        !isPureTemplate(flagValue) &&
        !BEARER_TEMPLATE.test(flagValue)
      ) {
        const bearer = BEARER_LITERAL.exec(flagValue);
        if (bearer?.[1] !== undefined && bearer[2] !== undefined && collectTemplateVars(bearer[2]).length === 0) {
          const scheme = bearer[1];
          const token = bearer[2];
          sites.push({
            serverId,
            location: 'arg',
            baseVarName: sanitizeVarName(flagName, 'ARG'),
            value: token,
            flagged: true,
            description: `credential in ${flagPrefix}...`,
            apply: (varName) => {
              args[idx] = `${flagPrefix}${scheme} \${${varName}}`;
            },
          });
          continue;
        }
        if (collectTemplateVars(flagValue).length === 0) {
          sites.push({
            serverId,
            location: 'arg',
            baseVarName: sanitizeVarName(flagName, 'ARG'),
            value: flagValue,
            flagged: true,
            description: `credential in ${flagPrefix}...`,
            apply: (varName) => {
              args[idx] = `${flagPrefix}\${${varName}}`;
            },
          });
          continue;
        }
      }
      if (
        flagValue.includes('://') &&
        scanUrlCredentials(flagValue, serverId, 'arg', sites, (nextUrl) => {
          args[idx] = `${flagPrefix}${nextUrl}`;
        })
      ) {
        continue;
      }
      if (looksLikeKnownToken(flagValue)) {
        sites.push({
          serverId,
          location: 'arg',
          baseVarName: sanitizeVarName(flagName, 'ARG'),
          value: flagValue,
          flagged: true,
          description: `credential token in ${flagPrefix}...`,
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
        scanUrlCredentials(rawArg, serverId, 'arg', sites, (nextUrl) => {
          args[idx] = nextUrl;
        })
      ) {
        continue;
      }
    }

    // 6. Standalone `Bearer <token>` or `Basic <base64>`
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
        scanEnvAssignmentArg(rawArg, '', serverId, sites, (next) => {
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

        if (isPureTemplate(val)) {
          env[key] = val;
          continue;
        }
        if (collectTemplateVars(val).length > 0) {
          env[key] = val;
          if (val.includes('://')) {
            scanUrlCredentials(val, entry.id, 'url', sites, (nextUrl) => {
              env[key] = nextUrl;
            });
          }
          continue;
        }

        // Pure literal env value: always extract to ${NAME}.
        env[key] = val;
        sites.push({
          serverId: entry.id,
          location: 'env',
          baseVarName: sanitizeVarName(key, 'ENV'),
          value: val,
          flagged: false,
          description: `environment variable "${key}"`,
          apply: (varName) => {
            env[key] = `\${${varName}}`;
          },
        });
      }

      scanArgs(args, entry.id, sites, existingVarsByServer);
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

      scanUrlCredentials(url, entry.id, 'url', sites, (nextUrl) => {
        httpBox.url = nextUrl;
      });

      for (const [headerName, rawVal] of Object.entries(entry.server.headers)) {
        const val = normalizeEnvSyntax(rawVal);
        for (const v of collectTemplateVars(val)) serverVars.add(v);

        if (isPureTemplate(val) || BEARER_TEMPLATE.test(val)) {
          headers[headerName] = val;
          continue;
        }
        if (collectTemplateVars(val).length > 0) {
          headers[headerName] = val;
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
            location: 'header',
            baseVarName: 'AUTHORIZATION_TOKEN',
            value: token,
            flagged: false,
            description: `Authorization header token`,
            apply: (varName) => {
              headers[headerName] = `${scheme} \${${varName}}`;
            },
          });
        } else {
          sites.push({
            serverId: entry.id,
            location: 'header',
            baseVarName: sanitizeVarName(headerName, 'HEADER'),
            value: val,
            flagged: false,
            description: `header "${headerName}"`,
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

  // Pass 2: Resolve variable name collisions across servers (rule 6).
  // Group sites by baseVarName to check whether different values share a base name.
  const byBase = new Map<string, ExtractionSite[]>();
  for (const site of sites) {
    const list = byBase.get(site.baseVarName) ?? [];
    list.push(site);
    byBase.set(site.baseVarName, list);
  }

  const baseNeedsPrefix = new Set<string>();
  for (const [baseName, group] of byBase.entries()) {
    const distinctValues = new Set(group.map((site) => site.value));
    if (distinctValues.size > 1) {
      baseNeedsPrefix.add(baseName);
      continue;
    }
    // Also prefix if another server already uses this exact name as an external ${VAR} reference.
    const groupServers = new Set(group.map((site) => site.serverId));
    for (const [otherServer, otherVars] of existingVarsByServer.entries()) {
      if (!groupServers.has(otherServer) && otherVars.has(baseName)) {
        baseNeedsPrefix.add(baseName);
        break;
      }
    }
  }

  const assignedValues = new Map<string, string>();
  const flagged: FlaggedCredential[] = [];

  for (const site of sites) {
    const candidateBase = baseNeedsPrefix.has(site.baseVarName)
      ? `${serverPrefix(site.serverId)}_${site.baseVarName}`
      : site.baseVarName;

    let finalName = candidateBase;
    let suffix = 2;
    while (assignedValues.has(finalName) && assignedValues.get(finalName) !== site.value) {
      finalName = `${candidateBase}_${String(suffix)}`;
      suffix += 1;
    }

    assignedValues.set(finalName, site.value);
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
  for (const name of extractedVarNames) {
    const val = assignedValues.get(name);
    if (val !== undefined) extractedEnv[name] = val;
  }

  const allVars = new Set<string>(extractedVarNames);
  for (const vars of existingVarsByServer.values()) {
    for (const v of vars) allVars.add(v);
  }
  const requiredVars = [...allVars].sort();

  const servers: ImportedServerEntry[] = working.map((item) => ({
    ...item.entry,
    server: item.server,
  }));

  return {
    servers,
    extractedEnv,
    requiredVars,
    extractedVarNames,
    flagged,
  };
}
