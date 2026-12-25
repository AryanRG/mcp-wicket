/**
 * Parsed URL validator (design 6.6). Pure policy logic using the global WHATWG URL parser.
 * Checks raw text before parsing so hidden whitespace, control characters, empty authorities,
 * credentials, backslashes and percent-encoded hosts are always unclear.
 */
import type { UrlCheck } from '../../contracts/config.js';
import { isUnclearText } from '../fold.js';
import type { Polarity, Verdict } from '../operators.js';
import { withinInputLimit } from '../safe-regex.js';

const WEB_SCHEMES: ReadonlySet<string> = new Set(['http', 'https', 'ws', 'wss']);
const DEFAULT_GRANT_SCHEMES: readonly string[] = ['https'];
const DEFAULT_PORTS: Readonly<Record<string, number>> = {
  http: 80,
  ws: 80,
  https: 443,
  wss: 443,
};

/** 0x00-0x20 (includes space, tab, LF, CR), 0x7F-0x9F, or backslash anywhere in the raw URL. */
const RAW_FORBIDDEN = /[\p{Cc} \\]/u;
const CONFIGURED_HOST_FORBIDDEN = /[/?#@%]/;
const SCHEME_PREFIX = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//;
const PORT_SUFFIX = /^:\d*$/;
const IPV4_CANONICAL = /^\d+\.\d+\.\d+\.\d+$/;
const HEX_GROUP = /^[0-9a-f]{1,4}$/;

type CompiledHost =
  { readonly wildcard: true; readonly suffix: string } | { readonly wildcard: false; readonly exact: string };

const hostCache = new WeakMap<UrlCheck, readonly CompiledHost[] | null>();

/** Shared by config loading and runtime checks, including canonical IP restrictions. */
export function normalizeConfiguredHost(configured: string): string | undefined {
  if (
    configured === '' ||
    !withinInputLimit(configured) ||
    isUnclearText(configured) ||
    RAW_FORBIDDEN.test(configured)
  ) {
    return undefined;
  }
  const wildcard = configured.startsWith('*.');
  const host = wildcard ? configured.slice(2) : configured;
  if (host === '' || host.includes('*') || CONFIGURED_HOST_FORBIDDEN.test(host)) return undefined;
  if (host.startsWith('[')) {
    if (!host.endsWith(']')) return undefined;
  } else if (host.includes(':')) {
    return undefined;
  }
  let url: URL;
  try {
    url = new URL(`https://${host}/`);
  } catch {
    return undefined;
  }
  if (
    url.port !== '' ||
    url.username !== '' ||
    url.password !== '' ||
    url.pathname !== '/' ||
    url.search !== '' ||
    url.hash !== ''
  ) {
    return undefined;
  }
  const parsed = url.hostname;
  if (parsed === '' || parsed.includes('*') || (!parsed.startsWith('[') && parsed.split('.').includes(''))) {
    return undefined;
  }
  const isIpv6 = parsed.startsWith('[') && parsed.endsWith(']');
  const isIpv4 = !isIpv6 && IPV4_CANONICAL.test(parsed);
  if (isIpv6 || isIpv4) {
    if (wildcard || parsed !== host) return undefined;
    if (isIpv6 && isEmbeddedIpv4Address(parsed)) return undefined;
    return parsed;
  }
  const normalized = wildcard ? `*.${parsed}` : parsed;
  return withinInputLimit(normalized) ? normalized : undefined;
}

function compiledHostsFor(check: UrlCheck): readonly CompiledHost[] | undefined {
  if (check.hosts === undefined) return [];
  const cached = hostCache.get(check);
  if (cached !== undefined) return cached ?? undefined;
  const compiled: CompiledHost[] = [];
  for (const host of check.hosts) {
    const normalized = normalizeConfiguredHost(host);
    if (normalized === undefined) {
      hostCache.set(check, null);
      return undefined;
    }
    compiled.push(
      normalized.startsWith('*.')
        ? { wildcard: true, suffix: normalized.slice(1) }
        : { wildcard: false, exact: normalized },
    );
  }
  hostCache.set(check, compiled);
  return compiled;
}

/**
 * Parses a canonical bracketed IPv6 hostname (from WHATWG URL) into eight 16-bit hextets.
 * Returns undefined if the string is not a valid IPv6 literal.
 */
function parseIpv6Groups(
  bracketed: string,
): readonly [number, number, number, number, number, number, number, number] | undefined {
  if (!bracketed.startsWith('[') || !bracketed.endsWith(']')) return undefined;
  const inner = bracketed.slice(1, -1);
  if (inner === '') return undefined;
  const parts = inner.split('::');
  if (parts.length > 2) return undefined;

  const parseSide = (side: string): number[] | undefined => {
    if (side === '') return [];
    const tokens = side.split(':');
    const values: number[] = [];
    for (const token of tokens) {
      if (!HEX_GROUP.test(token)) return undefined;
      values.push(Number.parseInt(token, 16));
    }
    return values;
  };

  const left = parseSide(parts[0] ?? '');
  if (left === undefined) return undefined;
  let groups: number[];
  if (parts.length === 1) {
    if (left.length !== 8) return undefined;
    groups = left;
  } else {
    const right = parseSide(parts[1] ?? '');
    if (right === undefined) return undefined;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return undefined;
    groups = [...left, ...Array.from<number>({ length: missing }).fill(0), ...right];
  }
  if (groups.length !== 8) return undefined;
  return groups as unknown as readonly [number, number, number, number, number, number, number, number];
}

/**
 * True for IPv6 addresses that embed an IPv4 address (design 6.6):
 * IPv4-mapped (::ffff:0:0/96), IPv4-translated (::ffff:0:0:0/96), IPv4-compatible (::/96 other
 * than :: and ::1), NAT64 (64:ff9b::/96 and 64:ff9b:1::/48), and 6to4 (2002::/16).
 */
function isEmbeddedIpv4Address(bracketed: string): boolean {
  const groups = parseIpv6Groups(bracketed);
  if (groups === undefined) return true;
  const [h0, h1, h2, h3, h4, h5, h6, h7] = groups;
  const zeroLead4 = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0;
  // IPv4-mapped (::ffff:0:0/96)
  if (zeroLead4 && h4 === 0 && h5 === 0xffff) return true;
  // IPv4-translated (::ffff:0:0:0/96, RFC 2765)
  if (zeroLead4 && h4 === 0xffff && h5 === 0) return true;
  // IPv4-compatible (::/96), excluding :: (unspecified) and ::1 (loopback)
  if (zeroLead4 && h4 === 0 && h5 === 0 && !(h6 === 0 && (h7 === 0 || h7 === 1))) return true;
  // NAT64 (64:ff9b::/96 well-known prefix and 64:ff9b:1::/48 local-use prefix)
  if (h0 === 0x0064 && h1 === 0xff9b && ((h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) || h2 === 0x0001)) {
    return true;
  }
  // 6to4 (2002::/16)
  if (h0 === 0x2002) return true;
  return false;
}

function extractRawHost(value: string): string | undefined {
  if (!withinInputLimit(value) || isUnclearText(value) || RAW_FORBIDDEN.test(value)) return undefined;
  const match = SCHEME_PREFIX.exec(value);
  if (match === null) return undefined;
  const afterSlashes = value.slice(match[0].length);
  const end = afterSlashes.search(/[/?#]/);
  const authority = end === -1 ? afterSlashes : afterSlashes.slice(0, end);
  if (authority.length === 0 || authority.includes('@') || authority.includes('%')) return undefined;

  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close === -1) return undefined;
    const rawHost = authority.slice(0, close + 1);
    const rest = authority.slice(close + 1);
    if (rest !== '' && !PORT_SUFFIX.test(rest)) return undefined;
    return rawHost;
  }
  if (authority.includes('[') || authority.includes(']')) return undefined;
  const colon = authority.indexOf(':');
  const rawHost = colon === -1 ? authority : authority.slice(0, colon);
  const rest = colon === -1 ? '' : authority.slice(colon);
  if (rawHost.length === 0 || (rest !== '' && !PORT_SUFFIX.test(rest))) return undefined;
  return rawHost;
}

function matchesHost(host: string, isIp: boolean, compiled: readonly CompiledHost[]): boolean {
  for (const entry of compiled) {
    if (entry.wildcard) {
      if (!isIp && host.endsWith(entry.suffix) && host.length > entry.suffix.length) return true;
    } else if (host === entry.exact) {
      return true;
    }
  }
  return false;
}

/** Validates one URL value against a UrlCheck for the given rule polarity (design 6.6). */
export function validateUrl(value: string, check: UrlCheck, polarity: Polarity): Verdict {
  if (check.schemes === undefined && check.hosts === undefined && check.ports === undefined) return 'unclear';
  const compiledHosts = compiledHostsFor(check);
  if (compiledHosts === undefined) return 'unclear';

  const rawHost = extractRawHost(value);
  if (rawHost === undefined) return 'unclear';

  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return 'unclear';
  }
  if (parsed.username !== '' || parsed.password !== '') return 'unclear';

  const scheme = parsed.protocol.endsWith(':') ? parsed.protocol.slice(0, -1) : parsed.protocol;
  const effectiveSchemes = check.schemes ?? (polarity === 'grant' ? DEFAULT_GRANT_SCHEMES : undefined);
  // Schemes are compared first: an unlisted scheme never matches, whatever the host is (design 6.6).
  if (effectiveSchemes !== undefined && !effectiveSchemes.includes(scheme)) return 'fail';
  if (polarity === 'grant' && !WEB_SCHEMES.has(scheme)) return 'unclear';
  if ((check.hosts !== undefined || check.ports !== undefined) && !WEB_SCHEMES.has(scheme)) return 'unclear';

  const host = parsed.hostname;
  if (host === '' || host.endsWith('.')) return 'unclear';
  if (parsed.port === '0') return 'unclear';

  const isIpv6 = host.startsWith('[') && host.endsWith(']');
  const isIpv4 = !isIpv6 && IPV4_CANONICAL.test(host);
  if (!isIpv6 && host.split('.').includes('')) return 'unclear';
  if (isIpv4 && rawHost !== host) return 'unclear';
  if (isIpv6 && isEmbeddedIpv4Address(host)) return 'unclear';

  if (check.hosts !== undefined && !matchesHost(host, isIpv4 || isIpv6, compiledHosts)) return 'fail';

  const defaultPort = DEFAULT_PORTS[scheme];
  if (check.ports !== undefined && check.ports !== 'any') {
    const port = parsed.port === '' ? defaultPort : Number(parsed.port);
    if (port === undefined || !Number.isInteger(port) || port < 1 || port > 65_535) return 'unclear';
    if (!check.ports.includes(port)) return 'fail';
  } else if (check.ports === undefined && polarity === 'grant') {
    if (defaultPort === undefined) return 'unclear';
    const port = parsed.port === '' ? defaultPort : Number(parsed.port);
    if (port !== defaultPort) return 'fail';
  }

  return 'pass';
}

/** Builds the ConditionValidators['url'] hook. */
export function createUrlValidator(): (value: string, check: UrlCheck, polarity: Polarity) => Verdict {
  return validateUrl;
}
