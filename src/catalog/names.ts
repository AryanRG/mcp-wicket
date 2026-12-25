/**
 * Tool naming, canonical IDs, exposed name assignment, and collision handling
 * (docs/design.md section 5.3 and 5.4).
 *
 * Invariants:
 * - Tool names are matched strictly and never trimmed, lowercased, or normalized.
 * - Server IDs match ^[a-z][a-z0-9-]{0,23}$ and cannot be "wicket".
 * - Upstream tool names must match ^[A-Za-z0-9_.-]{1,128}$. Others are quarantined
 *   with reason "invalid_name" and never repaired.
 * - The "wicket_" exposed name prefix is reserved for wicket's own meta-tools.
 * - Exposed names are computed deterministically over sorted locked canonical IDs
 *   so new unapproved upstream tools never change an approved tool's exposed name.
 */
import { createHash } from 'node:crypto';

import type { SurfaceConfig } from '../contracts/config.js';
import type { CanonicalToolId } from '../contracts/types.js';

export const MAX_EXPOSED_NAME_LENGTH = 50;
export const HASHED_PREFIX_LENGTH = 41;
export const HASH_HEX_LENGTH = 8;
export const RESERVED_SERVER_ID = 'wicket';
export const RESERVED_EXPOSED_PREFIX = 'wicket_';

const SERVER_ID_PATTERN = /^(?!wicket$)[a-z][a-z0-9-]{0,23}$/;
const UPSTREAM_TOOL_NAME_PATTERN = /^[A-Za-z0-9_.-]{1,128}$/;

export interface ParsedCanonicalId {
  readonly server: string;
  readonly tool: string;
}

export type CanonicalIdResult =
  | { readonly ok: true; readonly id: CanonicalToolId }
  | { readonly ok: false; readonly reason: 'invalid_server' | 'invalid_name' };

export interface NameCollisionDiagnostic {
  readonly baseName: string;
  readonly canonicalIds: readonly CanonicalToolId[];
  readonly resolvedNames: Readonly<Record<string, string>>;
}

export interface ExposedNameAssignment {
  readonly canonicalToExposed: ReadonlyMap<CanonicalToolId, string>;
  readonly exposedToCanonical: ReadonlyMap<string, CanonicalToolId>;
  readonly collisions: readonly NameCollisionDiagnostic[];
}

/** Deterministic UTF-16 code-unit comparison (never localeCompare). */
export function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Checks whether a server ID is valid and not the reserved "wicket" prefix. */
export function isValidServerId(serverId: string): boolean {
  return SERVER_ID_PATTERN.test(serverId);
}

/** Checks whether an upstream tool name matches the exact ASCII allowlist. */
export function isValidToolName(toolName: string): boolean {
  return UPSTREAM_TOOL_NAME_PATTERN.test(toolName);
}

/** Checks whether a name falls into the reserved wicket_* namespace. */
export function isReservedExposedName(name: string): boolean {
  return name.startsWith(RESERVED_EXPOSED_PREFIX);
}

/**
 * Attempts to construct a branded CanonicalToolId from a server ID and upstream tool name.
 * Never trims, lowercases, or repairs invalid input.
 */
export function tryBuildCanonicalToolId(server: string, tool: string): CanonicalIdResult {
  if (!isValidServerId(server)) {
    return { ok: false, reason: 'invalid_server' };
  }
  if (!isValidToolName(tool)) {
    return { ok: false, reason: 'invalid_name' };
  }
  return { ok: true, id: `${server}.${tool}` as CanonicalToolId };
}

/**
 * Constructs a branded CanonicalToolId or throws if server or tool name is invalid.
 */
export function createCanonicalToolId(server: string, tool: string): CanonicalToolId {
  const result = tryBuildCanonicalToolId(server, tool);
  if (!result.ok) {
    throw new Error(
      result.reason === 'invalid_server'
        ? `Invalid or reserved server ID: "${server}"`
        : `Invalid upstream tool name for server "${server}"`,
    );
  }
  return result.id;
}

/**
 * Constructs an internal CanonicalToolId label strictly for recording a quarantined
 * tool whose upstream name failed validation (reason: "invalid_name").
 * Such IDs are never indexed or exposed on any surface.
 */
export function quarantinedInvalidToolId(server: string, rawToolName: string): CanonicalToolId {
  return `${server}.${rawToolName}` as CanonicalToolId;
}

/**
 * Splits a canonical ID strictly at the first dot and validates both halves.
 * Returns undefined on any invalid format, reserved server, or non-exact input.
 */
export function parseCanonicalToolId(id: string): ParsedCanonicalId | undefined {
  const dot = id.indexOf('.');
  if (dot <= 0) return undefined;
  const server = id.slice(0, dot);
  const tool = id.slice(dot + 1);
  if (!isValidServerId(server) || !isValidToolName(tool)) {
    return undefined;
  }
  return { server, tool };
}

/** Type guard for strictly valid canonical tool IDs. */
export function isValidCanonicalToolId(id: string): id is CanonicalToolId {
  return parseCanonicalToolId(id) !== undefined;
}

function shortCanonicalHash(id: CanonicalToolId, salt?: number): string {
  const input = salt === undefined ? id : `${id}#${String(salt)}`;
  return createHash('sha256').update(input, 'utf8').digest('hex').slice(0, HASH_HEX_LENGTH);
}

function formatHashedExposedName(sanitized: string, id: CanonicalToolId, salt?: number): string {
  const prefix = sanitized.slice(0, HASHED_PREFIX_LENGTH);
  const suffix = shortCanonicalHash(id, salt);
  return `${prefix}_${suffix}`;
}

interface CandidateEntry {
  readonly id: CanonicalToolId;
  readonly sanitized: string;
  readonly truncatedBase: string;
  readonly wasChanged: boolean;
  readonly wasShortened: boolean;
}

/**
 * Assigns deterministic names, optionally reserving an earlier assignment
 * so live discoveries cannot rename locked tools (design 5.3).
 *
 * Rules:
 * - Dots in the tool name are replaced with "_".
 * - Maximum exposed name length is 50 characters.
 * - Each batch is sorted independently, with locked names assigned first.
 * - If a name was changed (dots replaced), shortened (>50 chars), or collides
 *   with another locked entry, it becomes "<first 41 chars>_<8 hex chars of SHA-256(id)>".
 * - Reserved "wicket_" names are never produced.
 */
export function assignExposedNames(
  canonicalIds: readonly CanonicalToolId[],
  reserved?: ExposedNameAssignment,
): ExposedNameAssignment {
  const uniqueValid: CanonicalToolId[] = [];
  const seen = new Set<string>();
  for (const id of canonicalIds) {
    if (seen.has(id) || reserved?.canonicalToExposed.has(id)) continue;
    if (parseCanonicalToolId(id) === undefined) continue;
    seen.add(id);
    uniqueValid.push(id);
  }
  uniqueValid.sort(compareCodeUnits);

  const candidates: CandidateEntry[] = [];
  const baseGroups = new Map<string, CanonicalToolId[]>();

  for (const id of uniqueValid) {
    const parsed = parseCanonicalToolId(id);
    if (parsed === undefined) continue;
    const raw = `${parsed.server}__${parsed.tool}`;
    const sanitized = `${parsed.server}__${parsed.tool.replaceAll('.', '_')}`;
    const wasChanged = sanitized !== raw;
    const wasShortened = sanitized.length > MAX_EXPOSED_NAME_LENGTH;
    const truncatedBase = sanitized.slice(0, MAX_EXPOSED_NAME_LENGTH);

    candidates.push({ id, sanitized, truncatedBase, wasChanged, wasShortened });
    const group = baseGroups.get(truncatedBase);
    if (group === undefined) {
      baseGroups.set(truncatedBase, [id]);
    } else {
      group.push(id);
    }
  }

  // First pass: assign clean or hashed names according to changed / shortened / base collision.
  const assigned = new Map<CanonicalToolId, string>();
  const usedBy = new Map<string, CanonicalToolId[]>();

  for (const entry of candidates) {
    const baseGroup = baseGroups.get(entry.truncatedBase);
    const baseCollides = baseGroup !== undefined && baseGroup.length > 1;
    const needsHash = entry.wasChanged || entry.wasShortened || baseCollides;
    const candidateName = needsHash ? formatHashedExposedName(entry.sanitized, entry.id) : entry.sanitized;

    assigned.set(entry.id, candidateName);
    const owners = usedBy.get(candidateName);
    if (owners === undefined) {
      usedBy.set(candidateName, [entry.id]);
    } else {
      owners.push(entry.id);
    }
  }

  // Second pass: resolve any rare post-hash collision (for example, an upstream tool
  // literally named to match another tool's hashed exposed name, or a hash prefix clash).
  const candidateById = new Map<CanonicalToolId, CandidateEntry>(candidates.map((c) => [c.id, c]));
  const secondaryCollisions: { baseName: string; canonicalIds: CanonicalToolId[] }[] = [];
  const claimedNames = new Set<string>(reserved?.exposedToCanonical.keys());

  for (const [name, owners] of usedBy) {
    if (owners.length === 1) {
      claimedNames.add(name);
    }
  }

  for (const [name, owners] of usedBy) {
    const lockedOwner = reserved?.exposedToCanonical.get(name);
    if (owners.length <= 1 && lockedOwner === undefined) continue;
    secondaryCollisions.push({
      baseName: name,
      canonicalIds: lockedOwner === undefined ? [...owners] : [lockedOwner, ...owners],
    });
    for (const id of owners) {
      const entry = candidateById.get(id);
      if (entry === undefined) continue;
      let resolved = formatHashedExposedName(entry.sanitized, id);
      let salt = 1;
      while (claimedNames.has(resolved) || isReservedExposedName(resolved)) {
        resolved = formatHashedExposedName(entry.sanitized, id, salt);
        salt += 1;
      }
      assigned.set(id, resolved);
      claimedNames.add(resolved);
    }
  }

  const canonicalToExposed = new Map<CanonicalToolId, string>(reserved?.canonicalToExposed);
  const exposedToCanonical = new Map<string, CanonicalToolId>(reserved?.exposedToCanonical);

  for (const id of uniqueValid) {
    const exposed = assigned.get(id);
    if (exposed === undefined || isReservedExposedName(exposed)) continue;
    canonicalToExposed.set(id, exposed);
    exposedToCanonical.set(exposed, id);
  }

  const collisions: NameCollisionDiagnostic[] = [...(reserved?.collisions ?? [])];
  const recordedGroups = new Set<string>();

  for (const [baseName, group] of baseGroups) {
    if (group.length <= 1) continue;
    const resolvedNames: Record<string, string> = {};
    for (const id of group) {
      const resolved = canonicalToExposed.get(id);
      if (resolved !== undefined) resolvedNames[id] = resolved;
    }
    collisions.push({ baseName, canonicalIds: [...group], resolvedNames });
    recordedGroups.add(group.join('\0'));
  }

  for (const extra of secondaryCollisions) {
    const key = extra.canonicalIds.join('\0');
    if (recordedGroups.has(key)) continue;
    const resolvedNames: Record<string, string> = {};
    for (const id of extra.canonicalIds) {
      const resolved = canonicalToExposed.get(id);
      if (resolved !== undefined) resolvedNames[id] = resolved;
    }
    collisions.push({
      baseName: extra.baseName,
      canonicalIds: extra.canonicalIds,
      resolvedNames,
    });
  }

  return { canonicalToExposed, exposedToCanonical, collisions };
}

/**
 * Builds the exact surface-scoped exposed-name lookup map (design 5.4).
 *
 * - In "direct" mode, every tool with an assigned exposed name is present.
 * - In "search" mode, only tools explicitly listed by exact canonical ID in
 *   `surface.expose` are present. Unexposed tools cannot be resolved by guessing
 *   their exposed name.
 */
export function buildSurfaceExposedMap(
  assignment: ExposedNameAssignment,
  surface: Pick<SurfaceConfig, 'mode' | 'expose'>,
): ReadonlyMap<string, CanonicalToolId> {
  if (surface.mode === 'direct') {
    return new Map(assignment.exposedToCanonical);
  }

  const exposed = new Map<string, CanonicalToolId>();
  const exposeSet = new Set<string>(surface.expose);
  for (const [id, exposedName] of assignment.canonicalToExposed) {
    if (exposeSet.has(id)) {
      exposed.set(exposedName, id);
    }
  }
  return exposed;
}
