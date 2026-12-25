/**
 * Per-process in-memory session approval store for stdio mode (design 6.8).
 *
 * Security invariants:
 * - Stored in memory only for a single stdio process; never persisted to disk.
 * - Keyed per entry by (canonical tool ID, definitionHash, policyHash, ruleId).
 * - Never stores or satisfies `secrets.input`.
 * - Confirmation is skipped ONLY when every entry of `confirmRules` permits
 *   `remember: session` AND has a stored approval.
 */
import type { SessionApprovals, SessionKey } from '../contracts/confirm.js';
import type { ConfirmRequirement } from '../contracts/types.js';

/** Reserved rule ID that can never be remembered across calls (design 6.8). */
export const SECRETS_INPUT_RULE_ID = 'secrets.input';

function serializeEntryKey(key: SessionKey, ruleId: string): string {
  return JSON.stringify([key.tool, key.definitionHash, key.policyHash, ruleId]);
}

export interface ManagedSessionApprovals extends SessionApprovals {
  readonly size: number;
  clear(): void;
}

class InMemorySessionApprovals implements ManagedSessionApprovals {
  readonly #approved = new Set<string>();

  get size(): number {
    return this.#approved.size;
  }

  coversAll(key: SessionKey, rules: readonly string[]): boolean {
    if (rules.length === 0) return false;
    for (const ruleId of rules) {
      if (ruleId === SECRETS_INPUT_RULE_ID) return false;
      if (!this.#approved.has(serializeEntryKey(key, ruleId))) {
        return false;
      }
    }
    return true;
  }

  remember(key: SessionKey, rules: readonly string[]): void {
    for (const ruleId of rules) {
      if (ruleId === SECRETS_INPUT_RULE_ID || ruleId.length === 0) continue;
      this.#approved.add(serializeEntryKey(key, ruleId));
    }
  }

  clear(): void {
    this.#approved.clear();
  }
}

/** Creates an in-memory `SessionApprovals` store (never persisted to disk). */
export function createSessionApprovals(): ManagedSessionApprovals {
  return new InMemorySessionApprovals();
}

/**
 * Returns true ONLY if the call's confirmation can be skipped via stored session approvals:
 * - transport is `'stdio'` (HTTP mode never has session approvals)
 * - `confirmRules` is non-empty
 * - every entry of `confirmRules` permits `remember: 'session'` and is not `secrets.input`
 * - every entry of `confirmRules` has a stored approval for `(tool, definitionHash, policyHash, ruleId)`
 */
export function isCoveredBySessionApprovals(
  store: SessionApprovals,
  key: SessionKey,
  confirmRules: readonly ConfirmRequirement[],
  transport: 'stdio' | 'http',
): boolean {
  if (transport !== 'stdio') return false;
  if (confirmRules.length === 0) return false;
  const ids: string[] = [];
  for (const req of confirmRules) {
    if (req.id === SECRETS_INPUT_RULE_ID || req.remember !== 'session') {
      return false;
    }
    ids.push(req.id);
  }
  return store.coversAll(key, ids);
}
