import { describe, expect, it } from 'vitest';

import type { SessionKey } from '../../../src/contracts/confirm.ts';
import type { ConfirmRequirement } from '../../../src/contracts/types.ts';
import {
  createSessionApprovals,
  isCoveredBySessionApprovals,
  SECRETS_INPUT_RULE_ID,
} from '../../../src/pipeline/session-approvals.ts';

describe('SessionApprovals (step 9)', () => {
  const keyA: SessionKey = {
    tool: 'github.push',
    definitionHash: 'sha256:def-1',
    policyHash: 'sha256:pol-1',
  };

  it('stores approvals per (tool, definitionHash, policyHash, ruleId)', () => {
    const store = createSessionApprovals();
    store.remember(keyA, ['confirm-writes', 'confirm-ci']);

    expect(store.coversAll(keyA, ['confirm-writes'])).toBe(true);
    expect(store.coversAll(keyA, ['confirm-writes', 'confirm-ci'])).toBe(true);
    expect(store.coversAll(keyA, ['confirm-writes', 'confirm-main-push'])).toBe(false);

    // Changing any part of SessionKey misses.
    expect(store.coversAll({ ...keyA, tool: 'github.merge' }, ['confirm-writes'])).toBe(false);
    expect(store.coversAll({ ...keyA, definitionHash: 'sha256:def-2' }, ['confirm-writes'])).toBe(false);
    expect(store.coversAll({ ...keyA, policyHash: 'sha256:pol-2' }, ['confirm-writes'])).toBe(false);
  });

  it('never stores or satisfies secrets.input and never matches an empty rule list', () => {
    const store = createSessionApprovals();
    store.remember(keyA, [SECRETS_INPUT_RULE_ID, 'confirm-writes']);

    expect(store.size).toBe(1);
    expect(store.coversAll(keyA, [SECRETS_INPUT_RULE_ID])).toBe(false);
    expect(store.coversAll(keyA, ['confirm-writes', SECRETS_INPUT_RULE_ID])).toBe(false);
    expect(store.coversAll(keyA, [])).toBe(false);
  });

  it('isCoveredBySessionApprovals requires stdio, every rule remember=session, no secrets.input, and all stored', () => {
    const store = createSessionApprovals();
    store.remember(keyA, ['confirm-writes', 'default']);

    const sessionRules: ConfirmRequirement[] = [
      { id: 'confirm-writes', remember: 'session' },
      { id: 'default', remember: 'session' },
    ];
    expect(isCoveredBySessionApprovals(store, keyA, sessionRules, 'stdio')).toBe(true);
    // HTTP mode has no session approvals.
    expect(isCoveredBySessionApprovals(store, keyA, sessionRules, 'http')).toBe(false);
    // Empty rules never skip.
    expect(isCoveredBySessionApprovals(store, keyA, [], 'stdio')).toBe(false);
    // Any rule with remember='none' prevents skipping even if another rule is covered.
    expect(
      isCoveredBySessionApprovals(
        store,
        keyA,
        [
          { id: 'confirm-main-push', remember: 'none' },
          { id: 'confirm-writes', remember: 'session' },
        ],
        'stdio',
      ),
    ).toBe(false);
    // secrets.input prevents skipping even if remember were mistakenly set to 'session'.
    expect(
      isCoveredBySessionApprovals(
        store,
        keyA,
        [
          { id: 'default', remember: 'session' },
          { id: SECRETS_INPUT_RULE_ID, remember: 'session' },
        ],
        'stdio',
      ),
    ).toBe(false);

    store.clear();
    expect(isCoveredBySessionApprovals(store, keyA, sessionRules, 'stdio')).toBe(false);
  });
});
