import { describe, expect, it } from 'vitest';

import type { VerifiedConfirmState } from '../../../src/contracts/confirm.ts';
import type { ConfirmRequirement } from '../../../src/contracts/types.ts';
import {
  buildConfirmPrompt,
  combinePolicyWithSecrets,
  computeCallDigest,
  evaluateConfirmReply,
  formatConfirmArguments,
  isAllowSessionPermitted,
  MAX_DISPLAY_JSON_CHARS,
  MAX_DISPLAY_VALUE_CHARS,
} from '../../../src/pipeline/confirm.ts';
import { createNonceStore } from '../../../src/pipeline/nonces.ts';
import { FakeRedactor, policyResult, toolId } from '../../fakes/index.ts';

describe('combinePolicyWithSecrets (steps 6 and 7)', () => {
  it('passes policy decision through when no secrets are found or secrets.input is allow', () => {
    const allow = policyResult('allow', { decidingRules: ['allow-read'], matched: ['allow-read'] });
    expect(combinePolicyWithSecrets(allow, [], 'deny').decision).toBe('allow');
    expect(combinePolicyWithSecrets(allow, [{ type: 'known-value', count: 1 }], 'allow').decision).toBe('allow');
  });

  it('escalates allow/confirm to deny with decidingRules=["secrets.input"] when secrets.input is deny', () => {
    const allow = policyResult('allow', { decidingRules: ['allow-all'], matched: ['allow-all'] });
    const res = combinePolicyWithSecrets(allow, [{ type: 'jwt', count: 1 }], 'deny');
    expect(res.decision).toBe('deny');
    expect(res.decidingRules).toEqual(['secrets.input']);
    expect(res.decidedBy).toBe('secrets.input');
    expect(res.confirmRules).toEqual([]);

    // Policy deny keeps its own decidingRules since secrets.input did not make it stricter.
    const denied = policyResult('deny', { decidingRules: ['no-delete'], reason: 'No deletes.' });
    const kept = combinePolicyWithSecrets(denied, [{ type: 'jwt', count: 1 }], 'deny');
    expect(kept.decision).toBe('deny');
    expect(kept.decidingRules).toEqual(['no-delete']);
    expect(kept.reason).toBe('No deletes.');
  });

  it('adds secrets.input to confirmRules when both policy and secrets.input require confirm', () => {
    const defConfirm = policyResult('confirm', {
      decidingRules: ['default'],
      confirmRules: [{ id: 'default', remember: 'session' }],
    });
    const combined = combinePolicyWithSecrets(defConfirm, [{ type: 'github-token', count: 1 }], 'confirm');
    expect(combined.decision).toBe('confirm');
    expect(combined.decidingRules).toEqual(['default', 'secrets.input']);
    expect(combined.confirmRules.map((r) => r.id)).toEqual(['default', 'secrets.input']);
    expect(combined.confirmRules.find((r) => r.id === 'secrets.input')?.remember).toBe('none');
  });

  it('escalates allow to confirm with secrets.input when secrets.input is confirm', () => {
    const allow = policyResult('allow', { decidingRules: ['allow-read'], matched: ['allow-read'] });
    const combined = combinePolicyWithSecrets(allow, [{ type: 'github-token', count: 1 }], 'confirm');
    expect(combined.decision).toBe('confirm');
    expect(combined.decidingRules).toEqual(['secrets.input']);
    expect(combined.confirmRules).toEqual([
      { id: 'secrets.input', remember: 'none', reason: 'Arguments contain a detected secret.' },
    ]);
  });
});

describe('formatConfirmArguments and buildConfirmPrompt (step 9)', () => {
  it('computes identical callDigest regardless of object key order', () => {
    const id = toolId('github.create_issue');
    expect(computeCallDigest(id, { a: 1, b: 2 })).toBe(computeCallDigest(id, { b: 2, a: 1 }));
    expect(computeCallDigest(id, { a: 1, b: 2 })).not.toBe(computeCallDigest(id, { a: 1, b: 3 }));
  });

  it('shortens values > 1,000 chars with exact hidden count and disables allow_session even if dialog is short', () => {
    const redactor = new FakeRedactor();
    const longVal = 'x'.repeat(MAX_DISPLAY_VALUE_CHARS + 234);
    const formatted = formatConfirmArguments({ body: longVal }, redactor);

    expect(formatted.wasShortened).toBe(true);
    expect(formatted.wasRedacted).toBe(false);
    expect(formatted.allArgumentsShownCompletely).toBe(false);
    expect(formatted.formattedJson).toContain('... (234 characters hidden)');
    expect(formatted.totalJsonChars).toBeLessThan(MAX_DISPLAY_JSON_CHARS);

    const prompt = buildConfirmPrompt({
      toolId: toolId('github.comment'),
      definitionHash: 'sha256:def',
      policyHash: 'sha256:pol',
      confirmRules: [{ id: 'confirm-writes', remember: 'session' }],
      frozenArgs: { body: longVal },
      transport: 'stdio',
      redactor,
    });
    expect(prompt.state.allowSessionPermitted).toBe(false);
    expect(prompt.choices).toEqual(['allow_once', 'deny']);
  });

  it('caps total JSON at 4,000 chars with exact hidden count and disables allow_session', () => {
    const redactor = new FakeRedactor();
    const args: Record<string, string> = {};
    for (let i = 0; i < 10; i += 1) {
      args[`field_${String(i)}`] = 'a'.repeat(500);
    }
    const formatted = formatConfirmArguments(args, redactor);
    expect(formatted.wasShortened).toBe(true);
    expect(formatted.allArgumentsShownCompletely).toBe(false);
    expect(formatted.totalJsonChars).toBeGreaterThan(MAX_DISPLAY_JSON_CHARS);
    expect(formatted.formattedJson).toContain(
      `... (${String(formatted.totalJsonChars - MAX_DISPLAY_JSON_CHARS)} characters hidden)`,
    );
  });

  it('escapes control, ANSI, and bidi characters in dialog arguments and rule reasons', () => {
    const redactor = new FakeRedactor();
    const prompt = buildConfirmPrompt({
      toolId: toolId('github.push'),
      definitionHash: 'sha256:def',
      policyHash: 'sha256:pol',
      confirmRules: [{ id: 'confirm-writes', remember: 'session', reason: 'Check\u001b[31m\u202e carefully' }],
      frozenArgs: { msg: 'hi\u001b[2J\u202e\u200bthere' },
      transport: 'stdio',
      redactor,
    });

    expect(prompt.message).not.toContain('\u001b');
    expect(prompt.message).not.toContain('\u202e');
    expect(prompt.message).not.toContain('\u200b');
    expect(prompt.message).toContain('\\u001b');
    expect(prompt.message).toContain('\\u202e');
  });

  it('redacts secrets in arguments and disables allow_session', () => {
    const secret = ['tok', 'secret', 'value99999'].join('_');
    const redactor = new FakeRedactor([secret]);
    const prompt = buildConfirmPrompt({
      toolId: toolId('github.push'),
      definitionHash: 'sha256:def',
      policyHash: 'sha256:pol',
      confirmRules: [{ id: 'confirm-writes', remember: 'session' }],
      frozenArgs: { token: secret },
      transport: 'stdio',
      redactor,
    });

    expect(prompt.message).not.toContain(secret);
    expect(prompt.message).toContain('[REDACTED:known-value]');
    expect(prompt.state.allowSessionPermitted).toBe(false);
    expect(prompt.choices).toEqual(['allow_once', 'deny']);
  });

  it('enforces all four allowSessionPermitted conditions', () => {
    const sessionOnly: ConfirmRequirement[] = [{ id: 'confirm-writes', remember: 'session' }];
    const withNone: ConfirmRequirement[] = [
      { id: 'confirm-main', remember: 'none' },
      { id: 'confirm-writes', remember: 'session' },
    ];
    const withSecret: ConfirmRequirement[] = [
      { id: 'default', remember: 'session' },
      { id: 'secrets.input', remember: 'none' },
    ];

    expect(isAllowSessionPermitted(sessionOnly, 'stdio', true)).toBe(true);
    expect(isAllowSessionPermitted(sessionOnly, 'http', true)).toBe(false);
    expect(isAllowSessionPermitted(sessionOnly, 'stdio', false)).toBe(false);
    expect(isAllowSessionPermitted(withNone, 'stdio', true)).toBe(false);
    expect(isAllowSessionPermitted(withSecret, 'stdio', true)).toBe(false);
    expect(isAllowSessionPermitted([], 'stdio', true)).toBe(false);
  });

  it('lists all rule IDs and reasons when multiple confirm rules apply and shows session scope note when offered', () => {
    const redactor = new FakeRedactor();
    const prompt = buildConfirmPrompt({
      toolId: toolId('github.push'),
      definitionHash: 'sha256:def',
      policyHash: 'sha256:pol',
      confirmRules: [
        { id: 'confirm-writes', remember: 'session', reason: 'Writes need approval.' },
        { id: 'confirm-prod', remember: 'session', reason: 'Prod deploys need approval.' },
      ],
      frozenArgs: { branch: 'dev' },
      transport: 'stdio',
      redactor,
    });

    expect(prompt.message).toContain('Rules:  confirm-prod, confirm-writes');
    expect(prompt.message).toContain('confirm-prod: Prod deploys need approval.');
    expect(prompt.message).toContain('confirm-writes: Writes need approval.');
    expect(prompt.message).toContain('all calls to this tool that match these rules');
    expect(prompt.choices).toEqual(['allow_once', 'allow_session', 'deny']);
  });
});

describe('evaluateConfirmReply (step 9 re-entry)', () => {
  function baseState(overrides: Partial<VerifiedConfirmState> = {}): VerifiedConfirmState {
    return {
      v: 1,
      callDigest: 'sha256:call-1',
      definitionHash: 'sha256:def-1',
      policyHash: 'sha256:pol-1',
      confirmRules: ['confirm-writes'],
      allowSessionPermitted: true,
      nonce: 'nonce-1',
      ...overrides,
    } as VerifiedConfirmState;
  }

  it('approves valid allow_once and allow_session replies and consumes the nonce once', () => {
    const nonceStore = createNonceStore({ pruneIntervalMs: 0 });
    const state = baseState();

    const first = evaluateConfirmReply({
      reply: { state, answer: 'allow_once' },
      expectedCallDigest: state.callDigest,
      expectedDefinitionHash: state.definitionHash,
      expectedPolicyHash: state.policyHash,
      expectedConfirmRules: state.confirmRules,
      expectedAllowSessionPermitted: true,
      nonceStore,
    });
    expect(first).toEqual({ kind: 'approved', rememberSession: false, auditCode: 'client_accepted' });

    // Replaying the same nonce is denied.
    const replay = evaluateConfirmReply({
      reply: { state, answer: 'allow_once' },
      expectedCallDigest: state.callDigest,
      expectedDefinitionHash: state.definitionHash,
      expectedPolicyHash: state.policyHash,
      expectedConfirmRules: state.confirmRules,
      expectedAllowSessionPermitted: true,
      nonceStore,
    });
    expect(replay.kind).toBe('denied');
  });

  it('asks again when callDigest, definitionHash, policyHash, or confirmRules differs', () => {
    const nonceStore = createNonceStore({ pruneIntervalMs: 0 });
    const state = baseState();

    expect(
      evaluateConfirmReply({
        reply: { state, answer: 'allow_once' },
        expectedCallDigest: 'sha256:other-call',
        expectedDefinitionHash: state.definitionHash,
        expectedPolicyHash: state.policyHash,
        expectedConfirmRules: state.confirmRules,
        expectedAllowSessionPermitted: true,
        nonceStore,
      }),
    ).toEqual({ kind: 'ask_again', reason: 'call_digest_mismatch' });

    expect(
      evaluateConfirmReply({
        reply: { state, answer: 'allow_once' },
        expectedCallDigest: state.callDigest,
        expectedDefinitionHash: 'sha256:def-2',
        expectedPolicyHash: state.policyHash,
        expectedConfirmRules: state.confirmRules,
        expectedAllowSessionPermitted: true,
        nonceStore,
      }),
    ).toEqual({ kind: 'ask_again', reason: 'definition_hash_mismatch' });

    expect(
      evaluateConfirmReply({
        reply: { state, answer: 'allow_once' },
        expectedCallDigest: state.callDigest,
        expectedDefinitionHash: state.definitionHash,
        expectedPolicyHash: 'sha256:pol-2',
        expectedConfirmRules: state.confirmRules,
        expectedAllowSessionPermitted: true,
        nonceStore,
      }),
    ).toEqual({ kind: 'ask_again', reason: 'policy_hash_mismatch' });

    expect(
      evaluateConfirmReply({
        reply: { state, answer: 'allow_once' },
        expectedCallDigest: state.callDigest,
        expectedDefinitionHash: state.definitionHash,
        expectedPolicyHash: state.policyHash,
        expectedConfirmRules: ['confirm-main', 'confirm-writes'],
        expectedAllowSessionPermitted: false,
        nonceStore,
      }),
    ).toEqual({ kind: 'ask_again', reason: 'confirm_rules_mismatch' });
  });

  it('denies allow_session when allowSessionPermitted is false (never downgrades to allow_once)', () => {
    const nonceStore = createNonceStore({ pruneIntervalMs: 0 });
    const state = baseState({ allowSessionPermitted: false });

    const res = evaluateConfirmReply({
      reply: { state, answer: 'allow_session' },
      expectedCallDigest: state.callDigest,
      expectedDefinitionHash: state.definitionHash,
      expectedPolicyHash: state.policyHash,
      expectedConfirmRules: state.confirmRules,
      expectedAllowSessionPermitted: false,
      nonceStore,
    });
    expect(res.kind).toBe('denied');
    if (res.kind === 'denied') {
      expect(res.auditCode).toBe('client_invalid');
    }
  });

  it('denies when nonce store is full', () => {
    const nonceStore = createNonceStore({ maxEntries: 1, pruneIntervalMs: 0 });
    nonceStore.consume('already-full');

    const state = baseState({ nonce: 'fresh-nonce' });
    const res = evaluateConfirmReply({
      reply: { state, answer: 'allow_once' },
      expectedCallDigest: state.callDigest,
      expectedDefinitionHash: state.definitionHash,
      expectedPolicyHash: state.policyHash,
      expectedConfirmRules: state.confirmRules,
      expectedAllowSessionPermitted: true,
      nonceStore,
    });
    expect(res.kind).toBe('denied');
  });
});
