import type { ServerContext } from '@modelcontextprotocol/server';
import { describe, expect, it } from 'vitest';

import type { ConfirmPrompt, ConfirmStatePayload } from '../../../src/contracts/confirm.ts';
import {
  CONFIRM_INPUT_KEY,
  buildConfirmInputRequired,
  createConfirmStateSigner,
  extractConfirmReply,
  parseConfirmAnswer,
} from '../../../src/proxy/index.ts';
import { FakeAuditWriter, FakeLogger } from '../../fakes/index.ts';

function fakeServerContext(
  overrides: {
    method?: string;
    requestState?: unknown;
    inputResponses?: Record<string, unknown>;
    droppedInputResponseKeys?: string[];
  } = {},
): ServerContext {
  const ctx = {
    mcpReq: {
      id: 1,
      method: overrides.method ?? 'tools/call',
      signal: new AbortController().signal,
      requestState: <T>() => overrides.requestState as T | undefined,
      ...(overrides.inputResponses !== undefined ? { inputResponses: overrides.inputResponses } : {}),
      ...(overrides.droppedInputResponseKeys !== undefined
        ? { droppedInputResponseKeys: overrides.droppedInputResponseKeys }
        : {}),
      send: () => Promise.reject(new Error('not implemented')),
      notify: () => Promise.resolve(),
      log: () => Promise.resolve(),
      elicitInput: () => Promise.reject(new Error('not implemented')),
      requestSampling: () => Promise.reject(new Error('not implemented')),
    },
  };
  return ctx as unknown as ServerContext;
}

function samplePayload(overrides: Partial<ConfirmStatePayload> = {}): ConfirmStatePayload {
  return {
    v: 1,
    callDigest: 'sha256:call-digest-1',
    definitionHash: 'sha256:def-hash-1',
    policyHash: 'sha256:policy-hash-1',
    confirmRules: ['confirm-writes'],
    allowSessionPermitted: false,
    nonce: 'nonce-abc123',
    ...overrides,
  };
}

describe('confirm-state signer and audit receipts (design 6.8)', () => {
  it('mints and verifies a signed payload bound to the MCP method', async () => {
    const audit = new FakeAuditWriter();
    const signer = createConfirmStateSigner({ timeoutMs: 60_000, audit });
    const ctx = fakeServerContext({ method: 'tools/call' });
    const payload = samplePayload();

    const minted = await signer.mint(payload, ctx);
    expect(typeof minted).toBe('string');
    expect(minted.startsWith('v1.')).toBe(true);

    const verified = await signer.verify(minted, ctx);
    expect(verified).toEqual(payload);
    expect(audit.records).toHaveLength(0);
  });

  it('writes confirm_state_rejected audit receipt before throwing on forged MAC', async () => {
    const audit = new FakeAuditWriter();
    const signer = createConfirmStateSigner({ timeoutMs: 60_000, audit });
    const ctx = fakeServerContext({ method: 'tools/call' });

    const minted = await signer.mint(samplePayload(), ctx);
    const dot = minted.lastIndexOf('.');
    const flipped = minted[dot + 1] === 'A' ? 'B' : 'A';
    const tampered = `${minted.slice(0, dot + 1)}${flipped}${minted.slice(dot + 2)}`;

    await expect(signer.verify(tampered, ctx)).rejects.toThrow();
    expect(audit.records).toHaveLength(1);
    expect(audit.records[0]).toMatchObject({
      v: 1,
      event: 'confirm_state_rejected',
      reason: 'mac',
      method: 'tools/call',
    });
    expect(audit.records[0]).not.toHaveProperty('args');
  });

  it('writes confirm_state_rejected receipt on malformed state, method mismatch, and expiry', async () => {
    const audit = new FakeAuditWriter();
    const signer = createConfirmStateSigner({ timeoutMs: 60_000, audit });
    const callCtx = fakeServerContext({ method: 'tools/call' });
    const otherCtx = fakeServerContext({ method: 'resources/read' });

    await expect(signer.verify('not-a-valid-state', callCtx)).rejects.toThrow();
    expect(audit.records[0]).toMatchObject({ event: 'confirm_state_rejected', reason: 'malformed' });

    const minted = await signer.mint(samplePayload(), callCtx);
    await expect(signer.verify(minted, otherCtx)).rejects.toThrow();
    expect(audit.records[1]).toMatchObject({
      event: 'confirm_state_rejected',
      reason: 'bind',
      method: 'resources/read',
    });

    const expiredSigner = createConfirmStateSigner({ timeoutMs: 1_000, ttlSeconds: -5, audit });
    const expiredToken = await expiredSigner.mint(samplePayload(), callCtx);
    await expect(expiredSigner.verify(expiredToken, callCtx)).rejects.toThrow();
    expect(audit.records[2]).toMatchObject({ event: 'confirm_state_rejected', reason: 'expired' });
  });

  it('still rejects forged state if audit.write fails, logging the failure', async () => {
    const audit = new FakeAuditWriter();
    const logger = new FakeLogger();
    audit.failNext(1);

    const signer = createConfirmStateSigner({ timeoutMs: 60_000, audit, logger });
    const ctx = fakeServerContext();

    await expect(signer.verify('v1.bad.sig', ctx)).rejects.toThrow();
    expect(logger.lines.some((line) => line.level === 'error')).toBe(true);
  });
});

describe('elicitation form builder and strict answer parser (design 6.8)', () => {
  it('omits allow_session when allowSessionPermitted is false and never sets a default value', async () => {
    const audit = new FakeAuditWriter();
    const signer = createConfirmStateSigner({ timeoutMs: 60_000, audit });
    const ctx = fakeServerContext();

    const promptNoSession: ConfirmPrompt = {
      message: 'mcp-wicket: approve this call?',
      // Even if choices mistakenly listed allow_session, state.allowSessionPermitted=false blocks it.
      choices: ['allow_once', 'allow_session', 'deny'],
      state: samplePayload({ allowSessionPermitted: false }),
    };

    const resNoSession = await buildConfirmInputRequired(promptNoSession, signer, ctx);
    const reqNoSession = resNoSession.inputRequests?.[CONFIRM_INPUT_KEY] as {
      method: string;
      params: {
        message: string;
        requestedSchema: {
          properties: { decision: { enum: string[]; default?: unknown } };
          required: string[];
        };
      };
    };
    expect(reqNoSession.method).toBe('elicitation/create');
    expect(reqNoSession.params.requestedSchema.required).toEqual(['decision']);
    expect(reqNoSession.params.requestedSchema.properties.decision.enum).toEqual(['allow_once', 'deny']);
    expect(reqNoSession.params.requestedSchema.properties.decision).not.toHaveProperty('default');

    const promptWithSession: ConfirmPrompt = {
      message: 'mcp-wicket: approve this call?',
      choices: ['allow_once', 'allow_session', 'deny'],
      state: samplePayload({ allowSessionPermitted: true }),
    };
    const resWithSession = await buildConfirmInputRequired(promptWithSession, signer, ctx);
    const reqWithSession = resWithSession.inputRequests?.[CONFIRM_INPUT_KEY] as unknown as {
      params: {
        requestedSchema: {
          properties: { decision: { enum: string[]; default?: unknown } };
        };
      };
    };
    expect(reqWithSession.params.requestedSchema.properties.decision.enum).toEqual([
      'allow_once',
      'allow_session',
      'deny',
    ]);
    expect(reqWithSession.params.requestedSchema.properties.decision).not.toHaveProperty('default');
  });

  it('strictly parses valid answers and rejects unexpected shapes as invalid', () => {
    expect(parseConfirmAnswer({ [CONFIRM_INPUT_KEY]: { action: 'accept', content: { decision: 'allow_once' } } })).toBe(
      'allow_once',
    );
    expect(
      parseConfirmAnswer({ [CONFIRM_INPUT_KEY]: { action: 'accept', content: { decision: 'allow_session' } } }),
    ).toBe('allow_session');
    expect(parseConfirmAnswer({ [CONFIRM_INPUT_KEY]: { action: 'accept', content: { decision: 'deny' } } })).toBe(
      'deny',
    );
    expect(parseConfirmAnswer({ [CONFIRM_INPUT_KEY]: { action: 'decline' } })).toBe('declined');
    expect(parseConfirmAnswer({ [CONFIRM_INPUT_KEY]: { action: 'cancel' } })).toBe('cancelled');

    // Invalid shapes
    expect(parseConfirmAnswer(undefined)).toBe('invalid');
    expect(parseConfirmAnswer({})).toBe('invalid');
    expect(parseConfirmAnswer({ [CONFIRM_INPUT_KEY]: { action: 'accept' } })).toBe('invalid');
    expect(
      parseConfirmAnswer({ [CONFIRM_INPUT_KEY]: { action: 'accept', content: { decision: 'allow_forever' } } }),
    ).toBe('invalid');
    expect(
      parseConfirmAnswer({
        [CONFIRM_INPUT_KEY]: { action: 'accept', content: { decision: 'allow_once', extra: true } },
      }),
    ).toBe('invalid');
    expect(parseConfirmAnswer({ [CONFIRM_INPUT_KEY]: { roots: [] } })).toBe('invalid');
    expect(
      parseConfirmAnswer({ [CONFIRM_INPUT_KEY]: { action: 'accept', content: { decision: 'allow_once' } } }, [
        CONFIRM_INPUT_KEY,
      ]),
    ).toBe('invalid');
  });

  it('extractConfirmReply ignores inputResponses unless verified requestState is present', () => {
    const withoutState = fakeServerContext({
      inputResponses: { [CONFIRM_INPUT_KEY]: { action: 'accept', content: { decision: 'allow_once' } } },
    });
    expect(extractConfirmReply(withoutState)).toBeUndefined();

    const payload = samplePayload();
    const withState = fakeServerContext({
      requestState: payload,
      inputResponses: { [CONFIRM_INPUT_KEY]: { action: 'accept', content: { decision: 'allow_once' } } },
    });
    expect(extractConfirmReply(withState)).toEqual({ state: payload, answer: 'allow_once' });
  });
});
