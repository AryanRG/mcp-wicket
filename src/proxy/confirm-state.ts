/**
 * Signed confirmation request-state codec, form elicitation builder, and strict
 * answer parser (docs/design.md section 6.8, M0 Spike #2).
 *
 * Security invariants:
 * - Uses a per-process random 256-bit HMAC-SHA256 key via the SDK codec, bound
 *   to the MCP request method (ctx.mcpReq.method), with TTL equal to
 *   confirm.timeout.
 * - verify() runs before the tool handler (via ServerOptions.requestState.verify).
 *   On any failure (forged, damaged, expired, method mismatch, or malformed
 *   payload), it writes a confirm_state_rejected audit receipt with an opaque
 *   reason and no tool arguments, then rethrows so the SDK returns -32602.
 * - The elicitation form has one required field `decision` with `allow_once`
 *   and `deny`, plus `allow_session` ONLY when `allowSessionPermitted` is true,
 *   and NO preselected default value.
 * - Answer parsing rejects unexpected shapes, extra properties, and dropped
 *   entries as `'invalid'`.
 */
import { randomBytes } from 'node:crypto';

import { createRequestStateCodec, inputRequired, inputResponse } from '@modelcontextprotocol/server';
import type { InputRequiredResult, ServerContext } from '@modelcontextprotocol/server';

import type {
  ConfirmAnswer,
  ConfirmPrompt,
  ConfirmReply,
  ConfirmStatePayload,
  ConfirmStateSigner,
  VerifiedConfirmState,
} from '../contracts/confirm.js';
import type { AuditRecord, AuditWriter, Logger } from '../contracts/ports.js';

export const CONFIRM_INPUT_KEY = 'confirm';

const OPAQUE_REJECTION_REASONS = new Set(['malformed', 'mac', 'expired', 'bind', 'invalid_payload']);

export interface ConfirmStateSignerOptions {
  /** Lifetime in milliseconds (maps to confirm.timeout). */
  readonly timeoutMs: number;
  readonly audit: AuditWriter;
  readonly logger?: Logger;
  /** Optional 32+ byte HMAC key. Defaults to a per-process random 32-byte key. */
  readonly key?: Uint8Array;
  /** Optional explicit TTL override in seconds (primarily for deterministic expiry tests). */
  readonly ttlSeconds?: number;
  /** Optional clock for audit record timestamps. */
  readonly now?: () => Date;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** Strictly validates the structural shape of a decoded ConfirmStatePayload. */
export function isConfirmStatePayload(value: unknown): value is ConfirmStatePayload {
  if (!isPlainObject(value)) return false;
  if (value['v'] !== 1) return false;
  if (typeof value['callDigest'] !== 'string' || value['callDigest'].length === 0) return false;
  if (typeof value['definitionHash'] !== 'string' || value['definitionHash'].length === 0) return false;
  if (typeof value['policyHash'] !== 'string' || value['policyHash'].length === 0) return false;
  if (typeof value['allowSessionPermitted'] !== 'boolean') return false;
  if (typeof value['nonce'] !== 'string' || value['nonce'].length === 0) return false;
  const rules = value['confirmRules'];
  if (!Array.isArray(rules) || !rules.every((r): r is string => typeof r === 'string' && r.length > 0)) {
    return false;
  }
  const keys = Object.keys(value);
  return keys.length === 7;
}

function classifyRejectionReason(error: unknown): string {
  if (error instanceof Error && OPAQUE_REJECTION_REASONS.has(error.message)) {
    return error.message;
  }
  return 'malformed';
}

/**
 * Creates a singleton ConfirmStateSigner backed by the SDK's HMAC-SHA256
 * createRequestStateCodec and bound to ctx.mcpReq.method.
 */
export function createConfirmStateSigner(options: ConfirmStateSignerOptions): ConfirmStateSigner<ServerContext> {
  const key = options.key ?? randomBytes(32);
  const ttlSeconds =
    options.ttlSeconds !== undefined ? options.ttlSeconds : Math.max(1, Math.ceil(options.timeoutMs / 1000));
  const now = options.now ?? (() => new Date());

  const codec = createRequestStateCodec<ConfirmStatePayload>({
    key,
    ttlSeconds,
    bind: (ctx: ServerContext) => ctx.mcpReq.method,
  });

  const recordRejection = async (reason: string, method: string): Promise<void> => {
    const record: AuditRecord = {
      v: 1,
      event: 'confirm_state_rejected',
      receipt: options.audit.newReceiptId(),
      ts: now().toISOString(),
      reason,
      method,
    };
    try {
      await options.audit.write(record);
    } catch (auditError) {
      options.logger?.log('error', 'failed to write confirm_state_rejected audit receipt', {
        reason,
        error: auditError instanceof Error ? auditError.name : 'unknown',
      });
    }
  };

  return {
    async mint(payload: ConfirmStatePayload, ctx: ServerContext): Promise<string> {
      if (!isConfirmStatePayload(payload)) {
        throw new Error('invalid_payload');
      }
      return codec.mint(payload, ctx);
    },

    async verify(state: string, ctx: ServerContext): Promise<VerifiedConfirmState> {
      try {
        const decoded: unknown = await codec.verify(state, ctx);
        if (!isConfirmStatePayload(decoded)) {
          throw new Error('invalid_payload');
        }
        return decoded as VerifiedConfirmState;
      } catch (error) {
        const reason = classifyRejectionReason(error);
        await recordRejection(reason, ctx.mcpReq.method);
        throw error;
      }
    },
  };
}

/**
 * Builds an MCP inputRequired result containing the form elicitation request
 * and the signed requestState (design 6.8).
 *
 * Offers allow_once and deny, plus allow_session ONLY when
 * prompt.state.allowSessionPermitted is true. Never sets a default value.
 */
export async function buildConfirmInputRequired(
  prompt: ConfirmPrompt,
  signer: ConfirmStateSigner<ServerContext>,
  ctx: ServerContext,
): Promise<InputRequiredResult> {
  const minted = await signer.mint(prompt.state, ctx);
  const allowSession = prompt.state.allowSessionPermitted && prompt.choices.includes('allow_session');
  const choices: string[] = allowSession ? ['allow_once', 'allow_session', 'deny'] : ['allow_once', 'deny'];

  return inputRequired({
    inputRequests: {
      [CONFIRM_INPUT_KEY]: inputRequired.elicit({
        message: prompt.message,
        requestedSchema: {
          type: 'object',
          properties: {
            decision: {
              type: 'string',
              title: 'Decision',
              enum: choices,
            },
          },
          required: ['decision'],
        },
      }),
    },
    requestState: minted,
  });
}

/**
 * Strictly parses the client's elicitation response from ctx.mcpReq.inputResponses.
 * Any missing, malformed, extra-property, or unexpected value returns `'invalid'`.
 */
export function parseConfirmAnswer(
  inputResponses: Record<string, unknown> | undefined,
  droppedInputResponseKeys?: readonly string[],
): ConfirmAnswer {
  if (droppedInputResponseKeys !== undefined && droppedInputResponseKeys.includes(CONFIRM_INPUT_KEY)) {
    return 'invalid';
  }
  if (inputResponses === undefined || !Object.prototype.hasOwnProperty.call(inputResponses, CONFIRM_INPUT_KEY)) {
    return 'invalid';
  }

  const view = inputResponse(inputResponses, CONFIRM_INPUT_KEY);
  if (view.kind !== 'elicit') {
    return 'invalid';
  }
  if (view.action === 'decline') {
    return 'declined';
  }
  if (view.action === 'cancel') {
    return 'cancelled';
  }
  if (view.action !== 'accept') {
    return 'invalid';
  }

  const content = view.content;
  if (!isPlainObject(content)) {
    return 'invalid';
  }
  const keys = Object.keys(content);
  if (keys.length !== 1 || keys[0] !== 'decision') {
    return 'invalid';
  }

  const decision = content['decision'];
  if (decision === 'allow_once' || decision === 'allow_session' || decision === 'deny') {
    return decision;
  }
  return 'invalid';
}

/**
 * Extracts a verified ConfirmReply from a re-entry ServerContext.
 * Returns undefined on the initial round when no verified requestState is present.
 * Never trusts inputResponses without a verified requestState.
 */
export function extractConfirmReply(ctx: ServerContext): ConfirmReply | undefined {
  const verifiedState = ctx.mcpReq.requestState<VerifiedConfirmState>();
  if (verifiedState === undefined) {
    return undefined;
  }
  if (!isConfirmStatePayload(verifiedState)) {
    return undefined;
  }
  const answer = parseConfirmAnswer(ctx.mcpReq.inputResponses, ctx.mcpReq.droppedInputResponseKeys);
  return {
    state: verifiedState,
    answer,
  };
}
