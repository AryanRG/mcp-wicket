/**
 * Spike prototype of the stdio era probe (design 5.2). A1 builds the real one
 * in src/upstream/era-probe.ts.
 *
 * The probe uses a disposable child and SDK `mode: 'auto'`. Sessions never use
 * `auto`: they start a fresh child and connect with `prior`.
 */
import { Client } from '@modelcontextprotocol/client';
import type { DiscoverResult } from '@modelcontextprotocol/client';

import { GroupStdioTransport } from './group-stdio-transport.ts';
import type { GroupStdioOptions } from './group-stdio-transport.ts';

export type EraVerdict = { kind: 'modern'; discover: DiscoverResult } | { kind: 'legacy' };

export type ProbeOutcome =
  | { ok: true; verdict: EraVerdict; reason: 'discover' | 'fallback' | 'closed-during-probe' }
  | { ok: false; error: string };

export interface ProbeResult {
  outcome: ProbeOutcome;
  /** Process group id of the probe child, for leak checks. */
  pgid: number | null;
}

export async function probeEra(launch: GroupStdioOptions, timeoutMs = 5000): Promise<ProbeResult> {
  const transport = new GroupStdioTransport(launch);
  let started = false;
  const client = new Client(
    { name: 'wicket-probe', version: '0.0.0' },
    { versionNegotiation: { mode: 'auto', probe: { timeoutMs } } },
  );
  const wrapStart = transport.start.bind(transport);
  transport.start = async () => {
    await wrapStart();
    started = true;
  };
  try {
    try {
      await client.connect(transport);
    } catch (error) {
      // The child started and then closed its pipes during the probe. The SDK
      // reports this as ERA_NEGOTIATION_FAILED on a custom transport, so the
      // probe classifies it itself (design 5.2).
      if (started && transport.isClosed) {
        return {
          outcome: { ok: true, verdict: { kind: 'legacy' }, reason: 'closed-during-probe' },
          pgid: transport.pid,
        };
      }
      return { outcome: { ok: false, error: (error as Error).message }, pgid: transport.pid };
    }
    const discover = client.getDiscoverResult();
    if (discover !== undefined) {
      return { outcome: { ok: true, verdict: { kind: 'modern', discover }, reason: 'discover' }, pgid: transport.pid };
    }
    return { outcome: { ok: true, verdict: { kind: 'legacy' }, reason: 'fallback' }, pgid: transport.pid };
  } finally {
    // Stop the whole probe process group on every path.
    await transport.close();
    await client.close().catch(() => undefined);
  }
}

/** Connects a fresh session child with the probe verdict as `prior`. */
export async function connectWithPrior(
  launch: GroupStdioOptions,
  verdict: EraVerdict,
): Promise<{ client: Client; transport: GroupStdioTransport }> {
  const transport = new GroupStdioTransport(launch);
  // `prior` bypasses versionNegotiation entirely in SDK 2.6.0. The mode is
  // 'legacy' so a missing prior can never turn into an in-place auto probe.
  const client = new Client({ name: 'wicket-session', version: '0.0.0' }, { versionNegotiation: { mode: 'legacy' } });
  await client.connect(transport, { prior: verdict });
  return { client, transport };
}
