/**
 * Spike 4 (design 8.5): `client.listen` works on a connection made with a
 * modern `prior`. `sendToolListChanged()` on modern stdio and
 * `handler.notify.toolsChanged()` on modern HTTP reach an open listen stream.
 */
import { join } from 'node:path';

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import type { Transport } from '@modelcontextprotocol/client';
import { describe, expect, it } from 'vitest';

import { connectWithPrior, probeEra } from './support/era-probe.ts';
import { FIXTURES, startBasicHttp } from './support/http-fixture.ts';

function waitForToolsChanged(client: Client, ms = 5000): Promise<boolean> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), ms);
    client.setNotificationHandler('notifications/tools/list_changed', () => {
      clearTimeout(timer);
      resolve(true);
    });
  });
}

async function listenAndTrigger(client: Client): Promise<void> {
  const received = waitForToolsChanged(client);
  const subscription = await client.listen({ toolsListChanged: true });
  expect(subscription.honoredFilter).toMatchObject({ toolsListChanged: true });
  await client.callTool({ name: 'notify_tools_changed', arguments: {} });
  expect(await received).toBe(true);
  await subscription.close();
  expect(await subscription.closed).toBe('local');
}

describe('spike 4: listen on a connection made with a modern prior', () => {
  it('stdio: sendToolListChanged reaches an open listen stream', async () => {
    const launch = { command: process.execPath, args: [join(FIXTURES, 'basic-stdio.ts')] };
    const probe = await probeEra(launch, 2000);
    expect(probe.outcome).toMatchObject({ ok: true, verdict: { kind: 'modern' } });
    if (!probe.outcome.ok) return;
    const { client, transport } = await connectWithPrior(launch, probe.outcome.verdict);
    try {
      await listenAndTrigger(client);
    } finally {
      await client.close();
      await transport.close();
    }
  });

  it('stdio: without listen, a modern prior connection receives no list change', async () => {
    const launch = { command: process.execPath, args: [join(FIXTURES, 'basic-stdio.ts')] };
    const probe = await probeEra(launch, 2000);
    if (!probe.outcome.ok) throw new Error('probe failed');
    const { client, transport } = await connectWithPrior(launch, probe.outcome.verdict);
    try {
      const received = waitForToolsChanged(client, 1000);
      await client.callTool({ name: 'notify_tools_changed', arguments: {} });
      expect(await received).toBe(false);
    } finally {
      await client.close();
      await transport.close();
    }
  });

  it('HTTP: handler.notify.toolsChanged reaches an open listen stream', async () => {
    const fixture = await startBasicHttp();
    try {
      // HTTP upstreams may use auto (design 5.2). The result becomes the prior.
      const prober = new Client({ name: 'probe', version: '0' }, { versionNegotiation: { mode: 'auto' } });
      await prober.connect(new StreamableHTTPClientTransport(fixture.url) as Transport);
      const discover = prober.getDiscoverResult();
      await prober.close();
      expect(discover).toBeDefined();
      if (discover === undefined) return;

      const client = new Client({ name: 'session', version: '0' }, { versionNegotiation: { mode: 'legacy' } });
      await client.connect(new StreamableHTTPClientTransport(fixture.url) as Transport, {
        prior: { kind: 'modern', discover },
      });
      try {
        await listenAndTrigger(client);
      } finally {
        await client.close();
      }
    } finally {
      await fixture.stop();
    }
  });
});
