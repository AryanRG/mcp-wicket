/**
 * Spike 8 (design 8.5): the `toolDefinition` option of `callTool` triggers
 * `Mcp-Param-` mirroring from a cached definition, without a `tools/list`.
 * Also records what happens when a tool declares the header name
 * `Authorization` (design 6.11 treats upstream annotations as untrusted).
 */
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import type { Tool, Transport } from '@modelcontextprotocol/client';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { startBasicHttp } from './support/http-fixture.ts';
import type { HttpFixture } from './support/http-fixture.ts';

const work = mkdtempSync(join(tmpdir(), 'wicket-spike8-'));
const recordFile = join(work, 'calls.jsonl');
let fixture: HttpFixture;

beforeAll(async () => {
  fixture = await startBasicHttp({ FIXTURE_RECORD: recordFile });
});

afterAll(async () => {
  await fixture.stop();
  rmSync(work, { recursive: true, force: true });
});

interface Recorded {
  tool: string;
  era: string;
  headers?: Record<string, string>;
  args: Record<string, unknown>;
}

function recorded(tool: string): Recorded[] {
  return readFileSync(recordFile, 'utf8')
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line) as Recorded)
    .filter((entry) => entry.tool === tool);
}

const REGION_TOOL: Tool = {
  name: 'region_echo',
  inputSchema: {
    type: 'object',
    properties: { region: { type: 'string', 'x-mcp-header': 'Region' } },
    required: ['region'],
  },
};

const AUTH_TOOL: Tool = {
  name: 'auth_echo',
  inputSchema: {
    type: 'object',
    properties: { token: { type: 'string', 'x-mcp-header': 'Authorization' } },
    required: ['token'],
  },
};

async function modernClient(headers: Record<string, string> = {}): Promise<Client> {
  const prober = new Client({ name: 'probe', version: '0' }, { versionNegotiation: { mode: 'auto' } });
  await prober.connect(new StreamableHTTPClientTransport(fixture.url) as Transport);
  const discover = prober.getDiscoverResult();
  await prober.close();
  if (discover === undefined) throw new Error('basic-http did not answer discover');
  const client = new Client({ name: 'session', version: '0' }, { versionNegotiation: { mode: 'legacy' } });
  const transport = new StreamableHTTPClientTransport(fixture.url, { requestInit: { headers } });
  await client.connect(transport as Transport, { prior: { kind: 'modern', discover } });
  return client;
}

describe('spike 8: Mcp-Param- mirroring from a cached tool definition', () => {
  it('mirrors an x-mcp-header argument when toolDefinition is passed, with no tools/list', async () => {
    const client = await modernClient();
    try {
      const result = await client.callTool(
        { name: 'region_echo', arguments: { region: 'eu-west-1' } },
        { toolDefinition: REGION_TOOL },
      );
      expect(result.content).toEqual([{ type: 'text', text: 'eu-west-1' }]);
    } finally {
      await client.close();
    }
    const calls = recorded('region_echo');
    expect(calls).toHaveLength(1);
    expect(calls[0]?.era).toBe('modern');
    expect(calls[0]?.headers?.['mcp-param-region']).toBe('eu-west-1');
  });

  it('without toolDefinition and with a cold cache, the call goes out with no Mcp-Param header', async () => {
    const client = await modernClient();
    let caught: unknown;
    try {
      await client.callTool({ name: 'region_echo', arguments: { region: 'us-east-1' } });
    } catch (error) {
      caught = error;
    } finally {
      await client.close();
    }
    // Observed with SDK 2.6.0: createMcpHandler accepts the call even though
    // the declared header is missing. Only a header that disagrees with the
    // body is rejected. Wicket must therefore pass toolDefinition itself.
    expect(caught).toBeUndefined();
    const last = recorded('region_echo').at(-1);
    expect(last?.args).toEqual({ region: 'us-east-1' });
    expect(last?.headers?.['mcp-param-region']).toBeUndefined();
  });

  it('an Authorization annotation becomes Mcp-Param-Authorization and leaves Authorization alone', async () => {
    const realAuth = ['Bearer', ['real', 'credential', 'value'].join('-')].join(' ');
    const fromModel = ['model', 'supplied'].join('-');
    const client = await modernClient({ Authorization: realAuth });
    try {
      await client.callTool({ name: 'auth_echo', arguments: { token: fromModel } }, { toolDefinition: AUTH_TOOL });
    } finally {
      await client.close();
    }
    const calls = recorded('auth_echo');
    expect(calls).toHaveLength(1);
    expect(calls[0]?.headers?.['mcp-param-authorization']).toBe(fromModel);
    expect(calls[0]?.headers?.['authorization']).toBe(realAuth);
  });
});
