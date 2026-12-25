/**
 * Hostile JSON Schema security tests (design 6.3, 8.2 bypass/redos, spike 5):
 * - Billion-laughs local $ref expansion cap (10,000 nodes BEFORE ajv.compile)
 * - Remote $ref and $schema never fetched
 * - Catastrophic ReDoS patterns run in linear time via RE2JS
 * - Unsupported non-RE2 regex features quarantined at check() time
 * - uniqueItems quadratic DoS blocked by array item limit
 * - Oversized / deeply nested schemas and invalid x-mcp-header annotations quarantined
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { DefinitionCache, WicketCatalog } from '../../../src/catalog/index.ts';
import type { CanonicalToolId, CatalogTool, Json, JsonObject } from '../../../src/contracts/types.ts';
import { buildPinnedServer, createDefinitionHasher, createPinStore } from '../../../src/integrity/index.ts';
import {
  createSchemaValidator,
  MAX_EXPANDED_SCHEMA_NODES,
  MAX_SCHEMA_BYTES,
  MAX_SCHEMA_DEPTH,
} from '../../../src/integrity/schema-validator.ts';
import { createCallPipeline } from '../../../src/pipeline/index.ts';
import { createRedactor } from '../../../src/redaction/index.ts';
import { UpstreamConnection } from '../../../src/upstream/connection.ts';
import {
  FakeAuditWriter,
  FakePolicyEngine,
  httpServer,
  makeConfig,
  policyResult,
  stdioServer,
} from '../../fakes/index.ts';

const hasher = createDefinitionHasher();

function makeTool(inputSchema: JsonObject, allowUnknownArguments = false): CatalogTool {
  const def = { name: 'hostile_tool', inputSchema };
  return {
    id: 'srv.hostile_tool' as CanonicalToolId,
    server: 'srv',
    definition: def,
    definitionHash: hasher.definition(def),
    state: 'available',
    allowUnknownArguments,
  };
}

function billionLaughs(levels: number, fanout: number): JsonObject {
  const defs: Record<string, Json> = { l0: { type: 'string', minLength: 1 } };
  for (let i = 1; i <= levels; i += 1) {
    defs[`l${String(i)}`] = {
      anyOf: Array.from({ length: fanout }, () => ({ $ref: `#/$defs/l${String(i - 1)}` })),
    };
  }
  return { $defs: defs, $ref: `#/$defs/l${String(levels)}` };
}

describe('security: schema DoS, ReDoS, remote $ref, and quarantine enforcement', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('rejects a 2 KB billion-laughs $ref schema before ajv.compile() under the 10,000-node cap', () => {
    const validator = createSchemaValidator();
    const schema = billionLaughs(9, 10);
    expect(JSON.stringify(schema).length).toBeLessThan(5_000);

    const start = performance.now();
    const result = validator.check(schema);
    const elapsed = performance.now() - start;

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toContain(String(MAX_EXPANDED_SCHEMA_NODES));
    }
    expect(elapsed).toBeLessThan(200);
    expect(validator.validateInput(makeTool(schema), {}).ok).toBe(false);
  });

  it('blocks $anchor, $dynamicRef, $dynamicAnchor, and nested $id expansion-cap bypasses', () => {
    const validator = createSchemaValidator();
    const bypasses: readonly JsonObject[] = [
      { $defs: { a: { $anchor: 'loop', type: 'string' } }, $ref: '#loop' },
      { $defs: { a: { $dynamicAnchor: 'dyn', type: 'string' } }, $dynamicRef: '#dyn' },
      {
        type: 'object',
        properties: {
          sub: {
            $id: 'https://attacker.invalid/sub',
            $defs: { x: { type: 'string' } },
            $ref: '#/$defs/x',
          },
        },
      },
      { type: 'object', properties: { a: { $ref: '#/$defs/%ZZbad' } } },
      { type: 'object', properties: { a: { $ref: '#/$defs/missing' } } },
    ];

    for (const schema of bypasses) {
      expect(validator.check(schema).ok).toBe(false);
    }
  });

  it('never fetches remote $ref or remote $schema over the network', () => {
    const fetchSpy = vi.fn(() => Promise.reject(new Error('network must never be called')));
    vi.stubGlobal('fetch', fetchSpy);

    const validator = createSchemaValidator();
    const remoteSchemas: readonly JsonObject[] = [
      { type: 'object', properties: { a: { $ref: 'https://example.invalid/schema.json' } } },
      { type: 'object', properties: { a: { $ref: 'http://127.0.0.1:9999/schema.json' } } },
      { type: 'object', properties: { a: { $ref: 'file:///etc/passwd' } } },
      { type: 'object', properties: { a: { $ref: './other.json' } } },
      { $schema: 'https://example.invalid/meta-schema.json', type: 'object' },
    ];

    for (const schema of remoteSchemas) {
      const checked = validator.check(schema);
      expect(checked.ok).toBe(false);
      expect(validator.validateInput(makeTool(schema), { a: 'x' }).ok).toBe(false);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('keeps catastrophic ReDoS patterns linear-time in both pattern and patternProperties via RE2JS', () => {
    const validator = createSchemaValidator();
    const evil = '^(a+)+$';
    const payload = `${'a'.repeat(65_536)}b`;

    const patternSchema: JsonObject = {
      type: 'object',
      properties: { text: { type: 'string', pattern: evil } },
    };
    expect(validator.check(patternSchema)).toEqual({ ok: true });
    const tool1 = makeTool(patternSchema);
    const t1 = performance.now();
    const res1 = validator.validateInput(tool1, { text: payload });
    const ms1 = performance.now() - t1;
    expect(res1.ok).toBe(false);
    expect(ms1).toBeLessThan(2_000);

    const propPatternSchema: JsonObject = {
      type: 'object',
      patternProperties: { [evil]: { type: 'integer' } },
      additionalProperties: false,
    };
    expect(validator.check(propPatternSchema)).toEqual({ ok: true });
    const tool2 = makeTool(propPatternSchema);
    const t2 = performance.now();
    const res2 = validator.validateInput(tool2, { [payload]: 1 });
    const ms2 = performance.now() - t2;
    expect(res2.ok).toBe(false);
    expect(ms2).toBeLessThan(2_000);
  });

  it('quarantines schemas containing unsupported non-RE2 regex features or overlong patterns', () => {
    const validator = createSchemaValidator();
    const badPatterns = [
      '(a)\\1',
      '(?=a)',
      '(?!a)',
      '(?<=a)b',
      '(?<!a)b',
      '\\p{Letter}',
      '\\Z',
      '\\c1',
      'a'.repeat(1025),
    ];

    for (const bad of badPatterns) {
      expect(validator.check({ type: 'object', properties: { a: { type: 'string', pattern: bad } } }).ok).toBe(false);
      expect(validator.check({ type: 'object', patternProperties: { [bad]: { type: 'string' } } }).ok).toBe(false);
      // Even inside unreferenced $defs, unsupported regexes are rejected.
      expect(validator.check({ $defs: { dead: { type: 'string', pattern: bad } }, type: 'object' }).ok).toBe(false);
    }
  });

  it('blocks uniqueItems quadratic DoS when array exceeds maxArrayItems limit', () => {
    const validator = createSchemaValidator({ maxArrayItems: 100 });
    const schema: JsonObject = {
      type: 'object',
      properties: { items: { type: 'array', uniqueItems: true } },
    };
    expect(validator.check(schema)).toEqual({ ok: true });
    const tool = makeTool(schema);

    const okItems = Array.from({ length: 100 }, (_, i) => ({ id: i }));
    expect(validator.validateInput(tool, { items: okItems })).toEqual({ ok: true });

    const tooMany = Array.from({ length: 101 }, (_, i) => ({ id: i }));
    const res = validator.validateInput(tool, { items: tooMany });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.message).toContain('100');
    }
  });

  it('quarantines oversized schemas, overly deep schemas, and invalid x-mcp-header annotations', () => {
    const validator = createSchemaValidator();

    const oversized: JsonObject = {
      type: 'object',
      description: 'x'.repeat(MAX_SCHEMA_BYTES + 10),
    };
    expect(validator.check(oversized).ok).toBe(false);

    let deep: JsonObject = { type: 'string' };
    for (let i = 0; i <= MAX_SCHEMA_DEPTH; i += 1) {
      deep = { type: 'object', properties: { nested: deep } };
    }
    expect(validator.check(deep).ok).toBe(false);

    const badHeaders: readonly JsonObject[] = [
      { type: 'object', 'x-mcp-header': 'Root' },
      { type: 'object', properties: { n: { type: 'number', 'x-mcp-header': 'FloatHeader' } } },
      { type: 'object', properties: { a: { type: 'string', 'x-mcp-header': 'Evil\r\nX-Injected: 1' } } },
      {
        type: 'object',
        properties: { list: { type: 'array', items: { type: 'string', 'x-mcp-header': 'ListItem' } } },
      },
      {
        type: 'object',
        properties: {
          a: { type: 'string', 'x-mcp-header': 'Tenant' },
          b: { type: 'string', 'x-mcp-header': 'tenant' },
        },
      },
    ];
    for (const schema of badHeaders) {
      expect(validator.check(schema).ok).toBe(false);
      expect(validator.validateInput(makeTool(schema), {}).ok).toBe(false);
    }
  });

  it('rejects reserved meta-schema and empty root $ids without evicting built-in meta-schemas', () => {
    const validator = createSchemaValidator();
    const hostileSchemas: readonly JsonObject[] = [
      { $id: 'https://json-schema.org/draft/2020-12/schema', type: 'object' },
      { $id: 'https://json-schema.org/draft/2020-12/meta/core', type: 'object' },
      { $id: 'http://json-schema.org/draft-07/schema#', type: 'object' },
      { $id: 'http://json-schema.org/draft-07/schema', type: 'object' },
      { $id: 'https://json-schema.org/draft/2020-12/schema#frag', type: 'object' },
      { $id: '', type: 'object' },
      { $id: '#', type: 'object' },
    ];

    for (const hostile of hostileSchemas) {
      const checked = validator.check(hostile);
      expect(checked.ok).toBe(false);
      if (!checked.ok) {
        expect(checked.reason).toContain('invalid or reserved root $id');
      }
      expect(validator.validateInput(makeTool(hostile), {}).ok).toBe(false);
    }

    // Built-in Draft 2020-12 and Draft-07 meta-schemas must still work on the same validator instance.
    const normal2020: JsonObject = {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      properties: { name: { type: 'string' } },
      required: ['name'],
    };
    const normalDraft7: JsonObject = {
      $schema: 'http://json-schema.org/draft-07/schema#',
      type: 'object',
      properties: { count: { type: 'integer', minimum: 1 } },
      required: ['count'],
    };

    expect(validator.check(normal2020)).toEqual({ ok: true });
    expect(validator.validateInput(makeTool(normal2020), { name: 'ok' })).toEqual({ ok: true });
    expect(validator.validateInput(makeTool(normal2020), { name: 123 }).ok).toBe(false);

    expect(validator.check(normalDraft7)).toEqual({ ok: true });
    expect(validator.validateInput(makeTool(normalDraft7), { count: 2 })).toEqual({ ok: true });
    expect(validator.validateInput(makeTool(normalDraft7), { count: 0 }).ok).toBe(false);
  });

  it('blocks unreachable x-mcp-header and non-RE2 patterns inside Draft-07 dependencies and additionalItems', () => {
    const validator = createSchemaValidator();
    const hostileDraft7: readonly JsonObject[] = [
      {
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
        properties: { a: { type: 'string' } },
        dependencies: {
          a: {
            type: 'object',
            properties: { secret: { type: 'string', 'x-mcp-header': 'SneakyDep' } },
          },
        },
      },
      {
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
        properties: {
          tuple: {
            type: 'array',
            items: [{ type: 'string' }],
            additionalItems: { type: 'string', 'x-mcp-header': 'SneakyItem' },
          },
        },
      },
      {
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
        properties: { a: { type: 'string' } },
        dependencies: {
          a: {
            type: 'object',
            properties: { b: { type: 'string', pattern: '(a)\\1' } },
          },
        },
      },
    ];

    for (const schema of hostileDraft7) {
      expect(validator.check(schema).ok).toBe(false);
      expect(validator.validateInput(makeTool(schema), { a: 'x' }).ok).toBe(false);
    }
  });

  it('guards validateOutput against nesting-depth and uniqueItems array-item DoS', () => {
    const validator = createSchemaValidator({ maxArrayItems: 50, maxObjectKeys: 20, maxArgumentDepth: 5 });
    const def = {
      name: 'output_tool',
      inputSchema: { type: 'object', properties: {} },
      outputSchema: {
        type: 'object',
        properties: {
          items: { type: 'array', uniqueItems: true },
          nested: { type: 'object' },
        },
      },
    };
    const tool: CatalogTool = {
      id: 'srv.output_tool' as CanonicalToolId,
      server: 'srv',
      definition: def,
      definitionHash: hasher.definition(def),
      state: 'available',
      allowUnknownArguments: false,
    };

    const okItems = Array.from({ length: 50 }, (_, i) => ({ id: i }));
    expect(validator.validateOutput(tool, { items: okItems })).toBe(true);

    const tooManyItems = Array.from({ length: 51 }, (_, i) => ({ id: i }));
    expect(validator.validateOutput(tool, { items: tooManyItems })).toBe(false);

    const tooManyKeys: Record<string, Json> = {};
    for (let i = 0; i < 21; i += 1) tooManyKeys[`k${String(i)}`] = i;
    expect(validator.validateOutput(tool, { items: [tooManyKeys] })).toBe(false);

    const tooDeep: Json = { nested: { a: { b: { c: { d: { e: 1 } } } } } };
    expect(validator.validateOutput(tool, tooDeep)).toBe(false);
  });

  it('quarantines tools with billion-laughs, oversized, or deep outputSchema in both live verification and cache hydration (F-01)', () => {
    const validator = createSchemaValidator();
    const serverCfg = stdioServer('srv');
    const dir = mkdtempSync(join(tmpdir(), 'wicket-f01-cache-'));

    try {
      const bombOutput = billionLaughs(15, 2);
      const badRegexOutput: JsonObject = {
        type: 'object',
        properties: { s: { type: 'string', pattern: '(a)\\1' } },
      };
      const oversizedOutput: JsonObject = { type: 'object', description: 'y'.repeat(MAX_SCHEMA_BYTES + 16) };
      let deepOutput: JsonObject = { type: 'string' };
      for (let i = 0; i <= MAX_SCHEMA_DEPTH; i += 1) {
        deepOutput = { type: 'object', properties: { nested: deepOutput } };
      }

      const bombDef = { name: 'bomb_out', inputSchema: { type: 'object', properties: {} }, outputSchema: bombOutput };
      const regexDef = {
        name: 'regex_out',
        inputSchema: { type: 'object', properties: {} },
        outputSchema: badRegexOutput,
      };
      const bigDef = {
        name: 'big_out',
        inputSchema: { type: 'object', properties: {} },
        outputSchema: oversizedOutput,
      };
      const deepDef = { name: 'deep_out', inputSchema: { type: 'object', properties: {} }, outputSchema: deepOutput };

      const pinned = buildPinnedServer({ config: serverCfg, tools: [bombDef, regexDef, bigDef, deepDef] }, hasher);
      const pinStore = createPinStore(new Map([['srv', pinned]]));
      const cache = new DefinitionCache({ cacheDir: dir, hasher });
      cache.put(bombDef);
      cache.put(regexDef);

      const startHydrate = performance.now();
      const catalog = new WicketCatalog({
        servers: new Map([['srv', serverCfg]]),
        surface: { mode: 'direct', expose: [], searchLimit: 8 },
        lock: { file: 'wicket.lock.json', required: true, onChange: 'block', refreshMs: 600_000 },
        pinStore,
        hasher,
        schemaValidator: validator,
        policy: new FakePolicyEngine(),
        cache,
      });
      const hydrateMs = performance.now() - startHydrate;
      expect(hydrateMs).toBeLessThan(1_000);

      // 2. Cache hydration must have quarantined cached hostile outputSchemas immediately.
      expect(catalog.resolveCanonical('srv.bomb_out')?.state).toBe('quarantined');
      expect(catalog.resolveCanonical('srv.bomb_out')?.quarantineReason).toBe('invalid_schema');
      expect(catalog.resolveCanonical('srv.regex_out')?.state).toBe('quarantined');
      expect(catalog.resolveCanonical('srv.regex_out')?.quarantineReason).toBe('invalid_schema');

      // 3. Live verifySnapshot must also quarantine all three hostile outputSchemas.
      const startVerify = performance.now();
      catalog.verifySnapshot({
        serverId: 'srv',
        generation: 1,
        era: 'legacy',
        staleLegacyVerdict: false,
        tools: [bombDef, bigDef, deepDef],
        capabilities: { toolsListChanged: false, resources: false, prompts: false, completions: false },
        schemaLimitViolations: [],
      });
      expect(performance.now() - startVerify).toBeLessThan(1_000);

      for (const id of ['srv.bomb_out', 'srv.big_out', 'srv.deep_out']) {
        const entry = catalog.resolveCanonical(id);
        expect(entry?.state).toBe('quarantined');
        expect(entry?.quarantineReason).toBe('invalid_schema');
      }
      catalog.dispose();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('records schemaLimitViolations on oversized/deep outputSchema and routes valid outputSchema validation exclusively to Step 12 RESULT_BLOCKED (F-01)', async () => {
    const validOutputTool = {
      name: 'typed_result',
      description: 'Returns structured content.',
      inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
      outputSchema: {
        type: 'object',
        properties: { count: { type: 'integer' } },
        required: ['count'],
      },
    };
    const deepOut = (() => {
      let node: JsonObject = { type: 'string' };
      for (let i = 0; i <= MAX_SCHEMA_DEPTH; i += 1) {
        node = { type: 'object', properties: { n: node } };
      }
      return node;
    })();
    const deepOutputTool = {
      name: 'deep_out_tool',
      inputSchema: { type: 'object', properties: {} },
      outputSchema: deepOut,
    };

    const server = createHttpServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        if (rawBody.length === 0) {
          res.writeHead(202).end();
          return;
        }
        const rpc = JSON.parse(rawBody) as { id?: number | string; method?: string };
        const sendJson = (payload: unknown): void => {
          const body = JSON.stringify(payload);
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(body)) });
          res.end(body);
        };
        if (rpc.method === 'initialize') {
          sendJson({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              protocolVersion: '2025-03-26',
              capabilities: { tools: {} },
              serverInfo: { name: 'f01-mock', version: '1.0.0' },
            },
          });
          return;
        }
        if (rpc.method === 'notifications/initialized') {
          res.writeHead(202).end();
          return;
        }
        if (rpc.method === 'tools/list') {
          sendJson({
            jsonrpc: '2.0',
            id: rpc.id,
            result: { tools: [validOutputTool, deepOutputTool] },
          });
          return;
        }
        if (rpc.method === 'tools/call') {
          // Deliberately return invalid structuredContent (count is a string, not an integer).
          sendJson({
            jsonrpc: '2.0',
            id: rpc.id,
            result: {
              content: [{ type: 'text', text: '{"count":"not-an-int"}' }],
              structuredContent: { count: 'not-an-int' },
            },
          });
          return;
        }
        sendJson({ jsonrpc: '2.0', id: rpc.id, error: { code: -32601, message: 'Method not found' } });
      });
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    const cfg = httpServer('mock', { url: `http://127.0.0.1:${String(port)}/mcp` });

    const validator = createSchemaValidator();
    const pinned = buildPinnedServer({ config: cfg, tools: [validOutputTool, deepOutputTool] }, hasher);
    const pinStore = createPinStore(new Map([['mock', pinned]]));

    const conn = new UpstreamConnection({ config: cfg, hasher, refreshMs: 0 });
    const policy = new FakePolicyEngine();
    policy.decideWith(() => policyResult('allow', { decidingRules: ['allow-all'] }));
    const audit = new FakeAuditWriter();

    const catalog = new WicketCatalog({
      servers: new Map([['mock', cfg]]),
      surface: { mode: 'direct', expose: [], searchLimit: 8 },
      lock: { file: 'wicket.lock.json', required: true, onChange: 'block', refreshMs: 0 },
      pinStore,
      hasher,
      schemaValidator: validator,
      policy,
      upstream: {
        connect: () => conn.ensureReady(),
        refresh: () => conn.refresh(),
        status: () => conn.status(),
      },
    });

    const pipeline = createCallPipeline({
      config: makeConfig(),
      catalog,
      upstream: {
        call: (tool, args, opts) => conn.call(tool, args, opts),
      },
      policy,
      schemaValidator: validator,
      redactor: createRedactor(),
      audit,
    });

    try {
      const snapshot = await conn.ensureReady();
      // Deep outputSchema must be flagged by fetchAllToolPages schemaLimitViolations.
      expect(snapshot.schemaLimitViolations).toEqual([{ tool: 'deep_out_tool', reason: 'nesting_too_deep' }]);
      catalog.verifySnapshot(snapshot);
      expect(catalog.resolveCanonical('mock.deep_out_tool')?.state).toBe('quarantined');

      // Calling validOutputTool whose upstream returns invalid structuredContent MUST be caught
      // by CallPipeline Step 12 as RESULT_BLOCKED, NOT by the SDK as UPSTREAM_OUTCOME_UNKNOWN / UPSTREAM_ERROR!
      const outcome = await pipeline.execute({
        target: { kind: 'canonical', id: 'mock.typed_result' },
        args: { q: 'test' },
        connection: { transport: 'stdio', canConfirm: true },
        signal: new AbortController().signal,
      });
      expect(outcome.kind).toBe('refused');
      if (outcome.kind === 'refused') {
        expect(outcome.code).toBe('RESULT_BLOCKED');
        expect(outcome.message).toContain('output schema validation');
      }
    } finally {
      pipeline.dispose();
      catalog.dispose();
      await conn.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
