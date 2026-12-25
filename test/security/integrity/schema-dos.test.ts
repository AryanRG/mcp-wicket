/**
 * Hostile JSON Schema security tests (design 6.3, 8.2 bypass/redos, spike 5):
 * - Billion-laughs local $ref expansion cap (10,000 nodes BEFORE ajv.compile)
 * - Remote $ref and $schema never fetched
 * - Catastrophic ReDoS patterns run in linear time via RE2JS
 * - Unsupported non-RE2 regex features quarantined at check() time
 * - uniqueItems quadratic DoS blocked by array item limit
 * - Oversized / deeply nested schemas and invalid x-mcp-header annotations quarantined
 */
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { CanonicalToolId, CatalogTool, Json, JsonObject } from '../../../src/contracts/types.ts';
import { createDefinitionHasher } from '../../../src/integrity/canonical.ts';
import {
  createSchemaValidator,
  MAX_EXPANDED_SCHEMA_NODES,
  MAX_SCHEMA_BYTES,
  MAX_SCHEMA_DEPTH,
} from '../../../src/integrity/schema-validator.ts';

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
});
