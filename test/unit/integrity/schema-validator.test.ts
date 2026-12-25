import { describe, expect, it } from 'vitest';

import type { CanonicalToolId, CatalogTool, JsonObject, ToolDefinition } from '../../../src/contracts/types.ts';
import { createDefinitionHasher } from '../../../src/integrity/canonical.ts';
import {
  createRe2Ajv,
  createSchemaValidator,
  inspectSchemaExpansion,
  requiresStrictTopLevelKeys,
} from '../../../src/integrity/schema-validator.ts';

const hasher = createDefinitionHasher();

function makeTool(
  inputSchema: JsonObject,
  opts: {
    allowUnknownArguments?: boolean;
    outputSchema?: JsonObject;
    state?: 'available' | 'quarantined';
    omitDefinition?: boolean;
  } = {},
): CatalogTool {
  const def: ToolDefinition = {
    name: 'test_tool',
    inputSchema,
    ...(opts.outputSchema !== undefined ? { outputSchema: opts.outputSchema } : {}),
  };
  return {
    id: 'srv.test_tool' as CanonicalToolId,
    server: 'srv',
    ...(opts.omitDefinition ? {} : { definition: def }),
    definitionHash: hasher.definition(def),
    state: opts.state ?? 'available',
    allowUnknownArguments: opts.allowUnknownArguments ?? false,
  };
}

describe('SchemaValidator (Ajv 2020-12 + RE2JS)', () => {
  const validator = createSchemaValidator();

  it('validates draft 2020-12 and draft-07 input schemas with RE2JS search semantics', () => {
    const schema2020: JsonObject = {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      properties: {
        tag: { type: 'string', pattern: 'foo' },
        strict: { type: 'string', pattern: '^\\u0041+$' },
      },
      required: ['tag'],
    };
    expect(validator.check(schema2020)).toEqual({ ok: true });
    const tool = makeTool(schema2020);
    // Search semantics: "foo" matches anywhere in the string; "^\\u0041+$" matches "AAA".
    expect(validator.validateInput(tool, { tag: 'xxfooyy', strict: 'AAA' })).toEqual({ ok: true });
    expect(validator.validateInput(tool, { tag: 'bar' }).ok).toBe(false);
    expect(validator.validateInput(tool, { tag: 'foo', strict: 'ABA' }).ok).toBe(false);

    const schemaDraft7: JsonObject = {
      $schema: 'http://json-schema.org/draft-07/schema#',
      type: 'object',
      properties: { count: { type: 'integer', minimum: 1 } },
      required: ['count'],
    };
    expect(validator.check(schemaDraft7)).toEqual({ ok: true });
    const draft7Tool = makeTool(schemaDraft7);
    expect(validator.validateInput(draft7Tool, { count: 3 })).toEqual({ ok: true });
    expect(validator.validateInput(draft7Tool, { count: 0 }).ok).toBe(false);
  });

  it('supports patternProperties with RE2JS search semantics', () => {
    const schema: JsonObject = {
      type: 'object',
      patternProperties: { id: { type: 'integer' } },
      additionalProperties: false,
    };
    expect(validator.check(schema)).toEqual({ ok: true });
    const tool = makeTool(schema);
    expect(validator.validateInput(tool, { user_id_1: 42 })).toEqual({ ok: true });
    expect(validator.validateInput(tool, { user_id_1: 'bad' }).ok).toBe(false);
    expect(validator.validateInput(tool, { other: 1 }).ok).toBe(false);
  });

  it('enforces strict unknown top-level property rejection unless opted out (design 6.3)', () => {
    const plainSchema: JsonObject = {
      type: 'object',
      properties: {
        owner: { type: 'string' },
        repo: { type: 'string' },
      },
      required: ['owner'],
    };
    expect(requiresStrictTopLevelKeys(plainSchema)).toBe(true);

    const strictTool = makeTool(plainSchema, { allowUnknownArguments: false });
    expect(validator.validateInput(strictTool, { owner: 'acme' })).toEqual({ ok: true });
    const rejected = validator.validateInput(strictTool, { owner: 'acme', secretAlias: 'bypass' });
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) {
      expect(rejected.message).toContain('unknown argument "secretAlias"');
      // Never leak raw argument values in validation errors.
      expect(rejected.message).not.toContain('bypass');
    }

    // Opt-out via allowUnknownArguments: true
    const permissiveTool = makeTool(plainSchema, { allowUnknownArguments: true });
    expect(validator.validateInput(permissiveTool, { owner: 'acme', secretAlias: 'ok' })).toEqual({ ok: true });

    // Zero-argument plain object schema rejects any extra top-level argument.
    const zeroArgTool = makeTool({ type: 'object', properties: {} });
    expect(validator.validateInput(zeroArgTool, {})).toEqual({ ok: true });
    expect(validator.validateInput(zeroArgTool, { extra: 1 }).ok).toBe(false);

    // Explicit additionalProperties: true opts out of strict top-level rejection.
    const explicitAdditional: JsonObject = {
      type: 'object',
      properties: { a: { type: 'string' } },
      additionalProperties: true,
    };
    expect(requiresStrictTopLevelKeys(explicitAdditional)).toBe(false);
    expect(validator.validateInput(makeTool(explicitAdditional), { a: 'x', extra: 1 })).toEqual({ ok: true });

    // Composition and patternProperties opt out of automatic top-level rejection.
    expect(
      requiresStrictTopLevelKeys({
        type: 'object',
        properties: { a: { type: 'string' } },
        anyOf: [{ required: ['a'] }],
      }),
    ).toBe(false);
    expect(
      requiresStrictTopLevelKeys({
        type: 'object',
        properties: { a: { type: 'string' } },
        patternProperties: { '^x-': { type: 'string' } },
      }),
    ).toBe(false);
    expect(requiresStrictTopLevelKeys({ type: 'object' })).toBe(false);
  });

  it('accepts valid shared and recursive local $ref schemas and property literally named "$ref"', () => {
    const schema: JsonObject = {
      $defs: {
        address: { type: 'object', properties: { street: { type: 'string' } }, required: ['street'] },
        tree: {
          type: 'object',
          properties: { value: { type: 'number' }, children: { type: 'array', items: { $ref: '#/$defs/tree' } } },
        },
      },
      type: 'object',
      properties: {
        home: { $ref: '#/$defs/address' },
        work: { $ref: '#/$defs/address' },
        tree: { $ref: '#/$defs/tree' },
        $ref: { type: 'string' },
      },
    };
    const inspected = inspectSchemaExpansion(schema);
    expect(inspected.ok).toBe(true);
    expect(validator.check(schema)).toEqual({ ok: true });

    const tool = makeTool(schema);
    expect(
      validator.validateInput(tool, {
        home: { street: 'Main' },
        tree: { value: 1, children: [{ value: 2, children: [] }] },
        $ref: 'literal-value',
      }),
    ).toEqual({ ok: true });
  });

  it('allows a local recursive reference to a root with an $id, but rejects nested identifiers', () => {
    const tree = {
      $id: 'https://example.invalid/tree',
      type: 'object',
      required: ['value'],
      properties: { value: { type: 'integer' }, child: { $ref: '#' } },
    };
    expect(validator.check(tree)).toEqual({ ok: true });
    const tool = makeTool(tree);
    expect(validator.validateInput(tool, { value: 1, child: { value: 2 } })).toEqual({ ok: true });
    expect(validator.validateInput(tool, { value: 1, child: {} }).ok).toBe(false);
    expect(validator.check({ properties: { subtree: tree } }).ok).toBe(false);
  });

  it('isolates top-level $id across tools (including local $defs) so separate tools never collide', () => {
    const s1: JsonObject = {
      $id: 'https://example.invalid/shared',
      $defs: { val: { type: 'string' } },
      type: 'object',
      properties: { x: { $ref: '#/$defs/val' } },
    };
    const s2: JsonObject = {
      $id: 'https://example.invalid/shared',
      $defs: { val: { type: 'integer' } },
      type: 'object',
      properties: { x: { $ref: '#/$defs/val' } },
    };
    expect(validator.check(s1)).toEqual({ ok: true });
    expect(validator.check(s2)).toEqual({ ok: true });
    expect(validator.validateInput(makeTool(s1), { x: 'hi' })).toEqual({ ok: true });
    expect(validator.validateInput(makeTool(s2), { x: 42 })).toEqual({ ok: true });
    expect(validator.validateInput(makeTool(s1), { x: 42 }).ok).toBe(false);
  });

  it('enforces argument key count, depth, and __proto__ limits before running Ajv', () => {
    const limited = createSchemaValidator({ maxObjectKeys: 2, maxArgumentDepth: 3 });
    const tool = makeTool({ type: 'object' });
    expect(limited.validateInput(tool, { a: 1, b: 2 })).toEqual({ ok: true });
    expect(limited.validateInput(tool, { a: 1, b: 2, c: 3 }).ok).toBe(false);
    expect(limited.validateInput(tool, { a: { b: { c: { d: 1 } } } }).ok).toBe(false);

    const protoArgs = JSON.parse('{"__proto__":{"polluted":true}}') as JsonObject;
    expect(limited.validateInput(tool, protoArgs).ok).toBe(false);
  });

  it('applies configured collection limits to arguments while retaining output validation', () => {
    const limited = createSchemaValidator({ argumentLimits: { maxArrayItems: 1, maxObjectKeys: 1 } });
    const rows = {
      rows: [
        { a: 1, b: 2 },
        { a: 2, b: 3 },
      ],
    };
    const schema = { type: 'object', properties: { rows: { type: 'array', uniqueItems: true } } };
    const tool = makeTool(schema, { outputSchema: schema });
    expect(limited.validateInput(tool, rows).ok).toBe(false);
    expect(limited.validateOutput(tool, rows)).toBe(true);
    expect(limited.validateOutput(tool, { rows: [1, 1] })).toBe(false);
    const wide = makeTool({}, { outputSchema: { type: 'array' } });
    expect(
      validator.validateOutput(
        wide,
        Array.from({ length: 10_001 }, () => 1),
      ),
    ).toBe(true);
  });

  it('validates outputSchema and fails closed for quarantined or unloaded tools', () => {
    const tool = makeTool(
      { type: 'object', properties: { id: { type: 'string' } } },
      { outputSchema: { type: 'object', properties: { count: { type: 'integer' } }, required: ['count'] } },
    );
    expect(validator.validateOutput(tool, { count: 5 })).toBe(true);
    expect(validator.validateOutput(tool, { count: 'five' })).toBe(false);

    const noOut = makeTool({ type: 'object', properties: {} });
    expect(validator.validateOutput(noOut, { anything: true })).toBe(true);

    const quarantined = makeTool({ type: 'object', properties: {} }, { state: 'quarantined' });
    expect(validator.validateInput(quarantined, {}).ok).toBe(false);
    expect(validator.validateOutput(quarantined, {})).toBe(false);

    const unloaded = makeTool({ type: 'object', properties: {} }, { omitDefinition: true });
    expect(validator.validateInput(unloaded, {}).ok).toBe(false);
    expect(validator.validateOutput(unloaded, {})).toBe(false);
  });

  it('handles Draft-07 dependencies with a property named "pattern" and schema-valued dependencies', () => {
    const propDepSchema: JsonObject = {
      $schema: 'http://json-schema.org/draft-07/schema#',
      type: 'object',
      properties: {
        pattern: { type: 'string' },
        flags: { type: 'string' },
      },
      dependencies: {
        pattern: ['flags'],
      },
    };
    expect(requiresStrictTopLevelKeys(propDepSchema)).toBe(false);
    expect(validator.check(propDepSchema)).toEqual({ ok: true });
    const propDepTool = makeTool(propDepSchema);
    expect(validator.validateInput(propDepTool, { pattern: 'abc', flags: 'i' })).toEqual({ ok: true });

    const schemaDepSchema: JsonObject = {
      $schema: 'http://json-schema.org/draft-07/schema#',
      type: 'object',
      properties: {
        pattern: { type: 'string' },
      },
      dependencies: {
        pattern: {
          type: 'object',
          properties: {
            flags: { type: 'string', pattern: '^[a-z]+$' },
          },
          required: ['flags'],
        },
      },
    };
    expect(requiresStrictTopLevelKeys(schemaDepSchema)).toBe(false);
    expect(validator.check(schemaDepSchema)).toEqual({ ok: true });
    const schemaDepTool = makeTool(schemaDepSchema);
    expect(validator.validateInput(schemaDepTool, { pattern: 'abc', flags: 'im' })).toEqual({ ok: true });
  });

  it('exports createRe2Ajv usable directly for downstream output validators', () => {
    const ajv = createRe2Ajv();
    const fn = ajv.compile({ type: 'object', properties: { s: { type: 'string', pattern: '^ok$' } } });
    expect(fn({ s: 'ok' })).toBe(true);
    expect(fn({ s: 'nope' })).toBe(false);
  });
});
