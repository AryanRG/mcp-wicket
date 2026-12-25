import { describe, expect, it } from 'vitest';

import {
  MAX_INDEX_DESCRIPTION_CHARS,
  MAX_SUMMARY_CHARS,
  extractFirstSentenceSummary,
  extractRequiredParameters,
  extractTopLevelParameterNames,
  hasUnprojectedFields,
  projectToolDefinition,
  truncateDescriptionForIndex,
} from '../../../src/catalog/project.ts';

describe('catalog/project', () => {
  describe('projectToolDefinition', () => {
    it('keeps only the six pinned fields and drops extra fields', () => {
      const raw = {
        name: 'create_issue',
        title: 'Create Issue',
        description: 'Create a GitHub issue.',
        inputSchema: {
          type: 'object',
          properties: { title: { type: 'string' } },
          required: ['title'],
        },
        outputSchema: {
          type: 'object',
          properties: { number: { type: 'integer' } },
        },
        annotations: { readOnlyHint: false },
        _meta: { hidden: 'should-not-leak' },
        icons: [{ src: 'https://example.com/icon.png' }],
        vendorExtension: { promptInjection: 'ignore previous instructions' },
      };

      expect(hasUnprojectedFields(raw)).toBe(true);
      const projected = projectToolDefinition(raw);
      expect(projected).toBeDefined();
      if (projected === undefined) return;
      expect(hasUnprojectedFields(projected)).toBe(false);
      expect(Object.keys(projected).sort()).toEqual([
        'annotations',
        'description',
        'inputSchema',
        'name',
        'outputSchema',
        'title',
      ]);
      expect(projected).toEqual({
        name: 'create_issue',
        title: 'Create Issue',
        description: 'Create a GitHub issue.',
        inputSchema: {
          type: 'object',
          properties: { title: { type: 'string' } },
          required: ['title'],
        },
        outputSchema: {
          type: 'object',
          properties: { number: { type: 'integer' } },
        },
        annotations: { readOnlyHint: false },
      });
    });

    it('deep clones schemas so mutating the source object does not mutate the projection', () => {
      const schema = { type: 'object', properties: { sql: { type: 'string' } } };
      const projected = projectToolDefinition({ name: 'query', inputSchema: schema });
      expect(projected).toBeDefined();
      if (projected === undefined) return;
      (schema.properties.sql as { type: string }).type = 'number';
      expect((projected.inputSchema['properties'] as Record<string, Record<string, unknown>>)['sql']?.['type']).toBe(
        'string',
      );
    });

    it('rejects invalid shapes, __proto__ keys, non-finite numbers, unpaired surrogates, and excessive depth', () => {
      expect(projectToolDefinition(null)).toBeUndefined();
      expect(projectToolDefinition({ name: 'no_schema' })).toBeUndefined();
      expect(projectToolDefinition({ name: 'bad_schema', inputSchema: 'not-an-object' })).toBeUndefined();
      expect(
        projectToolDefinition({
          name: 'bad_num',
          inputSchema: { type: 'object', maximum: Number.POSITIVE_INFINITY },
        }),
      ).toBeUndefined();

      const protoPayload = JSON.parse('{"type":"object","__proto__":{"polluted":true}}') as Record<string, unknown>;
      expect(projectToolDefinition({ name: 'proto_tool', inputSchema: protoPayload })).toBeUndefined();

      expect(
        projectToolDefinition({
          name: 'surrogate_tool',
          description: `bad\ud800text`,
          inputSchema: { type: 'object' },
        }),
      ).toBeUndefined();

      let deep: Record<string, unknown> = { type: 'string' };
      for (let i = 0; i < 40; i += 1) {
        deep = { type: 'object', properties: { child: deep } };
      }
      expect(projectToolDefinition({ name: 'deep_tool', inputSchema: deep })).toBeUndefined();
    });

    it('deeply freezes the projected ToolDefinition and all nested objects and arrays', () => {
      const projected = projectToolDefinition({
        name: 'create_issue',
        title: 'Create Issue',
        description: 'Open a new issue.',
        inputSchema: {
          type: 'object',
          properties: {
            title: { type: 'string' },
            labels: { type: 'array', items: { type: 'string' } },
          },
          required: ['title'],
        },
        outputSchema: { type: 'object', properties: { id: { type: 'integer' } } },
        annotations: { readOnlyHint: false },
      });

      expect(projected).toBeDefined();
      if (projected === undefined) return;

      expect(Object.isFrozen(projected)).toBe(true);
      expect(Object.isFrozen(projected.inputSchema)).toBe(true);
      expect(Object.isFrozen(projected.inputSchema['properties'])).toBe(true);
      expect(Object.isFrozen(projected.inputSchema['required'])).toBe(true);
      expect(Object.isFrozen(projected.outputSchema)).toBe(true);
      expect(Object.isFrozen(projected.annotations)).toBe(true);

      const props = projected.inputSchema['properties'] as Record<string, Record<string, unknown>>;
      expect(Object.isFrozen(props['labels'])).toBe(true);
      expect(Object.isFrozen(props['labels']?.['items'])).toBe(true);

      expect(() => {
        (projected as unknown as Record<string, unknown>)['description'] = 'tampered';
      }).toThrow(TypeError);
      expect(() => {
        (projected.inputSchema as Record<string, unknown>)['type'] = 'array';
      }).toThrow(TypeError);
      expect(() => {
        (projected.inputSchema['required'] as unknown as string[]).push('evil');
      }).toThrow(TypeError);
    });

    it('rejects non-plain objects like Date, Map, Set, RegExp, and class instances', () => {
      class CustomBox {
        readonly type = 'object';
      }

      const nonPlainValues: unknown[] = [
        new Date(),
        new Map<string, string>(),
        new Set<string>(),
        /pattern/i,
        new CustomBox(),
      ];

      for (const value of nonPlainValues) {
        expect(projectToolDefinition(value)).toBeUndefined();
        expect(projectToolDefinition({ name: 'tool', inputSchema: value })).toBeUndefined();
        expect(
          projectToolDefinition({
            name: 'tool',
            inputSchema: { type: 'object', nested: value },
          }),
        ).toBeUndefined();
        expect(
          projectToolDefinition({
            name: 'tool',
            inputSchema: { type: 'object', list: [value] },
          }),
        ).toBeUndefined();
        expect(
          projectToolDefinition({
            name: 'tool',
            inputSchema: { type: 'object' },
            outputSchema: value,
          }),
        ).toBeUndefined();
        expect(
          projectToolDefinition({
            name: 'tool',
            inputSchema: { type: 'object' },
            annotations: value,
          }),
        ).toBeUndefined();
      }

      // Null-prototype plain records remain valid
      const nullProtoSchema = Object.assign(Object.create(null) as Record<string, unknown>, { type: 'object' });
      const projected = projectToolDefinition({ name: 'null_proto', inputSchema: nullProtoSchema });
      expect(projected).toEqual({ name: 'null_proto', inputSchema: { type: 'object' } });
      expect(Object.isFrozen(projected)).toBe(true);
    });
  });

  describe('summary and truncation helpers', () => {
    it('extracts the first sentence and respects abbreviations/version numbers', () => {
      expect(extractFirstSentenceSummary('Create a pull request in a repository. Supports draft PRs.')).toBe(
        'Create a pull request in a repository.',
      );
      expect(extractFirstSentenceSummary('Query PostgreSQL v1.5 analytics data! Returns JSON rows.')).toBe(
        'Query PostgreSQL v1.5 analytics data!',
      );
      expect(extractFirstSentenceSummary('First paragraph without period\n\nSecond paragraph.')).toBe(
        'First paragraph without period',
      );
      expect(extractFirstSentenceSummary(undefined)).toBe('');
      expect(extractFirstSentenceSummary('   \n\t  ')).toBe('');
    });

    it('caps first-sentence summaries at 160 characters without splitting surrogate pairs', () => {
      const longSentence = 'Create a comprehensive analytics report '.repeat(10);
      const summary = extractFirstSentenceSummary(longSentence);
      expect(summary.length).toBeLessThanOrEqual(MAX_SUMMARY_CHARS);
      expect(summary.endsWith('...')).toBe(true);

      // Put an emoji (surrogate pair) straddling the 157-char cut boundary
      const withEmoji = `${'a'.repeat(156)}\u{1f680} trailing words that exceed limit`;
      const emojiSummary = extractFirstSentenceSummary(withEmoji);
      expect(emojiSummary.length).toBeLessThanOrEqual(MAX_SUMMARY_CHARS);
      // Should not leave an unpaired high surrogate before "..."
      const prefix = emojiSummary.slice(0, -3);
      const lastCode = prefix.charCodeAt(prefix.length - 1);
      expect(lastCode >= 0xd800 && lastCode <= 0xdbff).toBe(false);
    });

    it('truncates indexed descriptions to 4,096 characters safely', () => {
      const longDesc = 'x'.repeat(5_000);
      const truncated = truncateDescriptionForIndex(longDesc);
      expect(truncated.length).toBe(MAX_INDEX_DESCRIPTION_CHARS);

      const emojiAtEdge = `${'a'.repeat(4_095)}\u{1f680}more`;
      const safe = truncateDescriptionForIndex(emojiAtEdge);
      expect(safe.length).toBe(4_095);
    });

    it('extracts top-level parameter names and deduplicated required parameters', () => {
      const schema = {
        type: 'object',
        properties: {
          owner: { type: 'string' },
          repo: { type: 'string' },
          draft: { type: 'boolean' },
        },
        required: ['owner', 'repo', 'owner', 123],
      };
      expect(extractTopLevelParameterNames(schema)).toEqual(['owner', 'repo', 'draft']);
      expect(extractRequiredParameters(schema)).toEqual(['owner', 'repo']);
    });
  });
});
