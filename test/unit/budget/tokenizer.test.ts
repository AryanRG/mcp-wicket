/**
 * Unit tests for src/budget/tokenizer.ts (Milestone A6).
 */
import { encode } from 'gpt-tokenizer/encoding/o200k_base';
import { describe, expect, it } from 'vitest';

import { TOKENIZER_NAME, countJsonTokens, countTokens, loadTokenizer } from '../../../src/budget/index.ts';

describe('o200k_base tokenizer wrapper', () => {
  it('loads a lazily cached singleton with tokenizer name o200k_base', async () => {
    const first = await loadTokenizer();
    const second = await loadTokenizer();
    expect(first).toBe(second);
    expect(first.name).toBe(TOKENIZER_NAME);
    expect(TOKENIZER_NAME).toBe('o200k_base');
  });

  it('counts tokens deterministically and matches gpt-tokenizer o200k_base', async () => {
    const tokenizer = await loadTokenizer();
    const sample = 'Find tools on connected servers. Search by task, then call wicket_describe before using a tool.';
    const expected = encode(sample).length;

    expect(tokenizer.countText(sample)).toBe(expected);
    expect(await countTokens(sample)).toBe(expected);
    expect(tokenizer.countText('')).toBe(0);
    expect(await countTokens('')).toBe(0);
  });

  it('counts compact JSON tokens deterministically and handles undefined', async () => {
    const tokenizer = await loadTokenizer();
    const payload = {
      name: 'get_issue',
      description: 'Fetch a single GitHub issue.',
      inputSchema: { type: 'object', properties: { number: { type: 'integer' } }, required: ['number'] },
    };
    const expected = encode(JSON.stringify(payload)).length;

    expect(tokenizer.countJson(payload)).toBe(expected);
    expect(await countJsonTokens(payload)).toBe(expected);
    expect(tokenizer.countJson(undefined)).toBe(0);
    expect(await countJsonTokens(undefined)).toBe(0);
  });

  it('treats untrusted special-token literals as ordinary text without throwing', async () => {
    const tokenizer = await loadTokenizer();
    const hostile = 'Description with <|endoftext|> and <|im_start|> special token strings.';
    const count = tokenizer.countText(hostile);
    expect(count).toBeGreaterThan(0);
    expect(tokenizer.countJson({ description: hostile })).toBeGreaterThan(count);
  });
});
