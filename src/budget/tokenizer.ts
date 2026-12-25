/*!
 * Bundles the o200k_base encoder from gpt-tokenizer (MIT License, Copyright Bazyli Brzoska)
 * in a lazily loaded chunk so only `mcp-wicket budget` pays the load cost (design 2.3).
 */
/**
 * Deterministic o200k_base token counter for `mcp-wicket budget` (design 2.3, 4.7).
 *
 * Uses `gpt-tokenizer/encoding/o200k_base` loaded lazily once per process.
 * Untrusted upstream strings may contain special-token literals such as
 * `<|endoftext|>`, so `disallowedSpecial` is cleared to treat all characters
 * as ordinary text without throwing.
 */

export const TOKENIZER_NAME = 'o200k_base' as const;

export interface BudgetTokenizer {
  readonly name: typeof TOKENIZER_NAME;
  /** Counts exact o200k_base tokens for a string. */
  countText(text: string): number;
  /** Counts exact o200k_base tokens for compact JSON (`JSON.stringify(value)`). */
  countJson(value: unknown): number;
}

const ORDINARY_TEXT_OPTIONS = Object.freeze({
  disallowedSpecial: new Set<string>(),
});

let cachedTokenizerPromise: Promise<BudgetTokenizer> | undefined;

/** Lazily loads and caches the singleton o200k_base tokenizer. */
export async function loadTokenizer(): Promise<BudgetTokenizer> {
  if (cachedTokenizerPromise !== undefined) {
    return cachedTokenizerPromise;
  }

  cachedTokenizerPromise = import('gpt-tokenizer/encoding/o200k_base').then((mod) => {
    const countText = (text: string): number => {
      if (text.length === 0) return 0;
      return mod.countTokens(text, ORDINARY_TEXT_OPTIONS);
    };

    const countJson = (value: unknown): number => {
      const serialized = JSON.stringify(value);
      if (serialized === undefined || serialized.length === 0) return 0;
      return countText(serialized);
    };

    return Object.freeze<BudgetTokenizer>({
      name: TOKENIZER_NAME,
      countText,
      countJson,
    });
  });

  // Clear cache on load rejection so a transient error does not poison retries.
  cachedTokenizerPromise.catch(() => {
    cachedTokenizerPromise = undefined;
  });

  return cachedTokenizerPromise;
}

/** Convenience helper to count o200k_base tokens in a string. */
export async function countTokens(text: string): Promise<number> {
  const tokenizer = await loadTokenizer();
  return tokenizer.countText(text);
}

/** Convenience helper to count o200k_base tokens in a compact JSON value. */
export async function countJsonTokens(value: unknown): Promise<number> {
  const tokenizer = await loadTokenizer();
  return tokenizer.countJson(value);
}
