/**
 * `${VAR}` and `${VAR:-default}` expansion (design 4.9). One pass and no shell: text that came from
 * a variable or a default is never expanded again. `$X` and `$$` are plain text.
 */

export type Environment = Readonly<Record<string, string | undefined>>;

export interface Expansion {
  readonly value: string;
  /** Every referenced variable in order of first use, also if its default was used. */
  readonly variables: readonly string[];
  /** The text that each reference was replaced with, in order. */
  readonly references: readonly { readonly name: string; readonly value: string }[];
  /** True when allowUnset was enabled and at least one variable without default was unset. */
  readonly hasUnset?: boolean;
}

export interface ExpandOptions {
  readonly allowUnset?: boolean;
}

/** The message holds variable names and fixed words, never other text from the file or a value. */
export class ExpansionError extends Error {
  override readonly name = 'ExpansionError';
}

export type TemplatePart =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'variable'; readonly name: string; readonly fallback?: string };

const REFERENCE = /\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}/y;

/** Splits a setting into text and references. Any other use of `${` is an ExpansionError. */
export function parseTemplate(text: string): readonly TemplatePart[] {
  const parts: TemplatePart[] = [];
  let position = 0;
  while (position < text.length) {
    const start = text.indexOf('${', position);
    if (start === -1) break;
    if (start > position) parts.push({ kind: 'text', text: text.slice(position, start) });
    REFERENCE.lastIndex = start;
    const match = REFERENCE.exec(text);
    const name = match?.[1];
    if (match === null || name === undefined) {
      throw new ExpansionError('invalid variable reference. Use ${NAME} or ${NAME:-default}');
    }
    const fallback = match[2];
    if (fallback?.includes('${') === true) {
      throw new ExpansionError(`the default of variable ${name} must not contain another reference`);
    }
    parts.push(fallback === undefined ? { kind: 'variable', name } : { kind: 'variable', name, fallback });
    position = start + match[0].length;
  }
  if (position < text.length) parts.push({ kind: 'text', text: text.slice(position) });
  return parts;
}

/**
 * Expands one setting. As in a shell, `:-` uses the default if the variable is unset or empty.
 * An unset variable without a default is an ExpansionError unless `options.allowUnset` is true.
 * Only own properties of `env` count.
 */
export function expand(text: string, env: Environment, options: ExpandOptions = {}): Expansion {
  const allowUnset = options.allowUnset === true;
  const variables = new Set<string>();
  const unset = new Set<string>();
  const references: { name: string; value: string }[] = [];
  let value = '';
  for (const part of parseTemplate(text)) {
    if (part.kind === 'text') {
      value += part.text;
      continue;
    }
    variables.add(part.name);
    const current = Object.hasOwn(env, part.name) ? env[part.name] : undefined;
    const resolved = part.fallback !== undefined && (current === undefined || current === '') ? part.fallback : current;
    if (resolved === undefined) {
      unset.add(part.name);
      continue;
    }
    value += resolved;
    references.push({ name: part.name, value: resolved });
  }
  if (unset.size > 0 && !allowUnset) {
    const names = [...unset].join(', ');
    throw new ExpansionError(`environment variable not set, and no default given: ${names}`);
  }
  return Object.freeze({
    value,
    variables: Object.freeze([...variables]),
    references: Object.freeze(references),
    ...(unset.size > 0 ? { hasUnset: true } : {}),
  });
}
