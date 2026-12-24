/**
 * Contract layout checks (design 7.1). Contracts import only each other,
 * have no import cycles, and the index re-exports every module.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import * as contracts from '../../src/contracts/index.ts';
import { WicketError, type WicketErrorCode } from '../../src/contracts/errors.ts';

const CONTRACTS_DIR = fileURLToPath(new URL('../../src/contracts/', import.meta.url));
const FILES = readdirSync(CONTRACTS_DIR)
  .filter((name) => name.endsWith('.ts'))
  .sort();

/** Every module specifier in static imports, re-exports and dynamic imports. */
function specifiers(source: string): string[] {
  const found: string[] = [];
  const patterns = [
    /^\s*(?:import|export)\b[^'"]*?\bfrom\s*['"]([^'"]+)['"]/gm,
    /^\s*import\s*['"]([^'"]+)['"]/gm,
    /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
    /\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
  ];
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) {
      if (match[1] !== undefined) found.push(match[1]);
    }
  }
  return found;
}

function graph(): Map<string, string[]> {
  const edges = new Map<string, string[]>();
  for (const file of FILES) {
    const source = readFileSync(`${CONTRACTS_DIR}${file}`, 'utf8');
    edges.set(
      file,
      specifiers(source).map((spec) => spec.replace(/^\.\//, '').replace(/\.js$/, '.ts')),
    );
  }
  return edges;
}

describe('src/contracts', () => {
  it('has the expected files', () => {
    expect(FILES).toEqual(['cli.ts', 'config.ts', 'confirm.ts', 'errors.ts', 'index.ts', 'ports.ts', 'types.ts']);
  });

  it.each(FILES)('%s imports only sibling contract files through ./*.js', (file) => {
    const source = readFileSync(`${CONTRACTS_DIR}${file}`, 'utf8');
    for (const spec of specifiers(source)) {
      expect(spec, `${file} imports ${spec}`).toMatch(/^\.\/[a-z-]+\.js$/);
      expect(FILES, `${file} imports ${spec}`).toContain(spec.slice(2).replace(/\.js$/, '.ts'));
    }
    expect(source).not.toMatch(/@modelcontextprotocol/);
    expect(source).not.toMatch(/['"]node:/);
  });

  it('has no import cycles', () => {
    const edges = graph();
    const state = new Map<string, 'visiting' | 'done'>();
    const cycles: string[] = [];
    const visit = (file: string, path: string[]): void => {
      if (state.get(file) === 'done') return;
      if (state.get(file) === 'visiting') {
        cycles.push([...path.slice(path.indexOf(file)), file].join(' -> '));
        return;
      }
      state.set(file, 'visiting');
      for (const next of edges.get(file) ?? []) visit(next, [...path, file]);
      state.set(file, 'done');
    };
    for (const file of FILES) visit(file, []);
    expect(cycles).toEqual([]);
  });

  it('index re-exports every other contract module', () => {
    const exported = graph().get('index.ts') ?? [];
    const others = FILES.filter((file) => file !== 'index.ts');
    expect([...new Set(exported)].sort()).toEqual(others);
  });

  it('index exposes WicketError as a runtime value', () => {
    expect(contracts.WicketError).toBe(WicketError);
  });

  const CODES: readonly WicketErrorCode[] = [
    'UNKNOWN_TOOL',
    'TOOL_QUARANTINED',
    'INVALID_ARGUMENTS',
    'POLICY_DENIED',
    'CONFIRM_UNAVAILABLE',
    'CONFIRM_DECLINED',
    'AUDIT_UNAVAILABLE',
    'UPSTREAM_UNAVAILABLE',
    'UPSTREAM_AUTH_REQUIRED',
    'UPSTREAM_ERROR',
    'UPSTREAM_OUTCOME_UNKNOWN',
    'RESULT_BLOCKED',
  ];

  it.each(CODES)('WicketError carries code %s', (code) => {
    const error = new WicketError(code, 'message');
    expect(error).toBeInstanceOf(Error);
    expect(error.code).toBe(code);
    expect(error.message).toBe('message');
    expect(error.unsafeUpstream).toBeUndefined();
  });

  it('WicketError keeps raw upstream data apart from the message', () => {
    const error = new WicketError('UPSTREAM_ERROR', 'upstream failed', { message: 'raw', data: { a: 1 } });
    expect(error.message).toBe('upstream failed');
    expect(error.unsafeUpstream).toEqual({ message: 'raw', data: { a: 1 } });
  });
});
