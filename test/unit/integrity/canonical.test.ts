import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import type { ToolDefinition } from '../../../src/contracts/types.ts';
import {
  assertNoUnpairedSurrogates,
  CanonicalJsonError,
  canonicalizeJson,
  compareUtf16,
  createDefinitionHasher,
  hashCanonicalJson,
  MAX_CANONICAL_DEPTH,
  projectLaunchSettings,
  projectToolDefinition,
  sha256Text,
} from '../../../src/integrity/canonical.ts';
import { httpServer, stdioServer } from '../../fakes/config.ts';

function sha256(text: string): string {
  return `sha256:${createHash('sha256').update(text, 'utf8').digest('hex')}`;
}

describe('canonicalizeJson (RFC 8785 / JCS)', () => {
  it('formats RFC 8785 section 3.2.2.3 number vectors per ES2015 Number::toString', () => {
    const vectors: readonly [number, string][] = [
      [0, '0'],
      [-0, '0'],
      [Number('333333333.33333329'), '333333333.3333333'],
      [1e30, '1e+30'],
      [4.5, '4.5'],
      [2e-3, '0.002'],
      [0.000000000000000000000000001, '1e-27'],
      [1e20, '100000000000000000000'],
      [1e21, '1e+21'],
      [1e-6, '0.000001'],
      [1e-7, '1e-7'],
      [Number.MAX_SAFE_INTEGER, '9007199254740991'],
      [Number.MIN_SAFE_INTEGER, '-9007199254740991'],
      [Number.MIN_VALUE, '5e-324'],
      [1e308, '1e+308'],
    ];
    for (const [input, expected] of vectors) {
      expect(canonicalizeJson(input)).toBe(expected);
    }
  });

  it('matches the official RFC 8785 section 3.2.3 UTF-16 key sorting vector', () => {
    // In UTF-16 code units:
    // "\r" (0x000D) < "1" (0x0031) < "\u0080" (0x0080) < "€" (0x20AC)
    // < "😀" (0xD83D 0xDE00) < "דּ" (0xFB33).
    // Notice U+1F600 (😀) sorts BEFORE U+FB33 (דּ) because 0xD83D < 0xFB33.
    const input = {
      '\u20ac': 'Euro Sign',
      '\r': 'Carriage Return',
      '1': 'One',
      '\u0080': 'Control',
      '\ufb33': 'Hebrew Letter Dalet With Dagesh',
      '\ud83d\ude00': 'Emoji: Grinning Face',
      '\u00f6': 'Latin Small Letter O With Diaeresis',
    };
    const expected =
      '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis",' +
      '"\u20ac":"Euro Sign","\ud83d\ude00":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}';
    expect(canonicalizeJson(input)).toBe(expected);
  });

  it('matches the official RFC 8785 section 3.2.2.2 string escaping vector', () => {
    const input = {
      controls: '\u0000\u0008\u0009\u000a\u000b\u000c\u000d\u000e\u001f',
      quotesAndSlash: '"/\\',
      unicode: '\u007f\u0080\u20ac\ud83d\ude00',
    };
    expect(canonicalizeJson(input)).toBe(
      '{"controls":"\\u0000\\b\\t\\n\\u000b\\f\\r\\u000e\\u001f","quotesAndSlash":"\\"/\\\\","unicode":"\u007f\u0080\u20ac\ud83d\ude00"}',
    );
  });

  it('matches the official RFC 8785 section 3.2.4 / Appendix B structured vector', () => {
    const input = {
      numbers: [Number('333333333.33333329'), 1e30, 4.5, 2e-3, 0.000000000000000000000000001],
      string: '\u20ac$\u000f\nA\'B"\\\\"/',
      literals: [null, true, false],
    };
    const expected =
      '{"literals":[null,true,false],' +
      '"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],' +
      '"string":"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}';
    expect(canonicalizeJson(input)).toBe(expected);
  });

  it('omits undefined object properties and preserves null, booleans, and array order', () => {
    const obj = {
      b: undefined,
      a: 1,
      c: null,
      d: [true, false, null, -0],
      nested: { y: undefined, x: 'ok' },
    };
    expect(canonicalizeJson(obj)).toBe('{"a":1,"c":null,"d":[true,false,null,0],"nested":{"x":"ok"}}');
  });

  it('supports null-prototype objects', () => {
    const obj = Object.create(null) as Record<string, unknown>;
    obj['z'] = 2;
    obj['a'] = 1;
    expect(canonicalizeJson(obj)).toBe('{"a":1,"z":2}');
  });

  it('rejects non-finite numbers', () => {
    expect(() => canonicalizeJson(Number.NaN)).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson(Number.POSITIVE_INFINITY)).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson(Number.NEGATIVE_INFINITY)).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson({ n: Number.NaN })).toThrow(CanonicalJsonError);
  });

  it('rejects unpaired surrogates in values and object keys', () => {
    const loneHigh = String.fromCharCode(0xd800);
    const loneLow = String.fromCharCode(0xdc00);
    const reversed = `${loneLow}${loneHigh}`;
    const trailingHigh = `abc${loneHigh}`;

    for (const bad of [loneHigh, loneLow, reversed, trailingHigh]) {
      expect(() => canonicalizeJson(bad)).toThrow(CanonicalJsonError);
      expect(() => canonicalizeJson({ [bad]: 'v' })).toThrow(CanonicalJsonError);
      expect(() => assertNoUnpairedSurrogates(bad)).toThrow(CanonicalJsonError);
    }

    // Valid surrogate pair is accepted.
    const emoji = '\ud83d\ude00';
    expect(() => assertNoUnpairedSurrogates(emoji)).not.toThrow();
    expect(canonicalizeJson(emoji)).toBe(`"${emoji}"`);
  });

  it('rejects undefined top-level, array undefined/holes, non-JSON types, cycles, and excessive depth', () => {
    expect(() => canonicalizeJson(undefined)).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson([1, undefined])).toThrow(CanonicalJsonError);

    const sparse = new Array<number>(2);
    sparse[0] = 1;
    expect(() => canonicalizeJson(sparse)).toThrow(CanonicalJsonError);

    expect(() => canonicalizeJson(() => 1)).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson(Symbol('s'))).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson(1n)).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson(new Date())).toThrow(CanonicalJsonError);
    expect(() => canonicalizeJson(new Map())).toThrow(CanonicalJsonError);

    const cyclic: Record<string, unknown> = {};
    cyclic['self'] = cyclic;
    expect(() => canonicalizeJson(cyclic)).toThrow(CanonicalJsonError);

    let deep: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i <= MAX_CANONICAL_DEPTH; i += 1) {
      deep = { next: deep };
    }
    expect(() => canonicalizeJson(deep)).toThrow(CanonicalJsonError);
  });

  it('compareUtf16 sorts by UTF-16 code units rather than locale', () => {
    expect(compareUtf16('a', 'b')).toBe(-1);
    expect(compareUtf16('b', 'a')).toBe(1);
    expect(compareUtf16('a', 'a')).toBe(0);
    expect(compareUtf16('Z', 'a')).toBe(-1);
    expect(compareUtf16('\ud83d\ude00', '\ufb33')).toBe(-1);
  });
});

describe('DefinitionHasher', () => {
  const hasher = createDefinitionHasher();

  it('hashes projected tool definitions with RFC 8785 + SHA-256 and ignores stray runtime fields', () => {
    const def: ToolDefinition = {
      name: 'query',
      title: 'Run SQL',
      description: 'Execute a read-only SQL query',
      inputSchema: {
        type: 'object',
        properties: {
          sql: { type: 'string' },
          region: { type: 'string', 'x-mcp-header': 'Region' },
        },
        required: ['sql'],
      },
      outputSchema: { type: 'object', properties: { rows: { type: 'array' } } },
      annotations: { readOnlyHint: true },
    };

    const withExtra = { ...def, _meta: { internal: 'ignored' }, extraField: 123 } as ToolDefinition;
    expect(projectToolDefinition(withExtra)).toEqual(def);
    expect(hasher.definition(withExtra)).toBe(hasher.definition(def));
    expect(hasher.definition(def)).toBe(sha256(canonicalizeJson(def)));
    expect(hasher.definition(def)).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it('changes definition and schema hash when x-mcp-header is added or modified', () => {
    const base: ToolDefinition = {
      name: 'fetch',
      inputSchema: {
        type: 'object',
        properties: { region: { type: 'string' } },
      },
    };
    const withHeader: ToolDefinition = {
      name: 'fetch',
      inputSchema: {
        type: 'object',
        properties: { region: { type: 'string', 'x-mcp-header': 'Region' } },
      },
    };
    const changedHeader: ToolDefinition = {
      name: 'fetch',
      inputSchema: {
        type: 'object',
        properties: { region: { type: 'string', 'x-mcp-header': 'X-Region' } },
      },
    };

    expect(hasher.definition(base)).not.toBe(hasher.definition(withHeader));
    expect(hasher.definition(withHeader)).not.toBe(hasher.definition(changedHeader));
    expect(hashCanonicalJson(base.inputSchema)).not.toBe(hashCanonicalJson(withHeader.inputSchema));
  });

  it('hashes stdio and http launch settings using unexpanded values only, never secret values', () => {
    const secretA = ['tok', 'alpha', '1111'].join('-');
    const secretB = ['tok', 'beta', '2222'].join('-');

    const stdio1 = stdioServer('db', {
      command: 'npx',
      args: ['-y', 'pg-mcp@1.0.0', `--token=${secretA}`],
      env: { API_KEY: secretA, B_VAR: 'x' },
      unexpanded: { args: ['-y', 'pg-mcp@1.0.0', '--token=${API_KEY}'], envNames: ['B_VAR', 'API_KEY'] },
    });
    const stdio2 = stdioServer('db', {
      command: 'npx',
      args: ['-y', 'pg-mcp@1.0.0', `--token=${secretB}`],
      env: { API_KEY: secretB, B_VAR: 'y' },
      unexpanded: { args: ['-y', 'pg-mcp@1.0.0', '--token=${API_KEY}'], envNames: ['API_KEY', 'B_VAR'] },
    });
    expect(hasher.launch(stdio1)).toBe(hasher.launch(stdio2));
    expect(projectLaunchSettings(stdio1)).toEqual({
      transport: 'stdio',
      command: 'npx',
      args: ['-y', 'pg-mcp@1.0.0', '--token=${API_KEY}'],
      envNames: ['API_KEY', 'B_VAR'],
    });

    // Changing arg order or command changes launch hash.
    const stdioDifferentArgs = stdioServer('db', {
      command: 'npx',
      args: ['pg-mcp@1.0.0', '-y'],
      unexpanded: { args: ['pg-mcp@1.0.0', '-y'], envNames: ['API_KEY', 'B_VAR'] },
    });
    expect(hasher.launch(stdio1)).not.toBe(hasher.launch(stdioDifferentArgs));

    const http1 = httpServer('api', {
      url: `https://api.example.com/${secretA}`,
      headers: { Authorization: `Bearer ${secretA}`, 'X-Tenant': 't1' },
      unexpanded: { url: 'https://api.example.com/${PATH_SEG}', headerNames: ['X-Tenant', 'Authorization'] },
    });
    const http2 = httpServer('api', {
      url: `https://api.example.com/${secretB}`,
      headers: { Authorization: `Bearer ${secretB}`, 'X-Tenant': 't2' },
      unexpanded: { url: 'https://api.example.com/${PATH_SEG}', headerNames: ['Authorization', 'X-Tenant'] },
    });
    expect(hasher.launch(http1)).toBe(hasher.launch(http2));
    expect(hasher.launch(http1)).not.toBe(hasher.launch(stdio1));
  });

  it('hashes text consistently with sha256Text', () => {
    expect(hasher.text('hello world')).toBe(sha256('hello world'));
    expect(sha256Text('hello world')).toBe(sha256('hello world'));
  });
});
