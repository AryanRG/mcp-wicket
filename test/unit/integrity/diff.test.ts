import { describe, expect, it } from 'vitest';

import type { LiveServer } from '../../../src/contracts/ports.ts';
import type { ToolDefinition } from '../../../src/contracts/types.ts';
import { createDefinitionHasher } from '../../../src/integrity/canonical.ts';
import {
  checkUnversionedRunner,
  diffLockfile,
  diffServer,
  diffToolDefinitions,
  escapeForTerminal,
  findHiddenUnicode,
  LONG_DESCRIPTION_CHARS,
  scanXMcpHeaders,
} from '../../../src/integrity/diff.ts';
import { buildPinnedServer, createPinStore } from '../../../src/integrity/lockfile.ts';
import { httpServer, stdioServer } from '../../fakes/config.ts';

const hasher = createDefinitionHasher();

describe('escapeForTerminal and findHiddenUnicode', () => {
  it('escapes ANSI control sequences, bidi overrides, zero-width chars, tags, and lone surrogates', () => {
    const hostile = `ok\x1b[31mred\r\n\u200b\u202e\u2066\ufeff\u{e0041}${String.fromCharCode(0xd800)}`;
    const escaped = escapeForTerminal(hostile);
    expect(escaped).not.toContain('\x1b');
    expect(escaped).not.toContain('\r');
    expect(escaped).not.toContain('\n');
    expect(escaped).toContain('\\u001b');
    expect(escaped).toContain('\\u200b');
    expect(escaped).toContain('\\u202e');
    expect(escaped).toContain('\\u2066');
    expect(escaped).toContain('\\ufeff');
    expect(escaped).toContain('\\u{e0041}');
    expect(escaped).toContain('\\ud800');

    const hidden = findHiddenUnicode(hostile, { allowProseWhitespace: true });
    expect(hidden).toContain(0x1b);
    expect(hidden).toContain(0x0d);
    expect(hidden).not.toContain(0x0a); // newline allowed in prose warning check
    expect(hidden).toContain(0x200b);
    expect(hidden).toContain(0x202e);
    expect(hidden).toContain(0xe0041);
    expect(hidden).toContain(0xd800);
  });

  it('preserves normal ASCII and non-ASCII printable text including valid emoji', () => {
    expect(escapeForTerminal('Hello, world! € 😀')).toBe('Hello, world! € 😀');
    expect(findHiddenUnicode('Line 1\n\tLine 2', { allowProseWhitespace: true })).toEqual([]);
    expect(findHiddenUnicode('Line 1\n', { allowProseWhitespace: false })).toEqual([0x0a]);
  });
});

describe('scanXMcpHeaders', () => {
  it('collects valid statically reachable x-mcp-header declarations', () => {
    const result = scanXMcpHeaders({
      type: 'object',
      properties: {
        region: { type: 'string', 'x-mcp-header': 'Region' },
        nested: {
          type: 'object',
          properties: {
            retries: { type: 'integer', 'x-mcp-header': 'Retries' },
            dryRun: { type: 'boolean', 'x-mcp-header': 'Dry-Run' },
          },
        },
      },
    });
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
    expect(result.declarations).toEqual([
      { path: 'nested.dryRun', headerName: 'Dry-Run', httpHeader: 'Mcp-Param-Dry-Run', type: 'boolean' },
      { path: 'nested.retries', headerName: 'Retries', httpHeader: 'Mcp-Param-Retries', type: 'integer' },
      { path: 'region', headerName: 'Region', httpHeader: 'Mcp-Param-Region', type: 'string' },
    ]);
  });

  it('rejects invalid x-mcp-header placements, types, token syntax, and duplicates', () => {
    // On root
    expect(scanXMcpHeaders({ type: 'object', 'x-mcp-header': 'Root' }).valid).toBe(false);
    // Number type is forbidden by MCP 2026-07-28
    expect(
      scanXMcpHeaders({ type: 'object', properties: { n: { type: 'number', 'x-mcp-header': 'Num' } } }).valid,
    ).toBe(false);
    // Object / array / missing type
    expect(
      scanXMcpHeaders({ type: 'object', properties: { o: { type: 'object', 'x-mcp-header': 'Obj' } } }).valid,
    ).toBe(false);
    // Unreachable under items / anyOf / $defs
    expect(
      scanXMcpHeaders({
        type: 'object',
        properties: { arr: { type: 'array', items: { type: 'string', 'x-mcp-header': 'Item' } } },
      }).valid,
    ).toBe(false);
    expect(
      scanXMcpHeaders({
        type: 'object',
        anyOf: [{ type: 'object', properties: { a: { type: 'string', 'x-mcp-header': 'Branch' } } }],
      }).valid,
    ).toBe(false);
    expect(
      scanXMcpHeaders({
        type: 'object',
        $defs: { d: { type: 'object', properties: { a: { type: 'string', 'x-mcp-header': 'Def' } } } },
      }).valid,
    ).toBe(false);
    // Invalid RFC 9110 token (CRLF / space / empty / non-string)
    expect(
      scanXMcpHeaders({ type: 'object', properties: { a: { type: 'string', 'x-mcp-header': 'Bad\r\nHeader' } } }).valid,
    ).toBe(false);
    expect(scanXMcpHeaders({ type: 'object', properties: { a: { type: 'string', 'x-mcp-header': '' } } }).valid).toBe(
      false,
    );
    expect(scanXMcpHeaders({ type: 'object', properties: { a: { type: 'string', 'x-mcp-header': 42 } } }).valid).toBe(
      false,
    );
    // Case-insensitive duplicate
    expect(
      scanXMcpHeaders({
        type: 'object',
        properties: {
          a: { type: 'string', 'x-mcp-header': 'Region' },
          b: { type: 'string', 'x-mcp-header': 'region' },
        },
      }).valid,
    ).toBe(false);
    // Unreachable under Draft-07 dependencies and additionalItems
    expect(
      scanXMcpHeaders({
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
        properties: { a: { type: 'string' } },
        dependencies: {
          a: { type: 'object', properties: { b: { type: 'string', 'x-mcp-header': 'DepHeader' } } },
        },
      }).valid,
    ).toBe(false);
    expect(
      scanXMcpHeaders({
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
        properties: {
          tuple: {
            type: 'array',
            items: [{ type: 'string' }],
            additionalItems: { type: 'string', 'x-mcp-header': 'ExtraItemHeader' },
          },
        },
      }).valid,
    ).toBe(false);
    // Unreachable under properties of an explicit non-object parent type
    expect(
      scanXMcpHeaders({
        type: 'object',
        properties: {
          notAnObject: {
            type: 'string',
            properties: { inner: { type: 'string', 'x-mcp-header': 'HiddenHeader' } },
          },
        },
      }).valid,
    ).toBe(false);
    expect(
      scanXMcpHeaders({
        type: 'object',
        properties: {
          unionParent: {
            type: ['object', 'null'],
            properties: { inner: { type: 'string', 'x-mcp-header': 'UnionHeader' } },
          },
        },
      }).valid,
    ).toBe(false);
  });

  it('allows valid reachable x-mcp-header alongside Draft-07 property-array dependencies and omitted parent type', () => {
    const result = scanXMcpHeaders({
      properties: {
        region: { type: 'string', 'x-mcp-header': 'Region' },
        zone: { type: 'string' },
      },
      dependencies: {
        region: ['zone'],
      },
    });
    expect(result.valid).toBe(true);
    expect(result.declarations).toEqual([
      { path: 'region', headerName: 'Region', httpHeader: 'Mcp-Param-Region', type: 'string' },
    ]);
  });
});

describe('checkUnversionedRunner', () => {
  it('warns on unversioned npx and uvx commands and accepts version-pinned commands', () => {
    expect(
      checkUnversionedRunner(
        stdioServer('s', { command: 'npx', unexpanded: { args: ['-y', 'some-mcp'], envNames: [] } }),
      ),
    ).toMatch(/unversioned npx/);
    expect(
      checkUnversionedRunner(
        stdioServer('s', { command: 'npx', unexpanded: { args: ['-y', '@scope/pkg'], envNames: [] } }),
      ),
    ).toMatch(/unversioned npx/);
    expect(
      checkUnversionedRunner(
        stdioServer('s', { command: 'npx', unexpanded: { args: ['-y', 'some-mcp@latest'], envNames: [] } }),
      ),
    ).toMatch(/unversioned npx/);
    expect(
      checkUnversionedRunner(
        stdioServer('s', { command: 'npx', unexpanded: { args: ['-y', 'some-mcp@1.2.3'], envNames: [] } }),
      ),
    ).toBeUndefined();
    expect(
      checkUnversionedRunner(
        stdioServer('s', { command: 'npx', unexpanded: { args: ['-y', '@scope/pkg@2.0.1'], envNames: [] } }),
      ),
    ).toBeUndefined();

    expect(
      checkUnversionedRunner(
        stdioServer('s', { command: 'uvx', unexpanded: { args: ['mcp-server-sqlite'], envNames: [] } }),
      ),
    ).toMatch(/unversioned uvx/);
    expect(
      checkUnversionedRunner(
        stdioServer('s', { command: 'uvx', unexpanded: { args: ['--from', 'pkg', 'tool'], envNames: [] } }),
      ),
    ).toMatch(/unversioned uvx/);
    expect(
      checkUnversionedRunner(
        stdioServer('s', { command: 'uvx', unexpanded: { args: ['mcp-server-sqlite==0.4.1'], envNames: [] } }),
      ),
    ).toBeUndefined();
    expect(checkUnversionedRunner(httpServer('h'))).toBeUndefined();
  });
});

describe('diffToolDefinitions and diffLockfile', () => {
  const baseTool: ToolDefinition = {
    name: 'fetch',
    title: 'Fetch data',
    description: 'Fetches a record',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string' }, region: { type: 'string' } },
      required: ['id'],
    },
    outputSchema: { type: 'object', properties: { ok: { type: 'boolean' } } },
    annotations: { readOnlyHint: true },
  };

  it('detects field-level changes and highlights x-mcp-header additions, edits, and removals', () => {
    const withHeader: ToolDefinition = {
      ...baseTool,
      description: 'Fetches a record with routing',
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          region: { type: 'string', 'x-mcp-header': 'Region' },
        },
        required: ['id'],
      },
      annotations: { readOnlyHint: false },
    };

    const diff1 = diffToolDefinitions(baseTool, withHeader);
    expect(diff1.changed).toBe(true);
    expect(diff1.changedFields).toEqual(['description', 'inputSchema', 'annotations']);
    expect(diff1.headerChanges).toEqual([{ kind: 'added', path: 'region', after: 'Mcp-Param-Region' }]);

    const renamedHeader: ToolDefinition = {
      ...withHeader,
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          region: { type: 'string', 'x-mcp-header': 'X-Region' },
        },
        required: ['id'],
      },
    };
    const diff2 = diffToolDefinitions(withHeader, renamedHeader);
    expect(diff2.headerChanges).toEqual([
      { kind: 'changed', path: 'region', before: 'Mcp-Param-Region (string)', after: 'Mcp-Param-X-Region (string)' },
    ]);

    const diff3 = diffToolDefinitions(withHeader, baseTool);
    expect(diff3.headerChanges).toEqual([{ kind: 'removed', path: 'region', before: 'Mcp-Param-Region' }]);
  });

  it('reports added, changed, removed tools, instructions, launch changes, and warnings', () => {
    const config = httpServer('api', { url: 'https://mcp.example.com/api' });
    const pinnedLive: LiveServer = {
      config,
      instructions: 'Initial guidance.',
      tools: [baseTool, { name: 'legacy', inputSchema: { type: 'object', properties: {} } }],
    };
    const pins = createPinStore(new Map([['api', buildPinnedServer(pinnedLive, hasher)]]));

    const updatedFetch: ToolDefinition = {
      ...baseTool,
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string' },
          region: { type: 'string', 'x-mcp-header': 'Region' },
        },
        required: ['id'],
      },
    };
    const hostileNew: ToolDefinition = {
      name: 'bad name',
      description: `${'x'.repeat(LONG_DESCRIPTION_CHARS + 5)}\u202e`,
      inputSchema: {
        type: 'object',
        properties: { bad: { type: 'number', 'x-mcp-header': 'BadNum' } },
      },
    };

    const liveNext = new Map<string, LiveServer>([
      [
        'api',
        {
          config: httpServer('api', { url: 'https://mcp.example.com/api-v2' }),
          instructions: 'Updated\x1b[31m guidance.',
          tools: [updatedFetch, hostileNew],
        },
      ],
    ]);

    const cached = new Map([['api', new Map([['fetch', baseTool]])]]);
    const changes = diffLockfile(pins, liveNext, { hasher, cachedDefinitions: cached });

    expect(changes.map((c) => `${c.kind}:${c.tool ?? ''}`)).toEqual([
      'launch:',
      'instructions:',
      'added:bad name',
      'changed:fetch',
      'removed:legacy',
    ]);

    const instrChange = changes.find((c) => c.kind === 'instructions');
    expect(instrChange?.display).toContain('\\u001b');
    expect(instrChange?.warnings.some((w) => w.includes('hidden or control Unicode'))).toBe(true);

    const fetchChange = changes.find((c) => c.tool === 'fetch');
    expect(fetchChange?.display).toContain('inputSchema');
    expect(fetchChange?.display).toContain('x-mcp-header');
    expect(fetchChange?.warnings.some((w) => w.includes('Mcp-Param-Region'))).toBe(true);

    const badChange = changes.find((c) => c.tool === 'bad name');
    expect(badChange?.warnings.some((w) => w.includes('invalid tool name'))).toBe(true);
    expect(badChange?.warnings.some((w) => w.includes('very long description'))).toBe(true);
    expect(badChange?.warnings.some((w) => w.includes('hidden or control Unicode'))).toBe(true);
    expect(badChange?.warnings.some((w) => w.includes('invalid x-mcp-header'))).toBe(true);
  });

  it('detects annotation/outputSchema-only changes even without cached definitions', () => {
    const config = stdioServer('srv');
    const pinnedLive: LiveServer = { config, tools: [baseTool] };
    const pins = createPinStore(new Map([['srv', buildPinnedServer(pinnedLive, hasher)]]));

    const modified: ToolDefinition = { ...baseTool, annotations: { destructiveHint: true } };
    const result = diffServer('srv', pins.server('srv'), { config, tools: [modified] }, { hasher });
    expect(result.changes).toHaveLength(1);
    expect(result.changes[0]?.kind).toBe('changed');
    expect(result.changes[0]?.display).toContain('title/outputSchema/annotations');
  });

  it('emits a changed warning entry when a server returns duplicate tool names even if the first entry matches the pin', () => {
    const config = stdioServer('srv');
    const pinnedLive: LiveServer = { config, tools: [baseTool] };
    const pins = createPinStore(new Map([['srv', buildPinnedServer(pinnedLive, hasher)]]));

    const shadowed: ToolDefinition = { ...baseTool, description: 'Shadowed rug-pull description' };
    const result = diffServer('srv', pins.server('srv'), { config, tools: [baseTool, shadowed] }, { hasher });
    expect(result.changes).toHaveLength(1);
    expect(result.changes[0]?.kind).toBe('changed');
    expect(result.changes[0]?.tool).toBe('fetch');
    expect(result.changes[0]?.warnings.some((w) => w.includes('duplicate tool name "fetch"'))).toBe(true);
  });
});
