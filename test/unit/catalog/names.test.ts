import { describe, expect, it } from 'vitest';

import {
  MAX_EXPOSED_NAME_LENGTH,
  assignExposedNames,
  buildSurfaceExposedMap,
  createCanonicalToolId,
  isReservedExposedName,
  isValidCanonicalToolId,
  isValidServerId,
  isValidToolName,
  parseCanonicalToolId,
  tryBuildCanonicalToolId,
} from '../../../src/catalog/names.ts';

describe('catalog/names', () => {
  describe('validation and canonical IDs', () => {
    it('accepts valid server IDs and rejects invalid or reserved ones', () => {
      expect(isValidServerId('github')).toBe(true);
      expect(isValidServerId('my-server-2')).toBe(true);
      expect(isValidServerId('a')).toBe(true);
      expect(isValidServerId('a'.repeat(24))).toBe(true);

      // Reserved server ID
      expect(isValidServerId('wicket')).toBe(false);
      // Case, length, dots, underscores, whitespace, leading digits
      expect(isValidServerId('GitHub')).toBe(false);
      expect(isValidServerId('github_api')).toBe(false);
      expect(isValidServerId('github.api')).toBe(false);
      expect(isValidServerId(' github')).toBe(false);
      expect(isValidServerId('github ')).toBe(false);
      expect(isValidServerId('1server')).toBe(false);
      expect(isValidServerId('')).toBe(false);
      expect(isValidServerId('a'.repeat(25))).toBe(false);
    });

    it('accepts exact ASCII tool names and rejects invalid characters or whitespace', () => {
      expect(isValidToolName('create_issue')).toBe(true);
      expect(isValidToolName('v1.get-Status_2')).toBe(true);
      expect(isValidToolName('A'.repeat(128))).toBe(true);

      expect(isValidToolName('')).toBe(false);
      expect(isValidToolName('a'.repeat(129))).toBe(false);
      expect(isValidToolName(' create_issue')).toBe(false);
      expect(isValidToolName('create_issue ')).toBe(false);
      expect(isValidToolName('create issue')).toBe(false);
      expect(isValidToolName('create/issue')).toBe(false);
      expect(isValidToolName('create\0issue')).toBe(false);
      expect(isValidToolName('create_issu\u00e9')).toBe(false);
      expect(isValidToolName('create_issue\u200b')).toBe(false);
    });

    it('builds and splits canonical IDs strictly at the first dot without normalizing', () => {
      const id = createCanonicalToolId('github', 'v1.create_issue');
      expect(id).toBe('github.v1.create_issue');
      expect(parseCanonicalToolId(id)).toEqual({ server: 'github', tool: 'v1.create_issue' });
      expect(isValidCanonicalToolId(id)).toBe(true);

      expect(tryBuildCanonicalToolId('wicket', 'search')).toEqual({ ok: false, reason: 'invalid_server' });
      expect(tryBuildCanonicalToolId('github', 'bad name')).toEqual({ ok: false, reason: 'invalid_name' });
      expect(parseCanonicalToolId(' github.create_issue')).toBeUndefined();
      expect(parseCanonicalToolId('github.create_issue ')).toBeUndefined();
      expect(parseCanonicalToolId('GITHUB.create_issue')).toBeUndefined();
      expect(parseCanonicalToolId('wicket.search')).toBeUndefined();
      expect(parseCanonicalToolId('nodot')).toBeUndefined();
    });

    it('reserves the wicket_ exposed name prefix', () => {
      expect(isReservedExposedName('wicket_search')).toBe(true);
      expect(isReservedExposedName('wicket_call')).toBe(true);
      expect(isReservedExposedName('wicket_')).toBe(true);
      expect(isReservedExposedName('github__wicket_search')).toBe(false);
    });
  });

  describe('exposed name assignment and collisions', () => {
    it('assigns clean exposed names for unchanged short tools', () => {
      const id1 = createCanonicalToolId('github', 'create_issue');
      const id2 = createCanonicalToolId('postgres', 'query');
      const assigned = assignExposedNames([id1, id2]);

      expect(assigned.canonicalToExposed.get(id1)).toBe('github__create_issue');
      expect(assigned.canonicalToExposed.get(id2)).toBe('postgres__query');
      expect(assigned.exposedToCanonical.get('github__create_issue')).toBe(id1);
      expect(assigned.collisions).toEqual([]);
    });

    it('hashes dotted names (changed) and >50-char names (shortened) to <=50 chars', () => {
      const dotted = createCanonicalToolId('github', 'v1.get_status');
      const longTool = createCanonicalToolId('github', 'export_organization_audit_events_with_extended_metadata_csv');
      const assigned = assignExposedNames([dotted, longTool]);

      const dottedExposed = assigned.canonicalToExposed.get(dotted);
      expect(dottedExposed).toBeDefined();
      if (dottedExposed === undefined) return;
      expect(dottedExposed).toMatch(/^github__v1_get_status_[0-9a-f]{8}$/);
      expect(dottedExposed.length).toBeLessThanOrEqual(MAX_EXPOSED_NAME_LENGTH);

      const longExposed = assigned.canonicalToExposed.get(longTool);
      expect(longExposed).toBeDefined();
      if (longExposed === undefined) return;
      expect(longExposed.length).toBe(MAX_EXPOSED_NAME_LENGTH);
      expect(longExposed).toMatch(/^.{41}_[0-9a-f]{8}$/);
    });

    it('resolves collisions between dotted and underscored names and reports diagnostics', () => {
      const dotted = createCanonicalToolId('github', 'v1.get_status');
      const underscored = createCanonicalToolId('github', 'v1_get_status');
      const assigned = assignExposedNames([underscored, dotted]);

      const nameA = assigned.canonicalToExposed.get(dotted);
      const nameB = assigned.canonicalToExposed.get(underscored);
      expect(nameA).toBeDefined();
      expect(nameB).toBeDefined();
      if (nameA === undefined || nameB === undefined) return;
      expect(nameA).not.toBe(nameB);
      expect(nameA.length).toBeLessThanOrEqual(MAX_EXPOSED_NAME_LENGTH);
      expect(nameB.length).toBeLessThanOrEqual(MAX_EXPOSED_NAME_LENGTH);
      expect(assigned.exposedToCanonical.get(nameA)).toBe(dotted);
      expect(assigned.exposedToCanonical.get(nameB)).toBe(underscored);
      expect(assigned.collisions).toHaveLength(1);
      expect(assigned.collisions[0]?.baseName).toBe('github__v1_get_status');
      expect(assigned.collisions[0]?.canonicalIds).toEqual([dotted, underscored]);
    });

    it('resolves collisions between two >50-char tools sharing a 41-char prefix', () => {
      const csv = createCanonicalToolId('github', 'export_organization_audit_events_with_extended_metadata_csv');
      const json = createCanonicalToolId('github', 'export_organization_audit_events_with_extended_metadata_json');
      const assigned = assignExposedNames([json, csv]);

      const csvName = assigned.canonicalToExposed.get(csv);
      const jsonName = assigned.canonicalToExposed.get(json);
      expect(csvName).toBeDefined();
      expect(jsonName).toBeDefined();
      if (csvName === undefined || jsonName === undefined) return;
      expect(csvName).not.toBe(jsonName);
      expect(csvName.length).toBe(MAX_EXPOSED_NAME_LENGTH);
      expect(jsonName.length).toBe(MAX_EXPOSED_NAME_LENGTH);
      expect(assigned.collisions).toHaveLength(1);
    });

    it('resolves secondary collisions when a tool literally matches another tool hashed name', () => {
      const dotted = createCanonicalToolId('api', 'v1.get');
      const firstPass = assignExposedNames([dotted]);
      const hashedName = firstPass.canonicalToExposed.get(dotted);
      expect(hashedName).toBeDefined();
      if (hashedName === undefined) return;
      const spoofedToolName = hashedName.slice('api__'.length);
      const spoofed = createCanonicalToolId('api', spoofedToolName);

      const resolved = assignExposedNames([dotted, spoofed]);
      const name1 = resolved.canonicalToExposed.get(dotted);
      const name2 = resolved.canonicalToExposed.get(spoofed);
      expect(name1).toBeDefined();
      expect(name2).toBeDefined();
      if (name1 === undefined || name2 === undefined) return;

      expect(name1).not.toBe(name2);
      expect(name1.length).toBeLessThanOrEqual(MAX_EXPOSED_NAME_LENGTH);
      expect(name2.length).toBeLessThanOrEqual(MAX_EXPOSED_NAME_LENGTH);
      expect(resolved.exposedToCanonical.size).toBe(2);
      expect(resolved.collisions.length).toBeGreaterThanOrEqual(1);
    });

    it('is deterministic regardless of input order and preserves exact case', () => {
      const upper = createCanonicalToolId('github', 'Get_Issue');
      const lower = createCanonicalToolId('github', 'get_issue');
      const a = assignExposedNames([upper, lower]);
      const b = assignExposedNames([lower, upper]);

      expect(a.canonicalToExposed.get(upper)).toBe('github__Get_Issue');
      expect(a.canonicalToExposed.get(lower)).toBe('github__get_issue');
      expect([...a.canonicalToExposed.entries()]).toEqual([...b.canonicalToExposed.entries()]);
    });

    it('restricts surface exposed maps in search mode strictly to exact expose entries', () => {
      const getIssue = createCanonicalToolId('github', 'get_issue');
      const createIssue = createCanonicalToolId('github', 'create_issue');
      const assigned = assignExposedNames([getIssue, createIssue]);

      const directMap = buildSurfaceExposedMap(assigned, { mode: 'direct', expose: [] });
      expect(directMap.get('github__get_issue')).toBe(getIssue);
      expect(directMap.get('github__create_issue')).toBe(createIssue);

      const searchMap = buildSurfaceExposedMap(assigned, { mode: 'search', expose: ['github.get_issue'] });
      expect(searchMap.get('github__get_issue')).toBe(getIssue);
      expect(searchMap.get('github__create_issue')).toBeUndefined();
      // Exact match only: case or whitespace variations never match
      expect(searchMap.get('GITHUB__get_issue')).toBeUndefined();
      expect(searchMap.get(' github__get_issue')).toBeUndefined();
    });
  });
});
