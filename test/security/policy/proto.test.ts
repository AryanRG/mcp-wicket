/** Prototype tricks: every lookup uses own properties only (design 6.5, "Paths"). */
import { afterEach, describe, it } from 'vitest';

import type { JsonObject } from '../../../src/contracts/types.ts';
import { GRANTS, RESTRICTIONS, singleRule, usePolicies } from './support.ts';

const policies = usePolicies();

/** JSON.parse makes an own `__proto__` property, as the wire does. An object literal would not. */
const parse = (text: string): JsonObject => JSON.parse(text) as JsonObject;
const asArgs = (value: object): JsonObject => value as JsonObject;

const INHERITED = ['constructor', 'toString', 'hasOwnProperty', '__proto__', 'valueOf', '__defineGetter__'];

describe('inherited names are missing', () => {
  it.each(INHERITED)('%s', async (name) => {
    const path = `'["${name}"]'`;
    for (const effect of GRANTS) {
      await policies.expectHolds(effect, `{ path: ${path}, exists: true }`, {}, false);
      await policies.expectHolds(effect, `{ path: ${path}, not_equals: x }`, {}, false);
      await policies.expectHolds(effect, `{ path: ${path}, max_length: 100 }`, {}, false);
    }
    for (const effect of RESTRICTIONS) {
      await policies.expectHolds(effect, `{ path: ${path}, exists: false }`, {}, true);
      await policies.expectHolds(effect, `{ path: ${path}, not_in: [x] }`, {}, true);
    }
  });

  it('names below an inherited object are missing', async () => {
    await policies.expectHolds('allow', '{ path: constructor.name, equals: Object }', {}, false);
    await policies.expectHolds('allow', '{ path: constructor.prototype, exists: true }', {}, false);
    await policies.expectHolds('allow', '{ path: list.length, equals: 0 }', { list: [] }, false);
    await policies.expectHolds('deny', '{ path: list.length, equals: 9 }', { list: [] }, true);
  });
});

describe('an own __proto__ key', () => {
  it('does not supply a value for another path', async () => {
    const args = parse('{"__proto__":{"owner":"acme","draft":true}}');
    for (const effect of GRANTS) {
      await policies.expectHolds(effect, '{ path: owner, equals: acme }', args, false);
      await policies.expectHolds(effect, '{ path: draft, exists: true }', args, false);
    }
    for (const effect of RESTRICTIONS) {
      await policies.expectHolds(effect, '{ path: owner, not_equals: acme }', args, true);
    }
  });

  it('does not supply a value inside a wildcard element', async () => {
    const args = parse('{"files":[{"name":"a"},{"__proto__":{"name":"a"}}]}');
    for (const effect of GRANTS) {
      await policies.expectHolds(effect, '{ path: "files[*].name", equals: a }', args, false);
    }
    await policies.expectHolds('deny', '{ path: "files[*].name", not_equals: a }', args, true);
  });

  it('is an ordinary key if a rule names it', async () => {
    const args = parse('{"__proto__":{"admin":true},"constructor":"x"}');
    await policies.expectHolds('deny', '{ path: __proto__.admin, equals: true }', args, true);
    await policies.expectHolds('deny', '{ path: __proto__, exists: true }', args, true);
    await policies.expectHolds('deny', '{ path: constructor, equals: x }', args, true);
  });
});

describe('objects that did not come from JSON', () => {
  it('a prototype with the wanted values does not help', async () => {
    const root = asArgs(Object.create({ owner: 'acme' }) as object);
    const nested = asArgs({ repo: Object.create({ owner: 'acme' }) as object });
    for (const effect of GRANTS) {
      await policies.expectHolds(effect, '{ path: owner, equals: acme }', root, false);
      await policies.expectHolds(effect, '{ path: repo.owner, equals: acme }', nested, false);
    }
    await policies.expectHolds('deny', '{ path: repo.owner, equals: other }', nested, true);
  });

  it('an object without a prototype works', async () => {
    const args = asArgs(Object.assign(Object.create(null) as object, { owner: 'acme' }));
    await policies.expectHolds('allow', '{ path: owner, equals: acme }', args, true);
  });

  it('a throwing getter never grants', async () => {
    const args = asArgs({
      get owner(): string {
        throw new Error('trap');
      },
    });
    for (const effect of GRANTS) await policies.expectHolds(effect, '{ path: owner, equals: acme }', args, false);
    for (const effect of RESTRICTIONS) await policies.expectHolds(effect, '{ path: owner, equals: x }', args, true);
  });
});

describe('a polluted Object.prototype', () => {
  const polluted = Object.prototype as unknown as Record<string, unknown>;
  afterEach(() => {
    Reflect.deleteProperty(polluted, 'owner');
  });

  it('does not supply argument values', async () => {
    const opened = await policies.open(singleRule('allow', ['{ path: owner, equals: acme }']));
    polluted['owner'] = 'acme';
    await opened.expectDecision('deny', {});
  });
});

describe('__proto__ in the config file', () => {
  it.each([
    ['in a rule', '  - { id: a, effect: allow, tools: ["srv.*"], __proto__: { when: [] } }'],
    ['in a condition', '  - { id: a, effect: allow, tools: ["srv.*"], when: [{ __proto__: { path: x, equals: y } }] }'],
    ['quoted', '  - { id: a, effect: allow, tools: ["srv.*"], "__proto__": {} }'],
    ['constructor', '  - { id: a, effect: allow, tools: ["srv.*"], constructor: {} }'],
  ])('%s is an error', async (_name, rule) => {
    await policies.expectInvalid(`version: 1\nrules:\n${rule}\n`);
  });
});
