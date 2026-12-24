/**
 * fs_path, url and sql without working validators. The conditions are unclear, so they never
 * grant access. Milestone B2 adds the real validators.
 */
import { describe, expect, it } from 'vitest';

import type { JsonObject } from '../../../src/contracts/types.ts';
import type { ConditionValidators } from '../../../src/policy/index.ts';
import { EXAMPLE } from '../../unit/config/support.ts';
import { decisionFor, GRANTS, RESTRICTIONS, singleRule, usePolicies } from './support.ts';

const policies = usePolicies();

const FS_PATH = 'fs_path: { within: ["/work/site"] }';
const SQL = 'sql: { dialect: postgres, mode: read_only }';
const URL_CHECK = 'url: { hosts: [docs.example.com] }';
const HARMLESS = {
  [FS_PATH]: '/work/site/index.html',
  [SQL]: 'SELECT 1',
  [URL_CHECK]: 'https://docs.example.com/',
};
const CHECKS = Object.entries(HARMLESS);

/** Hooks that do not give a clear answer. */
const BROKEN: readonly (readonly [string, () => unknown])[] = [
  [
    'throws',
    () => {
      throw new Error('hook');
    },
  ],
  ['rejects', () => Promise.reject(new Error('hook'))],
  ['returns undefined', () => undefined],
  ['returns true', () => true],
  ['resolves to "allow"', () => Promise.resolve('allow')],
  ['resolves to an object', () => Promise.resolve({ verdict: 'pass' })],
  ['says unclear', () => Promise.resolve('unclear')],
];

const hooks = (hook: () => unknown): ConditionValidators =>
  ({ fsPath: hook, sql: hook, url: hook }) as unknown as ConditionValidators;

describe('without validators', () => {
  describe.each(CHECKS)('%s', (operator, value) => {
    it.each(GRANTS)('%s never holds, even for a harmless value', async (effect) => {
      for (const flags of ['', ', optional: true']) {
        await policies.expectHolds(effect, `{ path: x, ${operator}${flags} }`, { x: value }, false);
      }
      await policies.expectHolds(effect, `{ path: x, ${operator} }`, {}, false);
      await policies.expectHolds(effect, `{ path: "x[*]", ${operator} }`, { x: [value] }, false);
      await policies.expectHolds(effect, `{ path: "x[*]", ${operator} }`, { x: [] }, false);
    });

    it.each(GRANTS)('%s never holds for other types', async (effect) => {
      for (const x of [null, 1, true, [], {}, [value]]) {
        await policies.expectHolds(effect, `{ path: x, ${operator} }`, { x }, false);
      }
    });

    it('a second condition that passes does not help', async () => {
      for (const effect of GRANTS) {
        const opened = await policies.open(
          singleRule(effect, [`{ path: x, ${operator} }`, '{ path: ok, equals: true }']),
        );
        await opened.expectDecision('deny', { x: value, ok: true });
      }
    });
  });

  it('a url condition in deny and confirm matches every present value', async () => {
    for (const effect of RESTRICTIONS) {
      const opened = await policies.open(singleRule(effect, [`{ path: x, ${URL_CHECK} }`]));
      for (const x of ['https://other.example.com/', '', null, 1, ['https://docs.example.com/']]) {
        await opened.expectDecision(decisionFor(effect, true), { x });
      }
    }
  });

  it.each([FS_PATH, SQL])('%s in deny and confirm is a config error', async (operator) => {
    for (const effect of RESTRICTIONS) {
      const issues = await policies.expectInvalid(singleRule(effect, [`{ path: x, ${operator} }`]), undefined, {
        x: 'x',
      });
      expect(issues.some((issue) => issue.message.includes('require'))).toBe(true);
    }
  });
});

describe('with validators that do not answer clearly', () => {
  it.each(BROKEN)('a hook that %s', async (_name, hook) => {
    for (const [operator, value] of CHECKS) {
      for (const effect of GRANTS) {
        await policies.expectHolds(effect, `{ path: x, ${operator} }`, { x: value }, false, hooks(hook));
      }
    }
    for (const effect of RESTRICTIONS) {
      const value = HARMLESS[URL_CHECK] ?? '';
      await policies.expectHolds(effect, `{ path: x, ${URL_CHECK} }`, { x: value }, true, hooks(hook));
    }
  });

  it('a hook that always passes is never asked about a wrong type or a lone surrogate', async () => {
    const asked: unknown[] = [];
    const record = (value: unknown): Promise<'pass'> => {
      asked.push(value);
      return Promise.resolve('pass');
    };
    const validators = { fsPath: record, sql: record, url: record };
    for (const [operator] of CHECKS) {
      for (const x of [null, 1, {}, ['x'], 'x\ud800']) {
        await policies.expectHolds('require', `{ path: x, ${operator} }`, { x }, false, validators);
      }
    }
    expect(asked).toEqual([]);
  });

  it('one wildcard element that the hook refuses is enough', async () => {
    const validators: ConditionValidators = { fsPath: (value) => Promise.resolve(value === '/ok' ? 'pass' : 'fail') };
    const condition = `{ path: "x[*]", ${FS_PATH} }`;
    await policies.expectHolds('require', condition, { x: ['/ok', '/ok'] }, true, validators);
    await policies.expectHolds('require', condition, { x: ['/ok', '/bad', '/ok'] }, false, validators);
  });
});

describe('the example of design 4.9 without validators', () => {
  const env = { GITHUB_TOKEN: 'placeholder', WAREHOUSE_READONLY_URL: 'placeholder' };
  it.each<[string, JsonObject]>([
    ['warehouse.query', { sql: 'SELECT count(*) FROM orders' }],
    ['warehouse.query', { sql: 'SELECT 1; DROP TABLE users' }],
    ['warehouse.query', {}],
    ['files.read_file', { path: '/work/site/index.html' }],
    ['files.read_file', { path: '/work/site/.env.local' }],
    ['files.write_file', { path: '/work/site/index.html' }],
    ['files.move_file', { source: '/work/site/a', destination: '/work/site/b' }],
  ])('%s %j is denied', async (tool, args) => {
    await (await policies.open(EXAMPLE, { env })).expectDecision('deny', args, tool);
  });

  it('rules without these checks still work', async () => {
    const opened = await policies.open(EXAMPLE, { env });
    await opened.expectDecision('allow', {}, 'github.get_issue');
    await opened.expectDecision('deny', {}, 'github.delete_file');
  });
});
