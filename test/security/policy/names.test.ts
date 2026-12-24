/** Tool IDs are matched exactly. They are never trimmed, folded or normalized (AGENTS.md). */
import { describe, expect, it } from 'vitest';

import { usePolicies } from './support.ts';

const policies = usePolicies();

const file = (...rules: string[]): string =>
  ['version: 1', 'defaults: { action: deny }', 'rules:', ...rules.map((rule) => `  - ${rule}`), ''].join('\n');

describe('an allow rule covers only the exact ID', () => {
  const exact = file('{ id: a, effect: allow, tools: [srv.get_issue] }');
  const glob = file('{ id: a, effect: allow, tools: ["srv.get_*"] }');

  it('allows the ID itself', async () => {
    for (const yaml of [exact, glob]) await (await policies.open(yaml)).expectDecision('allow', {}, 'srv.get_issue');
  });

  it.each([
    'srv.Get_issue',
    'srv.GET_ISSUE',
    'SRV.get_issue',
    'Srv.get_issue',
    ' srv.get_issue',
    'srv.get_issue ',
    'srv.get_issue\n',
    'srv.get_issue\t',
    'srv.get_issue\0',
    'srv. get_issue',
    'srv.get_issue/x',
    'srv.get_issu\u0435',
    'srv.get_issue\u200b',
    'srv.\uff47et_issue',
    'srv\uff0eget_issue',
    'srv\u2024get_issue',
    'srv..get_issue',
    'srv/get_issue',
    'srv__get_issue',
    'srv_get_issue',
    'xsrv.get_issue',
    'x.srv.get_issue',
    'get_issue',
    '.get_issue',
    'srv.',
    'srv',
    '',
  ])('refuses %j', async (id) => {
    for (const yaml of [exact, glob]) {
      const opened = await policies.open(yaml);
      await opened.expectDecision('deny', {}, id);
      expect(opened.engine.outlook(id as never)).toBe('deny');
    }
  });

  it('an exact selector is not a prefix', async () => {
    const opened = await policies.open(exact);
    for (const id of ['srv.get_issues', 'srv.get_issue.x', 'srv.get_issue-x']) {
      await opened.expectDecision('deny', {}, id);
    }
  });

  it('a dot in a selector is literal', async () => {
    const opened = await policies.open(file('{ id: a, effect: allow, tools: ["srv.a.b"] }'));
    await opened.expectDecision('allow', {}, 'srv.a.b');
    await opened.expectDecision('deny', {}, 'srv.axb');
    await opened.expectDecision('deny', {}, 'srvxa.b');
  });
});

describe('malformed IDs', () => {
  it.each([
    'SRV.tool',
    'srv_x.tool',
    '1srv.tool',
    `${'s'.repeat(25)}.tool`,
    `srv.${'t'.repeat(129)}`,
    'srv.to ol',
    'srv.to\nol',
    'srv.t\u00f6ol',
    'srv.tool\u202e',
    '__proto__',
    'constructor',
  ])('%j is refused even by a policy that allows everything', async (id) => {
    const opened = await policies.open(file('{ id: a, effect: allow, tools: ["*", "**"] }'));
    const result = await opened.expectDecision('deny', {}, id);
    expect(result.matched).toEqual([]);
    expect(result.decidingRules).toEqual(['default']);
  });
});

describe('selectors in the config', () => {
  it.each([
    'srv.get issue',
    ' srv.get',
    'srv.g\u00ebt',
    'srv.get\u200b',
    'srv.[a-z]*',
    'srv.{a,b}',
    '!srv.*',
    'srv/*',
    '',
  ])('%j is an error', async (selector) => {
    const rule = `{ id: a, effect: deny, tools: [${JSON.stringify(selector)}] }`;
    await policies.expectInvalid(file('{ id: b, effect: allow, tools: ["srv.*"] }', rule), 'srv.get');
  });

  it('a deny glob covers dotted and dashed names of its server, and no other server', async () => {
    const opened = await policies.open(
      file('{ id: a, effect: allow, tools: ["*"] }', '{ id: d, effect: deny, tools: ["srv.*"] }'),
    );
    for (const id of ['srv.a', 'srv.a.b', 'srv.a-b', 'srv._', 'srv.-', 'srv..']) {
      await opened.expectDecision('deny', {}, id);
    }
    await opened.expectDecision('allow', {}, 'srv2.a');
    await opened.expectDecision('allow', {}, 'my-srv.a');
  });
});
