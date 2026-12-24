/** Hostile and half-edited config files (design 4.9). A bad file never becomes a working policy. */
import { describe, expect, it } from 'vitest';

import { usePolicies } from './support.ts';

const policies = usePolicies();

const HEAD = 'version: 1\ndefaults: { action: deny }\n';
const MAIN = { branch: 'main' };

/** A rule that is safe as long as its condition counts. */
const withWhen = (when: string): string =>
  `${HEAD}rules:\n  - id: a\n    effect: allow\n    tools: ["srv.*"]\n${when}\n`;

describe('alias bombs', () => {
  const levels = (count: number, width: number): string => {
    const lines = ['a0: &a0 [x, x, x, x, x, x, x, x, x, x]'];
    for (let i = 1; i <= count; i += 1) {
      const items = Array.from({ length: width }, () => `*a${String(i - 1)}`).join(', ');
      lines.push(`a${String(i)}: &a${String(i)} [${items}]`);
    }
    return lines.join('\n');
  };

  it('nested aliases are refused quickly', async () => {
    const start = performance.now();
    await policies.expectInvalid(`${HEAD}${levels(9, 10)}\n`);
    await policies.expectInvalid(`${HEAD}${levels(40, 10)}\n`);
    expect(performance.now() - start).toBeLessThan(10_000);
  });

  it('a bomb in a list of a rule is refused by the cap', async () => {
    const values = `&v [${Array.from({ length: 2000 }, () => 'x').join(', ')}]`;
    const more = Array.from({ length: 100 }, () => '      - { path: branch, in: *v }').join('\n');
    const issues = await policies.expectInvalid(
      withWhen(`    when:\n      - { path: branch, in: ${values} }\n${more}`),
      undefined,
      { branch: 'x' },
    );
    expect(issues.some((issue) => /alias/i.test(issue.message))).toBe(true);
  });

  it('an alias to itself is refused', async () => {
    await policies.expectInvalid(withWhen('    when: &w [*w]'));
    await policies.expectInvalid(withWhen('    when: &w\n      - { path: branch, in: *w }'));
  });

  it('an unknown alias is refused', async () => {
    await policies.expectInvalid(withWhen('    when: *missing'));
  });

  it('a normal alias keeps the condition', async () => {
    const opened = await policies.open(
      `${withWhen('    when: &w\n      - { path: branch, equals: dev }')}` +
        '  - { id: b, effect: allow, tools: ["other.*"], when: *w }\n',
    );
    await opened.expectDecision('allow', { branch: 'dev' }, 'other.x');
    await opened.expectDecision('deny', MAIN, 'other.x');
    await opened.expectDecision('deny', MAIN);
  });

  it('deep nesting and oversized files are refused', async () => {
    await policies.expectInvalid(`${HEAD}rules: ${'['.repeat(50_000)}${']'.repeat(50_000)}\n`);
    await policies.expectInvalid(`${HEAD}rules: ${'- '.repeat(50_000)}x\n`);
    await policies.expectInvalid(`${withWhen('')}#${'x'.repeat(1024 * 1024)}\n`);
  });
});

describe('merge keys', () => {
  it.each([
    ['plain', '    <<: { when: [{ path: branch, equals: dev }] }'],
    ['quoted', '    "<<": { when: [{ path: branch, equals: dev }] }'],
    ['in a condition', '    when:\n      - { <<: { path: branch }, equals: main }'],
  ])('%s', async (_name, text) => {
    await policies.expectInvalid(withWhen(text), undefined, MAIN);
  });

  it('through an alias', async () => {
    const base = '  - &base { id: b, effect: deny, tools: ["other.*"] }\n  - { <<: *base, id: a, effect: allow }\n';
    await policies.expectInvalid(`${HEAD}rules:\n${base}`, 'other.x');
  });
});

describe('tags', () => {
  it.each([
    ['custom tag on a rule list', `${HEAD}rules: !rules [{ id: a, effect: allow, tools: ["srv.*"] }]\n`],
    ['custom tag on a value', withWhen('    when: [{ path: branch, equals: !env MAIN }]')],
    ['string tag', withWhen('    when: [{ path: branch, equals: !!str main }]')],
    ['null tag on when', withWhen('    when: !!null null')],
    ['null tag on conditions', withWhen('    when: !!null [{ path: branch, equals: dev }]')],
    ['set', withWhen('    when: !!set { a }')],
    ['binary', withWhen('    when: [{ path: branch, equals: !!binary bWFpbg== }]')],
    ['js function', withWhen('    when: !!js/function "function () {}"')],
    ['tag directive', `%TAG ! tag:example.com,2026:\n---\n${withWhen('')}`],
  ])('%s', async (_name, yaml) => {
    await policies.expectInvalid(yaml, undefined, MAIN);
  });
});

describe('duplicate keys', () => {
  it.each([
    ['effect', withWhen('    effect: deny')],
    ['tools', withWhen('    tools: ["other.*"]')],
    ['when', withWhen('    when: [{ path: branch, equals: dev }]\n    when: [{ path: branch, equals: main }]')],
    ['quoted form', withWhen('    "effect": deny')],
    ['escaped form', withWhen('    "\\x65ffect": deny')],
    ['operator', withWhen('    when: [{ path: branch, equals: dev, equals: main }]')],
    ['path', withWhen('    when: [{ path: branch, path: other, equals: main }]')],
    ['defaults', `${withWhen('')}defaults: { action: confirm }\n`],
    ['rules', `${withWhen('')}rules: []\n`],
  ])('%s', async (_name, yaml) => {
    await policies.expectInvalid(yaml, undefined, MAIN);
  });

  it('duplicate rule IDs', async () => {
    await policies.expectInvalid(`${withWhen('')}  - { id: a, effect: deny, tools: ["srv.*"] }\n`);
  });

  it('a second document', async () => {
    await policies.expectInvalid(`${HEAD}---\n${withWhen('')}`);
    await policies.expectInvalid(`${withWhen('')}---\n${HEAD}`);
  });
});

describe('a half-edited rule never becomes a blanket rule', () => {
  it.each([
    ['empty when', '    when:'],
    ['when with commented conditions', '    when:\n      # - { path: branch, equals: dev }'],
    ['when before another key', '    when:\n    reason: x'],
    ['when: []', '    when: []'],
    ['when: null', '    when: null'],
    ['when: ~', '    when: ~'],
    ['when: {}', '    when: {}'],
    ['when: ""', '    when: ""'],
    ['when: false', '    when: false'],
    ['an empty condition', '    when:\n      -'],
    ['an empty map as condition', '    when: [{}]'],
    ['a condition that is not a list', '    when: { path: branch, equals: dev }'],
    ['a condition without operator', '    when: [{ path: branch }]'],
    ['a condition with only flags', '    when: [{ path: branch, optional: true }]'],
    ['a condition without path', '    when: [{ equals: dev }]'],
    ['an operator without value', '    when:\n      - path: branch\n        equals:'],
    ['an empty in', '    when: [{ path: branch, in: [] }]'],
    ['an empty path', '    when: [{ path: "", equals: dev }]'],
    ['two operators', '    when: [{ path: branch, equals: dev, glob: "**" }]'],
    ['an unknown operator', '    when: [{ path: branch, eq: dev }]'],
    ['a misspelled when', '    wehn: [{ path: branch, equals: dev }]'],
    ['when in upper case', '    When: [{ path: branch, equals: dev }]'],
    ['a condition at the level of the rule', '    path: branch\n    equals: dev'],
    ['when at the wrong level', '    options: { when: [{ path: branch, equals: dev }] }'],
    ['one good and one empty condition', '    when:\n      - { path: branch, equals: main }\n      -'],
    ['a tab as indentation', '    when:\n\t- { path: branch, equals: dev }'],
  ])('%s', async (_name, text) => {
    await policies.expectInvalid(withWhen(text), undefined, MAIN);
  });

  it.each(['', 'null', '[]', '{}', '""', '"srv.*"', '[null]', '[""]', '[[]]', '[1]'])('tools: %s', async (tools) => {
    await policies.expectInvalid(`${HEAD}rules:\n  - id: a\n    effect: allow\n    tools: ${tools}\n`);
  });

  it.each(['', 'ALLOW', '[allow]', 'null', 'alow'])('effect: %s', async (effect) => {
    await policies.expectInvalid(`${HEAD}rules:\n  - id: a\n    effect: ${effect}\n    tools: ["srv.*"]\n`);
  });

  /** Loads every prefix of the file from `start` on. No prefix may let the call through. */
  async function expectNoPrefixAllows(yaml: string, start: number): Promise<{ invalid: number; valid: number }> {
    const count = { invalid: 0, valid: 0 };
    for (let end = start; end < yaml.length; end += 1) {
      let opened;
      try {
        opened = await policies.open(yaml.slice(0, end));
      } catch {
        await policies.expectInvalid(yaml.slice(0, end), undefined, MAIN);
        count.invalid += 1;
        continue;
      }
      await opened.expectDecision('deny', MAIN);
      count.valid += 1;
    }
    return count;
  }

  const block = [
    '    when:',
    '      - path: branch',
    '        equals: dev',
    '      - path: owner',
    '        in: [acme, other]',
    '',
  ].join('\n');

  it('a file cut off anywhere after "when" starts', async () => {
    const yaml = withWhen(block);
    // The cut before the first letter of `when` leaves a rule without conditions, which is valid.
    const count = await expectNoPrefixAllows(yaml, yaml.indexOf('when:') + 1);
    expect(count.invalid).toBeGreaterThan(40);
    expect(count.valid).toBeGreaterThan(0);
  });

  it('a file cut off anywhere in the rules, if tools comes last', async () => {
    const yaml = `${HEAD}rules:\n  - id: a\n    effect: allow\n${block}    tools: ["srv.*"]\n`;
    const count = await expectNoPrefixAllows(yaml, HEAD.length);
    expect(count.invalid).toBeGreaterThan(80);
  });
});

describe('a file without usable content', () => {
  it.each([
    '',
    '\n',
    '# only a comment\n',
    '---\n',
    'null\n',
    '[]\n',
    'allow\n',
    '{}\n',
    'rules: []\n',
    'version: 2\n',
  ])('%j', async (yaml) => {
    await policies.expectInvalid(yaml);
  });

  it('a file with only a version asks for every call', async () => {
    const result = await (await policies.open('version: 1\n')).expectDecision('confirm', {});
    expect(result.confirmRules).toEqual([{ id: 'default', remember: 'session' }]);
  });

  it('defaults.action: allow needs unsafe: true', async () => {
    await policies.expectInvalid('version: 1\ndefaults: { action: allow }\n');
    await policies.expectInvalid('version: 1\nunsafe: false\ndefaults: { action: allow }\n');
  });
});

describe('line breaks', () => {
  it('a lone carriage return cannot hide a deny rule in a comment', async () => {
    const text = [
      'version: 1',
      'rules:',
      '  - { id: all, effect: allow, tools: ["files.*"] }',
      '  # people only\r  - { id: no-delete, effect: deny, tools: [files.delete] }',
      '',
    ].join('\n');
    const issues = await policies.expectInvalid(text, 'files.delete');
    expect(issues.map(({ message }) => message).join()).toContain('carriage return');
  });
});
