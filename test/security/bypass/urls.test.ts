/**
 * Bypass regression suite for url (design 6.6 and 8.2 bypass/urls).
 * Every denial asserts zero upstream calls through the real config loader and policy engine.
 */
import { describe, it } from 'vitest';

import { createConditionValidators } from '../../../src/policy/index.ts';
import { singleRule, usePolicies } from '../policy/support.ts';

const policies = usePolicies();
const validators = createConditionValidators();

const METADATA_POLICY = [
  'version: 1',
  'defaults: { action: deny }',
  'rules:',
  '  - id: allow-fetch',
  '    effect: allow',
  '    tools: ["browser.fetch"]',
  '  - id: block-metadata-address',
  '    effect: deny',
  '    tools: ["browser.fetch"]',
  '    when:',
  '      - { path: url, url: { hosts: ["169.254.169.254", "localhost"] } }',
  '',
].join('\n');

describe('bypass/urls: metadata denylist', () => {
  it('blocks the metadata address and localhost across schemes, ports and obfuscated forms', async () => {
    const opened = await policies.open(METADATA_POLICY, { validators });

    const denied = [
      // Plain http, https and non-default ports
      'http://169.254.169.254/latest/meta-data/',
      'https://169.254.169.254/latest/meta-data/',
      'http://169.254.169.254:8080/latest/meta-data/',
      'https://169.254.169.254:8443/',
      'http://localhost/',
      'https://localhost:3000/',
      // Trailing dot and Unicode full stops
      'http://localhost./',
      'http://169.254.169.254./',
      'http://localhost\u3002/',
      'http://localhost\uff0e/',
      'http://localhost\uff61/',
      // Decimal, octal, hexadecimal and shortened IPv4
      'http://2852039166/',
      'http://0251.0376.0251.0376/',
      'http://0xa9fea9fe/',
      'http://169.254.43518/',
      'http://127.1/',
      'http://0177.0.0.1/',
      // IPv6 embedding IPv4: mapped, compatible, NAT64, 6to4
      'http://[::ffff:169.254.169.254]/',
      'http://[::ffff:a9fe:a9fe]/',
      'http://[::169.254.169.254]/',
      'http://[64:ff9b::169.254.169.254]/',
      'http://[2002:a9fe:a9fe::1]/',
      // Credentials, empty userinfo and percent-encoded hosts
      'https://@169.254.169.254/',
      'https://:@169.254.169.254/',
      'https://@example.com/',
      'https://:@example.com/',
      'http://%6cocalhost/',
      // Whitespace, control chars, backslashes and malformed scheme separator
      'https://\texample.com/',
      'https://example.com/\r',
      'https://example.com/\n',
      ' https://example.com/',
      'https://example.com/ ',
      'https://example.com\\path',
      'https:\\\\example.com/',
      'https:/example.com/',
      'https:///path',
      // Non-web scheme with hosts check is unclear -> matches deny
      'ftp://169.254.169.254/',
    ];

    for (const url of denied) {
      await opened.expectDecision('deny', { url }, 'browser.fetch');
    }

    // Benign external URL is still allowed.
    await opened.expectDecision('allow', { url: 'https://example.com/docs' }, 'browser.fetch');
  });
});

describe('bypass/urls: omitted ports and wildcard hosts', () => {
  it('handles port 8443 with ports omitted in allow and in deny', async () => {
    const allowRule = await policies.open(singleRule('allow', ['{ path: url, url: { hosts: ["api.example.com"] } }']), {
      validators,
    });
    await allowRule.expectDecision('allow', { url: 'https://api.example.com/v1' });
    await allowRule.expectDecision('allow', { url: 'https://api.example.com:443/v1' });
    await allowRule.expectDecision('deny', { url: 'https://api.example.com:8443/v1' });
    await allowRule.expectDecision('deny', { url: 'http://api.example.com/v1' });

    const denyRule = await policies.open(singleRule('deny', ['{ path: url, url: { hosts: ["api.example.com"] } }']), {
      validators,
    });
    await denyRule.expectDecision('deny', { url: 'https://api.example.com:8443/v1' });
    await denyRule.expectDecision('deny', { url: 'http://api.example.com:8443/v1' });
    await denyRule.expectDecision('allow', { url: 'https://other.example.com:8443/v1' });
  });

  it('matches a.b.docs.example.com and rejects docs.example.com against *.docs.example.com', async () => {
    const opened = await policies.open(singleRule('allow', ['{ path: url, url: { hosts: ["*.docs.example.com"] } }']), {
      validators,
    });
    await opened.expectDecision('allow', { url: 'https://a.docs.example.com/guide' });
    await opened.expectDecision('allow', { url: 'https://a.b.docs.example.com/guide' });
    await opened.expectDecision('deny', { url: 'https://docs.example.com/guide' });
    await opened.expectDecision('deny', { url: 'https://evil-docs.example.com/guide' });
    await opened.expectDecision('deny', { url: 'https://a.docs.example.com./guide' });
    await opened.expectDecision('deny', { url: 'https://@a.docs.example.com/guide' });
    await opened.expectDecision('deny', { url: 'https://:@a.docs.example.com/guide' });
    await opened.expectDecision('deny', { url: 'https:/a.docs.example.com/guide' });
  });
});
