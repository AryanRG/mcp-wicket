import { describe, expect, it } from 'vitest';

import type { UrlCheck } from '../../../../src/contracts/config.ts';
import { validateUrl } from '../../../../src/policy/validators/url.ts';

describe('validateUrl: effect-dependent defaults', () => {
  it('defaults schemes to [https] and ports to default port in grant rules', () => {
    const check: UrlCheck = { hosts: ['api.example.com'] };
    expect(validateUrl('https://api.example.com/v1', check, 'grant')).toBe('pass');
    expect(validateUrl('https://api.example.com:443/v1', check, 'grant')).toBe('pass');
    expect(validateUrl('http://api.example.com/v1', check, 'grant')).toBe('fail');
    expect(validateUrl('https://api.example.com:8443/v1', check, 'grant')).toBe('fail');
  });

  it('defaults schemes and ports to any in restrict rules', () => {
    const check: UrlCheck = { hosts: ['169.254.169.254', 'localhost'] };
    expect(validateUrl('http://169.254.169.254/latest', check, 'restrict')).toBe('pass');
    expect(validateUrl('https://169.254.169.254:8443/latest', check, 'restrict')).toBe('pass');
    expect(validateUrl('ws://localhost:9000/', check, 'restrict')).toBe('pass');
    expect(validateUrl('wss://localhost:443/', check, 'restrict')).toBe('pass');
    expect(validateUrl('https://example.com:8443/', check, 'restrict')).toBe('fail');
  });

  it('supports explicit schemes, explicit ports and ports: any', () => {
    expect(validateUrl('ws://chat.example.com/s', { schemes: ['ws'], hosts: ['chat.example.com'] }, 'grant')).toBe(
      'pass',
    );
    expect(validateUrl('ws://chat.example.com:80/s', { schemes: ['ws'], hosts: ['chat.example.com'] }, 'grant')).toBe(
      'pass',
    );
    expect(validateUrl('ws://chat.example.com:8080/s', { schemes: ['ws'], hosts: ['chat.example.com'] }, 'grant')).toBe(
      'fail',
    );
    expect(
      validateUrl('https://api.example.com:8443/', { hosts: ['api.example.com'], ports: [443, 8443] }, 'grant'),
    ).toBe('pass');
    expect(validateUrl('https://api.example.com:9000/', { hosts: ['api.example.com'], ports: 'any' }, 'grant')).toBe(
      'pass',
    );
  });

  it('uses the selected scheme to fill an omitted port before checking an explicit port list', () => {
    const check: UrlCheck = { schemes: ['ws', 'wss'], hosts: ['chat.example.com'], ports: [443] };
    expect(validateUrl('wss://chat.example.com/room', check, 'grant')).toBe('pass');
    expect(validateUrl('ws://chat.example.com/room', check, 'grant')).toBe('fail');
    expect(validateUrl('ws://chat.example.com:443/room', check, 'grant')).toBe('pass');
  });

  it('compares schemes before hosts and treats non-web schemes with hosts/ports as unclear', () => {
    // Scheme not listed: condition does not match, whatever the host is.
    expect(validateUrl('https://localhost./', { schemes: ['http'], hosts: ['localhost'] }, 'restrict')).toBe('fail');
    // Non-web scheme with hosts/ports is unclear.
    expect(validateUrl('ftp://169.254.169.254/', { hosts: ['169.254.169.254'] }, 'restrict')).toBe('unclear');
    expect(validateUrl('ftp://example.com/', { schemes: ['ftp'], hosts: ['example.com'] }, 'restrict')).toBe('unclear');
    // Non-web scheme with only schemes matches cleanly in restrict rules.
    expect(validateUrl('ftp://example.com/file', { schemes: ['ftp'] }, 'restrict')).toBe('pass');
    expect(validateUrl('https://example.com/file', { schemes: ['ftp'] }, 'restrict')).toBe('fail');
  });
});

describe('validateUrl: raw string checks before parsing', () => {
  const check: UrlCheck = { hosts: ['api.example.com'] };

  it('marks whitespace, control chars, backslashes, missing :// and empty authority as unclear', () => {
    const unclear = [
      '',
      ' https://api.example.com/',
      'https://api.example.com/ ',
      'https://api.example.com/a b',
      'https://api.\texample.com/',
      'https://api.example.com/\r\n',
      'https://api.example.com/\n',
      'https://api.example.com/\u0000',
      'https://api.example.com/\u007f',
      'https://api.example.com/\u0085',
      'https://api.example.com\\path',
      'https:\\\\api.example.com/',
      'https:/api.example.com/',
      'https:api.example.com/',
      'https:///',
      'https://',
      'https://?a=1',
      'https://#frag',
    ];
    for (const url of unclear) {
      expect(validateUrl(url, check, 'grant'), url).toBe('unclear');
      expect(validateUrl(url, check, 'restrict'), url).toBe('unclear');
    }
  });

  it('rejects @ and % in authority while allowing them in path or query', () => {
    const bad = [
      'https://@api.example.com/',
      'https://:@api.example.com/',
      'https://user:pass@api.example.com/',
      'https://api.example.com%2f@evil.com/',
      'https://%61pi.example.com/',
    ];
    for (const url of bad) {
      expect(validateUrl(url, check, 'grant'), url).toBe('unclear');
      expect(validateUrl(url, check, 'restrict'), url).toBe('unclear');
    }

    expect(validateUrl('https://api.example.com/@user/file%20name?q=a%20b', check, 'grant')).toBe('pass');
    // A query or fragment can end the authority even when there is no slash.
    expect(validateUrl('https://api.example.com?author=@team', check, 'grant')).toBe('pass');
    expect(validateUrl('https://api.example.com#section%202', check, 'grant')).toBe('pass');
  });
});

describe('validateUrl: host normalization, wildcards and IP handling', () => {
  it('matches wildcards on one or more labels and never on the parent or IP addresses', () => {
    const check: UrlCheck = { hosts: ['*.docs.example.com'] };
    expect(validateUrl('https://a.docs.example.com/', check, 'grant')).toBe('pass');
    expect(validateUrl('https://a.b.docs.example.com/', check, 'grant')).toBe('pass');
    expect(validateUrl('https://docs.example.com/', check, 'grant')).toBe('fail');
    expect(validateUrl('https://evil-docs.example.com/', check, 'grant')).toBe('fail');
    expect(validateUrl('https://1.2.3.4/', check, 'grant')).toBe('fail');
    expect(validateUrl('https://[::1]/', check, 'grant')).toBe('fail');
  });

  it('marks trailing dots and Unicode full stops as unclear', () => {
    const check: UrlCheck = { hosts: ['localhost'] };
    for (const url of [
      'http://localhost./',
      'http://localhost\u3002/',
      'http://localhost\uff0e/',
      'http://localhost\uff61/',
    ]) {
      expect(validateUrl(url, check, 'restrict'), url).toBe('unclear');
    }
  });

  it('marks noncanonical IPv4 forms as unclear', () => {
    const check: UrlCheck = { hosts: ['169.254.169.254'] };
    expect(validateUrl('http://169.254.169.254/', check, 'restrict')).toBe('pass');
    for (const url of [
      'http://0xa9fea9fe/',
      'http://2852039166/',
      'http://0251.0376.0251.0376/',
      'http://169.254.43518/',
      'http://169.254.169.254./',
      'http://127.1/',
      'http://0177.0.0.1/',
    ]) {
      expect(validateUrl(url, check, 'restrict'), url).toBe('unclear');
    }
  });

  it('marks IPv6-embedded IPv4 addresses as unclear and compares other IPv6 in normalized form', () => {
    const check: UrlCheck = { hosts: ['169.254.169.254', '[::1]', '[2001:db8::1]'] };
    for (const url of [
      'http://[::ffff:169.254.169.254]/',
      'http://[::ffff:a9fe:a9fe]/',
      'http://[0:0:0:0:0:ffff:169.254.169.254]/',
      'http://[::169.254.169.254]/',
      'http://[::127.0.0.1]/',
      'http://[64:ff9b::169.254.169.254]/',
      'http://[64:ff9b:1::1]/',
      'http://[2002:a9fe:a9fe::1]/',
    ]) {
      expect(validateUrl(url, check, 'restrict'), url).toBe('unclear');
    }

    expect(validateUrl('http://[::1]/', check, 'restrict')).toBe('pass');
    expect(validateUrl('http://[0:0:0:0:0:0:0:1]/', check, 'restrict')).toBe('pass');
    expect(validateUrl('https://[2001:0db8:0000:0000:0000:0000:0000:0001]/', check, 'restrict')).toBe('pass');
    expect(validateUrl('https://[2001:db8::2]/', check, 'restrict')).toBe('fail');
  });

  it('normalizes case and IDNA domain names', () => {
    expect(validateUrl('https://API.EXAMPLE.COM/', { hosts: ['api.example.com'] }, 'grant')).toBe('pass');
    expect(validateUrl('https://m\u00fcnchen.de/', { hosts: ['m\u00fcnchen.de'] }, 'grant')).toBe('pass');
    expect(validateUrl('https://xn--mnchen-3ya.de/', { hosts: ['m\u00fcnchen.de'] }, 'grant')).toBe('pass');
  });

  it('fails closed as unclear for malformed configured hosts passed directly to validateUrl', () => {
    const malformedHosts = [
      'api.example.com:8443',
      '[::1]:8443',
      'user@api.example.com',
      'user:pass@api.example.com',
      'api.example.com/v1',
      'api.example.com?a=1',
      'api.example.com#frag',
      '%61pi.example.com',
      'api\u200b.example.com',
      'api\u202e.example.com',
      '*.',
      '*',
      '*.*.example.com',
      'a.*.example.com',
      'a*.example.com',
      'api.example.com.',
      '0xa9fea9fe',
      '[::ffff:169.254.169.254]',
      '[::ffff:a9fe:a9fe]',
      '[::169.254.169.254]',
      '[::a9fe:a9fe]',
      '[64:ff9b::1]',
      '[2002:a9fe:a9fe::1]',
    ];
    for (const host of malformedHosts) {
      expect(validateUrl('https://api.example.com/', { hosts: [host] }, 'grant'), host).toBe('unclear');
      expect(validateUrl('https://api.example.com/', { hosts: [host] }, 'restrict'), host).toBe('unclear');
    }
  });

  it('distinguishes a disallowed IPv6 port from a malformed or out-of-range port', () => {
    const check: UrlCheck = { hosts: ['[2001:db8::1]'], ports: [65535] };
    expect(validateUrl('https://[2001:db8::1]:65535/', check, 'grant')).toBe('pass');
    expect(validateUrl('https://[2001:db8::1]:443/', check, 'grant')).toBe('fail');
    expect(validateUrl('https://[2001:db8::1]:65536/', check, 'grant')).toBe('unclear');
    expect(validateUrl('https://[2001:db8::1]:abc/', check, 'grant')).toBe('unclear');
  });

  it('rejects explicit port 0 unconditionally as unclear even with ports: any', () => {
    const urls = ['https://api.example.com:0/', 'https://api.example.com:00/'];
    for (const url of urls) {
      expect(validateUrl(url, { hosts: ['api.example.com'], ports: 'any' }, 'grant'), url).toBe('unclear');
      expect(validateUrl(url, { hosts: ['api.example.com'], ports: 'any' }, 'restrict'), url).toBe('unclear');
      expect(validateUrl(url, { hosts: ['api.example.com'] }, 'grant'), url).toBe('unclear');
      expect(validateUrl(url, { hosts: ['api.example.com'] }, 'restrict'), url).toBe('unclear');
      expect(validateUrl(url, { schemes: ['https'], ports: 'any' }, 'grant'), url).toBe('unclear');
    }
  });
});
