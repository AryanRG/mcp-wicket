/** Redactor port coverage across every surface in design section 6.9. */
import { describe, expect, it } from 'vitest';

import type { ConfiguredValue } from '../../../src/contracts/config.ts';
import type { RedactorFactory } from '../../../src/contracts/ports.ts';
import type { CanonicalToolId, JsonObject, UpstreamResult } from '../../../src/contracts/types.ts';
import {
  createRedactor,
  createRedactorFactory,
  createRedactorFromConfig,
  escapeControlAndInvisible,
  MAX_ERROR_DATA_BYTES,
  MAX_ERROR_MESSAGE_CHARS,
  truncateCodeUnits,
} from '../../../src/redaction/index.ts';
import { makeConfig, stdioServer } from '../../fakes/config.ts';

const TOOL = (id: string): CanonicalToolId => id as CanonicalToolId;

function makeSecret(tag: string): string {
  return ['wk', 'sec', tag, '7f8e9d0c'].join('-');
}

describe('Redactor surfaces (design 6.9)', () => {
  const known = makeSecret('surface');
  const configuredValues: ConfiguredValue[] = [
    { server: 'srv', setting: 'env', name: 'API_TOKEN', variables: ['API_TOKEN'], value: known },
    { server: 'srv', setting: 'env', name: 'NODE_ENV', variables: ['NODE_ENV'], value: 'production' },
  ];

  it('redacts every UpstreamResult surface including object keys, links, resources, _meta, and annotations', () => {
    const redactor = createRedactor({ configuredValues });
    const raw: UpstreamResult = {
      content: [
        {
          type: 'text',
          text: `Hello ${known}`,
          annotations: { note: `ann=${known}` },
          _meta: { trace: known },
        },
        {
          type: 'resource',
          resource: {
            uri: `https://files.example.com/${known}/doc.txt`,
            text: `body contains ${known}`,
          },
          annotations: { owner: known },
        },
        {
          type: 'resource_link',
          uri: `https://links.example.com/${known}`,
          name: `link-${known}`,
          title: `Title ${known}`,
          description: `Desc ${known}`,
        },
      ],
      structuredContent: {
        [`key_${known}`]: `val_${known}`,
        nested: [{ secretHolder: known }],
        password: 'plain-value-not-redacted-in-results',
      },
      _meta: {
        [`meta_${known}`]: `metaVal_${known}`,
      },
      isError: false,
    };

    const res = redactor.result(TOOL('srv.get'), raw);
    expect(res.unscanned).toBe(false);
    expect(res.found).toEqual([{ type: 'known-value', count: 15 }]);

    const serialized = JSON.stringify(res.value);
    expect(serialized).not.toContain(known);
    // Sensitive-key detector must NOT fire on tool results.
    expect(serialized).toContain('plain-value-not-redacted-in-results');
    // Original object must not be mutated.
    expect(JSON.stringify(raw)).toContain(known);
  });

  it('marks binary image, audio, and embedded resource blobs as unscanned without scanning bytes', () => {
    const redactor = createRedactor({ configuredValues });
    const fakeBlob = Buffer.from(`binary-data-with-${known}`, 'utf8').toString('base64');

    const imgResult = redactor.result(TOOL('srv.img'), {
      content: [
        {
          type: 'image',
          data: fakeBlob,
          mimeType: 'image/png',
          annotations: { caption: `see ${known}` },
        },
      ],
    });
    expect(imgResult.unscanned).toBe(true);
    // Binary data untouched, annotations still redacted.
    expect(imgResult.value.content[0]?.['data']).toBe(fakeBlob);
    expect((imgResult.value.content[0]?.['annotations'] as JsonObject)['caption']).toBe('see [REDACTED:known-value]');
    expect(imgResult.found).toEqual([{ type: 'known-value', count: 1 }]);

    const audioResult = redactor.result(TOOL('srv.audio'), {
      content: [{ type: 'audio', data: fakeBlob, mimeType: 'audio/wav' }],
    });
    expect(audioResult.unscanned).toBe(true);
    expect(audioResult.value.content[0]?.['data']).toBe(fakeBlob);
    expect(audioResult.found).toEqual([]);

    const blobResource = redactor.result(TOOL('srv.res'), {
      content: [
        {
          type: 'resource',
          resource: {
            uri: `file:///tmp/${known}.bin`,
            blob: fakeBlob,
          },
        },
      ],
    });
    expect(blobResource.unscanned).toBe(true);
    const resObj = blobResource.value.content[0]?.['resource'] as JsonObject;
    expect(resObj['blob']).toBe(fakeBlob);
    expect(resObj['uri']).toBe('file:///tmp/[REDACTED:known-value].bin');
  });

  it('scrubs custom content data unless non-textual mimeType is present, and walks non-string image/audio data', () => {
    const redactor = createRedactor({ configuredValues });

    // Unknown content item with string data and no mimeType must be redacted.
    const customNoMime = redactor.result(TOOL('srv.custom'), {
      content: [{ type: 'custom', data: `leak=${known}` }],
    });
    expect(customNoMime.unscanned).toBe(false);
    expect(customNoMime.value.content[0]?.['data']).toBe('leak=[REDACTED:known-value]');
    expect(customNoMime.found).toEqual([{ type: 'known-value', count: 1 }]);

    // Unknown content item with textual mimeType (text/*, json, +json, xml, +xml) must be redacted.
    for (const mime of [
      'text/plain; charset=utf-8',
      'application/json',
      'application/problem+json',
      'application/xml',
      'image/svg+xml',
    ]) {
      const customTextMime = redactor.result(TOOL('srv.custom'), {
        content: [{ type: 'custom', mimeType: mime, data: `payload=${known}` }],
      });
      expect(customTextMime.unscanned, `mime=${mime}`).toBe(false);
      expect(customTextMime.value.content[0]?.['data'], `mime=${mime}`).toBe('payload=[REDACTED:known-value]');
    }

    // Unknown content item with non-textual mimeType treats string data as unscanned binary.
    const customBinary = redactor.result(TOOL('srv.custom'), {
      content: [{ type: 'custom', mimeType: 'application/octet-stream', data: 'AAAA' }],
    });
    expect(customBinary.unscanned).toBe(true);
    expect(customBinary.value.content[0]?.['data']).toBe('AAAA');
    expect(customBinary.found).toEqual([]);

    // Image or audio item with non-string structured data must be walked and redacted.
    const smuggledImage = redactor.result(TOOL('srv.img'), {
      content: [{ type: 'image', data: { nested: `secret=${known}` }, mimeType: 'image/png' }],
    });
    expect((smuggledImage.value.content[0]?.['data'] as JsonObject)['nested']).toBe('secret=[REDACTED:known-value]');
    expect(smuggledImage.found).toEqual([{ type: 'known-value', count: 1 }]);

    const smuggledAudio = redactor.result(TOOL('srv.audio'), {
      content: [{ type: 'audio', data: [`audio=${known}`], mimeType: 'audio/wav' }],
    });
    expect(smuggledAudio.value.content[0]?.['data']).toEqual(['audio=[REDACTED:known-value]']);
    expect(smuggledAudio.found).toEqual([{ type: 'known-value', count: 1 }]);
  });

  it('leaves clean text and results byte-for-byte unchanged and produces 0 findings on NODE_ENV=production', () => {
    const redactor = createRedactor({ configuredValues });
    const cleanText = 'Deploying to production on localhost.\nSecond line\twith tab.';
    expect(redactor.text(cleanText)).toEqual({ value: cleanText, found: [], unscanned: false });

    const cleanResult: UpstreamResult = {
      content: [{ type: 'text', text: cleanText }],
      structuredContent: { env: 'production', count: 42, ok: true },
    };
    const res = redactor.result(TOOL('srv.status'), cleanResult);
    expect(res.found).toEqual([]);
    expect(res.unscanned).toBe(false);
    expect(res.value).toEqual(cleanResult);
  });

  it('redacts progress message and escapes control and invisible characters', () => {
    const redactor = createRedactor({ configuredValues });
    const res = redactor.progress(TOOL('srv.run'), {
      progress: 50,
      total: 100,
      message: `Step 1\n\x1b[31m${known}\u202e\rdone`,
    });
    expect(res.found).toEqual([{ type: 'known-value', count: 1 }]);
    expect(res.value.progress).toBe(50);
    expect(res.value.total).toBe(100);
    expect(res.value.message).toBe('Step 1\\u{a}\\u{1b}[31m[REDACTED:known-value]\\u{202e}\\u{d}done');
  });

  it('redacts JSON-RPC error message (capped at 2000 chars) and data (included only if <= 8 KiB)', () => {
    const redactor = createRedactor({ configuredValues });

    const longMessage = `${'a'.repeat(1995)}${known}${'b'.repeat(500)}`;
    const smallData = { detail: `err=${known}`, [`k_${known}`]: 'ok' };
    const resSmall = redactor.error(TOOL('srv.fail'), { message: longMessage, data: smallData });
    expect(resSmall.value.message.length).toBeLessThanOrEqual(MAX_ERROR_MESSAGE_CHARS);
    expect(resSmall.value.message).not.toContain(known);
    expect(resSmall.value.data).toEqual({
      detail: 'err=[REDACTED:known-value]',
      'k_[REDACTED:known-value]': 'ok',
    });
    expect(resSmall.found).toEqual([{ type: 'known-value', count: 3 }]);

    const hugeData = { blob: 'x'.repeat(MAX_ERROR_DATA_BYTES + 100), leaked: known };
    const resHuge = redactor.error(TOOL('srv.fail'), { message: 'boom', data: hugeData });
    expect(resHuge.value.data).toBeUndefined();
    // Findings inside omitted huge data are still reported so secrets.results=deny can block.
    expect(resHuge.found).toEqual([{ type: 'known-value', count: 1 }]);
  });

  it('applies sensitive-key detector and control-char escaping in args(), and is idempotent', () => {
    const redactor = createRedactor({ configuredValues });
    const input: JsonObject = {
      password: 'my-plain-password',
      api_key: known,
      tokens: ['first-secret', 'second-secret'],
      note: 'safe\x1b[31mred\u202e',
      nested: { dbPass: 'nested-secret', host: 'db.local' },
    };

    const first = redactor.args(input);
    expect(first.value['password']).toBe('[REDACTED:sensitive-key]');
    expect(first.value['api_key']).toBe('[REDACTED:known-value]');
    expect(first.value['tokens']).toEqual(['[REDACTED:sensitive-key]', '[REDACTED:sensitive-key]']);
    expect(first.value['note']).toBe('safe\\u{1b}[31mred\\u{202e}');
    expect((first.value['nested'] as JsonObject)['dbPass']).toBe('[REDACTED:sensitive-key]');
    expect((first.value['nested'] as JsonObject)['host']).toBe('db.local');

    // Original input is never mutated.
    expect(input['password']).toBe('my-plain-password');

    // Re-redacting already-redacted args preserves specific markers without double-counting.
    const second = redactor.args(first.value);
    expect(second.value).toEqual(first.value);
    expect(second.found).toEqual([]);
  });

  it('findInArgs detects secrets in values and keys without mutating arguments or triggering sensitive-key', () => {
    const redactor = createRedactor({ configuredValues });
    const frozenArgs: JsonObject = Object.freeze({
      password: 'plain-non-secret-word',
      [`key-${known}`]: 'ok',
      payload: `contains ${known}`,
    });

    const found = redactor.findInArgs(frozenArgs);
    expect(found).toEqual([{ type: 'known-value', count: 2 }]);
    expect(frozenArgs['payload']).toBe(`contains ${known}`);
  });

  it('supports RedactorFactory and createRedactorFromConfig', () => {
    const cfg = makeConfig({
      servers: [stdioServer('s', { env: { API_SECRET: known } })],
    });
    const factory: RedactorFactory = createRedactorFactory(cfg);
    const r1 = factory(configuredValues);
    expect(r1.text(`hi ${known}`).value).toBe('hi [REDACTED:known-value]');

    const r2 = createRedactorFromConfig(cfg);
    expect(r2.text(`hi ${known}`).value).toBe('hi [REDACTED:known-value]');
    expect(r2.registeredSecretNames).toContain('s.env.API_SECRET');
  });

  it('handles surrogate pairs cleanly in truncateCodeUnits and escapeControlAndInvisible', () => {
    const emoji = '\u{1f600}'; // 2 UTF-16 code units
    expect(truncateCodeUnits(`a${emoji}b`, 2)).toBe('a');
    expect(truncateCodeUnits(`a${emoji}b`, 3)).toBe(`a${emoji}`);
    expect(escapeControlAndInvisible('a\x00\x1b\u200b\nb')).toBe('a\\u{0}\\u{1b}\\u{200b}\\u{a}b');
    expect(escapeControlAndInvisible('a\n\tb\rc', { preserveNewlinesAndTabs: true })).toBe('a\n\tb\\u{d}c');
  });
});
