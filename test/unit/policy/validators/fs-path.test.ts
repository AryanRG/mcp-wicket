import { describe, expect, it } from 'vitest';

import type { FsPathCheck } from '../../../../src/contracts/config.ts';
import type { PathInspector } from '../../../../src/contracts/ports.ts';
import { MAX_SYMLINK_HOPS, validateFsPath } from '../../../../src/policy/validators/fs-path.ts';
import { FakePathInspector } from '../../../fakes/runtime.ts';

function check(overrides: Partial<FsPathCheck> = {}): FsPathCheck {
  return {
    within: ['/work/site'],
    excludeGlobs: ['**/.env*', 'private/**'],
    resolveSymlinks: true,
    ...overrides,
  };
}

function workSiteInspector(): FakePathInspector {
  const fs = new FakePathInspector();
  fs.entry('/work');
  fs.entry('/work/site');
  fs.entry('/work/site/index.html');
  fs.entry('/work/site/sub');
  fs.entry('/work/site/sub/a.txt');
  return fs;
}

describe('validateFsPath: input checks and normalization', () => {
  it('accepts exact root and normal files inside within', async () => {
    const fs = workSiteInspector();
    expect(await validateFsPath('/work/site', check(), fs)).toBe('pass');
    expect(await validateFsPath('/work/site/index.html', check(), fs)).toBe('pass');
    expect(await validateFsPath('/work/site/sub/a.txt', check(), fs)).toBe('pass');
    expect(await validateFsPath('/work/site/new-file.txt', check(), fs)).toBe('pass');
  });

  it('normalizes empty segments, dot segments and trailing slashes before exclusion checks', async () => {
    const fs = workSiteInspector();
    expect(await validateFsPath('/work/site//./index.html/', check(), fs)).toBe('pass');
    expect(await validateFsPath('/work/site//.env/', check(), fs)).toBe('fail');
    expect(await validateFsPath('/work/site/./.env', check(), fs)).toBe('fail');
    expect(await validateFsPath('/work/site/.env/', check(), fs)).toBe('fail');
  });

  it('marks control chars, backslashes, tilde, file: URLs, .. and encoded separators as unclear', async () => {
    const fs = workSiteInspector();
    const unclearInputs = [
      '',
      '/work/site/\u0000a',
      '/work/site/\u001fa',
      '/work/site/\u007fa',
      '/work/site/\u0080a',
      '/work/site/\u009fa',
      '/work/site/a\nb',
      '/work/site/../site/a',
      '..',
      '/work/site/..',
      '~/site/a',
      '~root/a',
      '/work\\site/a',
      '/work/site/%2e%2e/etc/passwd',
      '/work/site/%2E/a',
      '/work/site/%2f.env',
      '/work/site/%2F.env',
      '/work/site/%5c.env',
      '/work/site/%5C.env',
      'file:///work/site/a',
      'FILE:///work/site/a',
      '/work/site/\u200b.env',
      '/work/site/\u202ea.txt',
      `/work/site/${'a'.repeat(70_000)}`,
    ];
    for (const input of unclearInputs) {
      expect(await validateFsPath(input, check(), fs), `input ${JSON.stringify(input)}`).toBe('unclear');
    }
  });

  it('handles relative paths only when base is configured', async () => {
    const fs = workSiteInspector();
    expect(await validateFsPath('index.html', check(), fs)).toBe('unclear');
    expect(await validateFsPath('./index.html', check(), fs)).toBe('unclear');
    expect(await validateFsPath('index.html', check({ base: '/work/site' }), fs)).toBe('pass');
    expect(await validateFsPath('./sub/a.txt', check({ base: '/work/site' }), fs)).toBe('pass');
    expect(await validateFsPath('.env', check({ base: '/work/site' }), fs)).toBe('fail');
    expect(await validateFsPath('../other', check({ base: '/work/site' }), fs)).toBe('unclear');
  });
});

describe('validateFsPath: containment and exclusions', () => {
  it('enforces exact segment containment and case sensitivity', async () => {
    const fs = workSiteInspector();
    expect(await validateFsPath('/work/site-old/a.txt', check(), fs)).toBe('fail');
    expect(await validateFsPath('/Work/site/index.html', check(), fs)).toBe('fail');
    expect(await validateFsPath('/work/SITE/index.html', check(), fs)).toBe('fail');
    expect(await validateFsPath('/etc/passwd', check(), fs)).toBe('fail');
    expect(await validateFsPath('/', check(), fs)).toBe('fail');
    expect(await validateFsPath('/', check({ within: ['/'], excludeGlobs: [] }), fs)).toBe('pass');
  });

  it('tests parent directories, case-folded NFKC names, and all containing roots', async () => {
    const fs = workSiteInspector();
    expect(await validateFsPath('/work/site/.env/key', check(), fs)).toBe('fail');
    expect(await validateFsPath('/work/site/.env.d/prod', check(), fs)).toBe('fail');
    expect(await validateFsPath('/work/site/.ENV', check(), fs)).toBe('fail');
    expect(await validateFsPath('/work/site/sub/.Env.local', check(), fs)).toBe('fail');
    expect(await validateFsPath('/work/site/\uff0e\uff25\uff2e\uff36', check(), fs)).toBe('fail');
    expect(await validateFsPath('/work/site/private/key.pem', check(), fs)).toBe('fail');

    // Multiple roots: excluded relative to the inner root even if allowed relative to the outer one.
    const multi = check({ within: ['/work', '/work/site'], excludeGlobs: ['secret.txt'] });
    expect(await validateFsPath('/work/site/secret.txt', multi, fs)).toBe('fail');
    expect(await validateFsPath('/work/site/public.txt', multi, fs)).toBe('pass');
  });

  it('runs without touching PathInspector when resolveSymlinks is false', async () => {
    const fs = new FakePathInspector();
    const opts = check({ resolveSymlinks: false });
    expect(await validateFsPath('/work/site/index.html', opts, fs)).toBe('pass');
    expect(await validateFsPath('/work/site/.env', opts, fs)).toBe('fail');
    expect(await validateFsPath('/work/site-old/a', opts, fs)).toBe('fail');
    expect(fs.inspected).toEqual([]);
  });
});

describe('validateFsPath: symlink resolution', () => {
  it('checks exclusions on the remaining path after resolving a parent link', async () => {
    const fs = workSiteInspector();
    fs.link('/work/site/sub/root', '.././');
    const opts = check({ base: '/work/site/sub' });

    expect(await validateFsPath('./root//index.html', opts, fs)).toBe('pass');
    expect(await validateFsPath('./root//private/key.pem', opts, fs)).toBe('fail');
  });

  it('resolves a symlinked base again when its target changes between calls', async () => {
    const fs = workSiteInspector();
    const opts = check({ base: '/work/site/current' });
    fs.link('/work/site/current', 'sub');
    expect(await validateFsPath('a.txt', opts, fs)).toBe('pass');

    fs.link('/work/site/current', '/work/archive');
    expect(await validateFsPath('a.txt', opts, fs)).toBe('fail');
  });

  it('follows relative and absolute links and catches chains through excluded names', async () => {
    const fs = workSiteInspector();
    fs.entry('/work/site/vault');
    fs.entry('/work/site/vault/a');
    fs.link('/work/site/notes.txt', '.env');
    fs.link('/work/site/.env', 'vault/a');
    expect(await validateFsPath('/work/site/notes.txt', check(), fs)).toBe('fail');

    fs.link('/work/site/ok-link', './sub//a.txt');
    expect(await validateFsPath('/work/site/ok-link', check(), fs)).toBe('pass');

    fs.link('/work/site/abs-escape', '/etc/passwd');
    expect(await validateFsPath('/work/site/abs-escape', check(), fs)).toBe('fail');
  });

  it('rejects dangling symlinks pointing outside the root or to excluded names', async () => {
    const fs = workSiteInspector();
    fs.link('/work/site/out.txt', '/tmp/outside/pwn');
    expect(await validateFsPath('/work/site/out.txt', check(), fs)).toBe('fail');

    fs.link('/work/site/dangling-env', '.env.new');
    expect(await validateFsPath('/work/site/dangling-env', check(), fs)).toBe('fail');

    fs.link('/work/site/dangling-ok', 'sub/future.txt');
    expect(await validateFsPath('/work/site/dangling-ok', check(), fs)).toBe('pass');

    // A '..' remaining after a missing segment is unclear (design 6.6 step 5).
    fs.link('/work/site/missing-dotdot', 'does-not-exist/../index.html');
    expect(await validateFsPath('/work/site/missing-dotdot', check(), fs)).toBe('unclear');
  });

  it('resolves symlinked roots such as macOS /tmp -> private/tmp', async () => {
    const fs = new FakePathInspector();
    fs.link('/tmp', 'private/tmp');
    fs.entry('/private');
    fs.entry('/private/tmp');
    fs.entry('/private/tmp/work');
    fs.entry('/private/tmp/work/a.txt');

    const opts = check({ within: ['/tmp/work'], base: '/tmp/work' });
    expect(await validateFsPath('/tmp/work/a.txt', opts, fs)).toBe('pass');
    expect(await validateFsPath('a.txt', opts, fs)).toBe('pass');
    expect(await validateFsPath('/tmp/work/.env', opts, fs)).toBe('fail');
  });

  it('enforces the 40-hop symlink limit and catches loops and inspector errors', async () => {
    const buildChain = (hops: number): FakePathInspector => {
      const fs = workSiteInspector();
      for (let i = 1; i <= hops; i += 1) {
        const target = i === hops ? 'index.html' : `link-${String(i + 1)}`;
        fs.link(`/work/site/link-${String(i)}`, target);
      }
      return fs;
    };

    expect(await validateFsPath('/work/site/link-1', check(), buildChain(MAX_SYMLINK_HOPS))).toBe('pass');
    expect(await validateFsPath('/work/site/link-1', check(), buildChain(MAX_SYMLINK_HOPS + 1))).toBe('unclear');

    const looping = workSiteInspector();
    looping.link('/work/site/a', 'b');
    looping.link('/work/site/b', 'a');
    expect(await validateFsPath('/work/site/a', check(), looping)).toBe('unclear');

    const errored = workSiteInspector();
    errored.error('/work/site/locked');
    expect(await validateFsPath('/work/site/locked/file', check(), errored)).toBe('unclear');

    const throwing: PathInspector = {
      inspect: () => Promise.reject(new Error('boom')),
    };
    expect(await validateFsPath('/work/site/index.html', check(), throwing)).toBe('unclear');
  });

  it('fails closed when a root or base is unclear', async () => {
    const fs = workSiteInspector();
    fs.error('/work/site');
    expect(await validateFsPath('/work/site/index.html', check(), fs)).toBe('unclear');

    const fs2 = workSiteInspector();
    fs2.error('/work/base-err');
    expect(await validateFsPath('/work/site/index.html', check({ base: '/work/base-err' }), fs2)).toBe('unclear');
  });

  it('fails closed as unclear when excludeGlobs contains an empty or absolute entry', async () => {
    const fs = workSiteInspector();
    expect(await validateFsPath('/work/site/index.html', check({ excludeGlobs: [''] }), fs)).toBe('unclear');
    expect(await validateFsPath('/work/site/index.html', check({ excludeGlobs: ['/.env'] }), fs)).toBe('unclear');
    expect(
      await validateFsPath('/work/site/index.html', check({ excludeGlobs: ['**/.env*', '/private/**'] }), fs),
    ).toBe('unclear');
  });
});
