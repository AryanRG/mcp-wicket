/**
 * Bypass regression suite for fs_path (design 6.6 and 8.2 bypass/paths).
 * Every denial asserts zero upstream calls through the real config loader and policy engine.
 */
import { chmod, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, it } from 'vitest';

import { createFsPathInspector } from '../../../src/adapters/path-inspector.ts';
import { createConditionValidators, MAX_SYMLINK_HOPS } from '../../../src/policy/index.ts';
import { FakePathInspector } from '../../fakes/runtime.ts';
import { EXAMPLE } from '../../unit/config/support.ts';
import { singleRule, usePolicies } from '../policy/support.ts';

const policies = usePolicies();

function fsPolicy(within: string, extra = ''): string {
  const fields = `within: [${JSON.stringify(within)}], exclude_globs: ["**/.env*", "private/**"]${extra}`;
  return singleRule('require', [`{ path: path, fs_path: { ${fields} } }`]);
}

describe('bypass/paths: real filesystem checks', () => {
  const validators = createConditionValidators({ pathInspector: createFsPathInspector() });
  let baseDir = '';
  let siteDir = '';
  let siblingDir = '';
  let outsideDir = '';

  beforeAll(async () => {
    baseDir = await mkdtemp(join(tmpdir(), 'wicket-bypass-paths-'));
    siteDir = join(baseDir, 'site');
    siblingDir = join(baseDir, 'site-old');
    outsideDir = join(baseDir, 'outside');

    await mkdir(siteDir);
    await mkdir(siblingDir);
    await mkdir(outsideDir);
    await mkdir(join(siteDir, 'sub'));
    await mkdir(join(siteDir, 'vault'));
    await mkdir(join(siteDir, '.env.d'));
    await mkdir(join(siteDir, 'private'));
    await mkdir(join(siteDir, 'locked'));

    await writeFile(join(siteDir, 'index.html'), 'ok');
    await writeFile(join(siteDir, 'sub', 'page.txt'), 'ok');
    await writeFile(join(siteDir, 'vault', 'a'), 'ok');
    await writeFile(join(siteDir, '.env'), 'SECRET=1');
    await writeFile(join(siteDir, '.env.d', 'prod'), 'SECRET=2');
    await writeFile(join(siteDir, 'private', 'key.pem'), 'SECRET=3');
    await writeFile(join(siteDir, 'locked', 'inner.txt'), 'locked');
    await writeFile(join(siblingDir, 'escape.txt'), 'nope');
    await writeFile(join(outsideDir, 'secret.txt'), 'nope');

    // Symlink to .env
    await symlink('.env', join(siteDir, 'link-to-env'));
    // Chain through an excluded name: notes.txt -> .env-hop -> vault/a
    await symlink('.env-hop', join(siteDir, 'notes.txt'));
    await symlink('vault/a', join(siteDir, '.env-hop'));
    // Dangling link to outside target
    await symlink(join(outsideDir, 'pwn-missing'), join(siteDir, 'out.txt'));
    // Relative escape link
    await symlink('../outside/secret.txt', join(siteDir, 'rel-escape'));
    // Absolute escape link
    await symlink(join(outsideDir, 'secret.txt'), join(siteDir, 'abs-escape'));
    // Looping links
    await symlink('loop-b', join(siteDir, 'loop-a'));
    await symlink('loop-a', join(siteDir, 'loop-b'));
    // Safe relative link inside root
    await symlink('./sub//page.txt', join(siteDir, 'safe-link'));

    // Exact 40-hop chain (passes) and 41-hop chain (denied)
    for (let i = 1; i <= MAX_SYMLINK_HOPS; i += 1) {
      const target = i === MAX_SYMLINK_HOPS ? 'index.html' : `hop40-${String(i + 1)}`;
      await symlink(target, join(siteDir, `hop40-${String(i)}`));
    }
    await symlink('hop40-1', join(siteDir, 'hop41-1'));

    await chmod(join(siteDir, 'locked'), 0o000);
  });

  afterAll(async () => {
    if (baseDir !== '') {
      await chmod(join(siteDir, 'locked'), 0o700).catch(() => undefined);
      await rm(baseDir, { recursive: true, force: true });
    }
  });

  it('allows normal files and safe links under a temp root (including macOS /tmp -> /private/tmp)', async () => {
    const opened = await policies.open(fsPolicy(siteDir), { validators });
    await opened.expectDecision('allow', { path: join(siteDir, 'index.html') });
    await opened.expectDecision('allow', { path: join(siteDir, 'sub', 'page.txt') });
    await opened.expectDecision('allow', { path: join(siteDir, 'safe-link') });
    await opened.expectDecision('allow', { path: join(siteDir, 'new-file.txt') });
  });

  it('denies link to .env and link chain through .env', async () => {
    const opened = await policies.open(fsPolicy(siteDir), { validators });
    await opened.expectDecision('deny', { path: join(siteDir, 'link-to-env') });
    await opened.expectDecision('deny', { path: join(siteDir, 'notes.txt') });
  });

  it('denies .env/, ./.env, //.env, .ENV and files below .env.d/', async () => {
    const opened = await policies.open(fsPolicy(siteDir), { validators });
    await opened.expectDecision('deny', { path: `${siteDir}/.env/` });
    await opened.expectDecision('deny', { path: `${siteDir}/./.env` });
    await opened.expectDecision('deny', { path: `${siteDir}//.env` });
    await opened.expectDecision('deny', { path: `${siteDir}/.ENV` });
    await opened.expectDecision('deny', { path: join(siteDir, '.env.d', 'prod') });
    await opened.expectDecision('deny', { path: join(siteDir, 'private', 'key.pem') });
  });

  it('denies dangling link to an outside target and relative, absolute and looping links', async () => {
    const opened = await policies.open(fsPolicy(siteDir), { validators });
    await opened.expectDecision('deny', { path: join(siteDir, 'out.txt') });
    await opened.expectDecision('deny', { path: join(siteDir, 'rel-escape') });
    await opened.expectDecision('deny', { path: join(siteDir, 'abs-escape') });
    await opened.expectDecision('deny', { path: join(siteDir, 'loop-a') });
  });

  it('denies sibling prefix (/work/site-old), .. segments, encoded escapes and other unclear paths', async () => {
    const opened = await policies.open(fsPolicy(siteDir), { validators });
    await opened.expectDecision('deny', { path: join(siblingDir, 'escape.txt') });
    await opened.expectDecision('deny', { path: `${siteDir}/../outside/secret.txt` });
    await opened.expectDecision('deny', { path: `${siteDir}/sub/../index.html` });
    await opened.expectDecision('deny', { path: `${siteDir}/%2e%2e/outside/secret.txt` });
    await opened.expectDecision('deny', { path: `${siteDir}/%2f.env` });
    await opened.expectDecision('deny', { path: `${siteDir}\\index.html` });
    await opened.expectDecision('deny', { path: '~/index.html' });
    await opened.expectDecision('deny', { path: `file://${siteDir}/index.html` });
    await opened.expectDecision('deny', { path: `${siteDir}/index.html\u0000` });
  });

  it('enforces the 40-hop symlink limit (40 passes, 41 denied)', async () => {
    const opened = await policies.open(fsPolicy(siteDir), { validators });
    const realSiteDir = await realpath(siteDir);
    await opened.expectDecision('allow', { path: join(realSiteDir, 'hop40-1') });
    await opened.expectDecision('deny', { path: join(realSiteDir, 'hop41-1') });
  });

  it('denies paths through an unreadable directory or file used as a directory', async () => {
    const opened = await policies.open(fsPolicy(siteDir), { validators });
    // File used as directory (ENOTDIR)
    await opened.expectDecision('deny', { path: join(siteDir, 'index.html', 'child') });
    if (typeof process.getuid !== 'function' || process.getuid() !== 0) {
      await opened.expectDecision('deny', { path: join(siteDir, 'locked', 'inner.txt') });
    }
  });
});

describe('bypass/paths: virtual macOS symlink root and design 4.9 example', () => {
  it('passes for normal files under /tmp -> private/tmp and denies /work/site-old and unreadable dirs', async () => {
    const fs = new FakePathInspector();
    fs.link('/tmp', 'private/tmp');
    fs.entry('/private');
    fs.entry('/private/tmp');
    fs.entry('/private/tmp/work');
    fs.entry('/private/tmp/work/a.txt');
    fs.error('/private/tmp/work/unreadable');

    const validators = createConditionValidators({ pathInspector: fs });
    const opened = await policies.open(fsPolicy('/tmp/work'), { validators });
    await opened.expectDecision('allow', { path: '/tmp/work/a.txt' });
    await opened.expectDecision('deny', { path: '/tmp/work-old/a.txt' });
    await opened.expectDecision('deny', { path: '/tmp/work/.env' });
    await opened.expectDecision('deny', { path: '/tmp/work/unreadable/file.txt' });
  });

  it('enforces the design 4.9 filesystem rules end to end', async () => {
    const fs = new FakePathInspector();
    fs.entry('/work');
    fs.entry('/work/site');
    fs.entry('/work/site/index.html');
    fs.entry('/work/site/a');
    fs.entry('/work/site/b');
    fs.link('/work/site/sneaky.txt', '.env.local');

    const env = { GITHUB_TOKEN: 'placeholder', WAREHOUSE_READONLY_URL: 'placeholder' };
    const validators = createConditionValidators({ pathInspector: fs });
    const opened = await policies.open(EXAMPLE, { env, validators });

    await opened.expectDecision('allow', { path: '/work/site/index.html' }, 'files.read_file');
    await opened.expectDecision('deny', { path: '/work/site/.env.local' }, 'files.read_file');
    await opened.expectDecision('deny', { path: '/work/site/sneaky.txt' }, 'files.read_file');
    await opened.expectDecision('deny', { path: '/work/site-old/index.html' }, 'files.read_file');
    await opened.expectDecision('confirm', { path: '/work/site/index.html' }, 'files.write_file');
    await opened.expectDecision('deny', { path: '/work/site/.env' }, 'files.write_file');
    // no-env-files requires `path` on all files.* tools, so missing `path` denies files.move_file.
    await opened.expectDecision('deny', { source: '/work/site/a', destination: '/work/site/b' }, 'files.move_file');
  });
});
