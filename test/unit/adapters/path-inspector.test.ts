import { chmod, mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { createFsPathInspector } from '../../../src/adapters/path-inspector.ts';

describe('createFsPathInspector', () => {
  const inspector = createFsPathInspector();
  let root = '';

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'wicket-path-inspector-'));
    await mkdir(join(root, 'dir'));
    await writeFile(join(root, 'file.txt'), 'hello');
    await symlink('file.txt', join(root, 'rel-link'));
    await symlink(join(root, 'file.txt'), join(root, 'abs-link'));
    await symlink('/nonexistent/target', join(root, 'dangling-link'));
    await mkdir(join(root, 'no-access'));
    await writeFile(join(root, 'no-access', 'secret.txt'), 'secret');
    await chmod(join(root, 'no-access'), 0o000);
  });

  afterAll(async () => {
    if (root !== '') {
      await chmod(join(root, 'no-access'), 0o700).catch(() => undefined);
      await rm(root, { recursive: true, force: true });
    }
  });

  it('reports regular files and directories as entry', async () => {
    expect(await inspector.inspect(join(root, 'file.txt'))).toEqual({ kind: 'entry' });
    expect(await inspector.inspect(join(root, 'dir'))).toEqual({ kind: 'entry' });
  });

  it('reports ENOENT as missing', async () => {
    expect(await inspector.inspect(join(root, 'does-not-exist'))).toEqual({ kind: 'missing' });
  });

  it('reports relative, absolute and dangling symlinks with their raw targets', async () => {
    expect(await inspector.inspect(join(root, 'rel-link'))).toEqual({ kind: 'symlink', target: 'file.txt' });
    expect(await inspector.inspect(join(root, 'abs-link'))).toEqual({
      kind: 'symlink',
      target: join(root, 'file.txt'),
    });
    expect(await inspector.inspect(join(root, 'dangling-link'))).toEqual({
      kind: 'symlink',
      target: '/nonexistent/target',
    });
  });

  it('reports ENOTDIR (file used as directory) as error, not missing', async () => {
    expect(await inspector.inspect(join(root, 'file.txt', 'child'))).toEqual({ kind: 'error' });
  });

  it('reports unreadable parent directory (EACCES) as error', async () => {
    if (typeof process.getuid === 'function' && process.getuid() === 0) return;
    expect(await inspector.inspect(join(root, 'no-access', 'secret.txt'))).toEqual({ kind: 'error' });
  });
});
