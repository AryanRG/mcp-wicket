/**
 * Real filesystem PathInspector behind the contracts/ports.ts seam (design 6.6, 7.2).
 * Only ENOENT counts as missing. Any other error, including EACCES and ENOTDIR, is an error.
 */
import { lstat, readlink } from 'node:fs/promises';

import type { PathInspector } from '../contracts/ports.js';

type PathInspectResult = Awaited<ReturnType<PathInspector['inspect']>>;

function errorCode(error: unknown): string | undefined {
  if (typeof error !== 'object' || error === null || !('code' in error)) return undefined;
  return typeof error.code === 'string' ? error.code : undefined;
}

async function inspectPath(path: string): Promise<PathInspectResult> {
  try {
    const stats = await lstat(path);
    if (stats.isSymbolicLink()) {
      const target = await readlink(path, 'utf8');
      return { kind: 'symlink', target };
    }
    return { kind: 'entry' };
  } catch (error) {
    return errorCode(error) === 'ENOENT' ? { kind: 'missing' } : { kind: 'error' };
  }
}

/** Creates a PathInspector backed by node:fs/promises lstat and readlink. */
export function createFsPathInspector(): PathInspector {
  return Object.freeze<PathInspector>({
    inspect: inspectPath,
  });
}
