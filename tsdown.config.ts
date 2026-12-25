import { defineConfig } from 'tsdown';

export default defineConfig({
  entry: {
    bin: 'src/bin.ts',
    'sql-worker': 'src/adapters/sql-worker.ts',
  },
  format: 'esm',
  platform: 'node',
  target: 'node22.12',
  outDir: 'dist',
  clean: true,
  dts: false,
  // Source maps would embed local paths in the published tarball (design 8.6).
  sourcemap: false,
  // Runtime dependencies stay external and are installed by npm.
  fixedExtension: false,
});
