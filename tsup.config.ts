import { defineConfig } from 'tsup';

/**
 * Library (ESM+CJS+d.ts from src/index.ts) and CLI (ESM executable
 * from src/cli.ts with node shebang). The CLI bundle is self-contained.
 */
export default defineConfig([
  {
    entry: ['src/index.ts'],
    format: ['esm', 'cjs'],
    dts: true,
    sourcemap: false,
    clean: true,
    treeshake: true,
    bundle: true,
    splitting: false,
    platform: 'node',
    target: 'es2022',
  },
  {
    entry: ['src/cli.ts'],
    format: ['esm'],
    dts: false,
    sourcemap: false,
    clean: false,
    treeshake: true,
    bundle: true,
    splitting: false,
    platform: 'node',
    target: 'es2022',
    outDir: 'dist',
    banner: { js: '#!/usr/bin/env node' },
  },
]);
