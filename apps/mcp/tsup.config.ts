import { defineConfig } from 'tsup';

// Bundles the workspace-only @ppanel/shared-contracts (TS source); npm deps stay external.
export default defineConfig({
  entry: { main: 'src/main.ts' },
  format: ['cjs'],
  platform: 'node',
  target: 'node22',
  outDir: 'dist',
  sourcemap: true,
  clean: true,
  splitting: false,
  noExternal: ['@ppanel/shared-contracts'],
  tsconfig: 'tsconfig.json',
});
