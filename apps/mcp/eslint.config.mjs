// @ts-check
import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist/**', 'node_modules/**', 'coverage/**', 'eslint.config.mjs'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    languageOptions: { globals: { process: 'readonly', console: 'readonly' } },
    rules: {
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
      ],
      // Security: the MCP server is an adapter over the Center API. It never spawns processes,
      // touches the filesystem for host operations, or talks to agents/hosts directly.
      'no-restricted-imports': [
        'error',
        {
          paths: [
            { name: 'child_process', message: 'No process execution in the MCP server.' },
            { name: 'node:child_process', message: 'No process execution in the MCP server.' },
          ],
        },
      ],
    },
  },
);
