// @ts-check
import js from '@eslint/js';
import prettier from 'eslint-config-prettier';
import tseslint from 'typescript-eslint';

const SDK = ['@modelcontextprotocol/*'];
const LANE_A = ['proxy', 'upstream', 'catalog', 'importers', 'budget'];
const LANE_B = ['config', 'policy', 'pipeline', 'adapters', 'integrity', 'redaction', 'audit', 'testing'];

/** Builds import patterns that forbid reaching into the given src/ directories from a sibling directory. */
function dirs(names) {
  return names.flatMap((name) => [`../${name}`, `../${name}/*`, `../../${name}`, `../../${name}/*`]);
}

/** Two named modules may touch stdout and console (design 5.8). */
const STDOUT_MODULES = ['src/bin.ts', 'src/proxy/stdout-guard.ts'];

export default tseslint.config(
  {
    ignores: ['node_modules/', 'dist/', 'coverage/', '**/*.tgz'],
  },
  js.configs.recommended,
  ...tseslint.configs.strict,
  {
    languageOptions: {
      globals: {
        process: 'readonly',
        console: 'readonly',
        URL: 'readonly',
        Buffer: 'readonly',
        setTimeout: 'readonly',
        clearTimeout: 'readonly',
        setInterval: 'readonly',
        clearInterval: 'readonly',
        AbortController: 'readonly',
        AbortSignal: 'readonly',
        TextEncoder: 'readonly',
        TextDecoder: 'readonly',
        Request: 'readonly',
        Response: 'readonly',
        fetch: 'readonly',
        performance: 'readonly',
        queueMicrotask: 'readonly',
        structuredClone: 'readonly',
      },
    },
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/consistent-type-imports': 'error',
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
    },
  },
  {
    files: ['src/**/*.ts'],
    ignores: STDOUT_MODULES,
    rules: {
      'no-console': 'error',
      'no-restricted-properties': [
        'error',
        {
          object: 'process',
          property: 'stdout',
          message: 'Use the logger or CommandIo. stdout is reserved (design 5.8).',
        },
      ],
    },
  },
  {
    files: ['src/**/*.ts'],
    rules: {
      // Patterns from config or upstream servers must go through the RE2JS wrapper.
      'no-restricted-syntax': [
        'error',
        {
          selector: "NewExpression[callee.name='RegExp']",
          message: 'Use the RE2JS wrapper in policy/safe-regex.ts (AGENTS.md).',
        },
        {
          selector: "CallExpression[callee.name='RegExp']",
          message: 'Use the RE2JS wrapper in policy/safe-regex.ts (AGENTS.md).',
        },
      ],
    },
  },
  {
    files: ['src/contracts/**/*.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            { group: SDK, message: 'contracts/ must not import the SDK.' },
            { group: ['../*', 'node:*'], message: 'contracts/ imports only its own files.' },
          ],
        },
      ],
    },
  },
  ...LANE_A.map((dir) => ({
    files: [`src/${dir}/**/*.ts`],
    rules: {
      'no-restricted-imports': [
        'error',
        { patterns: [{ group: dirs(LANE_B), message: 'Lane A must not import Lane B. Use src/contracts/.' }] },
      ],
    },
  })),
  ...LANE_B.filter((dir) => dir !== 'policy' && dir !== 'pipeline').map((dir) => ({
    files: [`src/${dir}/**/*.ts`],
    rules: {
      'no-restricted-imports': [
        'error',
        { patterns: [{ group: dirs(LANE_A), message: 'Lane B must not import Lane A. Use src/contracts/.' }] },
      ],
    },
  })),
  {
    files: ['src/pipeline/**/*.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            { group: dirs(LANE_A), message: 'pipeline/ uses UpstreamCaller and Catalog as interfaces only.' },
            { group: SDK, message: 'pipeline/ must not import the SDK.' },
          ],
        },
      ],
    },
  },
  {
    files: ['src/policy/**/*.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            { group: dirs(LANE_A), message: 'policy/ must not import Lane A.' },
            { group: dirs(['adapters', 'pipeline']), message: 'policy/ receives adapters through ports.' },
            { group: SDK, message: 'policy/ must not import the SDK.' },
            {
              group: [
                'node:fs',
                'node:fs/*',
                'node:child_process',
                'node:net',
                'node:http',
                'node:https',
                'node:worker_threads',
                'libpg-query',
              ],
              message: 'policy/ is free of filesystem, process, network and WebAssembly access (design 7.2).',
            },
          ],
        },
      ],
    },
  },
  {
    files: ['**/*.mjs', '**/*.js'],
    ...tseslint.configs.disableTypeChecked,
  },
  prettier,
);
