/*
 * @license
 * Copyright 2026 Google LLC All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License
 *
 *
 * NOTE: This is not an officially supported Google product
 */

import globals from 'globals';

const baseRules = {
  'no-undef': 'error',
  'no-unused-vars': [
    'error',
    {
      argsIgnorePattern: '^_',
      varsIgnorePattern: '^_',
      caughtErrors: 'none',
    },
  ],
  'no-const-assign': 'error',
  'no-dupe-args': 'error',
  'no-dupe-keys': 'error',
  'no-duplicate-case': 'error',
  'no-unreachable': 'error',
  'use-isnan': 'error',
  'valid-typeof': 'error',
  eqeqeq: ['error', 'always', { null: 'ignore' }],
};

export default [
  {
    ignores: [
      '**/node_modules/**',
      '**/dist/**',
      'fedcm-demo-idp-2/**',
      'playwright-report/**',
      'test-results/**',
    ],
  },
  {
    files: [
      'fedcm-demo-rp/server.js',
      'fedcm-demo-rp/libs/**/*.js',
      'fedcm-demo-idp/server.js',
      'fedcm-demo-idp/libs/**/*.js',
      'lint-scripts/**/*.js',
    ],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'commonjs',
      globals: {
        ...globals.node,
      },
    },
    rules: baseRules,
  },
  {
    files: [
      'fedcm-demo-rp/public/**/*.js',
      'fedcm-demo-idp/public/**/*.js',
    ],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'module',
      globals: {
        ...globals.browser,
        IdentityCredential: 'readonly',
        IdentityProvider: 'readonly',
      },
    },
    rules: baseRules,
  },
  {
    files: [
      'eslint.config.mjs',
      'playwright.config.js',
      'tests/**/*.mjs',
    ],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'module',
      globals: {
        ...globals.node,
      },
    },
    rules: baseRules,
  },
  {
    files: ['tests/**/*.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'module',
      globals: {
        ...globals.node,
        ...globals.browser,
      },
    },
    rules: baseRules,
  },
];
