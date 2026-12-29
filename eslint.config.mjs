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

import js from "@eslint/js";
import eslintConfigPrettier from "eslint-config-prettier";
import html from "eslint-plugin-html";
import noUnsanitized from "eslint-plugin-no-unsanitized";
import pluginSecurity from "eslint-plugin-security";
import globals from "globals";

const sharedRules = {
  "no-unused-vars": [
    "error",
    {
      argsIgnorePattern: "^_",
      varsIgnorePattern: "^_",
      caughtErrors: "none",
    },
  ],
  eqeqeq: ["error", "always", { null: "ignore" }],
  "security/detect-object-injection": "off",
  "security/detect-non-literal-fs-filename": "off",
};

const browserFedcmGlobals = {
  ...globals.browser,
  IdentityCredential: "readonly",
  IdentityProvider: "readonly",
};

export default [
  {
    ignores: [
      "**/node_modules/**",
      "**/dist/**",
      "playwright-report/**",
      "test-results/**",
    ],
  },
  js.configs.recommended,
  pluginSecurity.configs.recommended,
  noUnsanitized.configs.recommended,
  {
    files: [
      "fedcm-demo-rp/server.js",
      "fedcm-demo-rp/libs/**/*.js",
      "fedcm-demo-idp/server.js",
      "fedcm-demo-idp/libs/**/*.js",
      "lint-scripts/**/*.js",
    ],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: "commonjs",
      globals: {
        ...globals.node,
      },
    },
    rules: sharedRules,
  },
  {
    files: [
      "fedcm-demo-rp/public/**/*.js",
      "fedcm-demo-idp/public/**/*.js",
      "fedcm-demo-idp/views/**/*.js.hbs",
    ],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: "module",
      globals: browserFedcmGlobals,
    },
    rules: sharedRules,
  },
  {
    files: ["fedcm-demo-rp/views/**/*.html", "fedcm-demo-idp/views/**/*.html"],
    plugins: { html },
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: "module",
      globals: browserFedcmGlobals,
    },
    rules: sharedRules,
  },
  {
    files: ["eslint.config.mjs", "playwright.config.js", "tests/**/*.mjs"],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: "module",
      globals: {
        ...globals.node,
      },
    },
    rules: sharedRules,
  },
  {
    files: ["tests/**/*.js"],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: "module",
      globals: {
        ...globals.node,
        ...globals.browser,
      },
    },
    rules: sharedRules,
  },
  eslintConfigPrettier,
];
