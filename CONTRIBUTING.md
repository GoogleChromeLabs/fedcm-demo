<!--
 Copyright 2026 Google LLC

 Licensed under the Apache License, Version 2.0 (the "License");
 you may not use this file except in compliance with the License.
 You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

 Unless required by applicable law or agreed to in writing, software
 distributed under the License is distributed on an "AS IS" BASIS,
 WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 See the License for the specific language governing permissions and
 limitations under the License.

 NOTE: This is not an officially supported Google product
-->

_This is not an officially supported Google product._

# Contributing to FedCM Demos

We welcome bug reports, documentation fixes, and new FedCM demo contributions.

## Before You Begin

### Sign the Contributor License Agreement

Contributions to this project must be accompanied by a
[Google Contributor License Agreement (CLA)](https://cla.developers.google.com/about).
You (or your employer) retain the copyright to your contribution; this simply
gives Google permission to use and redistribute your contributions as part of
the project.

If you or your current employer have already signed the Google CLA (even for a
different project), you do not need to sign it again. Visit
<https://cla.developers.google.com/> to check your status or sign a new CLA.

### Code of Conduct & Community Guidelines

This project follows the [Code of Conduct](docs/code-of-conduct.md) and
[Google's Open Source Community Guidelines](https://opensource.google/conduct/).

## Development Setup

1. Use **Node.js 24 LTS** (pinned in `.nvmrc`; run `nvm use` if using nvm).
2. Copy the local environment template and install dependencies:

   ```bash
   cp .env.example .env
   npm ci
   npm run setup
   ```

3. Start the local multi-origin environment (RP, IdP 1, IdP 2, and Caddy HTTPS
   on `:8443`):

   ```bash
   npm start
   ```

See [README.md](README.md) for local HTTPS certificate setup and
[AGENTS.md](AGENTS.md) for architectural invariants and the step-by-step
checklist for adding a new FedCM demo.

## Pull Request Process

All submissions, including changes by project maintainers, require review via
[GitHub pull requests](https://docs.github.com/pull-requests). For larger
changes or new FedCM feature demos, please open an issue first to align on
scope.

Before opening a pull request, make sure:

- **Checks pass**: Run `npm run check` (headers, required files, linters, and
  API/security tests) and `npm run test:e2e` (Playwright FedCM tests against
  local Caddy HTTPS) when changing browser-facing flows.
- **License & disclaimer headers**: Every new non-ignored file includes the
  Apache 2.0 license header (`Copyright 2026 Google LLC`) and the
  `This is not an officially supported Google product` disclaimer (verified by
  `npm run lint:headers`).
- **Zero-build philosophy**: Keep demo views readable and self-contained in
  plain HTML, CSS, and native ES modules without adding bundlers or frontend
  frameworks.
- **Clean lockfiles**: If dependencies change, ensure all `"resolved"` URLs in
  `package-lock.json` point to `https://registry.npmjs.org/`.

## Security Reports

Do not file public issues for security vulnerabilities. See
[SECURITY.md](SECURITY.md) for private reporting instructions.
