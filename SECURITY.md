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

# Security Policy

_This is not an officially supported Google product. This project is not
eligible for the [Google Open Source Software Vulnerability Rewards
Program](https://bughunters.google.com/open-source-security). This project is
intended for demonstration and educational purposes only and is not intended
for use in a production environment._

## Supported Versions

Only the latest commit on the `main` branch (deployed to the live demo sites at
`fedcm-demo-rp.dev`, `fedcm-demo-idp.dev`, and `fedcm-demo-idp-2.dev`) is
actively maintained with security updates.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report vulnerabilities in this repository privately using
[GitHub Security Advisories](https://github.com/GoogleChromeLabs/fedcm-demo/security/advisories/new)
so maintainers can investigate and coordinate a fix before public disclosure.

Please include:

- A clear description of the vulnerability and its potential impact.
- Step-by-step reproduction instructions, affected routes or files, and any
  relevant request/response payloads.
- Your browser and Node.js version if applicable.

### Browser / FedCM Implementation Vulnerabilities

If you believe you have found a security vulnerability in Chromium's FedCM
implementation itself rather than these demo applications, report it through
the [Chromium Security Bug Reporting](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/security/faq.md#Where-should-I-report-security-issues)
process.

## Demo Architecture & Intentional Simplifications

Because this repository is a stateless reference demo, the following design
choices are intentional and documented in code:

- **Demo signing keys**: `fedcm-demo-idp` embeds deterministic ES256 (P-256)
  demo keypairs so stateless multi-instance deployments expose a consistent
  JWKS without external secret storage. Production deployments must inject a
  private key via `IDP_PRIVATE_JWK` and rotate keys regularly.
- **Mock IdP authentication**: The demo IdP accepts any non-empty password and
  creates demo users on demand for testing FedCM flows.
- **In-memory storage**: Sessions and user records use bounded in-memory LRU
  stores with ephemeral fallback `SESSION_SECRET` generation when unset.

Issues affecting the demo's actual security boundaries—such as XSS, CSRF
bypasses, open redirects, JWT/JWKS verification bypasses, nonce replay,
origin/CORS validation flaws, CSP bypasses, or vulnerable dependencies—are
always welcome and will be addressed promptly.
