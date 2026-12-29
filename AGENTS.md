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

# AGENTS.md — Contributor & AI Agent Guide

Authoritative architectural invariants, local setup, and verification rules for [`GoogleChromeLabs/fedcm-demo`](https://github.com/GoogleChromeLabs/fedcm-demo).

## 1. Teaching-First Zero-Build Philosophy

- **Readability over abstraction**: Each FedCM demo page in `fedcm-demo-rp/views/` is intentionally self-contained so web developers can inspect raw `navigator.credentials.get()` and `IdentityCredential.disconnect()` calls directly.
- **No frontend build pipeline**: Never introduce bundlers (Vite, Webpack, Rsbuild, esbuild), CSS preprocessors (Sass/Less), UI component frameworks, or external CDNs. Keep plain semantic HTML, native CSS custom properties, Handlebars views, and browser ES modules.
- **Minimal per-service dependencies**: Maintain separate `package.json` and `package-lock.json` files for root (dev/test tooling), `fedcm-demo-rp/`, and `fedcm-demo-idp/`. Both services stay lean (`express`, `express-session`, `handlebars`, `jose`).

## 2. Repository Map & Dual-Role Consolidated IdP

```
fedcm-demo-rp/       # Relying Party (RP) Express 5 service (port 8080)
  libs/              # Session/user stores, CSRF, CSP headers, Handlebars engine
  public/            # client.js helpers, style.css, static policies/logos
  views/             # Self-contained per-feature FedCM demo pages + layout/menu
fedcm-demo-idp/      # Consolidated Identity Provider (IdP) Express 5 service
  .data/db.json      # Read-only seed accounts for idp1 and idp2 roles
  libs/              # auth.js, config.js, db.js, keys.js (ES256), session-store.js
  views/             # IdP UI pages, iframe demos, dynamic fedcm.js.hbs / client.js.hbs
lint-scripts/        # Open-source header and required-files checks
tests/               # api.test.mjs (node:test) and fedcm.spec.js (Playwright)
Caddyfile            # Local HTTPS reverse proxy (*.localhost:8443 -> 127.0.0.1)
cloudbuild.yaml      # Builds 2 images (RP + IdP) and deploys 3 Cloud Run services
```

- **Dual-role IdP (`IDP_ROLE=idp1|idp2`)**: A single codebase and Docker image runs as both **IdP 1** (`IDP_ROLE=idp1`, port `8081`, purple theme, `/iframe` renders the personalized `getUserInfo()` button) and **IdP 2** (`IDP_ROLE=idp2`, port `8082`, amber theme, `/iframe` renders the embedded cross-origin iframe RP and mounts `POST /verify` against IdP 1's JWKS).
- **Never recreate `fedcm-demo-idp-2/`**: All IdP changes belong in `fedcm-demo-idp/` parameterized by `IDP_ROLE`. `cloudbuild.yaml` builds two container images (`fedcm-demo-rp` and `fedcm-demo-idp`) and deploys three Cloud Run services (`fedcm-demo-idp-2` appends `IDP_ROLE: "idp2"`).
- **Read-only container root**: Both Dockerfiles run as unprivileged `USER node` with root-owned `/app`. `fedcm-demo-idp/.data/db.json` is read-only seed data loaded into bounded in-memory stores at startup (`demo@example.com`, `hhjs@example.com` on IdP 1, `agektmr`, `john.doe`, and `demo@allowed-domain.example`; signing in with the special username `multiple-accounts` dynamically creates a demo account that returns 3 accounts); never write runtime state to disk.

## 3. FedCM Protocol & Security Invariants

- **Well-known discovery (`/.well-known/web-identity`)**: Must expose a single `provider_urls` entry (`["<origin>/fedcm.json"]`) alongside shared `accounts_endpoint`, `login_url`, and IdP link URLs so Chromium permits alternate `configURL`s (custom account labels, JSON response, metrics).
- **Dedicated `login_url: "/login"`**: Always renders the sign-in form even when an IdP session exists—never redirect `/login` to `/home`, or active-mode hint mismatches, session mismatches, and "Use another account" popups break.
- **Account switching**: Keep top-level `supports_use_other_account: true` in every `fedcm*.json` config file.
- **Origin, CORS, and CSRF enforcement**:
  - FedCM IdP endpoints require `Sec-Fetch-Dest: webidentity` (`fedcmCsrfCheck`) and allowlisted `fedcmCors` (`Access-Control-Allow-Origin` checked against `config.allowedOrigins`, `Access-Control-Allow-Credentials: true`, `Vary: Origin`). Never use wildcard CORS with credentials.
  - Same-origin XHR endpoints (`POST /verify`, IdP account/auth APIs) require `X-Requested-With: XMLHttpRequest` and reject cross-site `Sec-Fetch-Site` headers.
- **Atomic single-use nonces & session fixation**: Delete `req.session.nonce`, claim it synchronously against replay, and persist the session _before_ any async JWKS/JWT verification. Regenerate the session ID on sign-in.
- **Cryptographic ID token verification**: Verify `ES256` signatures via `jose` against the allowed IdP's remote JWKS (`/.well-known/jwks.json`), enforcing `iss`, `aud` (`RP_URL`), `exp`, `nonce`, and `sub`. For structured JSON assertion responses, read user claims strictly from the verified JWT payload—never unsigned JSON fields.
- **XSS, CSP, and redirect hygiene**: Use per-request CSP nonces and Trusted Types where enabled, keep `frame-ancestors 'none'` (or `RP_URL` on `/iframe*`), render dynamic content with DOM APIs (`textContent` / `createElement`—never `innerHTML`), allow only `https:` avatar URLs, and validate redirect targets (`getSafeRedirectPath` / `sanitizeBackUrl`).
- **FedCM hint naming**: RP JavaScript calls use camelCase (`loginHint`, `domainHint`, `configURL`, `clientId`), while IdP JSON responses use snake_case (`login_hints`, `domain_hints`, `label_hints`, `account_label`).
- **Cookies behind Caddy HTTPS**: Never set `DEV_ENV=true` when running behind Caddy HTTPS—IdP cookies must stay `SameSite=None; Secure` for cross-site FedCM fetches.

## 4. Adding a New FedCM Demo

1. Create `fedcm-demo-rp/views/<slug>.html` with the Apache 2.0 + disclaimer Handlebars header (`{{!-- ... --}}`), the three `<details class="accordion-item">` sections ("What's this demo?", "Prerequisites", "How to implement"), and a self-contained `<script type="module">` using `public/client.js` helpers (`postJson`, `renderSignedIn`, `signOutAndRedirect`) and CSP nonces where used by layout.
2. Add `app.get("/<slug>", ...)` in `fedcm-demo-rp/server.js`, calling `issueNonce(req)` if the demo verifies tokens via `POST /verify`.
3. Add any required IdP config (`fedcm-*.json`), auth endpoint logic, or seed account metadata in `fedcm-demo-idp/` (`server.js`, `libs/auth.js`, `.data/db.json`).
4. Link the route in `fedcm-demo-rp/views/menu.html`, root `README.md`, and `fedcm-demo-rp/README.md`.
5. Add the route to `RP_ROUTES` and protocol/security assertions in `tests/api.test.mjs`, plus Playwright coverage in `tests/fedcm.spec.js` when testable in headless Chromium.

## 5. Local Development & Verification Gates

- **Runtime**: Node.js 24 LTS (`.nvmrc` pins `24`).
- **Bootstrap**:
  ```bash
  cp .env.example .env
  npm ci && npm run setup
  npm start
  ```
- **Ports, env, & proxy**: Both servers fail fast if `RP_URL`, `IDP1_URL`, or `IDP2_URL` are missing. Local ports default to RP (`127.0.0.1:8080`), IdP 1 (`127.0.0.1:8081`), and IdP 2 (`127.0.0.1:8082`), parameterized via `RP_PORT`, `IDP1_PORT`, and `IDP2_PORT` in `Caddyfile` behind `https://fedcm-demo-{rp,idp,idp-2}.localhost:8443`. Keep loopback `IDP1_JWKS_URL` and `IDP2_JWKS_URL` in `.env` so Node `jose` avoids self-signed TLS and `*.localhost` resolution issues.
- **Health endpoints**: Both RP and IdP expose `GET /healthz` for local checks and container loopback `HEALTHCHECK`s. On Cloud Run, Google Front End (GFE) reserves `/healthz` on external requests (`404`), so probe `/` or `/.well-known/web-identity` externally.
- **Mandatory checks before committing or opening a PR**:
  ```bash
  npm run check          # Runs lint:headers, lint:files, format:check, lint, lint:css, and test:api
  npm run audit:deps     # Audits production dependencies in RP and IdP services
  npm run test:e2e       # Playwright Chromium FedCM suite against local Caddy HTTPS
  ```
  Individual scripts (`npm run lint:headers`, `npm run lint:files`, `npm run format`, `npm run format:check`, `npm run lint`, `npm run lint:css`, `npm run audit:deps`, `npm run test:api`) can also be run directly during iteration.

## 6. Open-Source & PR Hygiene

- **Headers**: Every tracked non-ignored file must include the `Copyright 2026 Google LLC` Apache 2.0 header and `This is not an officially supported Google product` disclaimer (checked by `npm run lint:headers`).
- **Lockfiles**: Every `"resolved"` URL in `package-lock.json` (root, RP, IdP) must point to `https://registry.npmjs.org/`.
- **Public repo cleanliness**: Never commit internal URLs, hostnames, bug IDs, or non-public tooling references in code, docs, or commit messages.
- **CLA**: All contributors must sign the [Google CLA](https://cla.developers.google.com/).
