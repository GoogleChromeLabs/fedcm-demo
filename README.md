_This is not an officially supported Google product. This project is not
eligible for the [Google Open Source Software Vulnerability Rewards
Program](https://bughunters.google.com/open-source-security). This project is intended for demonstration purposes only. It is not
intended for use in a production environment._

# Federated Credential Management (FedCM) Demos

This repository contains reference demos for the [Federated Credential Management (FedCM) API](https://developer.chrome.com/docs/identity/fedcm/overview), showing how a browser mediates sign-in between a Relying Party (RP) and one or more Identity Providers (IdPs).

## Architecture

The demo runs as two zero-build Node.js services — plain semantic HTML, CSS, and native ES modules with no frontend bundler step:

- **`fedcm-demo-rp/`**: The **Relying Party (RP)** web app. Requests federated credentials via FedCM and verifies ES256 ID tokens against the IdPs' JWKS endpoints. Runs locally on port `8080`.
- **`fedcm-demo-idp/`**: The consolidated **Identity Provider (IdP)** service. Runs twice locally (and as two separate deployments) controlled by `IDP_ROLE`:
  - `IDP_ROLE=idp1` on port `8081` (`https://fedcm-demo-idp.localhost:8443`) — primary IdP (seed account: Elisa Beckett).
  - `IDP_ROLE=idp2` on port `8082` (`https://fedcm-demo-idp-2.localhost:8443`) — second IdP for multi-IdP and cross-origin iframe demos (seed account: Alex Rivera).

A local **Caddy** reverse proxy fronts all three processes over HTTPS on `:8443` so cross-site FedCM cookies (`SameSite=None; Secure`) behave like production.

## Running Locally

### Prerequisites

1. **Node.js 24 LTS** (pinned in `.nvmrc`; run `nvm use` if using nvm) and npm. Node 24's built-in `--env-file-if-exists=.env` flag loads local environment variables without extra tooling.
2. **Free local ports `8080`, `8081`, `8082`, and `8443`**. You can check for conflicts with:

   ```bash
   lsof -i :8080 -i :8081 -i :8082 -i :8443
   ```

### 1. Configure Environment Variables

Copy the template `.env.example` to `.env`:

```bash
cp .env.example .env
```

The defaults in `.env.example` configure the three local `.localhost:8443` origins, their HTTP backend ports (`8080`, `8081`, `8082`), and loopback JWKS URLs (`IDP1_JWKS_URL`, `IDP2_JWKS_URL`) so server-to-server token verification works without self-signed TLS issues.

### 2. Install and Start

No build step is needed. From the repository root:

```bash
# Install root dev/test tooling (Caddy, ESLint, Playwright)
npm ci

# Install RP and IdP service dependencies cleanly without mutating lockfiles
npm run setup

# Start RP, IdP 1, IdP 2, and the Caddy HTTPS proxy
npm start
```

> **Note:** On first run, Caddy creates a local root CA to serve HTTPS on `:8443`. To avoid browser certificate warnings, run `sudo ./node_modules/.bin/caddy trust` once in a second terminal while `npm start` is running.

`npm start` launches:

- `RP` (`fedcm-demo-rp/server.js`) on `http://127.0.0.1:8080` → `https://fedcm-demo-rp.localhost:8443`
- `IDP1` (`IDP_ROLE=idp1`, `fedcm-demo-idp/server.js`) on `http://127.0.0.1:8081` → `https://fedcm-demo-idp.localhost:8443`
- `IDP2` (`IDP_ROLE=idp2`, `fedcm-demo-idp/server.js`) on `http://127.0.0.1:8082` → `https://fedcm-demo-idp-2.localhost:8443`
- `CADDY` (`Caddyfile`), after all three HTTP servers are listening. Logs are written to `caddy.log`.

Modern Chromium browsers resolve `*.localhost` to `127.0.0.1` automatically (RFC 6761) without editing `/etc/hosts`.

### Access the Local Demos

- [https://fedcm-demo-rp.localhost:8443](https://fedcm-demo-rp.localhost:8443) — Relying Party (RP)
- [https://fedcm-demo-idp.localhost:8443](https://fedcm-demo-idp.localhost:8443) — Identity Provider 1 (IdP 1)
- [https://fedcm-demo-idp-2.localhost:8443](https://fedcm-demo-idp-2.localhost:8443) — Identity Provider 2 (IdP 2)

## Deployed Demos

Live hosted instances are available at:

- [https://fedcm-demo-rp.dev](https://fedcm-demo-rp.dev) — Relying Party (RP)
- [https://fedcm-demo-idp.dev](https://fedcm-demo-idp.dev) — Identity Provider 1 (IdP 1)
- [https://fedcm-demo-idp-2.dev](https://fedcm-demo-idp-2.dev) — Identity Provider 2 (IdP 2)

Both services expose `GET /healthz` (`200 {"status":"ok"}`, with IdP also returning `role`) for local checks and container loopback `HEALTHCHECK`s. On Cloud Run, Google Front End (GFE) reserves `/healthz` on external requests (returning `404`), so probe `/` or `/.well-known/web-identity` externally.

## Setup, Linting, and Testing

| Command                | Description                                                                                                                                                    |
| :--------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npm run setup`        | Install `fedcm-demo-rp` and `fedcm-demo-idp` dependencies with `npm ci --ignore-scripts`.                                                                      |
| `npm run check`        | Run all non-browser quality gates (`lint:headers`, `lint:files`, `format:check`, `lint`, `lint:css`, and `test:api`).                                          |
| `npm run format`       | Format repository files in place with Prettier.                                                                                                                |
| `npm run format:check` | Verify code formatting across the repository with Prettier without modifying files.                                                                            |
| `npm run lint`         | Run ESLint (including security, DOM XSS, `.js.hbs`, and inline HTML `<script>` checks) across `fedcm-demo-rp`, `fedcm-demo-idp`, `lint-scripts`, and `tests`.  |
| `npm run lint:css`     | Run Stylelint across `fedcm-demo-rp` and `fedcm-demo-idp` stylesheets.                                                                                         |
| `npm run lint:headers` | Verify Apache 2.0 license and disclaimer headers on tracked files.                                                                                             |
| `npm run lint:files`   | Verify required documentation files (`README.md`, `LICENSE`) across root and services.                                                                         |
| `npm run audit:deps`   | Audit production dependencies in `fedcm-demo-rp` and `fedcm-demo-idp` at moderate severity or higher.                                                          |
| `npm run test:api`     | Run fast `node:test` API, security, and `html-validate` integration tests against ephemeral local RP, IdP 1, and IdP 2 instances (no Caddy or browser needed). |
| `npm run test:e2e`     | Run the Playwright Chromium FedCM end-to-end test suite against the local HTTPS environment.                                                                   |

## FedCM Feature Demos

All demo routes are also linked from the RP menu at [`/menu`](https://fedcm-demo-rp.localhost:8443/menu).

| Feature                                     | Demo Route                                                                                                             | Documentation                                                                                                                                                  |
| :------------------------------------------ | :--------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Passive Mode**                            | [`https://fedcm-demo-rp.localhost:8443/`](https://fedcm-demo-rp.localhost:8443/)                                       | [FedCM UI Modes (Passive)](https://developer.chrome.com/docs/identity/fedcm/overview#fedcm_ui_modes)                                                           |
| **Active Mode**                             | [`https://fedcm-demo-rp.localhost:8443/active-mode`](https://fedcm-demo-rp.localhost:8443/active-mode)                 | [FedCM UI Modes (Active)](https://developer.chrome.com/docs/identity/fedcm/overview#fedcm_ui_modes)                                                            |
| **Auto-Reauthentication & Mediation Modes** | [`https://fedcm-demo-rp.localhost:8443/auto-reauthn`](https://fedcm-demo-rp.localhost:8443/auto-reauthn)               | [FedCM Auto-reauthentication](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#auto-reauthn)                                           |
| **Multiple Identity Providers (Passive)**   | [`https://fedcm-demo-rp.localhost:8443/multi-idp`](https://fedcm-demo-rp.localhost:8443/multi-idp)                     | [Multiple IdPs](https://developer.chrome.com/docs/identity/fedcm/implement/identity-provider)                                                                  |
| **Multiple Identity Providers (Active)**    | [`https://fedcm-demo-rp.localhost:8443/multi-idp-active`](https://fedcm-demo-rp.localhost:8443/multi-idp-active)       | [Multiple IdPs](https://developer.chrome.com/docs/identity/fedcm/implement/identity-provider)                                                                  |
| **Login Hint**                              | [`https://fedcm-demo-rp.localhost:8443/login-hint`](https://fedcm-demo-rp.localhost:8443/login-hint)                   | [Using `loginHint`](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#login-hint)                                                       |
| **Domain Hint (Active)**                    | [`https://fedcm-demo-rp.localhost:8443/domain-hint`](https://fedcm-demo-rp.localhost:8443/domain-hint)                 | [Using `domainHint` / `domain_hints`](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#domain-hint)                                    |
| **Domain Hint (Passive)**                   | [`https://fedcm-demo-rp.localhost:8443/domain-hint-passive`](https://fedcm-demo-rp.localhost:8443/domain-hint-passive) | [Using `domainHint` / `domain_hints`](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#domain-hint)                                    |
| **Custom Account Labels**                   | [`https://fedcm-demo-rp.localhost:8443/account-labels`](https://fedcm-demo-rp.localhost:8443/account-labels)           | [Custom Account Labels &amp; Multiple Config URLs](https://developer.chrome.com/docs/identity/fedcm/implement/identity-provider)                               |
| **RP Context Strings**                      | [`https://fedcm-demo-rp.localhost:8443/context`](https://fedcm-demo-rp.localhost:8443/context)                         | [RP Context Strings](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#context)                                                         |
| **Alternative Fields (Fields API)**         | [`https://fedcm-demo-rp.localhost:8443/alternative-fields`](https://fedcm-demo-rp.localhost:8443/alternative-fields)   | [Alternative Fields](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#fields)                                                          |
| **Authorization (Continuation API)**        | [`https://fedcm-demo-rp.localhost:8443/authorization`](https://fedcm-demo-rp.localhost:8443/authorization)             | [Continuation API](https://developer.chrome.com/docs/identity/fedcm/implement/identity-provider#continuation-api)                                              |
| **FedCM in Cross-Origin iframe**            | [`https://fedcm-demo-rp.localhost:8443/iframe`](https://fedcm-demo-rp.localhost:8443/iframe)                           | [Call FedCM from a cross-origin iframe](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#call_fedcm_from_within_a_cross-origin_iframe) |
| **Storage Access API**                      | [`https://fedcm-demo-rp.localhost:8443/storage-access`](https://fedcm-demo-rp.localhost:8443/storage-access)           | [FedCM + Storage Access API](https://developer.chrome.com/blog/fedcm-chrome-131-updates)                                                                       |
| **Personalized Sign-in Button**             | [`https://fedcm-demo-rp.localhost:8443/button`](https://fedcm-demo-rp.localhost:8443/button)                           | [`IdentityProvider.getUserInfo()`](https://developer.chrome.com/docs/identity/fedcm/implement/identity-provider#getuserinfo)                                   |
| **JSON Response in ID Assertion**           | [`https://fedcm-demo-rp.localhost:8443/json-response`](https://fedcm-demo-rp.localhost:8443/json-response)             | [ID assertion endpoint](https://developer.chrome.com/docs/identity/fedcm/implement/identity-provider#id-assertion-endpoint)                                    |
| **FedCM from Autofill**                     | [`https://fedcm-demo-rp.localhost:8443/fedcm-from-autofill`](https://fedcm-demo-rp.localhost:8443/fedcm-from-autofill) | [Conditional Mediation Explainer](https://github.com/w3c-fedid/FedCM/issues/694)                                                                               |
| **FedCM Metrics Endpoint**                  | [`https://fedcm-demo-rp.localhost:8443/metrics`](https://fedcm-demo-rp.localhost:8443/metrics)                         | [FedCM Developer Guide](https://developer.chrome.com/docs/identity/fedcm/overview)                                                                             |
| **Error API**                               | [`https://fedcm-demo-rp.localhost:8443/error-api`](https://fedcm-demo-rp.localhost:8443/error-api)                     | [Return an error response](https://developer.chrome.com/docs/identity/fedcm/implement/identity-provider#error-response)                                        |
| **IdP Links**                               | [`https://fedcm-demo-rp.localhost:8443/idp-links`](https://fedcm-demo-rp.localhost:8443/idp-links)                     | [FedCM Spec & Proposals (`#fedcm-idp-links`)](https://github.com/w3c-fedid/FedCM)                                                                              |
| **IdP Registration API**                    | [`https://fedcm-demo-rp.localhost:8443/idp-registration`](https://fedcm-demo-rp.localhost:8443/idp-registration)       | [FedCM Spec & Proposals (`#fedcm-idp-registration`)](https://github.com/w3c-fedid/FedCM)                                                                       |
| **Lightweight FedCM (Accounts Push)**       | [`https://fedcm-demo-rp.localhost:8443/lightweight`](https://fedcm-demo-rp.localhost:8443/lightweight)                 | [FedCM Spec & Proposals (`#fedcm-lightweight-mode`)](https://github.com/w3c-fedid/FedCM)                                                                       |
| **Demo Menu**                               | [`https://fedcm-demo-rp.localhost:8443/menu`](https://fedcm-demo-rp.localhost:8443/menu)                               | —                                                                                                                                                              |

## Contributing & Security

- Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) for contribution workflow, architectural invariants, and verification gates.
- Participation is governed by our [Code of Conduct](docs/code-of-conduct.md).
- Report security issues privately following [SECURITY.md](SECURITY.md).
