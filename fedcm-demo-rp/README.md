_This is not an officially supported Google product_

# FedCM Relying Party (RP) Demo

This project demonstrates a **Relying Party (RP)** implementing the [Federated Credential Management (FedCM) API](https://developer.chrome.com/docs/identity/fedcm/overview). It is intentionally zero-build and minimal so developers can read each page's raw `navigator.credentials.get()` and `IdentityCredential.disconnect()` calls directly in `views/`.

It works alongside the [IdP Demo](../fedcm-demo-idp) in this repository.

## Prerequisites

1. **Node.js 24+** (`>=24.0.0`)
2. A browser that supports the [FedCM API](https://developer.mozilla.org/en-US/docs/Web/API/FedCM_API) (Chrome 108+, with newer demos noting specific versions or `chrome://flags`).

## Quick Start

### 1. Install dependencies

From `fedcm-demo-rp/` (or run `npm run setup` from the repository root):

```bash
npm ci --ignore-scripts
```

The server has only 4 runtime dependencies (`express`, `express-session`, `handlebars`, `jose`) and requires no build step.

### 2. Configure environment variables

Create a `.env` file in `fedcm-demo-rp/` (loaded automatically via Node 24 `--env-file-if-exists=.env`) or export these variables in your environment:

```bash
# Required: origins of the RP and both demo IdPs
RP_URL=https://fedcm-demo-rp.localhost:8443
IDP1_URL=https://fedcm-demo-idp.localhost:8443
IDP2_URL=https://fedcm-demo-idp-2.localhost:8443

# Optional
RP_PORT=8080
SESSION_SECRET=replace-with-a-random-secret-in-production
# Override JWKS endpoints when running behind a local proxy with self-signed TLS
# IDP1_JWKS_URL=http://127.0.0.1:8081/.well-known/jwks.json
# IDP2_JWKS_URL=http://127.0.0.1:8082/.well-known/jwks.json
CODE_SOURCE=https://github.com/GoogleChromeLabs/fedcm-demo
```

The server fails fast on startup if `RP_URL`, `IDP1_URL`, or `IDP2_URL` is missing.

### 3. Run the server

```bash
npm start
```

When running the full multi-origin demo locally behind the monorepo's Caddy proxy (`npm start` from the repo root), the RP listens on port `8080` and is served at `https://fedcm-demo-rp.localhost:8443`. Run `npm run check` from the repository root to execute header checks, linters, and API tests.

## Demo Routes

| Route                  | Feature                                                                                                                                                                                                |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `/`                    | Passive Mode                                                                                                                                                                                           |
| `/active-mode`         | Active Mode (`mode: "active"`)                                                                                                                                                                         |
| `/auto-reauthn`        | Auto-Reauthentication & Mediation Modes (`optional`, `silent`, `required`, `preventSilentAccess()`)                                                                                                    |
| `/multi-idp`           | Multiple Identity Providers (Passive)                                                                                                                                                                  |
| `/multi-idp-active`    | Multiple Identity Providers (Active)                                                                                                                                                                   |
| `/login-hint`          | Login Hint (`loginHint` account filtering)                                                                                                                                                             |
| `/domain-hint`         | Domain Hint (Active) (`domainHint` matched against IdP `domain_hints`)                                                                                                                                 |
| `/domain-hint-passive` | Domain Hint (Passive) (`domainHint` matched against IdP `domain_hints`)                                                                                                                                |
| `/account-labels`      | Custom Account Labels (`account_label` & `label_hints`)                                                                                                                                                |
| `/context`             | RP Context Strings (`signin`, `signup`, `use`, `continue`)                                                                                                                                             |
| `/alternative-fields`  | Interactive Fields API (`fields`, `fields: []`, and `disclosure_shown_for`)                                                                                                                            |
| `/button`              | Personalized Sign-In Button (`IdentityProvider.getUserInfo()`)                                                                                                                                         |
| `/authorization`       | Authorization (Continuation API)                                                                                                                                                                       |
| `/iframe`              | FedCM in Cross-Origin Iframe                                                                                                                                                                           |
| `/storage-access`      | Storage Access API (FedCM trust signal for SAA)                                                                                                                                                        |
| `/json-response`       | Structured JSON Response in ID Assertion                                                                                                                                                               |
| `/fedcm-from-autofill` | FedCM from Autofill (`mediation: "conditional"`)                                                                                                                                                       |
| `/metrics`             | FedCM Metrics Endpoint                                                                                                                                                                                 |
| `/error-api`           | Error API (`IdentityCredentialError.error` & `url`)                                                                                                                                                    |
| `/idp-links`           | IdP Links (`privacy_policy_url`, `terms_of_service_url`, `account_management_url`)                                                                                                                     |
| `/idp-registration`    | IdP Registration API (`configURL: "any"` & `federation`)                                                                                                                                               |
| `/lightweight`         | Lightweight FedCM (Accounts Push via `navigator.login.setStatus()`)                                                                                                                                    |
| `/menu`                | Categorized index of all demos and IdP links                                                                                                                                                           |
| `/home`                | Authenticated RP home page (requires session)                                                                                                                                                          |
| `/healthz`             | Health check endpoint (`200 {"status":"ok"}`) for local and container loopback `HEALTHCHECK`s; note Cloud Run's Google Front End (GFE) reserves `/healthz` externally (`404`), so probe `/` externally |

## Security Notes

- ID tokens are verified with `jose` (`ES256`) against each allowed IdP's remote JWKS endpoint (`/.well-known/jwks.json`), checking issuer, audience (`RP_URL`), expiration, and a single-use session nonce.
- For structured JSON assertion responses (`/json-response`), identity claims are read strictly from the verified JWT payload—never from unsigned JSON fields.
- Sessions and user records use bounded in-memory stores for demo purposes only; use a shared persistent store and a fixed `SESSION_SECRET` in production deployments.

## License

Copyright 2026 Google LLC

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at <https://www.apache.org/licenses/LICENSE-2.0>.
