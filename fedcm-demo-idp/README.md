*This is not an officially supported Google product*

# FedCM Identity Provider (IdP) Demo

This application is a parameterized **Identity Provider (IdP)** server for the [Federated Credential Management (FedCM) API](https://developer.chrome.com/docs/identity/fedcm/overview). A single codebase runs as either **IdP 1** (`IDP_ROLE=idp1`, default) or **IdP 2** (`IDP_ROLE=idp2`), with role-specific branding, seeded demo accounts, deterministic ES256 JWKS signing keys, and iframe behavior.

It pairs with the **[RP Demo](../fedcm-demo-rp)** in this repository.

## Features

- **Single parameterized server (`IDP_ROLE`)**:
  - `idp1` (default): Purple branding (`#6200ee`), `/idp-logo.png`, `/iframe` serves the personalized `IdentityProvider.getUserInfo()` button demo.
  - `idp2`: Amber branding (`#edba00` / `#000000`), `/idp-2-logo.png`, `/iframe` serves the cross-origin embedded iframe RP demo that requests and verifies ES256 ID tokens from IdP 1 via `POST /verify`.
- **Asymmetric ES256 JWT signing & JWKS**: Serves `GET /.well-known/jwks.json` using `jose` (`ES256`, P-256). Deterministic demo keys are embedded for stateless multi-instance deployments and can be overridden with `IDP_PRIVATE_JWK`.
- **Zero-build frontend**: Plain semantic HTML, native CSS custom properties, inline SVG icons, and direct `handlebars` rendering—no bundler required.
- **Bounded in-memory storage**: Seeded demo accounts (`demo@example.com`, `hhjs@example.com`, `agektmr`, `john.doe`, `demo@allowed-domain.example`) are loaded into an in-memory store with bounded eviction for dynamic users and sessions.

## Prerequisites

- **Node.js 24+** (uses native `.env` loading and Web Crypto)
- A FedCM-compatible browser

## Configuration

Set the required environment variables (in a `.env` file or your shell):

```env
RP_URL=https://fedcm-demo-rp.localhost:8443
IDP1_URL=https://fedcm-demo-idp.localhost:8443
IDP2_URL=https://fedcm-demo-idp-2.localhost:8443

# Optional
IDP_ROLE=idp1          # "idp1" (default) or "idp2"
IDP1_PORT=8081         # Port when IDP_ROLE=idp1 (falls back to PORT or 8080)
IDP2_PORT=8082         # Port when IDP_ROLE=idp2 (falls back to PORT or 8080)
IDP1_JWKS_URL=         # Override IdP 1 JWKS URL used by IdP 2's /verify
IDP_PRIVATE_JWK=       # Optional ES256 private JWK JSON override
SESSION_SECRET=        # Session signing secret (random fallback for demos)
DEV_ENV=false          # Set true ONLY for plain HTTP localhost without HTTPS proxy
CODE_SOURCE=https://github.com/GoogleChromeLabs/fedcm-demo
```

## Running Locally

From `fedcm-demo-idp/` (or run `npm run setup` from the repository root):

```bash
npm ci --ignore-scripts

# Run as IdP 1 (default)
npm start

# Run as IdP 2
IDP_ROLE=idp2 npm start
```

No build step is needed. Run `npm run check` from the repository root to execute header checks, linters, and API tests.

## Health Checks

Both roles expose `GET /healthz`, returning `200 {"status":"ok","role":"idp1"|"idp2"}` for local checks and container loopback `HEALTHCHECK`s. On Cloud Run, Google Front End (GFE) reserves `/healthz` on external requests (returning `404`), so probe `/.well-known/web-identity` or `/.well-known/jwks.json` externally.

## Seeded Demo Accounts

- `demo@example.com` (Elisa Beckett on IdP 1, Alex Rivera on IdP 2)
- `hhjs@example.com` (Bob Bro on IdP 1)
- `multiple-accounts` (returns the signed-in account plus `agektmr` and `john.doe`)
- `demo@allowed-domain.example` (includes `domain_hints: ["allowed-domain.example"]`, matched by the RP `domainHint` option)

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](./LICENSE).
