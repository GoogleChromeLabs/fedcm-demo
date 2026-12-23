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
 * NOTE: This is not an officially supported Google product
 */

"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const express = require("express");
const session = require("express-session");

const {
  loadConfig,
  sanitizeBackUrl,
  buildStatusOptions,
} = require("./libs/config");
const { createUserStore } = require("./libs/db");
const { createKeyManager } = require("./libs/keys");
const { MemorySessionStore } = require("./libs/session-store");
const { createViewEngine } = require("./libs/views");
const {
  sameOriginCsrfCheck,
  createSessionMiddleware,
} = require("./libs/common");
const { createAuthRouter } = require("./libs/auth");

const IFRAME_NONCE_TTL_MS = 5 * 60 * 1000;

const ERROR_DETAILS = Object.freeze({
  invalid_request: {
    title: "Invalid Request",
    description:
      "The identity assertion request was malformed or missing required parameters (OAuth 2.0 invalid_request).",
    guidance:
      "In this demo, the IdP simulated an invalid_request error based on your selected account status. Change your status back to Signed In in Account Settings to restore normal sign-in.",
  },
  unauthorized_client: {
    title: "Unauthorized Client",
    description:
      "This Relying Party is not authorized to request tokens for this account (OAuth 2.0 unauthorized_client).",
    guidance:
      "In production, verify that the Relying Party's clientId is registered and approved with the Identity Provider. In this demo, switch your account status back to Signed In in Account Settings.",
  },
  access_denied: {
    title: "Access Denied",
    description:
      "Access to this account was denied by Identity Provider policy (OAuth 2.0 access_denied).",
    guidance:
      "In production, check whether this account has permission to sign in to the Relying Party. In this demo, switch your account status back to Signed In in Account Settings.",
  },
  server_error: {
    title: "Server Error",
    description:
      "The Identity Provider encountered an unexpected server error while issuing the token (OAuth 2.0 server_error).",
    guidance:
      "Retry the sign-in later, or switch your demo account status back to Signed In in Account Settings.",
  },
  temporarily_unavailable: {
    title: "Temporarily Unavailable",
    description:
      "The Identity Provider is temporarily unable to process sign-in requests due to load or maintenance (OAuth 2.0 temporarily_unavailable).",
    guidance:
      "Wait a moment and try again, or switch your demo account status back to Signed In in Account Settings.",
  },
  session_expired: {
    title: "Session Expired",
    description:
      "Your Identity Provider session has expired. Please sign in again.",
    guidance:
      "Sign in on the Identity Provider again and select Signed In to continue.",
  },
});

const SCOPE_DESCRIPTIONS = Object.freeze({
  drive: "View and download your Drive files",
  calendar: "See and download calendars using your Calendar",
  email: "Read your email address",
  profile: "Read your basic profile information",
});

function buildCsp(cspNonce, frameAncestors, connectSrc = "'self'") {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${cspNonce}'`,
    "style-src 'self'",
    "img-src 'self' https: http://localhost:* http://127.0.0.1:* data:",
    `connect-src ${connectSrc}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    `frame-ancestors ${frameAncestors}`,
  ].join("; ");
}

function createApp(env = process.env) {
  const config = loadConfig(env);
  const store = createUserStore(config.role);
  const keyManager = createKeyManager(config);
  const sessionStore = new MemorySessionStore();
  const { sessionCheck } = createSessionMiddleware(store);

  const viewsDir = path.join(__dirname, "views");
  const publicDir = path.join(__dirname, "public");
  const viewEngine = createViewEngine(viewsDir);

  const app = express();
  app.set("trust proxy", 1);
  app.disable("x-powered-by");

  app.engine("html", viewEngine);
  app.engine("hbs", viewEngine);
  app.set("views", viewsDir);
  app.set("view engine", "html");

  app.locals.config = config;
  app.locals.store = store;

  // Health check endpoint (mounted before proxy HTTPS redirect).
  app.get("/healthz", (req, res) => {
    return res.status(200).json({ status: "ok", role: config.role });
  });

  // Security headers and per-request CSP nonce.
  app.use((req, res, next) => {
    const cspNonce = crypto.randomBytes(16).toString("base64url");
    res.locals.cspNonce = cspNonce;
    res.locals.role = config.role;
    res.locals.idpName = config.theme.name;
    res.locals.idpLogo = config.theme.logo;
    res.locals.code_source = config.codeSource;

    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains"
    );
    res.setHeader("Content-Security-Policy", buildCsp(cspNonce, "'none'"));
    return next();
  });

  // Enforce HTTPS when behind a reverse proxy.
  app.use((req, res, next) => {
    const forwardedProto = req.get("x-forwarded-proto");
    if (
      config.origin.startsWith("https://") &&
      forwardedProto &&
      forwardedProto.split(",")[0].trim().toLowerCase() !== "https"
    ) {
      return res.redirect(301, `${config.origin}${req.originalUrl}`);
    }
    return next();
  });

  app.use(express.json({ limit: "64kb" }));
  app.use(express.urlencoded({ extended: true, limit: "64kb" }));

  app.use(
    express.static(publicDir, {
      setHeaders: (res) => {
        res.setHeader("Access-Control-Allow-Origin", "*");
        res.setHeader("Access-Control-Allow-Methods", "GET");
      },
    })
  );

  app.use(
    session({
      secret: config.sessionSecret,
      resave: false,
      saveUninitialized: false,
      proxy: true,
      store: sessionStore,
      cookie: {
        httpOnly: true,
        secure: !config.isDevEnv,
        sameSite: config.isDevEnv ? "lax" : "none",
        maxAge: 24 * 60 * 60 * 1000,
      },
    })
  );

  const brandConfig = {
    background_color: config.theme.brandingBackgroundColor,
    color: config.theme.brandingColor,
    icons: [
      {
        url: `${config.origin}${config.theme.logo}`,
        size: config.theme.brandIconSize,
      },
    ],
  };

  // --- Well-known & FedCM discovery endpoints ---

  app.get("/.well-known/jwks.json", (req, res) => {
    res.setHeader("Cache-Control", "public, max-age=3600");
    res.setHeader("Access-Control-Allow-Origin", "*");
    return res.json(keyManager.getJwks());
  });

  app.get("/.well-known/web-identity", (req, res) => {
    return res.json({
      provider_urls: [`${config.origin}/fedcm.json`],
      accounts_endpoint: "/auth/accounts",
      login_url: "/login",
      privacy_policy_url: `${config.origin}/privacy_policy.html`,
      terms_of_service_url: `${config.origin}/terms_of_service.html`,
      account_management_url: `${config.origin}/home`,
    });
  });

  app.get("/fedcm.json", (req, res) => {
    return res.json({
      accounts_endpoint: "/auth/accounts",
      client_metadata_endpoint: "/auth/metadata",
      id_assertion_endpoint: "/auth/idtokens",
      disconnect_endpoint: "/auth/disconnect",
      login_url: "/login",
      supports_use_other_account: true,
      federations: ["https://fedcm-demo.example/federation"],
      branding: brandConfig,
    });
  });

  app.get("/fedcm-developer.json", (req, res) => {
    return res.json({
      accounts_endpoint: "/auth/accounts",
      client_metadata_endpoint: "/auth/metadata",
      id_assertion_endpoint: "/auth/idtokens",
      disconnect_endpoint: "/auth/disconnect",
      login_url: "/login",
      supports_use_other_account: true,
      account_label: "developer",
      branding: brandConfig,
    });
  });

  app.get("/fedcm-personal.json", (req, res) => {
    return res.json({
      accounts_endpoint: "/auth/accounts",
      client_metadata_endpoint: "/auth/metadata",
      id_assertion_endpoint: "/auth/idtokens",
      disconnect_endpoint: "/auth/disconnect",
      login_url: "/login",
      supports_use_other_account: true,
      account_label: "personal",
      branding: brandConfig,
    });
  });

  app.get("/fedcm-json-response.json", (req, res) => {
    return res.json({
      accounts_endpoint: "/auth/accounts",
      client_metadata_endpoint: "/auth/metadata",
      id_assertion_endpoint: "/auth/id-assertion-json-response",
      disconnect_endpoint: "/auth/disconnect",
      login_url: "/login",
      supports_use_other_account: true,
      branding: brandConfig,
    });
  });

  app.get("/fedcm-response-metric.json", (req, res) => {
    return res.json({
      accounts_endpoint: "/auth/accounts",
      client_metadata_endpoint: "/auth/metadata",
      id_assertion_endpoint: "/auth/idtokens",
      disconnect_endpoint: "/auth/disconnect",
      metrics_endpoint: "/auth/metrics",
      login_url: "/login",
      supports_use_other_account: true,
      branding: brandConfig,
    });
  });

  app.get("/client-metadata-static.json", (req, res) => {
    return res.json({
      terms_of_service_url: `${config.origin}/terms_of_service.html`,
      brand_icon_url: `${config.rpUrl}/rp-logo.png`,
      client_matches_top_frame_origin: true,
      icons: [
        {
          url: `${config.rpUrl}/rp-logo.png`,
          size: 40,
        },
      ],
    });
  });

  // --- Dynamic client scripts ---

  app.get("/fedcm.js", (req, res) => {
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Access-Control-Allow-Origin", "*");
    return res.render("fedcm.js.hbs", {
      layout: false,
      idp_origin: config.origin,
      idp1_origin: config.idp1Url,
      idp2_origin: config.idp2Url,
      rp_origin: config.rpUrl,
      is_idp2: config.role === "idp2",
    });
  });

  app.get("/client.js", (req, res) => {
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Access-Control-Allow-Origin", "*");
    return res.render("client.js.hbs", {
      layout: false,
      idp_origin: config.origin,
      rp_origin: config.rpUrl,
      idp1_origin: config.idp1Url,
      idp2_origin: config.idp2Url,
    });
  });

  // --- Web UI pages ---

  app.get("/", (req, res) => {
    const back = sanitizeBackUrl(req.query.back, config);

    if (req.session.username && req.session["signed-in"]) {
      return res.redirect(307, `/home?back=${encodeURIComponent(back)}`);
    }
    if (req.session.username) {
      return res.redirect(302, `/reauth?back=${encodeURIComponent(back)}`);
    }

    return res.render("index.html", {
      backURL: back,
    });
  });

  // Dedicated FedCM login_url: always renders the sign-in form so active-mode
  // hint mismatches, session mismatches, and "Use another account" popups can
  // switch accounts even when an IdP session already exists.
  app.get("/login", (req, res) => {
    const back = sanitizeBackUrl(req.query.back, config);
    const currentUsername =
      req.session.username && req.session["signed-in"]
        ? req.session.username
        : null;

    return res.render("index.html", {
      backURL: back,
      currentUsername,
    });
  });

  app.get("/reauth", (req, res) => {
    const username = req.session.username;
    if (!username) {
      return res.redirect(307, "/");
    }

    const back = sanitizeBackUrl(req.query.back, config);

    return res.render("reauth.html", {
      username,
      backURL: back,
      statuses: buildStatusOptions("signed_in"),
    });
  });

  app.get("/home", sessionCheck, (req, res) => {
    const user = res.locals.user;
    const back = sanitizeBackUrl(req.query.back, config);
    const currentStatus = user.status || "signed_in";
    const givenName = user.given_name || "Demo";
    const familyName = user.family_name || "User";

    return res.render("home.html", {
      username: req.session.username,
      account_id: user.id || "",
      account_name: `${givenName} ${familyName}`.trim(),
      account_email: user.email || user.username || "",
      approved_clients: Array.isArray(user.approved_clients)
        ? user.approved_clients
        : [],
      given_name: givenName,
      family_name: familyName,
      picture: user.picture || "",
      backURL: back,
      statuses: buildStatusOptions(currentStatus),
      demo_account: user.username === "demo@example.com",
    });
  });

  app.get("/authorization", sessionCheck, (req, res) => {
    const rawScope = typeof req.query.scope === "string" ? req.query.scope : "";
    const scopeKeys = rawScope
      .split(/[\s,]+/)
      .map((item) => item.trim())
      .filter(Boolean);

    const scopes =
      scopeKeys.length > 0
        ? scopeKeys.map((key) => ({
            key,
            description:
              SCOPE_DESCRIPTIONS[key.toLowerCase()] ||
              `Access requested permission: ${key}`,
          }))
        : [
            {
              key: "drive",
              description: SCOPE_DESCRIPTIONS.drive,
            },
            {
              key: "calendar",
              description: SCOPE_DESCRIPTIONS.calendar,
            },
          ];

    return res.render("authorization.html", {
      scopes,
      client_id:
        typeof req.query.client_id === "string" ? req.query.client_id : "",
    });
  });

  app.get("/error.html", (req, res) => {
    const rawType = typeof req.query.type === "string" ? req.query.type.trim() : "";
    const details = Object.hasOwn(ERROR_DETAILS, rawType)
      ? ERROR_DETAILS[rawType]
      : {
          title: "Authentication Error",
          description:
            "An error occurred during the FedCM authentication flow. Check your IdP account status and try again.",
          guidance: "",
        };

    return res.render("error.html", {
      errorType: rawType || "unknown_error",
      errorTitle: details.title,
      errorDescription: details.description,
      errorGuidance: details.guidance || "",
      rpUrl: config.rpUrl,
    });
  });

  app.get("/iframe", (req, res) => {
    const connectSrc =
      config.role === "idp2" ? `'self' ${config.idp1Url}` : "'self'";
    res.setHeader(
      "Content-Security-Policy",
      buildCsp(res.locals.cspNonce, config.rpUrl, connectSrc)
    );

    if (config.role === "idp2") {
      const nonce = crypto.randomBytes(16).toString("base64url");
      req.session.iframeNonce = {
        value: nonce,
        expiresAt: Date.now() + IFRAME_NONCE_TTL_MS,
      };
      return res.render("iframe-rp.html", {
        layout: false,
        nonce,
        rp_origin: config.rpUrl,
        idp1_origin: config.idp1Url,
        idp2_origin: config.idp2Url,
      });
    }

    return res.render("iframe-button.html", {
      layout: false,
      rp_origin: config.rpUrl,
      idp_origin: config.origin,
    });
  });

  app.get("/iframe-storage-access", (req, res) => {
    res.setHeader(
      "Content-Security-Policy",
      buildCsp(res.locals.cspNonce, config.rpUrl)
    );
    return res.render("iframe-storage-access.html", {
      layout: false,
      rp_origin: config.rpUrl,
      idp_origin: config.origin,
    });
  });

  // Embedded cross-origin iframe RP token verification endpoint (IdP 2 only).
  if (config.role === "idp2") {
    app.post("/verify", sameOriginCsrfCheck, async (req, res) => {
      const rawToken = req.body?.token;
      const storedNonce = req.session?.iframeNonce;
      // Single-use nonce: clear immediately before verification.
      if (req.session) {
        delete req.session.iframeNonce;
      }

      if (
        !storedNonce ||
        typeof storedNonce.value !== "string" ||
        Date.now() > storedNonce.expiresAt
      ) {
        return res
          .status(401)
          .json({ error: "Missing or expired session nonce." });
      }

      try {
        const payload = await keyManager.verifyIdp1Token(
          rawToken,
          storedNonce.value
        );
        const user = store.getOrCreateIframeUser({
          user_id: String(payload.sub || ""),
          username: String(payload.email || ""),
          name: String(payload.name || ""),
          picture: String(payload.picture || ""),
        });

        req.session.iframeUser = user;
        return res.status(200).json(user);
      } catch (err) {
        console.error("Iframe ID token verification failed:", err.message);
        return res.status(401).json({ error: "ID token verification failed." });
      }
    });
  }

  // --- Auth API routes ---

  app.use("/auth", createAuthRouter({ config, store, keyManager }));

  // Cross-site Clear-Site-Data helper restricted to RP_URL.
  app.get("/clear-site-data", (req, res) => {
    res.setHeader("Access-Control-Allow-Origin", config.rpUrl);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Clear-Site-Data", '"*"');
    return res.status(200).end();
  });

  // --- 404 & Error handling ---

  app.use((req, res) => {
    if (
      req.path.startsWith("/auth/") ||
      req.path.startsWith("/.well-known/") ||
      (req.accepts("json") && !req.accepts("html"))
    ) {
      return res.status(404).json({ error: "Not found" });
    }
    return res.status(404).render("error.html", {
      errorType: "not_found",
      errorTitle: "Page Not Found",
      errorDescription: "The requested page does not exist on this Identity Provider.",
    });
  });

  app.use((err, req, res, _next) => {
    const status =
      typeof err.status === "number" && err.status >= 400 && err.status < 600
        ? err.status
        : 500;
    if (status >= 500) {
      console.error("Unhandled server error:", err);
    }
    const message =
      err.expose || status < 500 ? err.message : "Internal server error";

    if (
      req.path.startsWith("/auth/") ||
      req.path.startsWith("/.well-known/") ||
      (req.accepts("json") && !req.accepts("html"))
    ) {
      return res.status(status).json({ error: message });
    }
    return res.status(status).render("error.html", {
      errorType: "server_error",
      errorTitle: status >= 500 ? "Server Error" : "Request Error",
      errorDescription: message,
    });
  });

  return app;
}

function loadLocalEnvFiles() {
  const candidates = [
    path.join(__dirname, ".env"),
    path.join(__dirname, "..", ".env"),
  ];
  for (const filePath of candidates) {
    if (fs.existsSync(filePath)) {
      process.loadEnvFile(filePath);
    }
  }
}

if (require.main === module) {
  loadLocalEnvFiles();

  let app;
  try {
    app = createApp(process.env);
  } catch (err) {
    console.error(`[STARTUP ERROR] ${err.message}`);
    process.exit(1);
  }

  const { port, host, role, origin } = app.locals.config;
  const server = app.listen(port, host, () => {
    console.log(
      `FedCM IdP (${role}) listening on http://${host}:${server.address().port} (${origin})`
    );
  });

  const shutdown = (signal) => {
    console.log(`Received ${signal}, shutting down gracefully...`);
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => {
      console.error("Forced shutdown after timeout.");
      process.exit(1);
    }, 10000).unref();
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

module.exports = { createApp };
