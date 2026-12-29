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

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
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
  isValidPictureUrl,
  sameOriginCsrfCheck,
  createSessionMiddleware,
} = require("./libs/common");
const { createAuthRouter } = require("./libs/auth");
const { createCompressionMiddleware } = require("./libs/compression");

const IFRAME_NONCE_TTL_MS = 10 * 60 * 1000;
const IFRAME_NONCE_MAX_AGE_S = Math.floor(IFRAME_NONCE_TTL_MS / 1000);
const MAX_IFRAME_NONCES = 5000;
const COMPRESSIBLE_STATIC_EXTS = new Set([
  ".css",
  ".html",
  ".js",
  ".json",
  ".mjs",
  ".svg",
  ".txt",
  ".xml",
]);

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

function buildCsp(
  cspNonce,
  frameAncestors,
  { connectSrc = "'self'", isDevEnv = false } = {},
) {
  const imgSrc = isDevEnv
    ? "img-src 'self' https: http://localhost:* http://127.0.0.1:*"
    : "img-src 'self' https:";
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${cspNonce}'`,
    "style-src 'self'",
    imgSrc,
    `connect-src ${connectSrc}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    `frame-ancestors ${frameAncestors}`,
    "require-trusted-types-for 'script'",
    "trusted-types 'none'",
  ].join("; ");
}

function getCookieValue(cookieHeader, name) {
  if (typeof cookieHeader !== "string" || !cookieHeader) {
    return null;
  }
  for (const part of cookieHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    if (part.slice(0, eqIdx).trim() === name) {
      return part.slice(eqIdx + 1).trim();
    }
  }
  return null;
}

function createApp(env = process.env) {
  const config = loadConfig(env);
  const store = createUserStore(config.role);
  const keyManager = createKeyManager(config);
  const sessionStore = new MemorySessionStore();
  const { sessionCheck } = createSessionMiddleware(store, config);
  const iframeNonces = new Map();

  const issueIframeNonce = () => {
    const now = Date.now();
    if (iframeNonces.size >= MAX_IFRAME_NONCES) {
      for (const [id, entry] of iframeNonces) {
        if (entry.expiresAt <= now) {
          iframeNonces.delete(id);
        }
      }
      while (iframeNonces.size >= MAX_IFRAME_NONCES) {
        const oldestId = iframeNonces.keys().next().value;
        iframeNonces.delete(oldestId);
      }
    }
    const nonceId = crypto.randomBytes(16).toString("base64url");
    const value = crypto.randomBytes(16).toString("base64url");
    iframeNonces.set(nonceId, {
      value,
      expiresAt: now + IFRAME_NONCE_TTL_MS,
    });
    return { nonceId, value };
  };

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

  // Health check endpoints (mounted before proxy HTTPS redirect).
  app.get(["/healthz", "/health"], (req, res) => {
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
      "max-age=31536000; includeSubDomains",
    );
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    res.setHeader(
      "Permissions-Policy",
      "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
    );
    res.setHeader(
      "Content-Security-Policy",
      buildCsp(cspNonce, "'none'", { isDevEnv: config.isDevEnv }),
    );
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

  app.use(createCompressionMiddleware());
  app.use(express.json({ limit: "64kb" }));
  app.use(express.urlencoded({ extended: true, limit: "64kb" }));

  app.use(
    express.static(publicDir, {
      cacheControl: false,
      setHeaders: (res, filePath) => {
        res.setHeader("Access-Control-Allow-Origin", "*");
        res.setHeader("Access-Control-Allow-Methods", "GET");
        res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
        res.setHeader(
          "Cache-Control",
          "public, max-age=3600, stale-while-revalidate=86400",
        );
        if (
          COMPRESSIBLE_STATIC_EXTS.has(path.extname(filePath).toLowerCase())
        ) {
          res.vary("Accept-Encoding");
        }
      },
    }),
  );

  app.use(
    session({
      name: config.sessionCookieName,
      secret: config.sessionSecret,
      resave: false,
      saveUninitialized: false,
      proxy: true,
      store: sessionStore,
      cookie: {
        path: "/",
        httpOnly: true,
        secure: config.useSecureCookies,
        sameSite: config.useSecureCookies ? "none" : "lax",
        maxAge: 24 * 60 * 60 * 1000,
      },
    }),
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
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    return res.json(keyManager.getJwks());
  });

  app.get("/.well-known/web-identity", (req, res) => {
    res.setHeader("Cache-Control", "public, max-age=300");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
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
    res.setHeader("Cache-Control", "public, max-age=300");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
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
    res.setHeader("Cache-Control", "public, max-age=300");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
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
    res.setHeader("Cache-Control", "public, max-age=300");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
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
    res.setHeader("Cache-Control", "public, max-age=300");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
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
    res.setHeader("Cache-Control", "public, max-age=300");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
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

  // --- Dynamic client scripts ---

  app.get("/fedcm.js", (req, res) => {
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    res.setHeader(
      "Cache-Control",
      "public, max-age=3600, stale-while-revalidate=86400",
    );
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
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    res.setHeader(
      "Cache-Control",
      "public, max-age=3600, stale-while-revalidate=86400",
    );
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
    res.setHeader("Cache-Control", "no-store");
    const back = sanitizeBackUrl(req.query.back, config);

    if (req.session.username && req.session["signed-in"]) {
      return res.redirect(307, `/home?back=${encodeURIComponent(back)}`);
    }
    if (req.session.username) {
      return res.redirect(302, `/reauth?back=${encodeURIComponent(back)}`);
    }

    return res.render("index.html", {
      pageTitle: "Sign in",
    });
  });

  // Dedicated FedCM login_url: always renders the sign-in form so active-mode
  // hint mismatches, session mismatches, and "Use another account" popups can
  // switch accounts even when an IdP session already exists.
  app.get("/login", (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const currentUsername =
      req.session.username && req.session["signed-in"]
        ? req.session.username
        : null;

    return res.render("index.html", {
      pageTitle: "Sign in",
      currentUsername,
    });
  });

  app.get("/reauth", (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const username = req.session.username;
    if (!username) {
      return res.redirect(307, "/");
    }

    const back = sanitizeBackUrl(req.query.back, config);

    return res.render("reauth.html", {
      pageTitle: "Enter Password",
      username,
      encodedBackURL: encodeURIComponent(back),
      statuses: buildStatusOptions("signed_in"),
    });
  });

  app.get("/home", sessionCheck, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const user = res.locals.user;
    const back = sanitizeBackUrl(req.query.back, config);
    const currentStatus = user.status || "signed_in";
    const givenName = user.given_name || "Demo";
    const familyName = user.family_name || "User";

    return res.render("home.html", {
      pageTitle: "Account Settings",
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
      encodedBackURL: encodeURIComponent(back),
      statuses: buildStatusOptions(currentStatus),
      demo_account: user.username === "demo@example.com",
    });
  });

  app.get("/authorization", sessionCheck, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const tx = typeof req.query.tx === "string" ? req.query.tx.trim() : "";
    const pending = req.session?.pendingContinuations;
    const record =
      tx && pending && typeof pending === "object" && Object.hasOwn(pending, tx)
        ? pending[tx]
        : null;

    const isExpired =
      !record ||
      typeof record !== "object" ||
      typeof record.expiresAt !== "number" ||
      Date.now() > record.expiresAt;

    if (
      isExpired ||
      typeof record.clientId !== "string" ||
      !config.allowedOrigins.has(record.clientId) ||
      typeof record.scope !== "string" ||
      record.scope.trim().length === 0
    ) {
      if (tx && pending && Object.hasOwn(pending, tx)) {
        delete pending[tx];
      }
      return res.status(400).render("error.html", {
        pageTitle: "Authorization Expired",
        errorType: "invalid_request",
        errorTitle: "Authorization Request Invalid or Expired",
        errorDescription:
          "This authorization transaction is missing, expired, or has already been used.",
        errorGuidance:
          "Close this window and start the FedCM authorization flow again from the Relying Party.",
        rpUrl: config.rpUrl,
      });
    }

    const scopeKeys = record.scope
      .split(/[\s,]+/)
      .map((item) => item.trim())
      .filter(Boolean);

    const scopes = scopeKeys.map((key) => {
      const lower = key.toLowerCase();
      return {
        key,
        description: Object.hasOwn(SCOPE_DESCRIPTIONS, lower)
          ? SCOPE_DESCRIPTIONS[lower]
          : `Access requested permission: ${key}`,
      };
    });

    return res.render("authorization.html", {
      pageTitle: "Authorize Access",
      scopes,
      client_id: record.clientId,
      tx,
    });
  });

  app.get("/error.html", (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const rawType =
      typeof req.query.type === "string" ? req.query.type.trim() : "";
    const details = Object.hasOwn(ERROR_DETAILS, rawType)
      ? ERROR_DETAILS[rawType]
      : {
          title: "Authentication Error",
          description:
            "An error occurred during the FedCM authentication flow. Check your IdP account status and try again.",
          guidance: "",
        };

    return res.render("error.html", {
      pageTitle: details.title,
      errorType: rawType || "unknown_error",
      errorTitle: details.title,
      errorDescription: details.description,
      errorGuidance: details.guidance || "",
      rpUrl: config.rpUrl,
    });
  });

  app.get("/iframe", (req, res) => {
    res.removeHeader("X-Frame-Options");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    res.setHeader("Cache-Control", "no-store");
    const connectSrc =
      config.role === "idp2" ? `'self' ${config.idp1Url}` : "'self'";
    res.setHeader(
      "Content-Security-Policy",
      buildCsp(res.locals.cspNonce, config.rpUrl, {
        connectSrc,
        isDevEnv: config.isDevEnv,
      }),
    );

    if (config.role === "idp2") {
      const { nonceId, value: nonce } = issueIframeNonce();
      const cookieHeader = config.useSecureCookies
        ? `${config.iframeNonceCookieName}=${nonceId}; Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=${IFRAME_NONCE_MAX_AGE_S}`
        : `${config.iframeNonceCookieName}=${nonceId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${IFRAME_NONCE_MAX_AGE_S}`;
      res.append("Set-Cookie", cookieHeader);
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
    res.removeHeader("X-Frame-Options");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader(
      "Content-Security-Policy",
      buildCsp(res.locals.cspNonce, config.rpUrl, {
        isDevEnv: config.isDevEnv,
      }),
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
      res.setHeader("Cache-Control", "no-store");
      const rawToken = req.body?.token;
      const nonceId = getCookieValue(
        req.headers.cookie,
        config.iframeNonceCookieName,
      );
      // Single-use nonce: synchronously look up and delete before awaiting verification.
      const storedNonce = nonceId ? iframeNonces.get(nonceId) : null;
      if (nonceId) {
        iframeNonces.delete(nonceId);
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
          storedNonce.value,
        );
        const rawPicture =
          typeof payload.picture === "string" ? payload.picture : "";
        const safePicture = isValidPictureUrl(rawPicture, config.isDevEnv)
          ? rawPicture
          : "";
        const user = store.getOrCreateIframeUser({
          user_id: String(payload.sub || ""),
          username: String(payload.email || ""),
          name: String(payload.name || ""),
          picture: safePicture,
        });

        return res.status(200).json(user);
      } catch (err) {
        console.error("Iframe ID token verification failed:", err.message);
        return res.status(401).json({ error: "ID token verification failed." });
      }
    });
  }

  // --- Auth API routes ---

  app.use("/auth", createAuthRouter({ config, store, keyManager }));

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
      pageTitle: "Page Not Found",
      errorType: "not_found",
      errorTitle: "Page Not Found",
      errorDescription:
        "The requested page does not exist on this Identity Provider.",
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
    const errorTitle = status >= 500 ? "Server Error" : "Request Error";
    return res.status(status).render("error.html", {
      pageTitle: errorTitle,
      errorType: "server_error",
      errorTitle,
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
      `FedCM IdP (${role}) listening on http://${host}:${server.address().port} (${origin})`,
    );
  });

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    console.log(`Received ${signal}, shutting down gracefully...`);
    server.close(() => {
      process.exit(0);
    });
    server.closeIdleConnections?.();
    setTimeout(() => {
      console.error("Forced shutdown after timeout.");
      process.exit(1);
    }, 10000).unref();
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

module.exports = { createApp };
