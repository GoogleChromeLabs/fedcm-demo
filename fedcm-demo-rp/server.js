/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * NOTE: This is not an officially supported Google product
 */

const crypto = require("node:crypto");
const path = require("node:path");
const express = require("express");
const session = require("express-session");
const { createRemoteJWKSet, decodeJwt, jwtVerify } = require("jose");
const { createCompression } = require("./libs/compression");
const { createViewEngine } = require("./libs/views");
const {
  MemorySessionStore,
  UserStore,
  csrfCheck,
  createSessionCheck,
  getSafeRedirectPath,
  securityHeaders,
} = require("./libs/common");

const NONCE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const SESSION_MAX_AGE_MS = 60 * 60 * 1000; // 1 hour
const DEFAULT_CODE_SOURCE = "https://github.com/GoogleChromeLabs/fedcm-demo";
const ALLOWED_DISCLOSURE_FIELDS = new Set([
  "name",
  "email",
  "picture",
  "username",
  "tel",
]);

function sanitizeDisclosureShownFor(raw) {
  const candidates = Array.isArray(raw)
    ? raw.flatMap((entry) =>
        typeof entry === "string" ? entry.split(",") : [],
      )
    : typeof raw === "string"
      ? raw.split(",")
      : [];
  const allowed = candidates
    .map((field) => field.trim())
    .filter((field) => ALLOWED_DISCLOSURE_FIELDS.has(field));
  return [...new Set(allowed)].slice(0, ALLOWED_DISCLOSURE_FIELDS.size);
}

function normalizeOrigin(raw, envName) {
  if (!raw || typeof raw !== "string") return "";
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`Invalid URL for ${envName}: ${raw}`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`Invalid URL scheme for ${envName}: ${raw}`);
  }
  return url.origin;
}

function normalizeHttpUrl(raw, envName) {
  if (!raw || typeof raw !== "string") {
    throw new Error(`Invalid URL for ${envName}: ${raw}`);
  }
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`Invalid URL for ${envName}: ${raw}`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`Invalid URL scheme for ${envName}: ${raw}`);
  }
  return url.toString();
}

function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const aBuf = Buffer.from(a, "utf8");
  const bBuf = Buffer.from(b, "utf8");
  return aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf);
}

const saveSession = (req) =>
  new Promise((resolve, reject) =>
    req.session.save((err) => (err ? reject(err) : resolve())),
  );

const regenerateSession = (req) =>
  new Promise((resolve, reject) =>
    req.session.regenerate((err) => (err ? reject(err) : resolve())),
  );

function issueNonce(req) {
  const value = crypto.randomBytes(16).toString("base64url");
  req.session.nonce = {
    value,
    expiresAt: Date.now() + NONCE_TTL_MS,
  };
  return value;
}

function createApp(options = {}) {
  const rpUrl = normalizeOrigin(options.rpUrl ?? process.env.RP_URL, "RP_URL");
  const idp1Url = normalizeOrigin(
    options.idp1Url ?? process.env.IDP1_URL,
    "IDP1_URL",
  );
  const idp2Url = normalizeOrigin(
    options.idp2Url ?? process.env.IDP2_URL,
    "IDP2_URL",
  );

  const missing = [];
  if (!rpUrl) missing.push("RP_URL");
  if (!idp1Url) missing.push("IDP1_URL");
  if (!idp2Url) missing.push("IDP2_URL");
  if (missing.length > 0) {
    throw new Error(
      `Missing required environment variable(s): ${missing.join(", ")}`,
    );
  }

  const rawCodeSource =
    options.codeSource !== undefined
      ? options.codeSource
      : process.env.CODE_SOURCE || DEFAULT_CODE_SOURCE;
  const codeSource = normalizeHttpUrl(rawCodeSource, "CODE_SOURCE");
  const idp1JwksUrl =
    options.idp1JwksUrl ??
    process.env.IDP1_JWKS_URL ??
    `${idp1Url}/.well-known/jwks.json`;
  const idp2JwksUrl =
    options.idp2JwksUrl ??
    process.env.IDP2_JWKS_URL ??
    `${idp2Url}/.well-known/jwks.json`;
  const cookieSecure = options.cookieSecure ?? rpUrl.startsWith("https:");
  const sessionCookieName = cookieSecure
    ? "__Host-fedcm-rp.sid"
    : "fedcm-rp.sid";

  // Remote JWK sets for ES256 ID token verification against each allowed IdP.
  const jwksByIssuer = new Map([
    [idp1Url, createRemoteJWKSet(new URL(idp1JwksUrl))],
    [idp2Url, createRemoteJWKSet(new URL(idp2JwksUrl))],
  ]);

  // Synchronous atomic replay guard (defense-in-depth alongside immediate session.save()).
  const consumedNonces = new Map();
  const MAX_CONSUMED_NONCES = 2000;
  function claimNonceOnce(nonceKey, expiresAt) {
    const now = Date.now();
    if (consumedNonces.has(nonceKey)) {
      return false;
    }
    if (consumedNonces.size >= MAX_CONSUMED_NONCES) {
      for (const [k, exp] of consumedNonces) {
        if (exp <= now) consumedNonces.delete(k);
      }
      if (consumedNonces.size >= MAX_CONSUMED_NONCES) {
        consumedNonces.delete(consumedNonces.keys().next().value);
      }
    }
    consumedNonces.set(nonceKey, expiresAt);
    return true;
  }

  const userStore = new UserStore(1000);
  const sessionStore = new MemorySessionStore({
    maxSessions: 2000,
    defaultTtlMs: SESSION_MAX_AGE_MS,
  });
  const sessionCheck = createSessionCheck(userStore);

  const app = express();
  const viewsDir = path.join(__dirname, "views");

  app.set("trust proxy", 1);
  app.disable("x-powered-by");
  app.engine("html", createViewEngine(viewsDir));
  app.set("view engine", "html");
  app.set("views", viewsDir);

  app.use(securityHeaders({ idp1Url, idp2Url }));

  // Health check endpoints (mounted before proxy HTTPS redirect).
  const healthHandler = (_req, res) => {
    res.status(200).json({ status: "ok" });
  };
  app.get("/healthz", healthHandler);
  app.get("/health", healthHandler);

  // Enforce HTTPS when behind a reverse proxy.
  app.use((req, res, next) => {
    const forwardedProto = req.get("x-forwarded-proto");
    if (
      rpUrl.startsWith("https:") &&
      forwardedProto &&
      forwardedProto.split(",")[0].trim().toLowerCase() === "http"
    ) {
      const targetPath = req.originalUrl.startsWith("/")
        ? req.originalUrl
        : "/";
      return res.redirect(301, `${rpUrl}${targetPath}`);
    }
    return next();
  });

  app.use(createCompression());
  app.use(express.json({ limit: "64kb" }));
  app.use(
    express.static(path.join(__dirname, "public"), {
      setHeaders: (res, filePath) => {
        res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
        res.setHeader(
          "Cache-Control",
          "public, max-age=3600, stale-while-revalidate=86400",
        );
        if (/\.(?:css|html|js|json|svg)$/i.test(filePath)) {
          res.vary("Accept-Encoding");
        }
      },
    }),
  );
  app.use(
    session({
      name: sessionCookieName,
      // DEMO ONLY: set SESSION_SECRET in production so sessions survive restarts.
      secret:
        options.sessionSecret ||
        process.env.SESSION_SECRET ||
        crypto.randomBytes(32).toString("hex"),
      store: sessionStore,
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        secure: cookieSecure,
        sameSite: "lax",
        path: "/",
        maxAge: SESSION_MAX_AGE_MS,
      },
    }),
  );

  const baseLocals = () => ({
    client_id: rpUrl,
    idp_origin: idp1Url,
    idp2_origin: idp2Url,
    code_source: codeSource,
  });

  const noStore = (_req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    return next();
  };

  const renderDemo = (res, view, locals) => {
    res.setHeader("Cache-Control", "private, no-cache");
    return res.render(view, {
      ...baseLocals(),
      ...locals,
    });
  };

  app.post("/verify", noStore, csrfCheck, async (req, res) => {
    const { token: raw_token, multi_idp } = req.body || {};

    const storedNonce = req.session.nonce;
    // Immediately invalidate the nonce and persist before any async JWKS/JWT work
    // to prevent concurrent one-time nonce replay (TOCTOU).
    delete req.session.nonce;

    if (
      !storedNonce ||
      typeof storedNonce.value !== "string" ||
      typeof storedNonce.expiresAt !== "number" ||
      storedNonce.expiresAt <= Date.now()
    ) {
      await saveSession(req);
      return res.status(401).json({ error: "Missing or expired nonce." });
    }

    const expectedNonce = storedNonce.value;
    if (
      !claimNonceOnce(
        `${req.sessionID}|${expectedNonce}`,
        storedNonce.expiresAt,
      )
    ) {
      await saveSession(req);
      return res.status(401).json({ error: "Missing or expired nonce." });
    }
    await saveSession(req);

    try {
      // Extract the signed JWT string. For structured JSON assertion responses,
      // never trust unsigned fields like raw_token.user_info; always read user
      // claims exclusively from the cryptographically verified JWT payload.
      let jwtString;
      if (typeof raw_token === "object" && raw_token !== null) {
        jwtString = raw_token.id_token || raw_token.access_token;
      } else {
        jwtString = raw_token;
      }

      if (typeof jwtString !== "string" || jwtString.trim() === "") {
        return res.status(400).json({ error: "Missing token." });
      }

      const validIssuers = multi_idp ? [idp1Url, idp2Url] : [idp1Url];

      // Inspect the unverified `iss` claim ONLY to choose which allowed IdP's
      // remote JWKS to verify the signature against.
      const unverified = decodeJwt(jwtString);
      const jwks =
        typeof unverified.iss === "string" &&
        validIssuers.includes(unverified.iss)
          ? jwksByIssuer.get(unverified.iss)
          : null;

      if (!jwks) {
        return res.status(401).json({ error: "Untrusted token issuer." });
      }

      const { payload } = await jwtVerify(jwtString, jwks, {
        issuer: validIssuers,
        audience: rpUrl,
        algorithms: ["ES256"],
        requiredClaims: ["exp"],
      });

      if (!timingSafeStringEqual(payload.nonce, expectedNonce)) {
        return res.status(401).json({ error: "Invalid token nonce." });
      }

      if (typeof payload.sub !== "string" || !payload.sub) {
        return res.status(401).json({ error: "Missing token subject." });
      }

      const user = userStore.upsert({
        iss: payload.iss,
        sub: payload.sub,
        email: typeof payload.email === "string" ? payload.email : "",
        name: typeof payload.name === "string" ? payload.name : "",
        picture: typeof payload.picture === "string" ? payload.picture : "",
      });

      // Regenerate session ID on authentication to prevent session fixation.
      await regenerateSession(req);
      req.session.user_id = user.user_id;

      const responseBody = {
        user_id: user.user_id,
        sub: user.sub,
        iss: user.iss,
        username: user.username,
        email: user.email,
        name: user.name,
        picture: user.picture,
      };
      if (
        payload.fedcm_meta &&
        typeof payload.fedcm_meta === "object" &&
        !Array.isArray(payload.fedcm_meta)
      ) {
        responseBody.fedcm_meta = {
          is_auto_selected: Boolean(payload.fedcm_meta.is_auto_selected),
          disclosure_shown_for: sanitizeDisclosureShownFor(
            payload.fedcm_meta.disclosure_shown_for,
          ),
        };
      }

      return res.status(200).json(responseBody);
    } catch (err) {
      console.error("ID token verification failed:", err.message);
      return res.status(401).json({ error: "ID token verification failed." });
    }
  });

  app.get("/signout", noStore, (req, res) => {
    res.vary("Sec-Fetch-Dest");
    res.vary("Sec-Fetch-Mode");
    res.vary("Sec-Fetch-Site");

    const fetchSite = req.header("sec-fetch-site");
    const fetchMode = req.header("sec-fetch-mode");
    // Enforce Fetch Metadata resource isolation. Note: browsers always pair
    // Sec-Fetch-Site with Sec-Fetch-Mode, whereas Node's fetch/undici sends
    // `sec-fetch-mode: cors` without Sec-Fetch-Site.
    if (
      (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") ||
      (fetchSite && fetchMode && fetchMode !== "navigate") ||
      (fetchMode && fetchMode !== "navigate" && fetchMode !== "cors")
    ) {
      if (
        req.header("X-Requested-With") === "XMLHttpRequest" ||
        !req.accepts("html")
      ) {
        return res.status(403).json({ error: "Cross-site signout rejected." });
      }
      return res.status(403).type("text/plain").send("Forbidden");
    }

    const back = getSafeRedirectPath(req.query.back || req.query.redirect);
    req.session.destroy((err) => {
      if (err) {
        console.error("Failed to destroy session:", err);
      }
      res.clearCookie(sessionCookieName, {
        httpOnly: true,
        secure: cookieSecure,
        sameSite: "lax",
        path: "/",
      });
      res.redirect(303, back);
    });
  });

  app.get("/home", noStore, sessionCheck, (_req, res) => {
    const user = res.locals.user;
    res.render("home.html", {
      ...baseLocals(),
      title: "Home | FedCM RP Demo",
      description: "Authenticated FedCM Relying Party home page",
      user_id: user.user_id,
      sub: user.sub,
      iss: user.iss,
      username: user.username,
      email: user.email,
      name: user.name,
      picture: user.picture,
    });
  });

  app.get("/", (req, res) => {
    renderDemo(res, "index.html", {
      title: "Passive Mode | FedCM RP Demo",
      description: "FedCM Relying Party demo in passive mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/menu", (_req, res) => {
    renderDemo(res, "menu.html", {
      title: "Menu | FedCM RP Demo",
      header_title: "Menu",
      description: "All FedCM Relying Party feature demos",
    });
  });

  app.get("/active-mode", (req, res) => {
    renderDemo(res, "active-mode.html", {
      title: "Active Mode | FedCM RP Demo",
      description: "FedCM Relying Party demo in active mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/multi-idp", (req, res) => {
    renderDemo(res, "multi-idp-passive.html", {
      title: "Multiple Identity Providers (Passive) | FedCM RP Demo",
      description:
        "FedCM Relying Party demo with multiple IdPs in passive mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/multi-idp-active", (req, res) => {
    renderDemo(res, "multi-idp-active.html", {
      title: "Multiple Identity Providers (Active) | FedCM RP Demo",
      description: "FedCM Relying Party demo with multiple IdPs in active mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/domain-hint", (req, res) => {
    renderDemo(res, "domain-hint.html", {
      title: "Domain Hint (Active) | FedCM RP Demo",
      description: "FedCM Domain Hint demo in active mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/domain-hint-passive", (req, res) => {
    renderDemo(res, "domain-hint-passive.html", {
      title: "Domain Hint (Passive) | FedCM RP Demo",
      description: "FedCM Domain Hint demo in passive mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/account-labels", (req, res) => {
    renderDemo(res, "account-labels.html", {
      title: "Custom Account Labels | FedCM RP Demo",
      description: "FedCM custom account labels and multiple config URLs demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/login-hint", (req, res) => {
    renderDemo(res, "login-hint.html", {
      title: "Login Hint | FedCM RP Demo",
      description: "FedCM Login Hint demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/context", (req, res) => {
    renderDemo(res, "context.html", {
      title: "RP Context Strings | FedCM RP Demo",
      description: "FedCM RP context strings demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/auto-reauthn", (req, res) => {
    renderDemo(res, "auto-reauthn.html", {
      title: "Auto-Reauthentication & Mediation Modes | FedCM RP Demo",
      description: "FedCM Auto-Reauthentication and mediation modes demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/alternative-fields", (req, res) => {
    renderDemo(res, "alternative-fields.html", {
      title: "Alternative Fields | FedCM RP Demo",
      description: "FedCM Alternative Fields demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/authorization", (req, res) => {
    renderDemo(res, "authorization.html", {
      title: "Authorization (Continuation API) | FedCM RP Demo",
      description: "FedCM Continuation API authorization demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/iframe", (_req, res) => {
    renderDemo(res, "iframe.html", {
      title: "Cross-Origin Iframe | FedCM RP Demo",
      description: "FedCM called from a cross-origin iframe",
    });
  });

  app.get("/storage-access", (req, res) => {
    renderDemo(res, "storage-access.html", {
      title: "Storage Access API | FedCM RP Demo",
      description: "FedCM integration with the Storage Access API",
      nonce: issueNonce(req),
    });
  });

  app.get("/button", (req, res) => {
    renderDemo(res, "button.html", {
      title: "Personalized Sign-In Button | FedCM RP Demo",
      description: "FedCM personalized sign-in button using getUserInfo()",
      nonce: issueNonce(req),
    });
  });

  app.get("/json-response", (req, res) => {
    renderDemo(res, "json-response.html", {
      title: "JSON Response in ID Assertion | FedCM RP Demo",
      description: "FedCM structured JSON ID assertion response demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/fedcm-from-autofill", (req, res) => {
    renderDemo(res, "fedcm-from-autofill.html", {
      title: "FedCM from Autofill | FedCM RP Demo",
      description: "FedCM conditional mediation from autofill demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/metrics", (req, res) => {
    renderDemo(res, "metrics.html", {
      title: "Metrics Endpoint | FedCM RP Demo",
      description: "FedCM Metrics Endpoint demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/error-api", (req, res) => {
    renderDemo(res, "error-api.html", {
      title: "Error API | FedCM RP Demo",
      description: "FedCM Error API and IdentityCredentialError.error demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/idp-links", (req, res) => {
    renderDemo(res, "idp-links.html", {
      title: "IdP Links | FedCM RP Demo",
      description: "FedCM IdP Links disclosure UI demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/idp-registration", (req, res) => {
    renderDemo(res, "idp-registration.html", {
      title: "IdP Registration API | FedCM RP Demo",
      description: "FedCM IdP Registration API open federation demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/lightweight", (req, res) => {
    renderDemo(res, "lightweight.html", {
      title: "Lightweight FedCM (Accounts Push) | FedCM RP Demo",
      description: "FedCM Lightweight Mode accounts push demo",
      nonce: issueNonce(req),
    });
  });

  // 404 handler
  app.use((req, res) => {
    if (
      req.header("X-Requested-With") === "XMLHttpRequest" ||
      !req.accepts("html")
    ) {
      return res.status(404).json({ error: "Not found." });
    }
    return res.status(404).type("text/plain").send("Not found");
  });

  // Express 5 error handler
  app.use((err, req, res, _next) => {
    const rawStatus =
      typeof err.status === "number"
        ? err.status
        : typeof err.statusCode === "number"
          ? err.statusCode
          : 500;
    const status =
      Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus <= 599
        ? rawStatus
        : 500;
    if (status >= 500) {
      console.error("Unhandled request error:", err);
    }
    const message =
      status >= 500
        ? "Internal server error."
        : err.message || "Request error.";
    if (
      req.header("X-Requested-With") === "XMLHttpRequest" ||
      !req.accepts("html")
    ) {
      return res.status(status).json({ error: message });
    }
    return res.status(status).type("text/plain").send(message);
  });

  return app;
}

if (require.main === module) {
  const app = createApp();
  const port = Number(process.env.RP_PORT || process.env.PORT || 8080);
  const host = process.env.HOST || "0.0.0.0";
  const server = app.listen(port, host, () => {
    console.log(
      `FedCM RP demo listening on http://${host}:${server.address().port}`,
    );
  });

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}, shutting down gracefully...`);
    server.close((err) => {
      if (err) {
        console.error("Error closing server:", err);
        process.exit(1);
      }
      process.exit(0);
    });
    server.closeIdleConnections?.();
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

module.exports = { createApp };
