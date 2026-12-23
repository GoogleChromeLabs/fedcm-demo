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

const crypto = require("crypto");
const path = require("path");
const express = require("express");
const session = require("express-session");
const { createRemoteJWKSet, decodeJwt, jwtVerify } = require("jose");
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
        typeof entry === "string" ? entry.split(",") : []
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

const saveSession = (req) =>
  new Promise((resolve, reject) =>
    req.session.save((err) => (err ? reject(err) : resolve()))
  );

const regenerateSession = (req) =>
  new Promise((resolve, reject) =>
    req.session.regenerate((err) => (err ? reject(err) : resolve()))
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
    "IDP1_URL"
  );
  const idp2Url = normalizeOrigin(
    options.idp2Url ?? process.env.IDP2_URL,
    "IDP2_URL"
  );

  const missing = [];
  if (!rpUrl) missing.push("RP_URL");
  if (!idp1Url) missing.push("IDP1_URL");
  if (!idp2Url) missing.push("IDP2_URL");
  if (missing.length > 0) {
    throw new Error(
      `Missing required environment variable(s): ${missing.join(", ")}`
    );
  }

  const codeSource =
    options.codeSource ?? process.env.CODE_SOURCE ?? DEFAULT_CODE_SOURCE;
  const idp1JwksUrl =
    options.idp1JwksUrl ??
    process.env.IDP1_JWKS_URL ??
    `${idp1Url}/.well-known/jwks.json`;
  const idp2JwksUrl =
    options.idp2JwksUrl ??
    process.env.IDP2_JWKS_URL ??
    `${idp2Url}/.well-known/jwks.json`;
  const cookieSecure = options.cookieSecure ?? rpUrl.startsWith("https:");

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
  app.use(express.json());
  app.use(express.static(path.join(__dirname, "public")));
  app.use(
    session({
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
        maxAge: SESSION_MAX_AGE_MS,
      },
    })
  );

  const baseLocals = () => ({
    client_id: rpUrl,
    idp_origin: idp1Url,
    idp2_origin: idp2Url,
    code_source: codeSource,
  });

  app.get("/healthz", (_req, res) => {
    res.status(200).json({ status: "ok" });
  });

  app.post("/verify", csrfCheck, async (req, res) => {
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
    if (!claimNonceOnce(`${req.sessionID}|${expectedNonce}`, storedNonce.expiresAt)) {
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

      if (
        typeof payload.nonce !== "string" ||
        payload.nonce !== expectedNonce
      ) {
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
      req.session.username = user.username;
      req.session.name = user.name;
      req.session.picture = user.picture;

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
            payload.fedcm_meta.disclosure_shown_for
          ),
        };
      }

      return res.status(200).json(responseBody);
    } catch (err) {
      console.error("ID token verification failed:", err.message);
      return res.status(401).json({ error: "ID token verification failed." });
    }
  });

  app.get("/signout", (req, res) => {
    const back = getSafeRedirectPath(req.query.back || req.query.redirect);
    req.session.destroy((err) => {
      if (err) {
        console.error("Failed to destroy session:", err);
      }
      res.clearCookie("connect.sid", {
        httpOnly: true,
        secure: cookieSecure,
        sameSite: "lax",
        path: "/",
      });
      res.redirect(303, back);
    });
  });

  app.get("/home", sessionCheck, (_req, res) => {
    const user = res.locals.user;
    res.render("home.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Home",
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
    res.render("index.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Passive Mode",
      description: "FedCM Relying Party demo in passive mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/menu", (_req, res) => {
    res.render("menu.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Menu",
      header_title: "Menu",
      description: "All FedCM Relying Party feature demos",
    });
  });

  app.get("/active-mode", (req, res) => {
    res.render("active-mode.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Active Mode",
      description: "FedCM Relying Party demo in active mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/multi-idp", (req, res) => {
    res.render("multi-idp-passive.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Multiple Identity Providers (Passive)",
      description: "FedCM Relying Party demo with multiple IdPs in passive mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/multi-idp-active", (req, res) => {
    res.render("multi-idp-active.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Multiple Identity Providers (Active)",
      description: "FedCM Relying Party demo with multiple IdPs in active mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/domain-hint", (req, res) => {
    res.render("domain-hint.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Domain Hint (Active)",
      description: "FedCM Domain Hint demo in active mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/domain-hint-passive", (req, res) => {
    res.render("domain-hint-passive.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Domain Hint (Passive)",
      description: "FedCM Domain Hint demo in passive mode",
      nonce: issueNonce(req),
    });
  });

  app.get("/account-labels", (req, res) => {
    res.render("account-labels.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Custom Account Labels",
      description: "FedCM custom account labels and multiple config URLs demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/login-hint", (req, res) => {
    res.render("login-hint.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Login Hint",
      description: "FedCM Login Hint demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/context", (req, res) => {
    res.render("context.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - RP Context Strings",
      description: "FedCM RP context strings demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/auto-reauthn", (req, res) => {
    res.render("auto-reauthn.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Auto-Reauthentication & Mediation Modes",
      description: "FedCM Auto-Reauthentication and mediation modes demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/alternative-fields", (req, res) => {
    res.render("alternative-fields.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Alternative Fields",
      description: "FedCM Alternative Fields demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/authorization", (req, res) => {
    res.render("authorization.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Authorization (Continuation API)",
      description: "FedCM Continuation API authorization demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/iframe", (_req, res) => {
    res.render("iframe.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Cross-Origin Iframe",
      description: "FedCM called from a cross-origin iframe",
    });
  });

  app.get("/storage-access", (req, res) => {
    res.render("storage-access.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Storage Access API",
      description: "FedCM integration with the Storage Access API",
      nonce: issueNonce(req),
    });
  });

  app.get("/button", (req, res) => {
    res.render("button.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Personalized Sign-In Button",
      description: "FedCM personalized sign-in button using getUserInfo()",
      nonce: issueNonce(req),
    });
  });

  app.get("/json-response", (req, res) => {
    res.render("json-response.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - JSON Response in ID Assertion",
      description: "FedCM structured JSON ID assertion response demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/fedcm-from-autofill", (req, res) => {
    res.render("fedcm-from-autofill.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Autofill",
      description: "FedCM conditional mediation from autofill demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/metrics", (req, res) => {
    res.render("metrics.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Metrics Endpoint",
      description: "FedCM Metrics Endpoint demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/error-api", (req, res) => {
    res.render("error-api.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Error API",
      description: "FedCM Error API and IdentityCredentialError.error demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/idp-links", (req, res) => {
    res.render("idp-links.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - IdP Links",
      description: "FedCM IdP Links disclosure UI demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/idp-registration", (req, res) => {
    res.render("idp-registration.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - IdP Registration API",
      description: "FedCM IdP Registration API open federation demo",
      nonce: issueNonce(req),
    });
  });

  app.get("/lightweight", (req, res) => {
    res.render("lightweight.html", {
      ...baseLocals(),
      title: "FedCM RP Demo - Lightweight FedCM (Accounts Push)",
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
    console.error("Unhandled request error:", err);
    const status = err.status || err.statusCode || 500;
    const message = status >= 500 ? "Internal server error." : err.message;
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
  const server = app.listen(port, () => {
    console.log(`FedCM RP demo listening on port ${server.address().port}`);
  });

  const shutdown = (signal) => {
    console.log(`Received ${signal}, shutting down gracefully...`);
    server.close((err) => {
      if (err) {
        console.error("Error closing server:", err);
        process.exit(1);
      }
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

module.exports = { createApp };
