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
const express = require("express");
const { ALLOWED_STATUSES, sanitizeBackUrl } = require("./config");
const {
  isValidPictureUrl,
  fedcmCsrfCheck,
  sameOriginCsrfCheck,
  createSessionMiddleware,
} = require("./common");

const USERNAME_REGEX = /^[a-zA-Z0-9._@+-]{1,128}$/;
const NAME_REGEX = /^(?=.*\S)[\p{L}\p{M}\p{N}\s'._-]{1,64}$/u;

const CONTINUATION_TX_TTL_MS = 5 * 60 * 1000;
const MAX_PENDING_CONTINUATIONS = 10;
const MAX_CONSUMED_CONTINUATIONS = 5000;
const MAX_SCOPE_LENGTH = 256;
const MAX_SCOPE_COUNT = 16;

const MAX_METRICS_KEYS = 32;
const MAX_METRICS_KEY_LEN = 64;
const MAX_METRICS_STRING_LEN = 200;

const ERROR_STATUS_CODES = Object.freeze({
  invalid_request: 400,
  unauthorized_client: 401,
  access_denied: 403,
  server_error: 500,
  temporarily_unavailable: 503,
});

function gravatarUrl(identifier) {
  const hash = crypto
    .createHash("sha256")
    .update(identifier.trim().toLowerCase())
    .digest("hex");
  return `https://www.gravatar.com/avatar/${hash}?s=160&d=identicon`;
}

function formatFedcmAccount(user) {
  const account = {
    id: user.id,
    given_name: user.given_name,
    name: `${user.given_name} ${user.family_name}`.trim(),
    email: user.email || user.username,
    username: user.username,
    picture: user.picture,
    approved_clients: Array.isArray(user.approved_clients)
      ? user.approved_clients
      : [],
  };

  if (user.tel) {
    account.tel = user.tel;
  }

  const loginHintCandidates = [
    ...(Array.isArray(user.login_hints) ? user.login_hints : []),
    user.username,
    user.email,
  ]
    .filter((hint) => typeof hint === "string")
    .map((hint) => hint.trim())
    .filter(Boolean);
  account.login_hints = [...new Set(loginHintCandidates)];

  if (Array.isArray(user.domain_hints) && user.domain_hints.length > 0) {
    account.domain_hints = user.domain_hints;
  } else if (user.username.includes("@allowed-domain.example")) {
    account.domain_hints = ["allowed-domain.example"];
  }

  if (Array.isArray(user.label_hints) && user.label_hints.length > 0) {
    account.label_hints = user.label_hints;
  }

  return account;
}

function parseOriginHeader(originHeader) {
  if (typeof originHeader !== "string" || originHeader.trim() === "") {
    return null;
  }
  try {
    return new URL(originHeader).origin;
  } catch {
    return null;
  }
}

const ALLOWED_DISCLOSURE_FIELDS = new Set([
  "name",
  "email",
  "picture",
  "username",
  "tel",
]);

function parseDisclosureShownFor(raw) {
  if (raw === undefined || raw === null) {
    return { fields: [], hasInvalid: false };
  }

  let rawEntries;
  if (Array.isArray(raw)) {
    rawEntries = raw;
  } else if (typeof raw === "string") {
    rawEntries = [raw];
  } else {
    return { fields: [], hasInvalid: true };
  }

  const fields = [];
  let hasInvalid = false;

  for (const entry of rawEntries) {
    if (typeof entry !== "string") {
      hasInvalid = true;
      continue;
    }
    for (const part of entry.split(",")) {
      const trimmed = part.trim();
      if (!trimmed) {
        continue;
      }
      if (ALLOWED_DISCLOSURE_FIELDS.has(trimmed)) {
        fields.push(trimmed);
      } else {
        hasInvalid = true;
      }
    }
  }

  return {
    fields: [...new Set(fields)].slice(0, ALLOWED_DISCLOSURE_FIELDS.size),
    hasInvalid,
  };
}

function parseFedcmParams(body) {
  let parsed = {};
  if (typeof body.params === "string" && body.params.length > 0) {
    try {
      const obj = JSON.parse(body.params);
      if (obj && typeof obj === "object") {
        parsed = obj;
      }
    } catch {
      return { error: "Invalid params JSON." };
    }
  } else if (body.params && typeof body.params === "object") {
    parsed = body.params;
  }

  const scope = parsed.scope ?? body.param_scope;
  const nonce = parsed.nonce ?? body.param_nonce ?? body.nonce;
  return { scope, nonce };
}

function sanitizeMetricsPayload(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {};
  }
  const sanitized = Object.create(null);
  let count = 0;
  for (const [key, value] of Object.entries(raw)) {
    if (count >= MAX_METRICS_KEYS) {
      break;
    }
    if (
      typeof key !== "string" ||
      key.length === 0 ||
      key.length > MAX_METRICS_KEY_LEN ||
      key === "__proto__" ||
      key === "constructor" ||
      key === "prototype"
    ) {
      continue;
    }
    if (typeof value === "string") {
      sanitized[key] = value.slice(0, MAX_METRICS_STRING_LEN);
      count += 1;
    } else if (
      (typeof value === "number" && Number.isFinite(value)) ||
      typeof value === "boolean"
    ) {
      sanitized[key] = value;
      count += 1;
    }
  }
  return { ...sanitized };
}

function buildJsonUserInfo(
  user,
  { minimalClaims = false, isAlreadyApproved = false, fedcmMeta } = {},
) {
  const info = { sub: user.id };
  if (minimalClaims) {
    return info;
  }
  const fullName = `${user.given_name} ${user.family_name}`.trim();
  const disclosed = Array.isArray(fedcmMeta?.disclosure_shown_for)
    ? new Set(fedcmMeta.disclosure_shown_for)
    : new Set();

  if (!isAlreadyApproved && disclosed.size > 0) {
    if (disclosed.has("email")) {
      info.email = user.email || user.username;
    }
    if (disclosed.has("name")) {
      info.name = fullName;
    }
    if (disclosed.has("picture")) {
      info.picture = user.picture;
    }
    if (disclosed.has("username") && user.username) {
      info.username = user.username;
    }
    if (disclosed.has("tel") && user.tel) {
      info.tel = user.tel;
    }
    return info;
  }

  info.email = user.email || user.username;
  info.name = fullName;
  info.picture = user.picture;
  if (disclosed.has("username") && user.username) {
    info.username = user.username;
  }
  if (disclosed.has("tel") && user.tel) {
    info.tel = user.tel;
  }
  return info;
}

const saveSession = (req) =>
  new Promise((resolve, reject) =>
    req.session.save((err) => (err ? reject(err) : resolve())),
  );

function createAuthRouter({ config, store, keyManager }) {
  const router = express.Router();
  const { apiSessionCheck } = createSessionMiddleware(store, config);
  const consumedContinuations = new Map();

  const recordConsumedContinuation = (tx, expiresAt) => {
    const now = Date.now();
    if (consumedContinuations.size >= MAX_CONSUMED_CONTINUATIONS) {
      for (const [key, exp] of consumedContinuations) {
        if (exp <= now) {
          consumedContinuations.delete(key);
        }
      }
      while (consumedContinuations.size >= MAX_CONSUMED_CONTINUATIONS) {
        const oldestKey = consumedContinuations.keys().next().value;
        consumedContinuations.delete(oldestKey);
      }
    }
    consumedContinuations.set(tx, expiresAt);
  };

  const createPendingContinuation = (req, txPayload) => {
    const now = Date.now();
    const pending =
      req.session.pendingContinuations &&
      typeof req.session.pendingContinuations === "object"
        ? req.session.pendingContinuations
        : {};

    for (const [key, entry] of Object.entries(pending)) {
      if (
        !entry ||
        typeof entry.expiresAt !== "number" ||
        entry.expiresAt <= now
      ) {
        delete pending[key];
      }
    }

    const existingKeys = Object.keys(pending);
    while (existingKeys.length >= MAX_PENDING_CONTINUATIONS) {
      const oldestKey = existingKeys.shift();
      delete pending[oldestKey];
    }

    const tx = crypto.randomBytes(24).toString("base64url");
    pending[tx] = {
      tx,
      ...txPayload,
      expiresAt: now + CONTINUATION_TX_TTL_MS,
    };
    req.session.pendingContinuations = pending;
    return tx;
  };

  const isValidOrigin = (originStr) => {
    const parsed = parseOriginHeader(originStr);
    return parsed !== null && config.allowedOrigins.has(parsed);
  };

  const fedcmCors = (req, res, next) => {
    const currentOrigin = parseOriginHeader(req.headers.origin);
    if (currentOrigin && isValidOrigin(currentOrigin)) {
      res.setHeader("Access-Control-Allow-Origin", currentOrigin);
      res.setHeader("Access-Control-Allow-Credentials", "true");
      res.vary("Origin");
    }
    return next();
  };

  const resolveAuthorizedAccount = (sessionUser, requestedAccountId) => {
    if (typeof requestedAccountId !== "string" || requestedAccountId === "") {
      return null;
    }
    if (sessionUser.username === "multiple-accounts") {
      const allowed = [
        sessionUser,
        store.getUser("agektmr"),
        store.getUser("john.doe"),
      ].filter(Boolean);
      return (
        allowed.find((candidate) => candidate.id === requestedAccountId) || null
      );
    }
    return sessionUser.id === requestedAccountId ? sessionUser : null;
  };

  const buildErrorStatusResponse = (user) => {
    const statusCode = Object.hasOwn(ERROR_STATUS_CODES, user.status)
      ? ERROR_STATUS_CODES[user.status]
      : 401;
    return {
      statusCode,
      body: {
        error: {
          code: user.status,
          url: `${config.origin}/error.html?type=${encodeURIComponent(user.status)}`,
        },
      },
    };
  };

  const recordClientApproval = (user, origin) => {
    const approvedClients = Array.isArray(user.approved_clients)
      ? user.approved_clients
      : [];
    if (!approvedClients.includes(origin)) {
      user.approved_clients = [...approvedClients, origin];
      store.saveUser(user);
    }
  };

  const validateAssertionRequest = (req, res) => {
    const {
      client_id,
      account_id,
      consent_acquired,
      disclosure_text_shown,
      disclosure_shown_for,
      is_auto_selected,
    } = req.body || {};

    const currentOrigin = parseOriginHeader(req.headers.origin);
    if (!currentOrigin || !isValidOrigin(currentOrigin)) {
      res.status(400).json({ error: "Invalid Origin." });
      return null;
    }

    if (typeof client_id !== "string" || client_id !== currentOrigin) {
      res.status(400).json({ error: "Invalid client_id." });
      return null;
    }

    const user = resolveAuthorizedAccount(res.locals.user, account_id);
    if (!user) {
      res.status(400).json({ error: "Invalid account_id." });
      return null;
    }

    const parsedParams = parseFedcmParams(req.body || {});
    if (parsedParams.error) {
      res.status(400).json({ error: parsedParams.error });
      return null;
    }

    const {
      fields: normalizedDisclosureShownFor,
      hasInvalid: hasInvalidDisclosureField,
    } = parseDisclosureShownFor(disclosure_shown_for);
    if (hasInvalidDisclosureField) {
      res.status(400).json({ error: "Invalid disclosure_shown_for." });
      return null;
    }

    const hasDisclosureShown =
      normalizedDisclosureShownFor.length > 0 ||
      disclosure_text_shown === "true" ||
      consent_acquired === "true";
    const isSuppressedDisclosure =
      disclosure_text_shown === "false" &&
      normalizedDisclosureShownFor.length === 0;

    const approvedClients = Array.isArray(user.approved_clients)
      ? user.approved_clients
      : [];
    const isAlreadyApproved = approvedClients.includes(currentOrigin);

    if (!hasDisclosureShown && !isAlreadyApproved && !isSuppressedDisclosure) {
      res.status(400).json({ error: "User consent or disclosure required." });
      return null;
    }

    const minimalClaims = !hasDisclosureShown && !isAlreadyApproved;
    const fedcmMeta = {
      is_auto_selected: is_auto_selected === "true",
      disclosure_shown_for: normalizedDisclosureShownFor,
    };

    return {
      user,
      clientId: client_id,
      currentOrigin,
      scope: parsedParams.scope,
      nonce: parsedParams.nonce,
      shouldApproveClient: hasDisclosureShown && !isAlreadyApproved,
      isAlreadyApproved,
      fedcmMeta,
      minimalClaims,
    };
  };

  /**
   * Check username, create a new demo account if it does not exist, and set
   * `username` in the session.
   */
  router.post("/username", sameOriginCsrfCheck, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const username = req.body?.username;
    if (typeof username !== "string" || !USERNAME_REGEX.test(username)) {
      return res.status(400).json({ error: "Invalid username." });
    }

    let user = store.getUser(username);
    if (!user) {
      user = {
        username,
        email: username,
        id: crypto.randomBytes(32).toString("base64url"),
        given_name: "Demo",
        family_name: "User",
        picture: gravatarUrl(username),
        approved_clients: [],
        status: "signed_in",
        login_hints: [username],
      };
      if (username.includes("@allowed-domain.example")) {
        user.domain_hints = ["allowed-domain.example"];
      }
      store.saveUser(user);
    }

    req.session.username = username;
    delete req.session["signed-in"];
    return res.json(user);
  });

  /**
   * Mock password verification: accepts any non-empty password and marks the
   * session as signed-in with the chosen FedCM account status.
   */
  router.post("/password", sameOriginCsrfCheck, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const password = req.body?.password;
    if (typeof password !== "string" || password.length === 0) {
      return res
        .status(401)
        .json({ error: "Enter at least one random letter." });
    }

    const username = req.session?.username;
    const user = store.getUser(username);
    if (!user) {
      return res.status(401).json({ error: "Enter username first." });
    }

    const status = req.body?.status || "signed_in";
    if (!ALLOWED_STATUSES.has(status)) {
      return res.status(400).json({ error: "Invalid account status." });
    }

    user.status = status;
    store.saveUser(user);

    return req.session.regenerate((err) => {
      if (err) {
        return res.status(500).json({ error: "Failed to create session." });
      }
      req.session.username = username;
      req.session["signed-in"] = true;
      res.set("Set-Login", "logged-in");
      return res.json(user);
    });
  });

  /**
   * Updates user account status and (for non-demo accounts) profile fields.
   */
  router.post("/account", sameOriginCsrfCheck, apiSessionCheck, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const user = res.locals.user;
    const status = req.body?.status;

    if (!ALLOWED_STATUSES.has(status)) {
      return res.status(400).json({ error: "Invalid account status." });
    }

    if (user.username !== "demo@example.com") {
      const { given_name, family_name, picture } = req.body || {};
      const trimmedGiven =
        typeof given_name === "string" ? given_name.trim() : "";
      const trimmedFamily =
        typeof family_name === "string" ? family_name.trim() : "";
      if (
        !NAME_REGEX.test(trimmedGiven) ||
        !NAME_REGEX.test(trimmedFamily) ||
        !isValidPictureUrl(picture, config.isDevEnv)
      ) {
        return res.status(400).json({ error: "Invalid profile fields." });
      }
      user.given_name = trimmedGiven;
      user.family_name = trimmedFamily;
      user.picture = picture;
    }

    if (status === "session_expired") {
      // Terminate the session without sending a Set-Login header so the browser
      // keeps the logged-in status and displays the FedCM mismatch UI.
      user.status = status;
      store.saveUser(user);
      return req.session.destroy((err) => {
        if (err) {
          return res.status(500).json({ error: "Failed to expire session." });
        }
        return res.status(200).json(user);
      });
    }

    user.status = status;
    store.saveUser(user);
    return res.json(user);
  });

  router.get("/signout", (req, res) => {
    res.vary("Sec-Fetch-Site");
    res.vary("Sec-Fetch-Mode");
    res.setHeader("Cache-Control", "no-store");

    const secFetchSite = req.header("Sec-Fetch-Site");
    if (
      secFetchSite &&
      secFetchSite !== "same-origin" &&
      secFetchSite !== "none"
    ) {
      return res.status(403).json({ error: "Cross-site sign-out rejected." });
    }

    const secFetchMode = req.header("Sec-Fetch-Mode");
    if (secFetchMode && secFetchMode !== "navigate") {
      return res
        .status(403)
        .json({ error: "Non-navigation sign-out rejected." });
    }

    const back = sanitizeBackUrl(req.query.back, config);
    return req.session.destroy(() => {
      res.clearCookie(config.sessionCookieName, {
        path: "/",
        httpOnly: true,
        secure: config.useSecureCookies,
        sameSite: config.useSecureCookies ? "none" : "lax",
      });
      res.set("Set-Login", "logged-out");
      res.redirect(307, `/?back=${encodeURIComponent(back)}`);
    });
  });

  /**
   * Reports whether the caller's IdP session cookie is present and signed in.
   * Used by `/iframe-storage-access` to verify unpartitioned cookie access
   * after `document.requestStorageAccess()`.
   */
  router.get("/status", sameOriginCsrfCheck, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const user = req.session?.["signed-in"]
      ? store.getUser(req.session.username)
      : null;
    const signedIn = Boolean(user);
    return res.json({
      signedIn,
      username: signedIn ? user.username : null,
    });
  });

  router.get("/accounts", fedcmCsrfCheck, apiSessionCheck, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const user = res.locals.user;

    if (user.status === "session_expired") {
      return res.status(401).json({ error: "not signed in." });
    }

    if (user.username === "multiple-accounts") {
      const accounts = [
        user,
        store.getUser("agektmr"),
        store.getUser("john.doe"),
      ]
        .filter(Boolean)
        .map(formatFedcmAccount);
      return res.json({ accounts });
    }

    if (!user.given_name && !user.family_name) {
      return res.status(400).json({
        error:
          "Account name cannot be empty. Return a `name` parameter in accounts endpoint",
      });
    }

    return res.json({ accounts: [formatFedcmAccount(user)] });
  });

  router.get("/metadata", fedcmCsrfCheck, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const clientId =
      typeof req.query.client_id === "string" ? req.query.client_id : "";
    const topFrameOrigin =
      typeof req.query.top_frame_origin === "string"
        ? req.query.top_frame_origin
        : "";
    const clientIsThirdParty = Boolean(
      clientId && topFrameOrigin && clientId !== topFrameOrigin,
    );

    return res.json({
      privacy_policy_url: `${config.rpUrl}/privacy_policy.html`,
      terms_of_service_url: `${config.rpUrl}/terms_of_service.html`,
      client_is_third_party_to_top_frame_origin: clientIsThirdParty,
      icons: [
        {
          url: `${config.rpUrl}/rp-logo.png`,
          size: 256,
        },
      ],
    });
  });

  /**
   * Mints an ID token after the user accepts additional scopes in `/authorization`
   * using a server-bound, single-use continuation transaction.
   */
  router.post(
    "/token",
    sameOriginCsrfCheck,
    apiSessionCheck,
    async (req, res) => {
      res.setHeader("Cache-Control", "no-store");
      const tx = req.body?.tx;
      const pending = req.session?.pendingContinuations;

      if (
        typeof tx !== "string" ||
        tx.length === 0 ||
        !pending ||
        typeof pending !== "object" ||
        !Object.hasOwn(pending, tx) ||
        consumedContinuations.has(tx)
      ) {
        return res
          .status(400)
          .json({ error: "Invalid or expired authorization transaction." });
      }

      const record = pending[tx];
      recordConsumedContinuation(
        tx,
        typeof record?.expiresAt === "number"
          ? record.expiresAt
          : Date.now() + CONTINUATION_TX_TTL_MS,
      );
      delete pending[tx];
      await saveSession(req);

      if (
        !record ||
        typeof record !== "object" ||
        typeof record.expiresAt !== "number" ||
        Date.now() > record.expiresAt
      ) {
        return res
          .status(400)
          .json({ error: "Invalid or expired authorization transaction." });
      }

      if (!isValidOrigin(record.clientId)) {
        return res.status(400).json({ error: "Invalid client_id." });
      }

      const user = resolveAuthorizedAccount(res.locals.user, record.accountId);
      if (!user) {
        return res.status(400).json({ error: "Invalid account_id." });
      }

      if (user.status !== "signed_in") {
        const { statusCode } = buildErrorStatusResponse(user);
        return res.status(statusCode).json({ error: user.status });
      }

      if (record.shouldApproveClient) {
        recordClientApproval(user, record.currentOrigin);
      }

      const signedJwt = await keyManager.signIdToken({
        user,
        clientId: record.clientId,
        nonce: record.nonce,
        fedcmMeta: record.fedcmMeta,
        minimalClaims: record.minimalClaims,
        isAlreadyApproved: record.isAlreadyApproved,
      });

      if (record.responseMode === "json") {
        return res.json({
          token: {
            this_is_a_json: true,
            id_token: signedJwt,
            access_token: signedJwt,
            user_info: buildJsonUserInfo(user, record),
          },
        });
      }

      return res.json({ token: signedJwt });
    },
  );

  router.post(
    "/idtokens",
    fedcmCsrfCheck,
    fedcmCors,
    apiSessionCheck,
    async (req, res) => {
      res.setHeader("Cache-Control", "no-store");
      const validated = validateAssertionRequest(req, res);
      if (!validated) {
        return;
      }

      const {
        user,
        clientId,
        currentOrigin,
        scope,
        nonce,
        shouldApproveClient,
        isAlreadyApproved,
        fedcmMeta,
        minimalClaims,
      } = validated;

      if (user.status !== "signed_in") {
        const { statusCode, body } = buildErrorStatusResponse(user);
        return res.status(statusCode).json(body);
      }

      const normalizedScope =
        scope !== undefined && scope !== null ? String(scope).trim() : "";

      if (normalizedScope.length > 0) {
        const scopeTokens = normalizedScope.split(/[\s,]+/).filter(Boolean);
        if (
          normalizedScope.length > MAX_SCOPE_LENGTH ||
          scopeTokens.length > MAX_SCOPE_COUNT
        ) {
          return res.status(400).json({ error: "Invalid scope." });
        }
        const tx = createPendingContinuation(req, {
          accountId: user.id,
          clientId,
          currentOrigin,
          scope: normalizedScope,
          nonce: nonce !== undefined && nonce !== null ? String(nonce) : "",
          shouldApproveClient,
          isAlreadyApproved,
          fedcmMeta,
          minimalClaims,
          responseMode: "token",
        });
        await saveSession(req);
        return res.json({
          continue_on: `/authorization?tx=${encodeURIComponent(tx)}`,
        });
      }

      if (shouldApproveClient) {
        recordClientApproval(user, currentOrigin);
      }

      const token = await keyManager.signIdToken({
        user,
        clientId,
        nonce,
        fedcmMeta,
        minimalClaims,
        isAlreadyApproved,
      });
      return res.json({ token });
    },
  );

  /**
   * FedCM ID assertion endpoint returning a structured JSON object containing
   * a signed ES256 JWT in both `id_token` and `access_token`.
   */
  router.post(
    "/id-assertion-json-response",
    fedcmCsrfCheck,
    fedcmCors,
    apiSessionCheck,
    async (req, res) => {
      res.setHeader("Cache-Control", "no-store");
      const validated = validateAssertionRequest(req, res);
      if (!validated) {
        return;
      }

      const {
        user,
        clientId,
        currentOrigin,
        scope,
        nonce,
        shouldApproveClient,
        isAlreadyApproved,
        fedcmMeta,
        minimalClaims,
      } = validated;

      if (user.status !== "signed_in") {
        const { statusCode, body } = buildErrorStatusResponse(user);
        return res.status(statusCode).json(body);
      }

      const normalizedScope =
        scope !== undefined && scope !== null ? String(scope).trim() : "";

      if (normalizedScope.length > 0) {
        const scopeTokens = normalizedScope.split(/[\s,]+/).filter(Boolean);
        if (
          normalizedScope.length > MAX_SCOPE_LENGTH ||
          scopeTokens.length > MAX_SCOPE_COUNT
        ) {
          return res.status(400).json({ error: "Invalid scope." });
        }
        const tx = createPendingContinuation(req, {
          accountId: user.id,
          clientId,
          currentOrigin,
          scope: normalizedScope,
          nonce: nonce !== undefined && nonce !== null ? String(nonce) : "",
          shouldApproveClient,
          isAlreadyApproved,
          fedcmMeta,
          minimalClaims,
          responseMode: "json",
        });
        await saveSession(req);
        return res.json({
          continue_on: `/authorization?tx=${encodeURIComponent(tx)}`,
        });
      }

      if (shouldApproveClient) {
        recordClientApproval(user, currentOrigin);
      }

      const signedJwt = await keyManager.signIdToken({
        user,
        clientId,
        nonce,
        fedcmMeta,
        minimalClaims,
        isAlreadyApproved,
      });

      return res.json({
        token: {
          this_is_a_json: true,
          id_token: signedJwt,
          access_token: signedJwt,
          user_info: buildJsonUserInfo(user, {
            minimalClaims,
            isAlreadyApproved,
            fedcmMeta,
          }),
        },
      });
    },
  );

  router.post(
    "/disconnect",
    fedcmCsrfCheck,
    fedcmCors,
    apiSessionCheck,
    (req, res) => {
      res.setHeader("Cache-Control", "no-store");
      const { account_hint, client_id } = req.body || {};

      const currentOrigin = parseOriginHeader(req.headers.origin);
      if (!currentOrigin || !isValidOrigin(currentOrigin)) {
        return res.status(400).json({ error: "Invalid Origin." });
      }

      if (typeof client_id !== "string" || client_id !== currentOrigin) {
        return res.status(400).json({ error: "Invalid client_id." });
      }

      const user = resolveAuthorizedAccount(res.locals.user, account_hint);
      if (!user) {
        return res.status(400).json({ error: "Invalid account_hint." });
      }

      user.approved_clients = (user.approved_clients || []).filter(
        (client) => client !== client_id,
      );
      store.saveUser(user);

      return res.json({ account_id: user.id });
    },
  );

  let latestMetricsPayload = null;

  router.get("/metrics/latest", (req, res) => {
    res.setHeader("Access-Control-Allow-Origin", config.rpUrl);
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    res.setHeader("Cache-Control", "no-store");
    return res.json(
      latestMetricsPayload || {
        received: false,
        message:
          "No metrics received yet — enable chrome://flags/#fedcm-metrics-endpoint and click Refresh.",
      },
    );
  });

  router.post("/metrics", fedcmCsrfCheck, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    latestMetricsPayload = {
      received: true,
      receivedAt: new Date().toISOString(),
      metrics: sanitizeMetricsPayload(req.body),
    };
    return res.status(200).json({ status: "ok" });
  });

  return router;
}

module.exports = { createAuthRouter };
