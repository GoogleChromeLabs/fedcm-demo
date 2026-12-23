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
const express = require("express");
const { ALLOWED_STATUSES, sanitizeBackUrl } = require("./config");
const {
  fedcmCsrfCheck,
  sameOriginCsrfCheck,
  createSessionMiddleware,
} = require("./common");

const USERNAME_REGEX = /^[a-zA-Z0-9._@+-]{1,128}$/;
const NAME_REGEX = /^[0-9a-zA-Z_-]{1,12}$/;

const ERROR_STATUS_CODES = Object.freeze({
  invalid_request: 400,
  unauthorized_client: 401,
  access_denied: 403,
  server_error: 500,
  temporarily_unavailable: 503,
});

function isValidPictureUrl(value) {
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) {
    return false;
  }
  try {
    const parsed = new URL(value);
    if (parsed.protocol === "https:") {
      return true;
    }
    if (
      parsed.protocol === "http:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function gravatarUrl(identifier) {
  const hash = crypto
    .createHash("sha256")
    .update(identifier.trim().toLowerCase())
    .digest("hex");
  return `https://www.gravatar.com/avatar/${hash}`;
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

function createAuthRouter({ config, store, keyManager }) {
  const router = express.Router();
  const { apiSessionCheck } = createSessionMiddleware(store);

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
      return allowed.find((candidate) => candidate.id === requestedAccountId) || null;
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
      fedcmMeta,
      minimalClaims,
    };
  };

  /**
   * Check username, create a new demo account if it does not exist, and set
   * `username` in the session.
   */
  router.post("/username", sameOriginCsrfCheck, (req, res) => {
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
    const password = req.body?.password;
    if (typeof password !== "string" || password.length === 0) {
      return res.status(401).json({ error: "Enter at least one random letter." });
    }

    const user = store.getUser(req.session?.username);
    if (!user) {
      return res.status(401).json({ error: "Enter username first." });
    }

    const status = req.body?.status || "signed_in";
    if (!ALLOWED_STATUSES.has(status)) {
      return res.status(400).json({ error: "Invalid account status." });
    }

    user.status = status;
    store.saveUser(user);

    req.session["signed-in"] = true;
    res.set("Set-Login", "logged-in");
    return res.json(user);
  });

  /**
   * Updates user account status and (for non-demo accounts) profile fields.
   */
  router.post("/account", sameOriginCsrfCheck, apiSessionCheck, (req, res) => {
    const user = res.locals.user;
    const status = req.body?.status;

    if (!ALLOWED_STATUSES.has(status)) {
      return res.status(400).json({ error: "Invalid account status." });
    }

    if (user.username !== "demo@example.com") {
      const { given_name, family_name, picture } = req.body || {};
      if (
        typeof given_name !== "string" ||
        !NAME_REGEX.test(given_name) ||
        typeof family_name !== "string" ||
        !NAME_REGEX.test(family_name) ||
        !isValidPictureUrl(picture)
      ) {
        return res.status(400).json({ error: "Invalid profile fields." });
      }
      user.given_name = given_name;
      user.family_name = family_name;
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
    const back = sanitizeBackUrl(req.query.back, config);
    req.session.destroy(() => {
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
    const clientId =
      typeof req.query.client_id === "string" ? req.query.client_id : "";
    const topFrameOrigin =
      typeof req.query.top_frame_origin === "string"
        ? req.query.top_frame_origin
        : "";
    const clientIsThirdParty = Boolean(
      clientId && topFrameOrigin && clientId !== topFrameOrigin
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
   * Mints an ID token after the user accepts additional scopes in `/authorization`.
   */
  router.post("/token", sameOriginCsrfCheck, apiSessionCheck, async (req, res) => {
    const { client_id, nonce } = req.body || {};
    const user = res.locals.user;

    if (
      typeof client_id !== "string" ||
      !isValidOrigin(client_id) ||
      typeof nonce !== "string" ||
      nonce.trim().length === 0
    ) {
      return res.status(400).json({ error: "Invalid client_id or nonce." });
    }

    if (user.status !== "signed_in") {
      const { statusCode } = buildErrorStatusResponse(user);
      return res.status(statusCode).json({ error: user.status });
    }

    const token = await keyManager.signIdToken({
      user,
      clientId: client_id,
      nonce,
    });
    return res.json({ token });
  });

  router.post(
    "/idtokens",
    fedcmCors,
    fedcmCsrfCheck,
    apiSessionCheck,
    async (req, res) => {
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
      fedcmMeta,
      minimalClaims,
    } = validated;

    if (user.status !== "signed_in") {
      const { statusCode, body } = buildErrorStatusResponse(user);
      return res.status(statusCode).json(body);
    }

    if (shouldApproveClient) {
      recordClientApproval(user, currentOrigin);
    }

    if (scope) {
      const searchParams = new URLSearchParams({
        client_id: clientId,
        scope: String(scope),
        nonce: nonce !== undefined && nonce !== null ? String(nonce) : "",
      });
      return res.json({
        continue_on: `/authorization?${searchParams.toString()}`,
      });
    }

    const token = await keyManager.signIdToken({
      user,
      clientId,
      nonce,
      fedcmMeta,
      minimalClaims,
    });
    return res.json({ token });
  });

  /**
   * FedCM ID assertion endpoint returning a structured JSON object containing
   * a signed ES256 JWT in both `id_token` and `access_token`.
   */
  router.post(
    "/id-assertion-json-response",
    fedcmCors,
    fedcmCsrfCheck,
    apiSessionCheck,
    async (req, res) => {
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
        fedcmMeta,
        minimalClaims,
      } = validated;

      if (user.status !== "signed_in") {
        const { statusCode, body } = buildErrorStatusResponse(user);
        return res.status(statusCode).json(body);
      }

      if (shouldApproveClient) {
        recordClientApproval(user, currentOrigin);
      }

      if (scope) {
        const searchParams = new URLSearchParams({
          client_id: clientId,
          scope: String(scope),
          nonce: nonce !== undefined && nonce !== null ? String(nonce) : "",
        });
        return res.json({
          continue_on: `/authorization?${searchParams.toString()}`,
        });
      }

      const signedJwt = await keyManager.signIdToken({
        user,
        clientId,
        nonce,
        fedcmMeta,
        minimalClaims,
      });
      const fullName = `${user.given_name} ${user.family_name}`.trim();

      return res.json({
        token: {
          this_is_a_json: true,
          id_token: signedJwt,
          access_token: signedJwt,
          user_info: minimalClaims
            ? { sub: user.id }
            : {
                sub: user.id,
                email: user.email || user.username,
                name: fullName,
                picture: user.picture,
              },
        },
      });
    }
  );

  router.post(
    "/disconnect",
    fedcmCors,
    fedcmCsrfCheck,
    apiSessionCheck,
    (req, res) => {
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
      (client) => client !== client_id
    );
    store.saveUser(user);

    return res.json({ account_id: user.id });
  });

  let latestMetricsPayload = null;

  router.get("/metrics/latest", (req, res) => {
    res.setHeader("Access-Control-Allow-Origin", config.rpUrl);
    return res.json(latestMetricsPayload || { status: "ok" });
  });

  router.post("/metrics", fedcmCsrfCheck, (req, res) => {
    latestMetricsPayload = req.body || { status: "ok" };
    return res.status(200).json({ status: "ok" });
  });

  return router;
}

module.exports = { createAuthRouter };
