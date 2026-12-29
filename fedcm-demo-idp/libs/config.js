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

const ROLE_THEMES = Object.freeze({
  idp1: Object.freeze({
    name: "FedCM IDP Demo",
    primaryColor: "#6200ee",
    textColor: "#ffffff",
    brandingBackgroundColor: "#6200ee",
    brandingColor: "#ffffff",
    logo: "/idp-logo.png",
    brandIconSize: 256,
  }),
  idp2: Object.freeze({
    name: "FedCM IDP-2 Demo",
    primaryColor: "#edba00",
    textColor: "#000000",
    brandingBackgroundColor: "#edba00",
    brandingColor: "#000000",
    logo: "/idp-2-logo.png",
    brandIconSize: 80,
  }),
});

const ACCOUNT_STATUSES = Object.freeze([
  Object.freeze({ value: "signed_in", string: "Signed In" }),
  Object.freeze({ value: "session_expired", string: "Session Expired" }),
  Object.freeze({ value: "invalid_request", string: "Invalid Request" }),
  Object.freeze({
    value: "unauthorized_client",
    string: "Unauthorized Client",
  }),
  Object.freeze({ value: "access_denied", string: "Access Denied" }),
  Object.freeze({ value: "server_error", string: "Server Error" }),
  Object.freeze({
    value: "temporarily_unavailable",
    string: "Temporarily Unavailable",
  }),
]);

const ALLOWED_STATUSES = new Set(ACCOUNT_STATUSES.map((s) => s.value));

const EXTRA_DEMO_ORIGINS = Object.freeze([
  "https://project-sesame-426206.appspot.com",
  "https://identity-demos.dev",
]);

const DEV_DEMO_ORIGINS = Object.freeze(["http://localhost:8080"]);

function parseRequiredOrigin(env, key) {
  const raw = env[key];
  if (!raw || typeof raw !== "string" || raw.trim() === "") {
    return null;
  }
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`${key} must use http or https protocol.`);
    }
    return parsed.origin;
  } catch (err) {
    throw new Error(`Invalid URL for ${key}: "${raw}" (${err.message})`, {
      cause: err,
    });
  }
}

function pickRawPort(role, env) {
  const rolePort = role === "idp2" ? env.IDP2_PORT : env.IDP1_PORT;
  if (
    rolePort !== undefined &&
    rolePort !== null &&
    String(rolePort).trim() !== ""
  ) {
    return rolePort;
  }
  if (
    env.PORT !== undefined &&
    env.PORT !== null &&
    String(env.PORT).trim() !== ""
  ) {
    return env.PORT;
  }
  return 8080;
}

function loadConfig(env = process.env) {
  const role = env.IDP_ROLE || "idp1";
  if (role !== "idp1" && role !== "idp2") {
    throw new Error(`Invalid IDP_ROLE "${role}". Expected "idp1" or "idp2".`);
  }

  const missing = ["RP_URL", "IDP1_URL", "IDP2_URL"].filter(
    (key) => !env[key] || String(env[key]).trim() === "",
  );
  if (missing.length > 0) {
    throw new Error(
      `Missing required environment variables: ${missing.join(", ")}`,
    );
  }

  const rpUrl = parseRequiredOrigin(env, "RP_URL");
  const idp1Url = parseRequiredOrigin(env, "IDP1_URL");
  const idp2Url = parseRequiredOrigin(env, "IDP2_URL");
  const origin = role === "idp2" ? idp2Url : idp1Url;

  const rawPort = pickRawPort(role, env);
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid port value: "${rawPort}"`);
  }

  const isDevEnv = env.DEV_ENV === "true" || env.DEV_ENV === "1";

  const allowedOrigins = new Set([
    rpUrl,
    ...EXTRA_DEMO_ORIGINS,
    ...(isDevEnv ? DEV_DEMO_ORIGINS : []),
  ]);
  if (role === "idp1") {
    // Allow IdP 2's embedded cross-origin iframe RP demo to request assertions from IdP 1.
    allowedOrigins.add(idp2Url);
  }

  let idp1JwksUrl = `${idp1Url}/.well-known/jwks.json`;
  if (env.IDP1_JWKS_URL && String(env.IDP1_JWKS_URL).trim() !== "") {
    try {
      const parsedJwks = new URL(String(env.IDP1_JWKS_URL).trim());
      if (parsedJwks.protocol !== "http:" && parsedJwks.protocol !== "https:") {
        throw new Error("IDP1_JWKS_URL must use http or https protocol.");
      }
      idp1JwksUrl = parsedJwks.toString();
    } catch (err) {
      throw new Error(
        `Invalid URL for IDP1_JWKS_URL: "${env.IDP1_JWKS_URL}" (${err.message})`,
        { cause: err },
      );
    }
  }

  let codeSource = "https://github.com/GoogleChromeLabs/fedcm-demo";
  if (env.CODE_SOURCE && String(env.CODE_SOURCE).trim() !== "") {
    try {
      const parsedCodeSource = new URL(String(env.CODE_SOURCE).trim());
      if (
        parsedCodeSource.protocol !== "https:" &&
        parsedCodeSource.protocol !== "http:"
      ) {
        throw new Error("CODE_SOURCE must use http or https protocol.");
      }
      codeSource = parsedCodeSource.toString();
    } catch (err) {
      throw new Error(
        `Invalid URL for CODE_SOURCE: "${env.CODE_SOURCE}" (${err.message})`,
        { cause: err },
      );
    }
  }

  // DEMO ONLY: Generate an ephemeral per-process fallback secret if SESSION_SECRET
  // is not provided. In production, inject a strong SESSION_SECRET via Secret Manager.
  const sessionSecret =
    env.SESSION_SECRET && String(env.SESSION_SECRET).trim() !== ""
      ? String(env.SESSION_SECRET)
      : crypto.randomBytes(32).toString("hex");

  const useSecureCookies = origin.startsWith("https:");
  const sessionCookieName = useSecureCookies
    ? "__Host-fedcm-idp.sid"
    : "fedcm-idp.sid";
  const iframeNonceCookieName = useSecureCookies
    ? "__Host-fedcm-iframe-nonce"
    : "fedcm-iframe-nonce";

  return Object.freeze({
    role,
    origin,
    port,
    host: env.HOST || "0.0.0.0",
    rpUrl,
    idp1Url,
    idp2Url,
    idp1JwksUrl,
    codeSource,
    isDevEnv,
    useSecureCookies,
    sessionCookieName,
    iframeNonceCookieName,
    theme: ROLE_THEMES[role],
    allowedOrigins,
    sessionSecret,
    privateJwkJson: env.IDP_PRIVATE_JWK || null,
  });
}

function sanitizeBackUrl(back, config) {
  if (
    typeof back !== "string" ||
    !back ||
    back === "null" ||
    back === "undefined"
  ) {
    return config.rpUrl;
  }
  try {
    const parsed = new URL(back);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return config.rpUrl;
    }
    if (
      parsed.origin === config.rpUrl ||
      parsed.origin === config.idp1Url ||
      parsed.origin === config.idp2Url
    ) {
      return parsed.toString();
    }
  } catch {
    // Ignore malformed URLs and fall back to RP_URL.
  }
  return config.rpUrl;
}

function buildStatusOptions(selectedStatus = "signed_in") {
  const effective = ALLOWED_STATUSES.has(selectedStatus)
    ? selectedStatus
    : "signed_in";
  return ACCOUNT_STATUSES.map((status) => ({
    ...status,
    selected: status.value === effective,
  }));
}

module.exports = {
  ACCOUNT_STATUSES,
  ALLOWED_STATUSES,
  ROLE_THEMES,
  loadConfig,
  sanitizeBackUrl,
  buildStatusOptions,
};
