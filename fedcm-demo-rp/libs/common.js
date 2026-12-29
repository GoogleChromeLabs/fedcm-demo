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
const session = require("express-session");

const DEFAULT_MAX_SESSIONS = 2000;
const DEFAULT_MAX_USERS = 1000;
const DEFAULT_SESSION_TTL_MS = 60 * 60 * 1000; // 1 hour

/**
 * Bounded in-memory express-session store with TTL and LRU eviction.
 * DEMO ONLY: use a shared backing store (e.g., Redis) for multi-instance production.
 */
class MemorySessionStore extends session.Store {
  constructor({
    maxSessions = DEFAULT_MAX_SESSIONS,
    defaultTtlMs = DEFAULT_SESSION_TTL_MS,
  } = {}) {
    super();
    this.maxSessions = maxSessions;
    this.defaultTtlMs = defaultTtlMs;
    this.sessions = new Map();
  }

  _getExpiry(sess) {
    if (sess?.cookie?.expires) {
      const expiresAt = new Date(sess.cookie.expires).getTime();
      if (Number.isFinite(expiresAt)) return expiresAt;
    }
    const maxAge = sess?.cookie?.originalMaxAge;
    return Date.now() + (Number.isFinite(maxAge) ? maxAge : this.defaultTtlMs);
  }

  _pruneExpired() {
    const now = Date.now();
    for (const [sid, entry] of this.sessions) {
      if (entry.expiresAt <= now) {
        this.sessions.delete(sid);
      }
    }
  }

  get(sid, callback) {
    const entry = this.sessions.get(sid);
    if (!entry) return callback(null, null);
    if (entry.expiresAt <= Date.now()) {
      this.sessions.delete(sid);
      return callback(null, null);
    }
    this.sessions.delete(sid);
    this.sessions.set(sid, entry);
    return callback(null, JSON.parse(entry.data));
  }

  set(sid, sess, callback) {
    this.sessions.delete(sid);
    if (this.sessions.size >= this.maxSessions) {
      this._pruneExpired();
    }
    if (this.sessions.size >= this.maxSessions) {
      const oldestSid = this.sessions.keys().next().value;
      this.sessions.delete(oldestSid);
    }
    this.sessions.set(sid, {
      data: JSON.stringify(sess),
      expiresAt: this._getExpiry(sess),
    });
    callback?.(null);
  }

  destroy(sid, callback) {
    this.sessions.delete(sid);
    callback?.(null);
  }

  touch(sid, sess, callback) {
    const entry = this.sessions.get(sid);
    if (entry) {
      entry.expiresAt = this._getExpiry(sess);
      this.sessions.delete(sid);
      this.sessions.set(sid, entry);
    }
    callback?.(null);
  }
}

/**
 * Bounded in-memory user store keyed by `${iss}|${sub}` so accounts from
 * different Identity Providers never collide.
 */
class UserStore {
  constructor(maxUsers = DEFAULT_MAX_USERS) {
    this.maxUsers = maxUsers;
    this.users = new Map();
  }

  upsert({ iss, sub, email = "", name = "", picture = "" }) {
    const user_id = `${iss}|${sub}`;
    const username = email || sub;
    const user = {
      user_id,
      sub,
      iss,
      username,
      email,
      name,
      picture: sanitizePictureUrl(picture),
    };

    if (this.users.has(user_id)) {
      this.users.delete(user_id);
    } else if (this.users.size >= this.maxUsers) {
      const oldestKey = this.users.keys().next().value;
      this.users.delete(oldestKey);
    }
    this.users.set(user_id, user);
    return { ...user };
  }

  get(user_id) {
    const user = this.users.get(user_id);
    if (!user) return null;
    this.users.delete(user_id);
    this.users.set(user_id, user);
    return { ...user };
  }
}

function hasControlChar(value) {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Allows only valid https: avatar URLs with no ASCII control characters.
 */
function sanitizePictureUrl(raw) {
  if (typeof raw !== "string" || !raw || hasControlChar(raw)) {
    return "";
  }
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" ? parsed.toString() : "";
  } catch {
    return "";
  }
}

/**
 * Prevents open redirects by rejecting control characters, backslashes, and
 * non-relative URLs, then normalizing against a dummy origin.
 */
function getSafeRedirectPath(raw) {
  if (
    typeof raw !== "string" ||
    hasControlChar(raw) ||
    !/^\/(?!\/)/.test(raw) ||
    raw.includes("\\")
  ) {
    return "/";
  }
  try {
    const parsed = new URL(raw, "https://rp.invalid");
    if (
      parsed.origin !== "https://rp.invalid" ||
      !/^\/(?!\/)/.test(parsed.pathname)
    ) {
      return "/";
    }
    return parsed.pathname + parsed.search + parsed.hash;
  } catch {
    return "/";
  }
}

/**
 * CSRF protection for same-origin XHR/fetch endpoints (e.g., POST /verify).
 * Requires `X-Requested-With: XMLHttpRequest` and, when browsers send
 * `Sec-Fetch-Site`, requires `same-origin`.
 */
function csrfCheck(req, res, next) {
  if (req.header("X-Requested-With") !== "XMLHttpRequest") {
    return res.status(400).json({ error: "Invalid access." });
  }
  const fetchSite = req.header("Sec-Fetch-Site");
  if (fetchSite && fetchSite !== "same-origin") {
    return res.status(403).json({ error: "Cross-site request rejected." });
  }
  return next();
}

/**
 * Middleware factory verifying that the request has an authenticated session.
 */
function createSessionCheck(userStore) {
  const rejectUnauthenticated = (req, res, errorMessage) => {
    const fetchSite = req.header("Sec-Fetch-Site");
    const fetchMode = req.header("Sec-Fetch-Mode");
    const isBrowserSubresourceFetch = Boolean(
      fetchSite && fetchMode && fetchMode !== "navigate",
    );
    if (
      req.method === "GET" &&
      req.accepts("html") &&
      req.header("X-Requested-With") !== "XMLHttpRequest" &&
      !isBrowserSubresourceFetch
    ) {
      return res.redirect(303, "/");
    }
    return res.status(401).json({ error: errorMessage });
  };

  return (req, res, next) => {
    if (!req.session.user_id) {
      return rejectUnauthenticated(req, res, "Not signed in.");
    }
    const user = userStore.get(req.session.user_id);
    if (!user) {
      return rejectUnauthenticated(req, res, "User not found.");
    }
    res.locals.user = user;
    return next();
  };
}

/**
 * Security response headers middleware including per-request nonce CSP,
 * Trusted Types enforcement, and companion isolation headers scoped to the
 * configured IdP origins.
 */
function securityHeaders({ idp1Url, idp2Url }) {
  return (_req, res, next) => {
    const cspNonce = crypto.randomBytes(16).toString("base64url");
    res.locals.cspNonce = cspNonce;

    const csp = [
      "default-src 'self'",
      `script-src 'self' 'nonce-${cspNonce}'`,
      "style-src 'self'",
      "img-src 'self' https:",
      `connect-src 'self' ${idp1Url} ${idp2Url}`,
      `frame-src ${idp1Url} ${idp2Url}`,
      "frame-ancestors 'none'",
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "require-trusted-types-for 'script'",
      "trusted-types 'none'",
    ].join("; ");

    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains",
    );
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    res.setHeader(
      "Permissions-Policy",
      "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
    );
    res.setHeader("Content-Security-Policy", csp);
    return next();
  };
}

module.exports = {
  MemorySessionStore,
  UserStore,
  csrfCheck,
  createSessionCheck,
  getSafeRedirectPath,
  sanitizePictureUrl,
  securityHeaders,
};
