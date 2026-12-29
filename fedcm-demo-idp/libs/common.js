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

const { sanitizeBackUrl } = require("./config");

function isValidPictureUrl(value, isDevEnv = false) {
  if (typeof value !== "string" || value.length === 0 || value.length > 2048) {
    return false;
  }
  try {
    const parsed = new URL(value);
    if (parsed.protocol === "https:") {
      return true;
    }
    if (
      isDevEnv &&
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

const fedcmCsrfCheck = (req, res, next) => {
  res.vary("Sec-Fetch-Dest");
  if (req.header("Sec-Fetch-Dest") === "webidentity") {
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    return next();
  }
  return res.status(400).json({ error: "Invalid FedCM request." });
};

const sameOriginCsrfCheck = (req, res, next) => {
  res.vary("Sec-Fetch-Site");
  if (req.header("X-Requested-With") !== "XMLHttpRequest") {
    return res.status(400).json({ error: "Invalid access." });
  }
  const secFetchSite = req.header("Sec-Fetch-Site");
  if (secFetchSite && secFetchSite !== "same-origin") {
    return res.status(403).json({ error: "Cross-site request rejected." });
  }
  return next();
};

function createSessionMiddleware(store, config) {
  const buildSignInRedirect = (req) => {
    if (
      config &&
      typeof req.query?.back === "string" &&
      req.query.back.trim() !== ""
    ) {
      const back = sanitizeBackUrl(req.query.back, config);
      return `/?back=${encodeURIComponent(back)}`;
    }
    return "/";
  };

  const sessionCheck = (req, res, next) => {
    if (!req.session || !req.session["signed-in"]) {
      return res.redirect(307, buildSignInRedirect(req));
    }
    const user = store.getUser(req.session.username);
    if (!user) {
      return res.redirect(307, buildSignInRedirect(req));
    }
    res.locals.user = user;
    return next();
  };

  const apiSessionCheck = (req, res, next) => {
    if (!req.session || !req.session["signed-in"]) {
      return res.status(401).json({ error: "not signed in." });
    }
    const user = store.getUser(req.session.username);
    if (!user) {
      return res.status(401).json({ error: "User not found." });
    }
    res.locals.user = user;
    return next();
  };

  return { sessionCheck, apiSessionCheck };
}

module.exports = {
  isValidPictureUrl,
  fedcmCsrfCheck,
  sameOriginCsrfCheck,
  createSessionMiddleware,
};
