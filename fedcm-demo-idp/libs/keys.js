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
const jose = require("jose");

// DEMO ONLY: Deterministic ES256 (P-256) keypairs so stateless Cloud Run
// instances serve a consistent JWKS without external key storage. Never commit
// real signing keys; in production, inject IDP_PRIVATE_JWK via Secret Manager
// and rotate keys regularly.
const DEMO_PRIVATE_JWKS = Object.freeze({
  idp1: Object.freeze({
    kty: "EC",
    crv: "P-256",
    x: "sb4dCXS3HbeBqx9E21zGJ50Bl4MHTtGaGxbrJREGf3o",
    y: "PPNDu7CR2I-GL6tI8_siHt9mTm1m64m8qL67u6Xmnpw",
    d: "m54qjFy2vSg4g1trZOvy35LM0jgx6YnSSltGVkSvOKI",
    kid: "idp1-demo-es256",
    use: "sig",
    alg: "ES256",
  }),
  idp2: Object.freeze({
    kty: "EC",
    crv: "P-256",
    x: "o49gUYF5N4O5bbz6U2q0cVbKp6Xb5u7oclsbqerS5ns",
    y: "0kciw2h7xiF68v3KmEBfnLrdc7QQOP4aoKh36Ka1WV4",
    d: "HMRUsAOm0LFzfhcoC_wG2zDFriUtsLUHenqX_Ud2ljA",
    kid: "idp2-demo-es256",
    use: "sig",
    alg: "ES256",
  }),
});

function parsePrivateJwk(config) {
  let raw;
  if (config.privateJwkJson) {
    try {
      raw = JSON.parse(config.privateJwkJson);
    } catch (err) {
      throw new Error(`Invalid IDP_PRIVATE_JWK JSON: ${err.message}`, {
        cause: err,
      });
    }
  } else {
    raw = DEMO_PRIVATE_JWKS[config.role];
  }

  if (
    !raw ||
    typeof raw !== "object" ||
    raw.kty !== "EC" ||
    raw.crv !== "P-256" ||
    typeof raw.x !== "string" ||
    typeof raw.y !== "string" ||
    typeof raw.d !== "string"
  ) {
    throw new Error(
      "IDP_PRIVATE_JWK must be a valid ES256 (P-256) private JWK.",
    );
  }

  const kid =
    typeof raw.kid === "string" && raw.kid.trim() !== ""
      ? raw.kid
      : `${config.role}-demo-es256`;

  const privateJwk = {
    kty: raw.kty,
    crv: raw.crv,
    x: raw.x,
    y: raw.y,
    d: raw.d,
    kid,
    use: "sig",
    alg: "ES256",
  };

  const publicJwk = Object.freeze({
    kty: raw.kty,
    crv: raw.crv,
    x: raw.x,
    y: raw.y,
    kid,
    use: "sig",
    alg: "ES256",
  });

  return { privateJwk, publicJwk };
}

function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function createKeyManager(config) {
  const { privateJwk, publicJwk } = parsePrivateJwk(config);
  const privateKeyPromise = jose.importJWK(privateJwk, "ES256");
  let idp1Jwks = null;

  const getJwks = () => ({ keys: [publicJwk] });

  const signIdToken = async ({
    user,
    clientId,
    nonce,
    fedcmMeta,
    minimalClaims = false,
    isAlreadyApproved = false,
  }) => {
    const privateKey = await privateKeyPromise;
    const fullName = `${user.given_name} ${user.family_name}`.trim();
    const disclosedFields = Array.isArray(fedcmMeta?.disclosure_shown_for)
      ? new Set(fedcmMeta.disclosure_shown_for)
      : new Set();

    let claims;
    if (minimalClaims) {
      claims = {};
    } else if (!isAlreadyApproved && disclosedFields.size > 0) {
      claims = {};
      if (disclosedFields.has("name")) {
        claims.name = fullName;
        claims.given_name = user.given_name;
        claims.family_name = user.family_name;
      }
      if (disclosedFields.has("email")) {
        claims.email = user.email || user.username;
      }
      if (disclosedFields.has("picture")) {
        claims.picture = user.picture;
      }
      if (disclosedFields.has("username") && user.username) {
        claims.username = user.username;
      }
      if (disclosedFields.has("tel") && user.tel) {
        claims.tel = user.tel;
      }
    } else {
      claims = {
        email: user.email || user.username,
        name: fullName,
        given_name: user.given_name,
        family_name: user.family_name,
        picture: user.picture,
      };
      if (disclosedFields.has("username") && user.username) {
        claims.username = user.username;
      }
      if (disclosedFields.has("tel") && user.tel) {
        claims.tel = user.tel;
      }
    }

    if (nonce !== undefined && nonce !== null && String(nonce).length > 0) {
      claims.nonce = String(nonce);
    }

    if (fedcmMeta && typeof fedcmMeta === "object") {
      claims.fedcm_meta = fedcmMeta;
    }

    return new jose.SignJWT(claims)
      .setProtectedHeader({ alg: "ES256", kid: publicJwk.kid, typ: "JWT" })
      .setIssuer(config.origin)
      .setSubject(user.id)
      .setAudience(clientId)
      .setIssuedAt()
      .setExpirationTime("1h")
      .sign(privateKey);
  };

  const verifyIdp1Token = async (rawToken, expectedNonce) => {
    if (typeof rawToken !== "string" || rawToken.trim() === "") {
      throw new Error("Missing ID token.");
    }
    if (typeof expectedNonce !== "string" || expectedNonce.length === 0) {
      throw new Error("Missing expected nonce.");
    }

    if (!idp1Jwks) {
      idp1Jwks = jose.createRemoteJWKSet(new URL(config.idp1JwksUrl));
    }

    const { payload } = await jose.jwtVerify(rawToken, idp1Jwks, {
      algorithms: ["ES256"],
      issuer: config.idp1Url,
      audience: config.idp2Url,
    });

    if (!timingSafeStringEqual(payload.nonce, expectedNonce)) {
      throw new Error("Nonce mismatch.");
    }

    return payload;
  };

  return Object.freeze({
    publicJwk,
    getJwks,
    signIdToken,
    verifyIdp1Token,
  });
}

module.exports = {
  createKeyManager,
};
