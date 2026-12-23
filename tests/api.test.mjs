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
 *
 * NOTE: This is not an officially supported Google product
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

const RP_ROUTES = [
  '/',
  '/active-mode',
  '/auto-reauthn',
  '/multi-idp',
  '/multi-idp-active',
  '/login-hint',
  '/domain-hint',
  '/domain-hint-passive',
  '/account-labels',
  '/context',
  '/alternative-fields',
  '/authorization',
  '/iframe',
  '/storage-access',
  '/button',
  '/json-response',
  '/fedcm-from-autofill',
  '/metrics',
  '/error-api',
  '/idp-links',
  '/idp-registration',
  '/lightweight',
  '/menu',
];

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function startService(name, scriptRelPath, env) {
  const child = spawn(process.execPath, [path.join(REPO_ROOT, scriptRelPath)], {
    cwd: REPO_ROOT,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let output = '';
  const append = (chunk) => {
    output = (output + chunk.toString('utf8')).slice(-4000);
  };
  child.stdout.on('data', append);
  child.stderr.on('data', append);

  return {
    name,
    child,
    getOutput: () => output,
  };
}

async function waitForHealthz(service, baseUrl, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (service.child.exitCode !== null) {
      throw new Error(
        `${service.name} exited prematurely with code ${service.child.exitCode}:\n${service.getOutput()}`,
      );
    }
    try {
      const res = await fetch(`${baseUrl}/healthz`);
      if (res.status === 200) {
        return;
      }
    } catch {
      // Server not listening yet.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(
    `Timed out waiting for ${service.name} (${baseUrl}/healthz):\n${service.getOutput()}`,
  );
}

async function stopService(service) {
  if (!service?.child || service.child.exitCode !== null) {
    return;
  }
  const { child } = service;
  const exited = new Promise((resolve) => child.once('exit', resolve));
  child.kill('SIGTERM');
  const killTimer = setTimeout(() => {
    if (child.exitCode === null) {
      child.kill('SIGKILL');
    }
  }, 3000);
  killTimer.unref();
  await exited;
  clearTimeout(killTimer);
}

function updateCookieJar(jar, res) {
  const setCookies =
    typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : [];
  for (const header of setCookies) {
    const [pair] = header.split(';');
    const eqIdx = pair.indexOf('=');
    if (eqIdx > 0) {
      const name = pair.slice(0, eqIdx).trim();
      const value = pair.slice(eqIdx + 1).trim();
      jar.set(name, value);
    }
  }
}

function formatCookieHeader(jar) {
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
}

async function signInIdp(
  baseUrl,
  username = 'demo@example.com',
  status = 'signed_in',
) {
  const jar = new Map();

  const userRes = await fetch(`${baseUrl}/auth/username`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
    },
    body: JSON.stringify({ username }),
  });
  assert.equal(
    userRes.status,
    200,
    `POST ${baseUrl}/auth/username failed (${userRes.status})`,
  );
  updateCookieJar(jar, userRes);

  const passRes = await fetch(`${baseUrl}/auth/password`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
      Cookie: formatCookieHeader(jar),
    },
    body: JSON.stringify({ password: 'demo-password', status }),
  });
  assert.equal(
    passRes.status,
    200,
    `POST ${baseUrl}/auth/password failed (${passRes.status})`,
  );
  updateCookieJar(jar, passRes);

  const cookie = formatCookieHeader(jar);
  assert.ok(cookie.length > 0, `Expected session cookie from ${baseUrl}`);
  return cookie;
}

async function getIdpAccountId(baseUrl, cookie) {
  const res = await fetch(`${baseUrl}/auth/accounts`, {
    headers: {
      Cookie: cookie,
      'Sec-Fetch-Dest': 'webidentity',
    },
  });
  assert.equal(
    res.status,
    200,
    `GET ${baseUrl}/auth/accounts failed (${res.status})`,
  );
  const data = await res.json();
  assert.ok(
    Array.isArray(data.accounts) && data.accounts.length > 0,
    `Expected at least one account from ${baseUrl}/auth/accounts`,
  );
  return data.accounts[0].id;
}

async function mintIdToken(
  idpUrl,
  {
    cookie,
    origin,
    clientId,
    accountId,
    nonce,
    disclosureTextShown = 'true',
    disclosureShownFor,
    isAutoSelected,
  },
) {
  const form = new URLSearchParams({
    client_id: clientId,
    account_id: accountId,
    params: JSON.stringify({ nonce }),
  });
  if (disclosureTextShown !== null && disclosureTextShown !== undefined) {
    form.set('disclosure_text_shown', String(disclosureTextShown));
  }
  if (disclosureShownFor !== undefined) {
    if (Array.isArray(disclosureShownFor)) {
      for (const field of disclosureShownFor) {
        form.append('disclosure_shown_for', field);
      }
    } else {
      form.set('disclosure_shown_for', String(disclosureShownFor));
    }
  }
  if (isAutoSelected !== undefined) {
    form.set('is_auto_selected', String(isAutoSelected));
  }
  return fetch(`${idpUrl}/auth/idtokens`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Sec-Fetch-Dest': 'webidentity',
      Origin: origin,
      Cookie: cookie,
    },
    body: form.toString(),
  });
}

function decodeJwtPart(segment) {
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}

function extractMetaNonce(html) {
  const match =
    html.match(/<meta\s+[^>]*name=["']nonce["'][^>]*content=["']([^"']+)["']/i) ||
    html.match(/<meta\s+[^>]*content=["']([^"']+)["'][^>]*name=["']nonce["']/i);
  return match?.[1] || null;
}

describe('FedCM Demo API & Security Integration Tests', () => {
  const services = [];
  let rpUrl;
  let idp1Url;
  let idp2Url;

  before(async () => {
    const [rpPort, idp1Port, idp2Port] = await Promise.all([
      getFreePort(),
      getFreePort(),
      getFreePort(),
    ]);

    rpUrl = `http://127.0.0.1:${rpPort}`;
    idp1Url = `http://127.0.0.1:${idp1Port}`;
    idp2Url = `http://127.0.0.1:${idp2Port}`;

    const baseEnv = {
      ...process.env,
      HOST: '127.0.0.1',
      DEV_ENV: 'true',
      IDP_PRIVATE_JWK: '',
      RP_PORT: String(rpPort),
      IDP1_PORT: String(idp1Port),
      IDP2_PORT: String(idp2Port),
      RP_URL: rpUrl,
      IDP1_URL: idp1Url,
      IDP2_URL: idp2Url,
      IDP1_JWKS_URL: `${idp1Url}/.well-known/jwks.json`,
      IDP2_JWKS_URL: `${idp2Url}/.well-known/jwks.json`,
      CODE_SOURCE: 'https://github.com/GoogleChromeLabs/fedcm-demo',
    };
    delete baseEnv.IDP_ROLE;
    delete baseEnv.PORT;

    try {
      const rp = startService('RP', 'fedcm-demo-rp/server.js', {
        ...baseEnv,
        PORT: String(rpPort),
      });
      services.push(rp);

      const idp1 = startService('IDP1', 'fedcm-demo-idp/server.js', {
        ...baseEnv,
        IDP_ROLE: 'idp1',
        PORT: String(idp1Port),
      });
      services.push(idp1);

      const idp2 = startService('IDP2', 'fedcm-demo-idp/server.js', {
        ...baseEnv,
        IDP_ROLE: 'idp2',
        PORT: String(idp2Port),
      });
      services.push(idp2);

      await Promise.all([
        waitForHealthz(rp, rpUrl),
        waitForHealthz(idp1, idp1Url),
        waitForHealthz(idp2, idp2Url),
      ]);
    } catch (error) {
      await Promise.all(services.map(stopService));
      throw error;
    }
  });

  after(async () => {
    await Promise.all(services.map(stopService));
  });

  it('returns 200 on /healthz for RP, IdP 1, and IdP 2', async () => {
    for (const [label, baseUrl] of [
      ['RP', rpUrl],
      ['IDP1', idp1Url],
      ['IDP2', idp2Url],
    ]) {
      const res = await fetch(`${baseUrl}/healthz`);
      assert.equal(res.status, 200, `${label} /healthz should return 200`);
    }
  });

  it('serves valid ES256 JWKS with distinct kids on IdP 1 and IdP 2', async () => {
    const [res1, res2] = await Promise.all([
      fetch(`${idp1Url}/.well-known/jwks.json`),
      fetch(`${idp2Url}/.well-known/jwks.json`),
    ]);

    assert.equal(res1.status, 200);
    assert.equal(res2.status, 200);

    const [jwks1, jwks2] = await Promise.all([res1.json(), res2.json()]);
    assert.ok(Array.isArray(jwks1.keys) && jwks1.keys.length > 0);
    assert.ok(Array.isArray(jwks2.keys) && jwks2.keys.length > 0);

    const key1 = jwks1.keys.find((k) => k.kid === 'idp1-demo-es256');
    const key2 = jwks2.keys.find((k) => k.kid === 'idp2-demo-es256');
    assert.ok(key1, 'IdP 1 JWKS must include kid "idp1-demo-es256"');
    assert.ok(key2, 'IdP 2 JWKS must include kid "idp2-demo-es256"');

    for (const [label, key] of [
      ['IDP1', key1],
      ['IDP2', key2],
    ]) {
      assert.equal(key.kty, 'EC', `${label} JWK must be EC`);
      assert.equal(key.crv, 'P-256', `${label} JWK must use P-256`);
      assert.equal(key.alg, 'ES256', `${label} JWK must declare ES256`);
      assert.equal(key.use, 'sig', `${label} JWK must declare use=sig`);
      assert.equal(key.d, undefined, `${label} JWK must not expose private key d`);
      const pubKey = crypto.createPublicKey({ key, format: 'jwk' });
      assert.equal(pubKey.asymmetricKeyType, 'ec');
    }

    assert.notEqual(key1.kid, key2.kid);
    assert.notEqual(key1.x, key2.x, 'IdP 1 and IdP 2 must have distinct ES256 keys');
  });

  it('serves valid FedCM discovery and config JSON with top-level supports_use_other_account', async () => {
    for (const [label, baseUrl] of [
      ['IDP1', idp1Url],
      ['IDP2', idp2Url],
    ]) {
      const wellKnownRes = await fetch(`${baseUrl}/.well-known/web-identity`);
      assert.equal(wellKnownRes.status, 200, `${label} /.well-known/web-identity`);
      const wellKnown = await wellKnownRes.json();
      assert.equal(typeof wellKnown, 'object');
      assert.ok(
        wellKnown.accounts_endpoint || Array.isArray(wellKnown.provider_urls),
        `${label} /.well-known/web-identity must declare accounts_endpoint or provider_urls`,
      );
      assert.equal(
        wellKnown.login_url,
        '/login',
        `${label} /.well-known/web-identity must point login_url to /login`,
      );

      for (const configPath of [
        '/fedcm.json',
        '/fedcm-json-response.json',
        '/fedcm-response-metric.json',
      ]) {
        const res = await fetch(`${baseUrl}${configPath}`);
        assert.equal(res.status, 200, `${label} ${configPath}`);
        const config = await res.json();
        assert.ok(config.accounts_endpoint, `${label} ${configPath} missing accounts_endpoint`);
        assert.ok(
          config.id_assertion_endpoint,
          `${label} ${configPath} missing id_assertion_endpoint`,
        );
        assert.equal(
          config.login_url,
          '/login',
          `${label} ${configPath} must point login_url to /login`,
        );
        assert.equal(
          config.supports_use_other_account,
          true,
          `${label} ${configPath} must set top-level supports_use_other_account: true`,
        );
      }

      // Dedicated /login renders the Sign-in form even when already signed in,
      // and /reauth renders a visible readonly autocomplete="username" input.
      const signedInCookie = await signInIdp(baseUrl, 'demo@example.com');
      const loginRes = await fetch(`${baseUrl}/login`, {
        headers: { Cookie: signedInCookie },
        redirect: 'manual',
      });
      assert.equal(
        loginRes.status,
        200,
        `${label} GET /login must render Sign-in form without redirecting when signed in`,
      );
      const loginHtml = await loginRes.text();
      assert.match(loginHtml, /<h2>Sign-in<\/h2>/);
      assert.ok(loginHtml.includes('demo@example.com'));

      const reauthRes = await fetch(`${baseUrl}/reauth`, {
        headers: { Cookie: signedInCookie },
      });
      assert.equal(reauthRes.status, 200, `${label} GET /reauth`);
      const reauthHtml = await reauthRes.text();
      assert.doesNotMatch(
        reauthHtml,
        /<input[^>]*type="hidden"[^>]*name="username"/i,
        `${label} /reauth must not use a hidden username input`,
      );
      assert.match(
        reauthHtml,
        /<input[^>]*type="text"[^>]*name="username"[^>]*autocomplete="username"[^>]*readonly/is,
        `${label} /reauth must render a visible readonly text username input with autocomplete="username"`,
      );
    }
  });

  it('serves /client.js and /fedcm.js as application/javascript with no uninterpolated templates or dummy Set-Cookie', async () => {
    for (const [label, baseUrl] of [
      ['IDP1', idp1Url],
      ['IDP2', idp2Url],
    ]) {
      for (const scriptPath of ['/client.js', '/fedcm.js']) {
        const res = await fetch(`${baseUrl}${scriptPath}`);
        assert.equal(res.status, 200, `${label} ${scriptPath}`);
        const contentType = res.headers.get('content-type') || '';
        assert.match(
          contentType,
          /application\/javascript/i,
          `${label} ${scriptPath} expected application/javascript, got ${contentType}`,
        );
        const setCookie = res.headers.get('set-cookie') || '';
        assert.doesNotMatch(
          setCookie,
          /\btest\b/i,
          `${label} ${scriptPath} must not emit Set-Cookie: test`,
        );
        const body = await res.text();
        assert.ok(
          !body.includes('{{'),
          `${label} ${scriptPath} contains uninterpolated template placeholder`,
        );
      }
    }

    const rpClientRes = await fetch(`${rpUrl}/client.js`);
    assert.equal(rpClientRes.status, 200);
    assert.match(
      rpClientRes.headers.get('content-type') || '',
      /(application|text)\/javascript/i,
    );
    const rpClientBody = await rpClientRes.text();
    assert.ok(!rpClientBody.includes('{{'));
  });

  it('rejects GET /auth/accounts without Sec-Fetch-Dest: webidentity even with X-Requested-With', async () => {
    for (const [label, baseUrl] of [
      ['IDP1', idp1Url],
      ['IDP2', idp2Url],
    ]) {
      const cookie = await signInIdp(baseUrl);

      const noHeadersRes = await fetch(`${baseUrl}/auth/accounts`, {
        headers: { Cookie: cookie },
      });
      assert.ok(
        noHeadersRes.status === 400 || noHeadersRes.status === 403,
        `${label} /auth/accounts without Sec-Fetch-Dest should return 400/403, got ${noHeadersRes.status}`,
      );

      const xhrOnlyRes = await fetch(`${baseUrl}/auth/accounts`, {
        headers: {
          Cookie: cookie,
          'X-Requested-With': 'XMLHttpRequest',
        },
      });
      assert.ok(
        xhrOnlyRes.status === 400 || xhrOnlyRes.status === 403,
        `${label} /auth/accounts with only X-Requested-With should return 400/403, got ${xhrOnlyRes.status}`,
      );

      const fedcmRes = await fetch(`${baseUrl}/auth/accounts`, {
        headers: {
          Cookie: cookie,
          'Sec-Fetch-Dest': 'webidentity',
        },
      });
      assert.equal(
        fedcmRes.status,
        200,
        `${label} /auth/accounts with Sec-Fetch-Dest: webidentity should return 200`,
      );
      const payload = await fedcmRes.json();
      assert.ok(Array.isArray(payload.accounts) && payload.accounts.length > 0);
    }
  });

  it('does not reflect untrusted Origin with credentials on OPTIONS /auth/accounts', async () => {
    for (const [label, baseUrl] of [
      ['IDP1', idp1Url],
      ['IDP2', idp2Url],
    ]) {
      const res = await fetch(`${baseUrl}/auth/accounts`, {
        method: 'OPTIONS',
        headers: {
          Origin: 'https://evil.example',
          'Access-Control-Request-Method': 'GET',
        },
      });
      const acao = res.headers.get('access-control-allow-origin');
      const acac = res.headers.get('access-control-allow-credentials');
      assert.ok(
        !(acao === 'https://evil.example' && acac === 'true'),
        `${label} reflected untrusted origin with credentials`,
      );
      assert.notEqual(
        acao,
        'https://evil.example',
        `${label} must not allow https://evil.example via ACAO`,
      );
    }
  });

  it('issues valid ES256 JWT with allowlisted CORS on POST /auth/idtokens and rejects untrusted Origin', async () => {
    const idpCookie = await signInIdp(idp1Url);
    const accountId = await getIdpAccountId(idp1Url, idpCookie);
    const nonce = crypto.randomBytes(16).toString('hex');

    const okRes = await mintIdToken(idp1Url, {
      cookie: idpCookie,
      origin: rpUrl,
      clientId: rpUrl,
      accountId,
      nonce,
    });
    assert.equal(okRes.status, 200, `POST /auth/idtokens failed (${okRes.status})`);
    assert.equal(okRes.headers.get('access-control-allow-origin'), rpUrl);
    assert.equal(okRes.headers.get('access-control-allow-credentials'), 'true');

    const { token } = await okRes.json();
    assert.equal(typeof token, 'string');
    const parts = token.split('.');
    assert.equal(parts.length, 3, 'ID token must be a compact JWS');

    const [headerB64, payloadB64, sigB64] = parts;
    const header = decodeJwtPart(headerB64);
    const payload = decodeJwtPart(payloadB64);
    assert.equal(header.alg, 'ES256');
    assert.equal(header.kid, 'idp1-demo-es256');
    assert.equal(payload.iss, idp1Url);
    assert.equal(payload.aud, rpUrl);
    assert.equal(payload.sub, accountId);
    assert.equal(payload.nonce, nonce);

    const jwksRes = await fetch(`${idp1Url}/.well-known/jwks.json`);
    const { keys } = await jwksRes.json();
    const jwk = keys.find((k) => k.kid === header.kid);
    assert.ok(jwk, `Published JWKS missing kid ${header.kid}`);
    const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const verified = crypto.verify(
      'sha256',
      Buffer.from(`${headerB64}.${payloadB64}`),
      { key: publicKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(sigB64, 'base64url'),
    );
    assert.equal(verified, true, 'ES256 JWT signature must verify against IdP 1 JWKS');

    const evilRes = await mintIdToken(idp1Url, {
      cookie: idpCookie,
      origin: 'https://evil.example',
      clientId: rpUrl,
      accountId,
      nonce,
    });
    assert.ok(
      evilRes.status === 400 || evilRes.status === 403,
      `Expected 400/403 for untrusted Origin on POST /auth/idtokens, got ${evilRes.status}`,
    );
    assert.equal(evilRes.headers.get('access-control-allow-origin'), null);
    assert.equal(evilRes.headers.get('access-control-allow-credentials'), null);
  });

  it('verifies ES256 ID token on RP POST /verify, grants /home, and rejects nonce replay', async () => {
    const rpJar = new Map();
    const indexRes = await fetch(`${rpUrl}/`);
    assert.equal(indexRes.status, 200);
    updateCookieJar(rpJar, indexRes);
    const indexHtml = await indexRes.text();

    const nonce = extractMetaNonce(indexHtml);
    assert.ok(nonce, 'RP GET / must include <meta name="nonce">');
    assert.ok(rpJar.size > 0, 'RP GET / must establish a session cookie');

    const idpCookie = await signInIdp(idp1Url);
    const accountId = await getIdpAccountId(idp1Url, idpCookie);
    const tokenRes = await mintIdToken(idp1Url, {
      cookie: idpCookie,
      origin: rpUrl,
      clientId: rpUrl,
      accountId,
      nonce,
    });
    assert.equal(tokenRes.status, 200);
    const { token } = await tokenRes.json();

    const verifyRes = await fetch(`${rpUrl}/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: formatCookieHeader(rpJar),
      },
      body: JSON.stringify({ token }),
    });
    assert.equal(
      verifyRes.status,
      200,
      `RP POST /verify should accept valid ES256 token, got ${verifyRes.status}`,
    );
    updateCookieJar(rpJar, verifyRes);
    const verifiedUser = await verifyRes.json();
    assert.ok(verifiedUser.user_id || verifiedUser.username);

    const homeRes = await fetch(`${rpUrl}/home`, {
      headers: { Cookie: formatCookieHeader(rpJar) },
      redirect: 'manual',
    });
    assert.equal(
      homeRes.status,
      200,
      `RP GET /home should return 200 for verified session, got ${homeRes.status}`,
    );

    const replayRes = await fetch(`${rpUrl}/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: formatCookieHeader(rpJar),
      },
      body: JSON.stringify({ token }),
    });
    assert.equal(
      replayRes.status,
      401,
      `Replaying the same nonce on RP POST /verify must return 401, got ${replayRes.status}`,
    );
  });

  it('blocks open redirects on RP GET /signout', async () => {
    for (const maliciousBack of [
      'https://evil.example',
      '//evil.example',
      'https://evil.example/phish',
    ]) {
      const res = await fetch(
        `${rpUrl}/signout?back=${encodeURIComponent(maliciousBack)}`,
        { redirect: 'manual' },
      );
      assert.ok(
        res.status >= 300 && res.status < 400,
        `Expected redirect status for back=${maliciousBack}, got ${res.status}`,
      );
      const location = res.headers.get('location') || '';
      assert.equal(
        location,
        '/',
        `Expected safe redirect to "/", got "${location}" for back=${maliciousBack}`,
      );
    }

    const safeRes = await fetch(`${rpUrl}/signout?back=%2Factive-mode`, {
      redirect: 'manual',
    });
    assert.ok(safeRes.status >= 300 && safeRes.status < 400);
    assert.equal(safeRes.headers.get('location'), '/active-mode');
  });

  it('sanitizes javascript: back parameter on IdP GET /home', async () => {
    for (const [label, baseUrl] of [
      ['IDP1', idp1Url],
      ['IDP2', idp2Url],
    ]) {
      const cookie = await signInIdp(baseUrl);
      const res = await fetch(
        `${baseUrl}/home?back=${encodeURIComponent('javascript:alert(1)')}`,
        {
          headers: { Cookie: cookie },
          redirect: 'manual',
        },
      );
      assert.equal(res.status, 200, `${label} /home should render 200 for signed-in user`);
      const html = await res.text();
      assert.doesNotMatch(
        html,
        /href\s*=\s*["']?\s*javascript:/i,
        `${label} /home must not render javascript: href`,
      );
    }
  });

  it('serves IdP /error.html for all 5 FedCM error codes and escapes untrusted type params', async () => {
    const expectedTitles = [
      ['invalid_request', 'Invalid Request'],
      ['unauthorized_client', 'Unauthorized Client'],
      ['access_denied', 'Access Denied'],
      ['server_error', 'Server Error'],
      ['temporarily_unavailable', 'Temporarily Unavailable'],
    ];

    for (const [label, baseUrl] of [
      ['IDP1', idp1Url],
      ['IDP2', idp2Url],
    ]) {
      for (const [code, title] of expectedTitles) {
        const res = await fetch(`${baseUrl}/error.html?type=${encodeURIComponent(code)}`);
        assert.equal(res.status, 200, `${label} /error.html?type=${code}`);
        const html = await res.text();
        assert.ok(html.includes(title), `${label} /error.html?type=${code} missing title "${title}"`);
        assert.ok(html.includes(code), `${label} /error.html?type=${code} missing code "${code}"`);
      }

      const xssRes = await fetch(
        `${baseUrl}/error.html?type=${encodeURIComponent('<script>alert(1)</script>')}`,
      );
      assert.equal(xssRes.status, 200);
      const xssHtml = await xssRes.text();
      assert.ok(
        !xssHtml.includes('<script>alert(1)</script>'),
        `${label} /error.html must escape HTML in type parameter`,
      );
      assert.ok(xssHtml.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

      const protoRes = await fetch(`${baseUrl}/error.html?type=toString`);
      assert.equal(protoRes.status, 200);
      const protoHtml = await protoRes.text();
      assert.ok(
        protoHtml.includes('Authentication Error'),
        `${label} /error.html?type=toString should fall back to default error`,
      );
    }
  });

  it('serves RP /error-api and returns structured FedCM Error API payloads with allowlisted CORS on POST /auth/idtokens', async () => {
    const rpRes = await fetch(`${rpUrl}/error-api`);
    assert.equal(rpRes.status, 200, 'RP GET /error-api should return 200');
    const rpHtml = await rpRes.text();
    assert.ok(!rpHtml.includes('unpkg.com'), 'RP /error-api must not reference unpkg.com');
    assert.ok(!rpHtml.includes('mwc-'), 'RP /error-api must not contain legacy mwc- elements');
    assert.ok(rpHtml.includes('id="error-details"'), 'RP /error-api must include #error-details');
    assert.ok(rpHtml.includes('IdentityCredentialError'), 'RP /error-api must document IdentityCredentialError');

    const errorCases = [
      ['invalid_request', 400],
      ['unauthorized_client', 401],
      ['access_denied', 403],
      ['server_error', 500],
      ['temporarily_unavailable', 503],
    ];

    for (const [status, expectedHttpStatus] of errorCases) {
      const testUser = `error-${status}@example.com`;
      const idpCookie = await signInIdp(idp1Url, testUser, status);
      const accountId = await getIdpAccountId(idp1Url, idpCookie);
      const nonce = crypto.randomBytes(16).toString('hex');

      const errRes = await mintIdToken(idp1Url, {
        cookie: idpCookie,
        origin: rpUrl,
        clientId: rpUrl,
        accountId,
        nonce,
      });

      assert.equal(
        errRes.status,
        expectedHttpStatus,
        `POST /auth/idtokens with status=${status} should return ${expectedHttpStatus}`,
      );
      assert.equal(errRes.headers.get('access-control-allow-origin'), rpUrl);
      assert.equal(errRes.headers.get('access-control-allow-credentials'), 'true');

      const body = await errRes.json();
      assert.deepEqual(body, {
        error: {
          code: status,
          url: `${idp1Url}/error.html?type=${encodeURIComponent(status)}`,
        },
      });

      const accountsRes = await fetch(`${idp1Url}/auth/accounts`, {
        headers: {
          Cookie: idpCookie,
          'Sec-Fetch-Dest': 'webidentity',
        },
      });
      assert.equal(accountsRes.status, 200);
      const accountsData = await accountsRes.json();
      assert.deepEqual(
        accountsData.accounts[0].approved_clients,
        [],
        `Denied assertion (${status}) must not add RP to approved_clients`,
      );
    }

    const jsonErrCookie = await signInIdp(
      idp1Url,
      'error-json-access-denied@example.com',
      'access_denied',
    );
    const jsonErrAccountId = await getIdpAccountId(idp1Url, jsonErrCookie);
    const jsonErrForm = new URLSearchParams({
      client_id: rpUrl,
      account_id: jsonErrAccountId,
      disclosure_text_shown: 'true',
      params: JSON.stringify({ nonce: crypto.randomBytes(16).toString('hex') }),
    });
    const jsonErrRes = await fetch(`${idp1Url}/auth/id-assertion-json-response`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Sec-Fetch-Dest': 'webidentity',
        Origin: rpUrl,
        Cookie: jsonErrCookie,
      },
      body: jsonErrForm.toString(),
    });
    assert.equal(jsonErrRes.status, 403);
    assert.equal(jsonErrRes.headers.get('access-control-allow-origin'), rpUrl);
    assert.equal(jsonErrRes.headers.get('access-control-allow-credentials'), 'true');
    assert.deepEqual(await jsonErrRes.json(), {
      error: {
        code: 'access_denied',
        url: `${idp1Url}/error.html?type=access_denied`,
      },
    });
    const jsonErrAccountsRes = await fetch(`${idp1Url}/auth/accounts`, {
      headers: {
        Cookie: jsonErrCookie,
        'Sec-Fetch-Dest': 'webidentity',
      },
    });
    assert.equal(jsonErrAccountsRes.status, 200);
    const jsonErrAccounts = await jsonErrAccountsRes.json();
    assert.deepEqual(
      jsonErrAccounts.accounts[0].approved_clients,
      [],
      'Denied JSON assertion must not add RP to approved_clients',
    );

    const deniedCookie = await signInIdp(
      idp1Url,
      'error-untrusted@example.com',
      'access_denied',
    );
    const deniedAccountId = await getIdpAccountId(idp1Url, deniedCookie);
    const evilRes = await mintIdToken(idp1Url, {
      cookie: deniedCookie,
      origin: 'https://evil.example',
      clientId: rpUrl,
      accountId: deniedAccountId,
      nonce: crypto.randomBytes(16).toString('hex'),
    });
    assert.ok(evilRes.status === 400 || evilRes.status === 403);
    assert.equal(evilRes.headers.get('access-control-allow-origin'), null);
    assert.equal(evilRes.headers.get('access-control-allow-credentials'), null);
  });

  it('returns deduplicated login_hints on GET /auth/accounts for seeded, multiple-accounts, and new accounts', async () => {
    const fetchAccounts = async (username) => {
      const cookie = await signInIdp(idp1Url, username);
      const res = await fetch(`${idp1Url}/auth/accounts`, {
        headers: {
          Cookie: cookie,
          'Sec-Fetch-Dest': 'webidentity',
        },
      });
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.ok(Array.isArray(data.accounts) && data.accounts.length > 0);
      return data.accounts;
    };

    const seededAccounts = await fetchAccounts('demo@allowed-domain.example');
    assert.deepEqual(seededAccounts[0].login_hints, [
      'demo@allowed-domain.example',
    ]);

    const multiAccounts = await fetchAccounts('multiple-accounts');
    assert.equal(multiAccounts.length, 3);
    for (const account of multiAccounts) {
      assert.ok(
        Array.isArray(account.login_hints) && account.login_hints.length > 0,
        `Account ${account.username} missing login_hints`,
      );
      assert.equal(
        new Set(account.login_hints).size,
        account.login_hints.length,
        `Account ${account.username} has duplicate login_hints`,
      );
      assert.ok(account.login_hints.includes(account.username));
      assert.ok(account.login_hints.includes(account.email));
    }

    const newUsername = `new-user-${crypto.randomBytes(4).toString('hex')}@example.com`;
    const newAccounts = await fetchAccounts(newUsername);
    assert.deepEqual(newAccounts[0].login_hints, [newUsername]);
  });

  it('echoes fedcm_meta (is_auto_selected, disclosure_shown_for) in signed ES256 JWT and passes it through RP POST /verify', async () => {
    const rpJar = new Map();
    const pageRes = await fetch(`${rpUrl}/auto-reauthn`);
    assert.equal(pageRes.status, 200);
    updateCookieJar(rpJar, pageRes);
    const nonce = extractMetaNonce(await pageRes.text());
    assert.ok(nonce, 'RP GET /auto-reauthn must include <meta name="nonce">');

    const idpCookie = await signInIdp(idp1Url, 'demo@example.com');
    const accountId = await getIdpAccountId(idp1Url, idpCookie);

    const tokenRes = await mintIdToken(idp1Url, {
      cookie: idpCookie,
      origin: rpUrl,
      clientId: rpUrl,
      accountId,
      nonce,
      disclosureShownFor: 'username,tel',
      isAutoSelected: 'true',
    });
    assert.equal(tokenRes.status, 200);
    const { token } = await tokenRes.json();

    const [headerB64, payloadB64, sigB64] = token.split('.');
    const header = decodeJwtPart(headerB64);
    const payload = decodeJwtPart(payloadB64);
    assert.deepEqual(payload.fedcm_meta, {
      is_auto_selected: true,
      disclosure_shown_for: ['username', 'tel'],
    });

    const jwksRes = await fetch(`${idp1Url}/.well-known/jwks.json`);
    const { keys } = await jwksRes.json();
    const jwk = keys.find((k) => k.kid === header.kid);
    assert.ok(jwk);
    const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    assert.equal(
      crypto.verify(
        'sha256',
        Buffer.from(`${headerB64}.${payloadB64}`),
        { key: publicKey, dsaEncoding: 'ieee-p1363' },
        Buffer.from(sigB64, 'base64url'),
      ),
      true,
      'JWT with fedcm_meta must verify against IdP 1 JWKS',
    );

    const verifyRes = await fetch(`${rpUrl}/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: formatCookieHeader(rpJar),
      },
      body: JSON.stringify({ token }),
    });
    assert.equal(verifyRes.status, 200);
    const verified = await verifyRes.json();
    assert.deepEqual(verified.fedcm_meta, {
      is_auto_selected: true,
      disclosure_shown_for: ['username', 'tel'],
    });

    // Unapproved account: invalid disclosure_shown_for tokens and missing disclosure
    // params must be rejected (400) without mutating approved_clients; explicit
    // suppressed disclosure (fields: []) mints minimal claims that RP POST /verify accepts.
    const freshUsername = `fields-empty-${crypto.randomBytes(4).toString('hex')}@example.com`;
    const freshCookie = await signInIdp(idp1Url, freshUsername);
    const freshAccountId = await getIdpAccountId(idp1Url, freshCookie);

    const bogusDisclosureRes = await mintIdToken(idp1Url, {
      cookie: freshCookie,
      origin: rpUrl,
      clientId: rpUrl,
      accountId: freshAccountId,
      nonce,
      disclosureTextShown: 'false',
      disclosureShownFor: 'bogus',
    });
    assert.equal(bogusDisclosureRes.status, 400);
    const bogusBody = await bogusDisclosureRes.json();
    assert.equal(bogusBody.token, undefined);
    const bogusAccountsRes = await fetch(`${idp1Url}/auth/accounts`, {
      headers: {
        Cookie: freshCookie,
        'Sec-Fetch-Dest': 'webidentity',
      },
    });
    assert.equal(bogusAccountsRes.status, 200);
    const bogusAccounts = await bogusAccountsRes.json();
    assert.deepEqual(
      bogusAccounts.accounts[0].approved_clients,
      [],
      'Invalid disclosure_shown_for must not mutate approved_clients',
    );

    const missingDisclosureRes = await mintIdToken(idp1Url, {
      cookie: freshCookie,
      origin: rpUrl,
      clientId: rpUrl,
      accountId: freshAccountId,
      nonce,
      disclosureTextShown: null,
    });
    assert.equal(missingDisclosureRes.status, 400);

    const altRpJar = new Map();
    const altPageRes = await fetch(`${rpUrl}/alternative-fields`);
    assert.equal(altPageRes.status, 200);
    updateCookieJar(altRpJar, altPageRes);
    const altNonce = extractMetaNonce(await altPageRes.text());
    assert.ok(
      altNonce,
      'RP GET /alternative-fields must include <meta name="nonce">',
    );

    const suppressedRes = await mintIdToken(idp1Url, {
      cookie: freshCookie,
      origin: rpUrl,
      clientId: rpUrl,
      accountId: freshAccountId,
      nonce: altNonce,
      disclosureTextShown: 'false',
      disclosureShownFor: '',
      isAutoSelected: 'false',
    });
    assert.equal(suppressedRes.status, 200);
    const suppressedBody = await suppressedRes.json();
    const suppressedPayload = decodeJwtPart(suppressedBody.token.split('.')[1]);
    assert.equal(suppressedPayload.sub, freshAccountId);
    assert.equal(suppressedPayload.email, undefined);
    assert.equal(suppressedPayload.name, undefined);
    assert.deepEqual(suppressedPayload.fedcm_meta, {
      is_auto_selected: false,
      disclosure_shown_for: [],
    });

    const verifyMinimalRes = await fetch(`${rpUrl}/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: formatCookieHeader(altRpJar),
      },
      body: JSON.stringify({ token: suppressedBody.token }),
    });
    assert.equal(verifyMinimalRes.status, 200);
    const verifiedMinimal = await verifyMinimalRes.json();
    assert.equal(verifiedMinimal.sub, freshAccountId);
    assert.deepEqual(verifiedMinimal.fedcm_meta, {
      is_auto_selected: false,
      disclosure_shown_for: [],
    });
  });

  it(`serves all ${RP_ROUTES.length} RP routes with 200 and zero unpkg.com or mwc- references`, async () => {
    for (const route of RP_ROUTES) {
      const res = await fetch(`${rpUrl}${route}`);
      assert.equal(res.status, 200, `RP route ${route} should return 200`);
      const html = await res.text();
      assert.ok(
        !html.includes('unpkg.com'),
        `RP route ${route} must not reference unpkg.com`,
      );
      assert.ok(
        !html.includes('mwc-'),
        `RP route ${route} must not contain legacy mwc- elements`,
      );
    }
  });

  it('serves labeled FedCM configs, emits label_hints in /auth/accounts, and serves /account-labels', async () => {
    for (const [label, baseUrl] of [
      ['IDP1', idp1Url],
      ['IDP2', idp2Url],
    ]) {
      const wellKnownRes = await fetch(`${baseUrl}/.well-known/web-identity`);
      assert.equal(wellKnownRes.status, 200, `${label} /.well-known/web-identity`);
      const wellKnown = await wellKnownRes.json();
      assert.equal(
        wellKnown.provider_urls.length,
        1,
        `${label} /.well-known/web-identity must keep provider_urls at 1 entry`,
      );
      assert.equal(wellKnown.accounts_endpoint, '/auth/accounts');
      assert.equal(wellKnown.login_url, '/login');

      for (const [configPath, expectedLabel] of [
        ['/fedcm-developer.json', 'developer'],
        ['/fedcm-personal.json', 'personal'],
      ]) {
        const res = await fetch(`${baseUrl}${configPath}`);
        assert.equal(res.status, 200, `${label} ${configPath}`);
        const config = await res.json();
        assert.equal(
          config.account_label,
          expectedLabel,
          `${label} ${configPath} must declare account_label="${expectedLabel}"`,
        );
        assert.equal(config.accounts_endpoint, wellKnown.accounts_endpoint);
        assert.equal(config.login_url, wellKnown.login_url);
        assert.equal(config.supports_use_other_account, true);
      }

      const demoCookie = await signInIdp(baseUrl, 'demo@example.com');
      const demoRes = await fetch(`${baseUrl}/auth/accounts`, {
        headers: {
          Cookie: demoCookie,
          'Sec-Fetch-Dest': 'webidentity',
        },
      });
      assert.equal(demoRes.status, 200);
      const demoData = await demoRes.json();
      assert.deepEqual(demoData.accounts[0].label_hints, ['personal']);

      const multiCookie = await signInIdp(baseUrl, 'multiple-accounts');
      const multiRes = await fetch(`${baseUrl}/auth/accounts`, {
        headers: {
          Cookie: multiCookie,
          'Sec-Fetch-Dest': 'webidentity',
        },
      });
      assert.equal(multiRes.status, 200);
      const multiData = await multiRes.json();
      const byUsername = new Map(
        multiData.accounts.map((account) => [account.username, account]),
      );
      assert.equal(byUsername.get('multiple-accounts')?.label_hints, undefined);
      assert.deepEqual(byUsername.get('agektmr')?.label_hints, ['developer']);
      assert.deepEqual(byUsername.get('john.doe')?.label_hints, [
        'personal',
        'developer',
      ]);
    }

    const hhjsCookie = await signInIdp(idp1Url, 'hhjs@example.com');
    const hhjsRes = await fetch(`${idp1Url}/auth/accounts`, {
      headers: {
        Cookie: hhjsCookie,
        'Sec-Fetch-Dest': 'webidentity',
      },
    });
    assert.equal(hhjsRes.status, 200);
    const hhjsData = await hhjsRes.json();
    assert.deepEqual(hhjsData.accounts[0].label_hints, ['developer']);

    const pageRes = await fetch(`${rpUrl}/account-labels`);
    assert.equal(pageRes.status, 200, 'RP GET /account-labels should return 200');
    const html = await pageRes.text();
    assert.match(html, /FedCM RP Demo: Custom Account Labels/);
    assert.match(html, /fedcm-developer\.json/);
    assert.match(html, /fedcm-personal\.json/);
  });

  it('serves /storage-access on RP, /iframe-storage-access with CSP frame-ancestors, and /auth/status on IdP 1', async () => {
    const rpRes = await fetch(`${rpUrl}/storage-access`);
    assert.equal(rpRes.status, 200, 'RP GET /storage-access should return 200');
    const rpHtml = await rpRes.text();
    assert.ok(
      extractMetaNonce(rpHtml),
      'RP GET /storage-access must include <meta name="nonce">',
    );
    assert.ok(
      rpHtml.includes(`${idp1Url}/iframe-storage-access`),
      'RP GET /storage-access must embed IdP 1 /iframe-storage-access iframe',
    );

    const iframeRes = await fetch(`${idp1Url}/iframe-storage-access`);
    assert.equal(
      iframeRes.status,
      200,
      'IdP 1 GET /iframe-storage-access should return 200',
    );
    const csp = iframeRes.headers.get('content-security-policy') || '';
    assert.ok(
      csp.includes(`frame-ancestors ${rpUrl}`),
      `Expected CSP frame-ancestors ${rpUrl}, got "${csp}"`,
    );
    const nonceMatch = csp.match(/'nonce-([^']+)'/);
    assert.ok(nonceMatch, `Expected script-src CSP nonce in "${csp}"`);
    const iframeHtml = await iframeRes.text();
    assert.ok(
      iframeHtml.includes(`nonce="${nonceMatch[1]}"`),
      'IdP 1 /iframe-storage-access inline script must match CSP nonce',
    );
    assert.ok(
      !iframeHtml.includes('{{'),
      'IdP 1 /iframe-storage-access must not contain uninterpolated templates',
    );

    const noHeaderStatusRes = await fetch(`${idp1Url}/auth/status`);
    assert.equal(
      noHeaderStatusRes.status,
      400,
      'GET /auth/status without X-Requested-With should return 400',
    );

    const crossSiteStatusRes = await fetch(`${idp1Url}/auth/status`, {
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
        'Sec-Fetch-Site': 'cross-site',
      },
    });
    assert.equal(
      crossSiteStatusRes.status,
      403,
      'GET /auth/status with Sec-Fetch-Site: cross-site should return 403',
    );

    const unauthRes = await fetch(`${idp1Url}/auth/status`, {
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
      },
    });
    assert.equal(unauthRes.status, 200);
    assert.equal(unauthRes.headers.get('cache-control'), 'no-store');
    const unauthBody = await unauthRes.json();
    assert.deepEqual(unauthBody, { signedIn: false, username: null });

    const idpCookie = await signInIdp(idp1Url, 'demo@example.com');
    const authRes = await fetch(`${idp1Url}/auth/status`, {
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
        Cookie: idpCookie,
      },
    });
    assert.equal(authRes.status, 200);
    const authBody = await authRes.json();
    assert.deepEqual(authBody, {
      signedIn: true,
      username: 'demo@example.com',
    });
  });

  it('exposes federations in /fedcm.json, IdP links in well-known, renders flagged RP demos, and safely renders IdP /home experimental controls', async () => {
    const expectedSeedByRole = [
      { label: 'IDP1', baseUrl: idp1Url, id: 'idp1-elisa-beckett', name: 'Elisa Beckett' },
      { label: 'IDP2', baseUrl: idp2Url, id: 'idp2-alex-rivera', name: 'Alex Rivera' },
    ];

    for (const { label, baseUrl, id, name } of expectedSeedByRole) {
      const wellKnownRes = await fetch(`${baseUrl}/.well-known/web-identity`);
      assert.equal(wellKnownRes.status, 200, `${label} /.well-known/web-identity`);
      const wellKnown = await wellKnownRes.json();
      assert.equal(
        wellKnown.privacy_policy_url,
        `${baseUrl}/privacy_policy.html`,
        `${label} /.well-known/web-identity missing privacy_policy_url`,
      );
      assert.equal(
        wellKnown.terms_of_service_url,
        `${baseUrl}/terms_of_service.html`,
        `${label} /.well-known/web-identity missing terms_of_service_url`,
      );
      assert.equal(
        wellKnown.account_management_url,
        `${baseUrl}/home`,
        `${label} /.well-known/web-identity missing account_management_url`,
      );

      const configRes = await fetch(`${baseUrl}/fedcm.json`);
      assert.equal(configRes.status, 200, `${label} /fedcm.json`);
      const config = await configRes.json();
      assert.deepEqual(
        config.federations,
        ['https://fedcm-demo.example/federation'],
        `${label} /fedcm.json must include federations: ["https://fedcm-demo.example/federation"]`,
      );

      const cookie = await signInIdp(baseUrl);
      const homeRes = await fetch(`${baseUrl}/home`, {
        headers: { Cookie: cookie },
      });
      assert.equal(homeRes.status, 200, `${label} /home`);
      const homeHtml = await homeRes.text();
      assert.ok(!homeHtml.includes('{{'), `${label} /home has uninterpolated template`);
      assert.ok(homeHtml.includes('id="register-idp"'), `${label} /home missing #register-idp`);
      assert.ok(homeHtml.includes('id="unregister-idp"'), `${label} /home missing #unregister-idp`);
      assert.ok(homeHtml.includes('id="push-accounts"'), `${label} /home missing #push-accounts`);
      assert.ok(
        homeHtml.includes(`data-account-id="${id}"`),
        `${label} /home missing data-account-id`,
      );
      assert.ok(
        homeHtml.includes(`data-account-name="${name}"`),
        `${label} /home missing data-account-name`,
      );
      assert.ok(
        homeHtml.includes('data-account-email="demo@example.com"'),
        `${label} /home missing data-account-email`,
      );
      assert.ok(
        homeHtml.includes('data-account-picture="https://'),
        `${label} /home missing data-account-picture`,
      );

      const cspHeader = homeRes.headers.get('content-security-policy') || '';
      const nonceMatch = homeHtml.match(/<script\b[^>]*\bnonce="([^"]+)"/i);
      assert.ok(nonceMatch, `${label} /home missing script nonce attribute`);
      assert.ok(
        cspHeader.includes(`'nonce-${nonceMatch[1]}'`),
        `${label} /home script nonce must match Content-Security-Policy header`,
      );

      const scriptMatch = homeHtml.match(/<script\b[^>]*>([\s\S]*?)<\/script>/i);
      assert.ok(scriptMatch, `${label} /home missing module script`);
      const scriptBody = scriptMatch[1];
      assert.ok(
        !scriptBody.includes(id) &&
          !scriptBody.includes(name) &&
          !scriptBody.includes('demo@example.com'),
        `${label} /home script must read user metadata from data-* attributes instead of interpolating`,
      );

      const xssCookie = await signInIdp(baseUrl, 'xss-check@example.com');
      const xssPayloadUrl =
        'https://example.com/avatar.png?q="><script>alert(1)</script>';
      const updateRes = await fetch(`${baseUrl}/auth/account`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
          Cookie: xssCookie,
        },
        body: JSON.stringify({
          status: 'signed_in',
          given_name: 'Xss',
          family_name: 'Check',
          picture: xssPayloadUrl,
        }),
      });
      assert.equal(updateRes.status, 200, `${label} /auth/account update failed`);

      const xssHomeRes = await fetch(`${baseUrl}/home`, {
        headers: { Cookie: xssCookie },
      });
      assert.equal(xssHomeRes.status, 200, `${label} /home (xss user)`);
      const xssHomeHtml = await xssHomeRes.text();
      assert.ok(
        !xssHomeHtml.includes('<script>alert(1)</script>'),
        `${label} /home must escape HTML in data-account-picture`,
      );
      assert.ok(
        !xssHomeHtml.includes('"><script>'),
        `${label} /home must prevent attribute breakout`,
      );
      assert.ok(
        xssHomeHtml.includes('&lt;script&gt;alert(1)&lt;/script&gt;'),
        `${label} /home expected escaped picture attribute value`,
      );
    }

    const demoChecks = [
      {
        route: '/idp-links',
        mustInclude: [
          'FedCM RP Demo: IdP Links',
          'id="sign-in"',
          'id="disconnect-first"',
          'chrome://flags/#fedcm-idp-links',
          'account_management_url',
        ],
      },
      {
        route: '/idp-registration',
        mustInclude: [
          'FedCM RP Demo: IdP Registration API',
          'id="sign-in"',
          'configURL: "any"',
          'federation: "https://fedcm-demo.example/federation"',
          'multi_idp: true',
          'FedCmIdPRegistration',
          'chrome://flags/#fedcm-lightweight-mode',
          'chrome://flags/#fedcm-active-mode-multiple-identity-providers',
        ],
      },
      {
        route: '/lightweight',
        mustInclude: [
          'FedCM RP Demo: Lightweight FedCM (Accounts Push)',
          'id="sign-in"',
          'navigator.login.setStatus',
          'FedCmLightweightMode',
        ],
      },
    ];

    for (const { route, mustInclude } of demoChecks) {
      const res = await fetch(`${rpUrl}${route}`);
      assert.equal(res.status, 200, `RP ${route} should return 200`);
      const html = await res.text();
      assert.ok(extractMetaNonce(html), `RP ${route} must include <meta name="nonce">`);
      assert.ok(!html.includes('{{'), `RP ${route} contains uninterpolated template`);
      for (const token of mustInclude) {
        assert.ok(
          html.includes(token),
          `RP ${route} missing expected content: ${token}`,
        );
      }
    }
  });
});
