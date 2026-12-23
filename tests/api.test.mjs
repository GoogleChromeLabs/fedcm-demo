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
  '/multi-idp',
  '/multi-idp-active',
  '/domain-hint',
  '/domain-hint-passive',
  '/alternative-fields',
  '/authorization',
  '/iframe',
  '/button',
  '/json-response',
  '/fedcm-from-autofill',
  '/metrics',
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

async function signInIdp(baseUrl, username = 'demo@example.com') {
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
    body: JSON.stringify({ password: 'demo-password', status: 'signed_in' }),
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
        assert.ok(config.login_url, `${label} ${configPath} missing login_url`);
        assert.equal(
          config.supports_use_other_account,
          true,
          `${label} ${configPath} must set top-level supports_use_other_account: true`,
        );
      }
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

  it('serves IdP /error.html?type=invalid_request with 200', async () => {
    for (const [label, baseUrl] of [
      ['IDP1', idp1Url],
      ['IDP2', idp2Url],
    ]) {
      const res = await fetch(`${baseUrl}/error.html?type=invalid_request`);
      assert.equal(res.status, 200, `${label} /error.html?type=invalid_request`);
    }
  });

  it('serves all 14 RP routes with 200 and zero unpkg.com or mwc- references', async () => {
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
});
