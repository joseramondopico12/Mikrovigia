'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const WebSocket = require('ws');
const { createApp } = require('../server');

function makeTempDataDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mikrovigia-test-'));
}

test('HTTP/WS integration: auth, CSRF, scopes, SSRF, health, logs clear, and WS', async (t) => {
  const dataDir = makeTempDataDir();
  const rawApiKey = `mv_${crypto.randomBytes(32).toString('hex')}`;
  const tokenHash = crypto.createHash('sha256').update(rawApiKey).digest('hex');

  const mockApiTokensCollection = {
    findOne: async (query) => {
      if (query?.tokenHash === tokenHash) {
        return {
          _id: 'tok1',
          id: 'tok1',
          name: 'stats-reader',
          tokenHash,
          scopes: ['read:stats'],
          revoked: false,
          expiresAt: null,
        };
      }
      return null;
    },
    updateOne: async () => ({ acknowledged: true }),
    find: () => ({ sort: () => ({ toArray: async () => [] }) }),
  };

  const mockDb = {
    admin: () => ({ ping: async () => ({ ok: 1 }) }),
  };

  const ctx = createApp({
    dataDir,
    db: mockDb,
    apiTokensCollection: mockApiTokensCollection,
    env: {
      ADMIN_PASSWORD: 'SuperSecretTestPassword123!',
      MIKROVIGIA_ENCRYPTION_KEY: 'test-master-encryption-key-2026!',
      DATA_DIR: dataDir,
      ALLOW_NO_ORIGIN_WS: 'true',
    },
  });

  await new Promise((resolve) => ctx.server.listen(0, '127.0.0.1', resolve));
  const { port } = ctx.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  t.after(async () => {
    ctx.mikrotikManager.stopAll();
    ctx.stopTimers();
    await new Promise((resolve) => ctx.server.close(resolve));
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  // 1. Public healthcheck & strict CSP header
  const healthRes = await fetch(`${baseUrl}/api/health`);
  assert.equal(healthRes.status, 200);
  const cspHeader = healthRes.headers.get('content-security-policy') || '';
  assert.ok(cspHeader.includes("style-src 'self'"));
  assert.ok(!cspHeader.includes("'unsafe-inline'"));
  const healthJson = await healthRes.json();
  assert.equal(healthJson.status, 'ok');

  // 2. Unauthenticated request blocked
  const unauthRes = await fetch(`${baseUrl}/api/logs`);
  assert.equal(unauthRes.status, 401);

  // 3. Login sets session cookie
  const loginRes = await fetch(`${baseUrl}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'SuperSecretTestPassword123!' }),
  });
  assert.equal(loginRes.status, 200);
  const setCookie = loginRes.headers.get('set-cookie') || '';
  const cookiePair = setCookie.split(';')[0];
  assert.ok(cookiePair.startsWith('mikrovigia_session='));

  // 4. Authenticated /api/auth/me and /api/health/deep
  const meRes = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: cookiePair } });
  assert.equal(meRes.status, 200);

  const deepRes = await fetch(`${baseUrl}/api/health/deep`, { headers: { Cookie: cookiePair } });
  assert.equal(deepRes.status, 200);
  const deepJson = await deepRes.json();
  assert.equal(deepJson.mongo.connected, true);

  // 5. CSRF blocks cross-origin POST with session cookie
  const csrfRes = await fetch(`${baseUrl}/api/settings`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Cookie: cookiePair,
      Origin: 'https://evil.example',
    },
    body: JSON.stringify({ homeCoords: { lat: 40.4, lng: -3.7, label: 'Test' } }),
  });
  assert.equal(csrfRes.status, 403);

  // 6. SSRF check in POST /api/mikrotik/config
  const ssrfRes = await fetch(`${baseUrl}/api/mikrotik/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ host: '127.0.0.1', port: 8729, useTls: true }),
  });
  assert.equal(ssrfRes.status, 400);

  // 7. API Key read:stats redaction and scope enforcement
  const snapRes = await fetch(`${baseUrl}/api/mikrotik/snapshot`, {
    headers: { 'X-API-Key': rawApiKey },
  });
  assert.equal(snapRes.status, 200);
  const snapJson = await snapRes.json();
  assert.deepEqual(snapJson.connections, []);
  assert.deepEqual(snapJson.wireguardPeers, []);
  assert.deepEqual(snapJson.eoipTunnels, []);
  assert.deepEqual(snapJson.wirelessClients, []);
  assert.deepEqual(snapJson.ipPools, []);

  const forbiddenScopeRes = await fetch(`${baseUrl}/api/history`, {
    headers: { 'X-API-Key': rawApiKey },
  });
  assert.equal(forbiddenScopeRes.status, 403);

  // 8. POST /api/logs/clear accepts routerId
  const clearRes = await fetch(`${baseUrl}/api/logs/clear`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ routerId: 'router-1' }),
  });
  assert.equal(clearRes.status, 200);
  const clearJson = await clearRes.json();
  assert.equal(clearJson.routerId, 'router-1');

  // 8b. POST /api/webhooks/test requires auth and returns 400 when WEBHOOK_URL is unset
  const unauthWebhookRes = await fetch(`${baseUrl}/api/webhooks/test`, { method: 'POST' });
  assert.equal(unauthWebhookRes.status, 401);

  const authWebhookRes = await fetch(`${baseUrl}/api/webhooks/test`, {
    method: 'POST',
    headers: { Cookie: cookiePair },
  });
  assert.equal(authWebhookRes.status, 400);

  // 9. WebSocket rejects unauthenticated and accepts valid cookie
  await new Promise((resolve) => {
    const wsBad = new WebSocket(`ws://127.0.0.1:${port}/ws/logs`);
    wsBad.on('close', (code) => {
      assert.equal(code, 4001);
      resolve();
    });
  });

  await new Promise((resolve, reject) => {
    const wsOk = new WebSocket(`ws://127.0.0.1:${port}/ws/logs`, {
      headers: { Cookie: cookiePair },
    });
    wsOk.on('open', () => {
      wsOk.close();
      resolve();
    });
    wsOk.on('error', reject);
  });

  // 10. Global logout revokes all sessions
  const logoutAllRes = await fetch(`${baseUrl}/api/logout`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ allSessions: true }),
  });
  assert.equal(logoutAllRes.status, 200);
  const afterLogoutRes = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: cookiePair } });
  assert.equal(afterLogoutRes.status, 401);
});
