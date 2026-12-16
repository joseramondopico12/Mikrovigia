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
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mikrovigia-ovpn-test-'));
}

test('HTTP/WS integration: auth, CSRF, scopes, SSRF, OVPN endpoints, CSV export y WS /ws/ovpn', async (t) => {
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

  // Seed router state for OVPN endpoint testing
  const svc = ctx.mikrotikManager.upsertRouter('default', { name: 'CoreTest', host: '' });
  svc.state.status = 'connected';
  svc.state.ovpnConnections = [
    {
      key: 'default::server_user::sede1',
      routerId: 'default',
      routerName: 'CoreTest',
      role: 'server_user',
      roleLabel: 'Usuario OVPN (Server)',
      name: 'sede1',
      status: 'online',
      online: true,
      disabled: false,
      profile: 'ovpn',
      service: 'ovpn',
      callerId: '88.14.22.10',
      remoteAddress: '10.80.0.10',
      localAddress: '10.80.0.1',
      connectTo: '',
      uptime: '1h',
      rxBps: 5000,
      txBps: 2500,
      rxBytes: 1024,
      txBytes: 512,
      lastConnectedAt: '2026-12-16T17:00:00.000Z',
      lastSeenAt: '2026-12-16T18:00:00.000Z',
      lastConnectionSource: 'live',
      inactivitySeconds: 0,
      totalSessions: 2,
      availabilityPct: 100,
      comment: 'Sede 1',
    },
    {
      key: 'default::server_user::=evil',
      routerId: 'default',
      routerName: 'CoreTest',
      role: 'server_user',
      roleLabel: 'Usuario OVPN (Server)',
      name: '=evil',
      status: 'offline',
      online: false,
      disabled: false,
      profile: 'ovpn',
      service: 'ovpn',
      callerId: '203.0.113.5',
      remoteAddress: '10.80.0.20',
      localAddress: '',
      connectTo: '',
      uptime: '',
      rxBps: 0,
      txBps: 0,
      rxBytes: 0,
      txBytes: 0,
      lastConnectedAt: '2026-12-10T10:00:00.000Z',
      lastSeenAt: '2026-12-10T10:00:00.000Z',
      lastConnectionSource: 'secret_logout',
      inactivitySeconds: 500000,
      totalSessions: 1,
      availabilityPct: 20,
      comment: '',
    },
  ];
  ctx.pushEventToMemory({
    id: 'ev-test-1',
    routerId: 'default',
    routerName: 'CoreTest',
    connectionKey: 'default::server_user::sede1',
    name: 'sede1',
    eventType: 'connect',
    message: 'sede1 logged in',
    timestamp: '2026-12-16T17:00:00.000Z',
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

  // 2. Unauthenticated request blocked
  const unauthRes = await fetch(`${baseUrl}/api/ovpn/snapshot`);
  assert.equal(unauthRes.status, 401);

  // 3. Login sets session cookie
  const loginRes = await fetch(`${baseUrl}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'SuperSecretTestPassword123!' }),
  });
  assert.equal(loginRes.status, 200);
  const cookiePair = (loginRes.headers.get('set-cookie') || '').split(';')[0];
  assert.ok(cookiePair.startsWith('mikrovigia_session='));

  // 4. CSRF blocks cross-origin POST with session cookie
  const csrfRes = await fetch(`${baseUrl}/api/settings`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Cookie: cookiePair,
      Origin: 'https://evil.example',
    },
    body: JSON.stringify({ staleDaysThreshold: 14 }),
  });
  assert.equal(csrfRes.status, 403);

  // 5. SSRF check in POST /api/mikrotik/config
  const ssrfRes = await fetch(`${baseUrl}/api/mikrotik/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ host: '127.0.0.1', port: 8729, useTls: true }),
  });
  assert.equal(ssrfRes.status, 400);

  // 6. OVPN endpoints with session cookie
  const cmpRes = await fetch(`${baseUrl}/api/ovpn/compare?routerId=default&status=all`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(cmpRes.status, 200);
  const cmpJson = await cmpRes.json();
  assert.equal(cmpJson.online.length, 1);
  assert.equal(cmpJson.offline.length, 1);

  const evRes = await fetch(`${baseUrl}/api/ovpn/events?routerId=default`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(evRes.status, 200);
  const evJson = await evRes.json();
  assert.equal(evJson.events.length, 1);

  const csvRes = await fetch(`${baseUrl}/api/ovpn/export.csv?routerId=default`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(csvRes.status, 200);
  const csvText = await csvRes.text();
  assert.ok(csvText.includes('"\'=evil"'));

  const metricsRes = await fetch(`${baseUrl}/api/ovpn/metrics-history?routerId=default&range=15m`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(metricsRes.status, 200);

  // 7. API Key read:stats redaction and scope enforcement
  const snapRes = await fetch(`${baseUrl}/api/ovpn/snapshot?routerId=default`, {
    headers: { 'X-API-Key': rawApiKey },
  });
  assert.equal(snapRes.status, 200);
  const snapJson = await snapRes.json();
  assert.equal(snapJson.ovpnConnections[0].callerId, '[REDACTED]');

  const forbiddenScopeRes = await fetch(`${baseUrl}/api/ovpn/events`, {
    headers: { 'X-API-Key': rawApiKey },
  });
  assert.equal(forbiddenScopeRes.status, 403);

  // 8. WebSocket /ws/ovpn rejects unauthenticated and accepts valid cookie
  await new Promise((resolve) => {
    const wsBad = new WebSocket(`ws://127.0.0.1:${port}/ws/ovpn`);
    wsBad.on('close', (code) => {
      assert.equal(code, 4001);
      resolve();
    });
  });

  await new Promise((resolve, reject) => {
    const wsOk = new WebSocket(`ws://127.0.0.1:${port}/ws/ovpn`, {
      headers: { Cookie: cookiePair },
    });
    wsOk.on('open', () => {
      wsOk.close();
      resolve();
    });
    wsOk.on('error', reject);
  });

  // 9. Global logout revokes all sessions
  const logoutAllRes = await fetch(`${baseUrl}/api/logout`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair },
    body: JSON.stringify({ allSessions: true }),
  });
  assert.equal(logoutAllRes.status, 200);
  const afterLogoutRes = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: cookiePair } });
  assert.equal(afterLogoutRes.status, 401);
});
