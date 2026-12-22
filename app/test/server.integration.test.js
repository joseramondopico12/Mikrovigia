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
    insertOne: async () => ({ acknowledged: true }),
    find: () => ({ sort: () => ({ toArray: async () => [] }) }),
  };

  const mockDeviceTrafficCol = {
    findOne: async () => ({ _id: '__meta__', windowStart: new Date() }),
    findOneAndUpdate: async () => null,
    updateOne: async () => ({ acknowledged: true }),
    updateMany: async () => ({ acknowledged: true }),
    find: () => ({
      sort: () => ({
        limit: () => ({
          toArray: async () => [{ _id: '192.168.88.10', ip: '192.168.88.10', routerId: 'r1', bytes24h: 5000 }],
        }),
      }),
    }),
  };

  const mockDb = {
    admin: () => ({ ping: async () => ({ ok: 1 }) }),
  };

  const mockAiClient = {
    testConnection: async () => ({ ok: true, latencyMs: 15, model: 'qwen2.5:7b', reply: 'OK' }),
    chatCompletion: async () => ({
      ok: true,
      model: 'qwen2.5:7b',
      latencyMs: 25,
      content: JSON.stringify({
        healthScore: 91,
        severity: 'ok',
        headline: 'Estado general saludable',
        executiveSummary: 'Sin incidentes criticos en la ventana analizada.',
        findings: [],
        recommendations: [],
        markdownReport: '# Informe IA\nSin incidentes criticos.',
      }),
    }),
  };

  const ctx = createApp({
    dataDir,
    db: mockDb,
    apiTokensCollection: mockApiTokensCollection,
    aiClient: mockAiClient,
    disableAiScheduler: true,
    deviceTrafficCollection: mockDeviceTrafficCol,
    env: {
      ADMIN_PASSWORD: 'SuperSecretTestPassword123!',
      MIKROVIGIA_ENCRYPTION_KEY: 'test-master-encryption-key-2026!',
      DATA_DIR: dataDir,
      ALLOW_NO_ORIGIN_WS: 'true',
      MIKROVIGIA_HOME_LAT: '41.3851',
      MIKROVIGIA_HOME_LNG: '2.1734',
      MIKROVIGIA_HOME_LABEL: 'Barcelona Lab',
    },
  });

  const seededRouter = ctx.mikrotikManager.upsertRouter('r1', { name: 'Lab', host: '', enabled: false });
  seededRouter.state.status = 'connected';
  seededRouter.state.system = { 'board-name': 'RB5009', 'cpu-load': '12' };
  seededRouter.state.wanIp = '198.51.100.77';
  seededRouter.state.netwatch = [{ host: '1.1.1.1', status: 'up' }];
  seededRouter.state.devices = [{ ip: '192.168.88.10', mac: 'AA:BB:CC:11:22:33', hostname: 'PC-Lab' }];
  seededRouter.state.interfaces = [{ name: 'ether1', macAddress: 'D4:CA:6D:00:00:01', rxBps: 1000, txBps: 500 }];
  seededRouter.state.blacklist = { total: 1, items: [{ list: 'bl', address: '203.0.113.5' }] };
  seededRouter.state.summary = {
    internetBytes: 1000,
    internalBytes: 200,
    topTalkers: [{ ip: '192.168.88.10', bytes: 1000 }],
    topDestinations: [{ ip: '1.1.1.1', bytes: 1000 }],
    protocols: { tcp: 1200 },
  };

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

  // 4. Authenticated /api/auth/me, settings bare-metal env, and /api/health/deep
  const meRes = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: cookiePair } });
  assert.equal(meRes.status, 200);

  const settingsRes = await fetch(`${baseUrl}/api/settings`, { headers: { Cookie: cookiePair } });
  assert.equal(settingsRes.status, 200);
  const settingsJson = await settingsRes.json();
  assert.equal(settingsJson.settings.homeCoords.label, 'Barcelona Lab');
  assert.equal(settingsJson.settings.homeCoords.lat, 41.3851);

  const deepRes = await fetch(`${baseUrl}/api/health/deep`, { headers: { Cookie: cookiePair } });
  assert.equal(deepRes.status, 200);
  const deepJson = await deepRes.json();
  assert.equal(deepJson.mongo.connected, true);
  assert.equal(typeof deepJson.ai.enabled, 'boolean');

  // 5. CSRF blocks cross-origin POST and POST without Origin/Sec-Fetch-Site/Referer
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

  const csrfNoOriginRes = await fetch(`${baseUrl}/api/settings`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Cookie: cookiePair,
    },
    body: JSON.stringify({ homeCoords: { lat: 40.4, lng: -3.7, label: 'Test' } }),
  });
  assert.equal(csrfNoOriginRes.status, 403);

  // 5b. POST /api/tokens validates scopes and expiresInDays with 400
  const badScopeTokenRes = await fetch(`${baseUrl}/api/tokens`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ name: 'bad-scope', scopes: ['admin:all'], expiresInDays: 30 }),
  });
  assert.equal(badScopeTokenRes.status, 400);

  const badExpTokenRes = await fetch(`${baseUrl}/api/tokens`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ name: 'bad-exp', scopes: ['read:stats'], expiresInDays: -5 }),
  });
  assert.equal(badExpTokenRes.status, 400);

  // 6. SSRF check in POST /api/mikrotik/config
  const ssrfRes = await fetch(`${baseUrl}/api/mikrotik/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ host: '127.0.0.1', port: 8729, useTls: true }),
  });
  assert.equal(ssrfRes.status, 400);

  // 7. API Key read:stats redaction (SEC-01) and scope enforcement
  const snapRes = await fetch(`${baseUrl}/api/mikrotik/snapshot`, {
    headers: { 'X-API-Key': rawApiKey },
  });
  assert.equal(snapRes.status, 200);
  const snapJson = await snapRes.json();
  assert.deepEqual(snapJson.devices, []);
  assert.equal(snapJson.interfaces[0].macAddress, '');
  assert.equal(snapJson.blacklist.total, 1);
  assert.deepEqual(snapJson.blacklist.items, []);
  assert.deepEqual(snapJson.summary.topTalkers, []);
  assert.deepEqual(snapJson.summary.topDestinations, []);
  assert.deepEqual(snapJson.connections, []);
  assert.deepEqual(snapJson.wireguardPeers, []);
  assert.deepEqual(snapJson.eoipTunnels, []);
  assert.deepEqual(snapJson.wirelessClients, []);
  assert.deepEqual(snapJson.ipPools, []);

  const devTrafficRes = await fetch(`${baseUrl}/api/mikrotik/device-traffic`, {
    headers: { 'X-API-Key': rawApiKey },
  });
  assert.equal(devTrafficRes.status, 200);
  const devTrafficJson = await devTrafficRes.json();
  assert.deepEqual(devTrafficJson.devices, []);
  assert.equal(devTrafficJson.redacted, true);
  assert.equal(devTrafficJson.totalDevices, 1);

  const forbiddenScopeRes = await fetch(`${baseUrl}/api/history`, {
    headers: { 'X-API-Key': rawApiKey },
  });
  assert.equal(forbiddenScopeRes.status, 403);

  // 7b. /api/telemetry redacts wanIp and netwatch for read:stats-only API key (SEC-01)
  const statsTelemetryRes = await fetch(`${baseUrl}/api/telemetry`, {
    headers: { 'X-API-Key': rawApiKey },
  });
  assert.equal(statsTelemetryRes.status, 200);
  const statsTelemetryJson = await statsTelemetryRes.json();
  assert.equal(statsTelemetryJson.routers.length, 1);
  assert.equal(statsTelemetryJson.routers[0].wanIp, null);
  assert.deepEqual(statsTelemetryJson.routers[0].netwatch, []);

  // 7c. POST /api/devices/alias validates routerId format and existence (SEC-06)
  const badAliasRouterRes = await fetch(`${baseUrl}/api/devices/alias`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ key: '192.168.88.10', name: 'PC', routerId: 'bad::id' }),
  });
  assert.equal(badAliasRouterRes.status, 400);

  const missingAliasRouterRes = await fetch(`${baseUrl}/api/devices/alias`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ key: '192.168.88.10', name: 'PC', routerId: 'nonexistent-router' }),
  });
  assert.equal(missingAliasRouterRes.status, 400);

  // 8. POST /api/logs/clear accepts routerId
  const clearRes = await fetch(`${baseUrl}/api/logs/clear`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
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
    headers: { Cookie: cookiePair, Origin: baseUrl },
  });
  assert.equal(authWebhookRes.status, 400);

  // 8c. AI Fase 1 endpoints: config, scope enforcement, generate, list, get, delete
  const aiApiKeyPostRes = await fetch(`${baseUrl}/api/ai/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': rawApiKey },
    body: JSON.stringify({ enabled: true }),
  });
  assert.equal(aiApiKeyPostRes.status, 403);

  const aiCfgSaveRes = await fetch(`${baseUrl}/api/ai/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({
      enabled: true,
      provider: 'ollama',
      baseUrl: 'http://ollama:11434/v1',
      model: 'qwen2.5:7b',
      allowLocal: true,
      schedule: 'daily',
      scheduleHour: 8,
    }),
  });
  assert.equal(aiCfgSaveRes.status, 200);
  const aiCfgSaveJson = await aiCfgSaveRes.json();
  assert.equal(aiCfgSaveJson.config.enabled, true);

  const aiGenRes = await fetch(`${baseUrl}/api/ai/reports/generate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ period: 'daily', routerId: 'all' }),
  });
  assert.equal(aiGenRes.status, 200);
  const aiGenJson = await aiGenRes.json();
  assert.equal(aiGenJson.report.healthScore, 91);

  // SEC-01: read:stats-only API key cannot access /api/ai/reports* (requires read:network)
  const aiListForbiddenRes = await fetch(`${baseUrl}/api/ai/reports`, {
    headers: { 'X-API-Key': rawApiKey },
  });
  assert.equal(aiListForbiddenRes.status, 403);

  // Invalid limit query returns HTTP 400
  const aiBadLimitRes = await fetch(`${baseUrl}/api/ai/reports?limit=abc`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(aiBadLimitRes.status, 400);

  // Session cookie lists summary-only reports (omitting markdownReport)
  const aiListRes = await fetch(`${baseUrl}/api/ai/reports`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(aiListRes.status, 200);
  const aiListJson = await aiListRes.json();
  assert.equal(aiListJson.reports.length, 1);
  assert.equal(aiListJson.reports[0].markdownReport, undefined);

  const aiGetRes = await fetch(`${baseUrl}/api/ai/reports/${encodeURIComponent(aiGenJson.report.id)}`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(aiGetRes.status, 200);
  const aiGetJson = await aiGetRes.json();
  assert.ok(typeof aiGetJson.report.markdownReport === 'string' && aiGetJson.report.markdownReport.length > 0);

  const aiPdfRes = await fetch(`${baseUrl}/api/ai/reports/${encodeURIComponent(aiGenJson.report.id)}/pdf`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(aiPdfRes.status, 200);
  assert.match(aiPdfRes.headers.get('content-type') || '', /application\/pdf/);
  assert.match(aiPdfRes.headers.get('content-disposition') || '', /\.pdf"/);
  const aiPdfBytes = Buffer.from(await aiPdfRes.arrayBuffer());
  assert.ok(aiPdfBytes.toString('latin1').startsWith('%PDF-1.4\n'));

  const aiPdfMissingRes = await fetch(`${baseUrl}/api/ai/reports/nonexistent_id/pdf`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(aiPdfMissingRes.status, 404);

  const aiDelRes = await fetch(`${baseUrl}/api/ai/reports/${encodeURIComponent(aiGenJson.report.id)}`, {
    method: 'DELETE',
    headers: { Cookie: cookiePair, Origin: baseUrl },
  });
  assert.equal(aiDelRes.status, 200);

  // 9. WebSocket rejects unauthenticated, accepts valid cookie, and wraps logs in { type: 'log', data }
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
    wsOk.on('message', (rawMsg) => {
      const parsed = JSON.parse(rawMsg.toString());
      if (parsed.type === 'log') {
        assert.ok(parsed.data && parsed.data.message);
        wsOk.close();
        resolve();
      }
    });
    wsOk.on('open', async () => {
      try {
        await fetch(`${baseUrl}/api/test-demo-pack`, {
          method: 'POST',
          headers: { Cookie: cookiePair, Origin: baseUrl },
        });
      } catch (err) {
        reject(err);
      }
    });
    wsOk.on('error', reject);
  });

  // 10. Global logout revokes all sessions
  const logoutAllRes = await fetch(`${baseUrl}/api/logout`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ allSessions: true }),
  });
  assert.equal(logoutAllRes.status, 200);
  const afterLogoutRes = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: cookiePair } });
  assert.equal(afterLogoutRes.status, 401);
});

test('/api/health/deep oculta err.message crudo de MongoDB (SEC-07)', async (t) => {
  const dataDir = makeTempDataDir();
  const failingDb = {
    admin: () => ({
      ping: async () => {
        throw new Error('mongodb://internal-secret-host:27017 connection failed');
      },
    }),
  };

  const ctx = createApp({
    dataDir,
    db: failingDb,
    env: {
      ADMIN_PASSWORD: 'SuperSecretTestPassword123!',
      MIKROVIGIA_ENCRYPTION_KEY: 'test-master-encryption-key-2026!',
      DATA_DIR: dataDir,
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

  const loginRes = await fetch(`${baseUrl}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: baseUrl },
    body: JSON.stringify({ password: 'SuperSecretTestPassword123!' }),
  });
  const cookiePair = (loginRes.headers.get('set-cookie') || '').split(';')[0];

  const deepRes = await fetch(`${baseUrl}/api/health/deep`, { headers: { Cookie: cookiePair } });
  assert.equal(deepRes.status, 200);
  const deepJson = await deepRes.json();
  assert.equal(deepJson.mongo.connected, false);
  assert.equal(deepJson.mongo.error, 'Base de datos no disponible.');
  assert.equal(String(deepJson.mongo.error).includes('internal-secret-host'), false);
});
