'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createApp } = require('../server');

function makeTempDataDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mikrovigia-logs-test-'));
}

async function setupServer(t, extraOptions = {}) {
  const dataDir = makeTempDataDir();
  const ctx = createApp({
    dataDir,
    env: {
      ADMIN_PASSWORD: 'SuperSecretTestPassword123!',
      MIKROVIGIA_ENCRYPTION_KEY: 'test-master-encryption-key-2026!',
      DATA_DIR: dataDir,
    },
    ...extraOptions,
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

  return { ctx, baseUrl, cookiePair };
}

test('logs-routes valida limit/page con HTTP 400 y filtra logs por routerId', async (t) => {
  const { ctx, baseUrl, cookiePair } = await setupServer(t);

  // Inyectar logs de prueba via demo pack
  const demoRes = await fetch(`${baseUrl}/api/test-demo-pack`, {
    method: 'POST',
    headers: { Cookie: cookiePair, Origin: baseUrl },
  });
  assert.equal(demoRes.status, 200);
  const demoJson = await demoRes.json();
  assert.equal(demoJson.success, true);
  assert.ok(demoJson.count > 10);

  // Validacion 400 en /api/logs?limit=...
  const badLimitZero = await fetch(`${baseUrl}/api/logs?limit=0`, { headers: { Cookie: cookiePair } });
  assert.equal(badLimitZero.status, 400);

  const badLimitHigh = await fetch(`${baseUrl}/api/logs?limit=999999`, { headers: { Cookie: cookiePair } });
  assert.equal(badLimitHigh.status, 400);

  const badLimitText = await fetch(`${baseUrl}/api/logs?limit=abc`, { headers: { Cookie: cookiePair } });
  assert.equal(badLimitText.status, 400);

  // Consulta valida
  const logsRes = await fetch(`${baseUrl}/api/logs?limit=5`, { headers: { Cookie: cookiePair } });
  assert.equal(logsRes.status, 200);
  const logsJson = await logsRes.json();
  assert.equal(logsJson.count, 5);

  // Estadisticas y telemetria
  const statsRes = await fetch(`${baseUrl}/api/stats`, { headers: { Cookie: cookiePair } });
  assert.equal(statsRes.status, 200);
  const statsJson = await statsRes.json();
  assert.equal(statsJson.success, true);
  assert.ok(statsJson.stats.total >= 5);

  const svc = ctx.mikrotikManager.upsertRouter('r1', { name: 'Router1', host: '', enabled: false });
  svc.state.status = 'connected';
  svc.state.system = { 'board-name': 'RB5009', 'cpu-load': '10' };
  const telRes = await fetch(`${baseUrl}/api/telemetry`, { headers: { Cookie: cookiePair } });
  assert.equal(telRes.status, 200);
  const telJson = await telRes.json();
  assert.equal(telJson.count, 1);
});

test('logs-routes /api/history valida page/limit/fechas y consulta MongoDB simulada', async (t) => {
  const fakeCursor = {
    sort: () => fakeCursor,
    skip: () => fakeCursor,
    limit: () => fakeCursor,
    maxTimeMS: () => fakeCursor,
    toArray: async () => [{ id: '1', host: 'MikroTik', severity: 'info', message: 'test' }],
  };
  const fakeLogsCol = {
    find: () => fakeCursor,
    countDocuments: async () => 1,
    insertOne: async () => ({ acknowledged: true }),
    insertMany: async () => ({ acknowledged: true }),
  };

  const { baseUrl, cookiePair } = await setupServer(t, { logsCollection: fakeLogsCol });

  const badPage = await fetch(`${baseUrl}/api/history?page=0`, { headers: { Cookie: cookiePair } });
  assert.equal(badPage.status, 400);

  const badLimit = await fetch(`${baseUrl}/api/history?limit=5000`, { headers: { Cookie: cookiePair } });
  assert.equal(badLimit.status, 400);

  const badFrom = await fetch(`${baseUrl}/api/history?from=not-a-date`, { headers: { Cookie: cookiePair } });
  assert.equal(badFrom.status, 400);

  const okHist = await fetch(`${baseUrl}/api/history?page=1&limit=10&q=test`, { headers: { Cookie: cookiePair } });
  assert.equal(okHist.status, 200);
  const histJson = await okHist.json();
  assert.equal(histJson.total, 1);
  assert.equal(histJson.logs.length, 1);
});

test('logs-routes /api/geoip/:ip rechaza IPs invalidas y marca privadas como LAN', async (t) => {
  const { baseUrl, cookiePair } = await setupServer(t);

  const badIp = await fetch(`${baseUrl}/api/geoip/999.1.1.1`, { headers: { Cookie: cookiePair } });
  assert.equal(badIp.status, 400);

  const lanIp = await fetch(`${baseUrl}/api/geoip/192.168.88.10`, { headers: { Cookie: cookiePair } });
  assert.equal(lanIp.status, 200);
  const lanJson = await lanIp.json();
  assert.equal(lanJson.private, true);
  assert.equal(lanJson.country, 'LAN');
});
