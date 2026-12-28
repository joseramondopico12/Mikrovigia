'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createApp } = require('../server');

function makeTempDataDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mikrovigia-mk-routes-'));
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

test('mikrotik-routes rechaza ID reservado all, aplica MAX_ROUTERS en /config y estandariza { success }', async (t) => {
  const { ctx, baseUrl, cookiePair } = await setupServer(t);

  // POST /api/mikrotik/config rechaza 'all'
  const allRes = await fetch(`${baseUrl}/api/mikrotik/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ routerId: 'all', host: '192.168.88.1', enabled: false }),
  });
  assert.equal(allRes.status, 400);
  const allJson = await allRes.json();
  assert.equal(allJson.success, false);
  assert.equal('ok' in allJson, false);

  // POST /api/mikrotik/routers/:id/test devuelve 404 si :id no existe
  const testNotFound = await fetch(`${baseUrl}/api/mikrotik/routers/no-existe/test`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({}),
  });
  assert.equal(testNotFound.status, 404);
  const testNotFoundJson = await testNotFound.json();
  assert.equal(testNotFoundJson.success, false);
  assert.equal('ok' in testNotFoundJson, false);

  // Validacion 400 de pollIntervalMs y tlsVerifyMode
  const badPollRes = await fetch(`${baseUrl}/api/mikrotik/routers`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ host: '192.168.88.1', pollIntervalMs: 100, enabled: false }),
  });
  assert.equal(badPollRes.status, 400);

  const badTlsModeRes = await fetch(`${baseUrl}/api/mikrotik/routers`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ host: '192.168.88.1', tlsVerifyMode: 'invalid-mode', enabled: false }),
  });
  assert.equal(badTlsModeRes.status, 400);

  // Crear router valido y verificar ausencia de campo 'ok'
  const createRes = await fetch(`${baseUrl}/api/mikrotik/routers`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ name: 'Principal', host: '192.168.88.1', enabled: false }),
  });
  assert.equal(createRes.status, 201);
  const createJson = await createRes.json();
  assert.equal(createJson.success, true);
  assert.equal('ok' in createJson, false);
  assert.equal(createJson.router.useTls, true);
  assert.equal(createJson.router.port, 8729);

  // Llenar hasta MAX_ROUTERS=50 y verificar que POST /api/mikrotik/config no permite bypass
  for (let i = 2; i <= 50; i++) {
    ctx.mikrotikManager.upsertRouter(`r_${i}`, { host: '', enabled: false });
  }
  const limitRes = await fetch(`${baseUrl}/api/mikrotik/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ routerId: 'r_51', host: '192.168.88.51', enabled: false }),
  });
  assert.equal(limitRes.status, 400);
  const limitJson = await limitRes.json();
  assert.match(limitJson.error, /50/);

  // Actualizar router existente si esta permitido aunque haya 50 routers
  const updateExistingRes = await fetch(`${baseUrl}/api/mikrotik/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ routerId: 'r_2', name: 'Actualizado', enabled: false }),
  });
  assert.equal(updateExistingRes.status, 200);
  const updateExistingJson = await updateExistingRes.json();
  assert.equal(updateExistingJson.success, true);
  assert.equal('ok' in updateExistingJson, false);
});

test('mikrotik-routes valida range y scope con HTTP 400', async (t) => {
  const fakeDeviceTrafficCol = {
    findOne: async () => ({ _id: '__meta__', windowStart: new Date() }),
    findOneAndUpdate: async () => null,
    updateOne: async () => ({ acknowledged: true }),
    updateMany: async () => ({ acknowledged: true }),
    deleteMany: async () => ({ acknowledged: true }),
    find: () => ({ sort: () => ({ limit: () => ({ toArray: async () => [] }) }) }),
  };

  const { baseUrl, cookiePair } = await setupServer(t, { deviceTrafficCollection: fakeDeviceTrafficCol });

  const badHistRange = await fetch(`${baseUrl}/api/mikrotik/metrics-history?range=99d`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(badHistRange.status, 400);

  const badTrafficRange = await fetch(`${baseUrl}/api/mikrotik/device-traffic?range=7d`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(badTrafficRange.status, 400);

  const badResetScope = await fetch(`${baseUrl}/api/mikrotik/device-traffic/reset`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ scope: 'invalid' }),
  });
  assert.equal(badResetScope.status, 400);
});

test('mikrotik-routes persiste overviewInterfaces sin reintroducir password y valida tipo', async (t) => {
  const { baseUrl, cookiePair } = await setupServer(t);

  const createRes = await fetch(`${baseUrl}/api/mikrotik/routers`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({
      name: 'Router NOC',
      host: '192.168.88.1',
      password: 'RouterPassword123',
      enabled: false,
    }),
  });
  assert.equal(createRes.status, 201);
  const { router } = await createRes.json();

  const badTypeRes = await fetch(`${baseUrl}/api/mikrotik/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ routerId: router.id, overviewInterfaces: { bad: true } }),
  });
  assert.equal(badTypeRes.status, 400);

  const saveRes = await fetch(`${baseUrl}/api/mikrotik/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ routerId: router.id, overviewInterfaces: ['ether1', 'wg0'] }),
  });
  assert.equal(saveRes.status, 200);
  const saveJson = await saveRes.json();
  assert.deepEqual(saveJson.config.overviewInterfaces, ['ether1', 'wg0']);

  const listRes = await fetch(`${baseUrl}/api/mikrotik/routers`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(listRes.status, 200);
  const listJson = await listRes.json();
  const updated = listJson.routers.find((r) => r.id === router.id);
  assert.deepEqual(updated.overviewInterfaces, ['ether1', 'wg0']);
});

test('mikrotik-routes controla modo tiempo real 1s y acepta pollIntervalMs=1000 rechazando 500', async (t) => {
  const { ctx, baseUrl, cookiePair } = await setupServer(t);

  // Estado inicial
  const getInitial = await fetch(`${baseUrl}/api/mikrotik/realtime`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(getInitial.status, 200);
  assert.deepEqual(await getInitial.json(), { success: true, realtime: false, intervalMs: null });

  // Rechaza payload no booleano con 400
  const badRt = await fetch(`${baseUrl}/api/mikrotik/realtime`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ enabled: 'yes' }),
  });
  assert.equal(badRt.status, 400);

  // Activa modo tiempo real
  const enableRt = await fetch(`${baseUrl}/api/mikrotik/realtime`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ enabled: true }),
  });
  assert.equal(enableRt.status, 200);
  assert.deepEqual(await enableRt.json(), { success: true, realtime: true, intervalMs: 1000 });
  assert.equal(ctx.mikrotikManager.isRealtimeMode(), true);

  // Desactiva modo tiempo real
  const disableRt = await fetch(`${baseUrl}/api/mikrotik/realtime`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ enabled: false }),
  });
  assert.equal(disableRt.status, 200);
  assert.deepEqual(await disableRt.json(), { success: true, realtime: false, intervalMs: null });
  assert.equal(ctx.mikrotikManager.isRealtimeMode(), false);

  // pollIntervalMs: 500 -> 400, 1000 -> 201
  const lowPoll = await fetch(`${baseUrl}/api/mikrotik/routers`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ host: '192.168.88.2', pollIntervalMs: 500, enabled: false }),
  });
  assert.equal(lowPoll.status, 400);

  const valid1sPoll = await fetch(`${baseUrl}/api/mikrotik/routers`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ name: 'RT-Router', host: '192.168.88.2', pollIntervalMs: 1000, enabled: false }),
  });
  assert.equal(valid1sPoll.status, 201);
  const created = await valid1sPoll.json();
  assert.equal(created.router.pollIntervalMs, 1000);
});

test('mikrotik-routes POST /api/mikrotik/refresh fuerza actualizacion manual y valida routerId', async (t) => {
  const { ctx, baseUrl, cookiePair } = await setupServer(t);

  const r1 = ctx.mikrotikManager.upsertRouter('r_manual', { name: 'Manual', host: '192.168.88.10', enabled: false });
  r1.config.enabled = true;
  let polledCount = 0;
  r1.pollOnce = async () => { polledCount += 1; };

  const notFoundRes = await fetch(`${baseUrl}/api/mikrotik/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ routerId: 'no-existe' }),
  });
  assert.equal(notFoundRes.status, 404);

  const singleRes = await fetch(`${baseUrl}/api/mikrotik/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ routerId: 'r_manual' }),
  });
  assert.equal(singleRes.status, 200);
  assert.deepEqual(await singleRes.json(), { success: true, routerId: 'r_manual', polled: 1 });

  const allRes = await fetch(`${baseUrl}/api/mikrotik/refresh`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({}),
  });
  assert.equal(allRes.status, 200);
  assert.deepEqual(await allRes.json(), { success: true, routerId: 'all', polled: 1 });
  assert.equal(polledCount, 2);
});

test('mikrotik-routes GET /api/mikrotik/archive valida rangos, fusiona bloques y redacta WAN sin read:network', async (t) => {
  const { floorBucketTs, BUCKET_MS } = require('../lib/metrics-archive');
  const now = Date.now();
  const dbBucketTs = floorBucketTs(now - 3600_000);
  const fakeArchiveCol = {
    find() {
      const docs = [
        {
          _id: `r_arch:${dbBucketTs}`,
          routerId: 'r_arch',
          routerName: 'Sede Norte',
          bucketTs: dbBucketTs,
          samples: 5,
          cpuAvg: 22,
          cpuMax: 45,
          memAvg: 48,
          memMax: 52,
          diskAvg: 30,
          connsAvg: 40,
          connsMax: 70,
          devicesAvg: 15,
          wanRxAvg: 200000,
          wanRxMax: 400000,
          wanTxAvg: 50000,
          wanTxMax: 90000,
          wanIp: '198.51.100.77',
          wanIps: ['198.51.100.77'],
          sensors: [{ name: 'cpu-temp', unit: 'C', avg: 47, max: 50, last: 48 }],
          interfaces: [{ name: 'ether1', isWan: true, running: true, rxAvg: 200000, rxMax: 400000, txAvg: 50000, txMax: 90000, rxBytes: 120000, txBytes: 30000 }],
        },
      ];
      return {
        sort: () => ({ limit: () => ({ toArray: async () => docs }) }),
      };
    },
    updateOne: async () => ({ acknowledged: true }),
  };

  const storedTokens = [];
  const fakeApiTokensCol = {
    insertOne: async (doc) => {
      storedTokens.push(doc);
      return { acknowledged: true };
    },
    findOne: async (query) => storedTokens.find((d) => d.tokenHash === query?.tokenHash && !d.revoked) || null,
    updateOne: async () => ({ acknowledged: true }),
    find: () => ({ sort: () => ({ toArray: async () => storedTokens }) }),
  };

  const { ctx, baseUrl, cookiePair } = await setupServer(t, {
    metricsArchiveCollection: fakeArchiveCol,
    apiTokensCollection: fakeApiTokensCol,
  });

  // Muestra viva en memoria dentro del bloque actual
  await ctx.metricsArchive.ingest({
    routerId: 'r_arch',
    routerName: 'Sede Norte',
    ts: now,
    cpuLoad: 34,
    memUsedPct: 50,
    diskUsedPct: 30,
    wanRxBps: 300000,
    wanTxBps: 80000,
    activeConns: 55,
    devicesCount: 16,
    wanIp: '198.51.100.78',
    health: [{ name: 'cpu-temp', value: '49', type: 'C' }],
    archiveInterfaces: [{ name: 'ether1', isWan: true, running: true, rxBps: 300000, txBps: 80000, rxBytes: 5000, txBytes: 1000 }],
  });

  const badRange = await fetch(`${baseUrl}/api/mikrotik/archive?range=99y`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(badRange.status, 400);

  const invertedDates = await fetch(`${baseUrl}/api/mikrotik/archive?from=2026-06-10T00:00:00Z&to=2026-06-01T00:00:00Z`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(invertedDates.status, 400);

  const okRes = await fetch(`${baseUrl}/api/mikrotik/archive?routerId=r_arch&range=6m`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(okRes.status, 200);
  const okJson = await okRes.json();
  assert.equal(okJson.success, true);
  assert.equal(okJson.bucketMinutes, 15);
  assert.equal(okJson.retentionDays, 180);
  assert.ok(okJson.totalBuckets >= 1);
  assert.ok(okJson.points.some((p) => p.bucketTs === dbBucketTs));
  assert.ok(okJson.summary.wanIps.includes('198.51.100.77'));

  // API Key con solo read:stats no debe ver wanIp/wanIps
  const tokRes = await fetch(`${baseUrl}/api/tokens`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ name: 'stats-only', scopes: ['read:stats'], expiresInDays: 7 }),
  });
  assert.equal(tokRes.status, 201);
  const tokJson = await tokRes.json();

  const statsRes = await fetch(`${baseUrl}/api/mikrotik/archive?routerId=r_arch&range=24h`, {
    headers: { Authorization: `Bearer ${tokJson.token}` },
  });
  assert.equal(statsRes.status, 200);
  const statsJson = await statsRes.json();
  assert.deepEqual(statsJson.summary.wanIps, []);
  assert.equal(statsJson.points.every((p) => p.wanIp === null && p.wanIps.length === 0), true);
  assert.ok(BUCKET_MS === 900000);
});
