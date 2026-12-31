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

test('exportar e importar configuracion guarda todo excepto password y tlsFingerprint', async (t) => {
  const { ctx, baseUrl, cookiePair } = await setupServer(t);

  // Configurar 2 routers con password y huella TLS
  const secretPass1 = 'MiPasswordSuperSecreta1!';
  const secretFp1 = 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99';
  const secretPass2 = 'OtraClaveSecreta2!';
  const secretFp2 = '11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF';

  ctx.mikrotikManager.upsertRouter('default', {
    name: 'Oficina Central',
    host: '192.168.88.1',
    port: 8729,
    user: 'mikrovigia',
    password: secretPass1,
    useTls: true,
    tlsVerifyMode: 'tofu',
    tlsFingerprint: secretFp1,
    tlsCaCert: '-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----',
    wanInterfaces: ['ether1', 'pppoe-out1'],
    monitoredInterfaces: ['ether1', 'bridge-lan'],
    overviewInterfaces: ['ether1', 'wg0'],
    pollIntervalMs: 10000,
    enabled: false,
  });

  ctx.mikrotikManager.upsertRouter('r_sucursal', {
    name: 'Sucursal Sur',
    host: '10.10.0.1',
    port: 8728,
    user: 'ops-read',
    password: secretPass2,
    useTls: false,
    tlsVerifyMode: 'pin',
    tlsFingerprint: secretFp2,
    wanInterfaces: ['sfp1'],
    monitoredInterfaces: [],
    overviewInterfaces: ['sfp1'],
    pollIntervalMs: 5000,
    enabled: false,
  });

  // Guardar ajustes (homeCoords, portAliases, deviceAliases)
  await fetch(`${baseUrl}/api/settings`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({
      homeCoords: { lat: 41.3851, lng: 2.1734, label: 'Sede BCN' },
      portAliases: { '8291': 'WinBox', '51820': 'WireGuard' },
    }),
  });
  await fetch(`${baseUrl}/api/devices/alias`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({ routerId: 'default', key: '192.168.88.10', name: 'Servidor NAS', icon: 'server' }),
  });

  // Sin sesion debe devolver 401
  const unauthExport = await fetch(`${baseUrl}/api/mikrotik/config/export`);
  assert.equal(unauthExport.status, 401);

  // Exportar con sesion admin
  const exportRes = await fetch(`${baseUrl}/api/mikrotik/config/export`, {
    headers: { Cookie: cookiePair },
  });
  assert.equal(exportRes.status, 200);
  const exportJson = await exportRes.json();
  assert.equal(exportJson.success, true);
  assert.equal(exportJson.config.format, 'mikrovigia-config');
  assert.equal(exportJson.config.schemaVersion, 1);
  assert.deepEqual(exportJson.config.redactedFields, ['password', 'tlsFingerprint']);
  assert.equal(exportJson.config.routers.length, 2);

  // Verificar que ni password ni tlsFingerprint aparecen en el JSON exportado
  const rawExportStr = JSON.stringify(exportJson);
  assert.equal(rawExportStr.includes(secretPass1), false);
  assert.equal(rawExportStr.includes(secretPass2), false);
  assert.equal(rawExportStr.includes(secretFp1), false);
  assert.equal(rawExportStr.includes(secretFp2), false);

  const expDefault = exportJson.config.routers.find((r) => r.id === 'default');
  assert.ok(expDefault);
  assert.equal('password' in expDefault, false);
  assert.equal('tlsFingerprint' in expDefault, false);
  assert.equal(expDefault.name, 'Oficina Central');
  assert.equal(expDefault.host, '192.168.88.1');
  assert.equal(expDefault.port, 8729);
  assert.equal(expDefault.user, 'mikrovigia');
  assert.equal(expDefault.useTls, true);
  assert.equal(expDefault.tlsVerifyMode, 'tofu');
  assert.match(expDefault.tlsCaCert, /FAKECA/);
  assert.deepEqual(expDefault.wanInterfaces, ['ether1', 'pppoe-out1']);
  assert.deepEqual(expDefault.monitoredInterfaces, ['ether1', 'bridge-lan']);
  assert.deepEqual(expDefault.overviewInterfaces, ['ether1', 'wg0']);
  assert.equal(expDefault.pollIntervalMs, 10000);

  // Ajustes exportados sin secretos de IA
  assert.equal(exportJson.config.settings.homeCoords.label, 'Sede BCN');
  assert.equal(exportJson.config.settings.portAliases['8291'], 'WinBox');
  assert.equal(exportJson.config.settings.deviceAliases['default::192.168.88.10'].name, 'Servidor NAS');
  assert.equal('ai' in exportJson.config.settings, false);

  // Importar en una instancia limpia (simula redespliegue)
  const fresh = await setupServer(t);
  const tamperedConfig = {
    ...exportJson.config,
    routers: exportJson.config.routers.map((r) => ({
      ...r,
      enabled: true,
      password: 'should-be-ignored',
      tlsFingerprint: secretFp1,
    })),
  };

  const importRes = await fetch(`${fresh.baseUrl}/api/mikrotik/config/import`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: fresh.cookiePair, Origin: fresh.baseUrl },
    body: JSON.stringify({ config: tamperedConfig }),
  });
  assert.equal(importRes.status, 200);
  const importJson = await importRes.json();
  assert.equal(importJson.success, true);
  assert.equal(importJson.imported.created, 2);
  assert.equal(importJson.imported.updated, 0);
  assert.equal(importJson.imported.paused, true);
  assert.equal(importJson.imported.settingsImported, true);

  // Comprobar routers restaurados en instancia nueva: sin password, sin huella TLS y pausados
  const svc1 = fresh.ctx.mikrotikManager.services.get('default');
  assert.ok(svc1);
  assert.equal(svc1.config.name, 'Oficina Central');
  assert.equal(svc1.config.host, '192.168.88.1');
  assert.equal(svc1.config.password, '');
  assert.equal(svc1.config.tlsFingerprint, '');
  assert.equal(svc1.config.enabled, false);
  assert.deepEqual(svc1.config.overviewInterfaces, ['ether1', 'wg0']);

  const svc2 = fresh.ctx.mikrotikManager.services.get('r_sucursal');
  assert.ok(svc2);
  assert.equal(svc2.config.name, 'Sucursal Sur');
  assert.equal(svc2.config.host, '10.10.0.1');
  assert.equal(svc2.config.port, 8728);
  assert.equal(svc2.config.useTls, false);
  assert.equal(svc2.config.password, '');
  assert.equal(svc2.config.tlsFingerprint, '');
  assert.equal(svc2.config.enabled, false);

  // Comprobar ajustes restaurados en instancia nueva
  const settingsRes = await fetch(`${fresh.baseUrl}/api/settings`, {
    headers: { Cookie: fresh.cookiePair },
  });
  const settingsJson = await settingsRes.json();
  assert.equal(settingsJson.settings.homeCoords.label, 'Sede BCN');
  assert.equal(settingsJson.settings.portAliases['8291'], 'WinBox');
  assert.equal(settingsJson.settings.deviceAliases['default::192.168.88.10'].name, 'Servidor NAS');

  // Re-importar sobre un router existente con password preserva password y huella TLS
  const reimportRes = await fetch(`${baseUrl}/api/mikrotik/config/import`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookiePair, Origin: baseUrl },
    body: JSON.stringify({
      config: {
        routers: [{
          id: 'default',
          name: 'Oficina Renombrada',
          host: '192.168.88.1',
          port: 8729,
          useTls: true,
          wanInterfaces: ['ether1'],
        }],
      },
    }),
  });
  assert.equal(reimportRes.status, 200);
  const origSvc = ctx.mikrotikManager.services.get('default');
  assert.equal(origSvc.config.name, 'Oficina Renombrada');
  assert.equal(origSvc.config.password, secretPass1);
  assert.equal(origSvc.config.tlsFingerprint, secretFp1);

  // Validacion 400 para payload vacio o router invalido
  const emptyImport = await fetch(`${fresh.baseUrl}/api/mikrotik/config/import`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: fresh.cookiePair, Origin: fresh.baseUrl },
    body: JSON.stringify({}),
  });
  assert.equal(emptyImport.status, 400);

  const badIdImport = await fetch(`${fresh.baseUrl}/api/mikrotik/config/import`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: fresh.cookiePair, Origin: fresh.baseUrl },
    body: JSON.stringify({ routers: [{ id: 'all', host: '192.168.88.1' }] }),
  });
  assert.equal(badIdImport.status, 400);
});
