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
