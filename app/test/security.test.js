const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');

const {
  initEncryptionKey,
  isEncryptedSecret,
  encryptSecret,
  decryptSecret,
  validateMikroTikTarget,
  normalizeFingerprint,
  createAdminPasswordVerifier,
  createTlsAskValidator,
  asQueryString,
} = require('../lib/security');
const MikroTikAPI = require('../lib/mikrotik-api');
const { MikroTikService } = require('../lib/mikrotik-service');

test('encryptSecret y decryptSecret cifran en AES-256-GCM con AAD y soportan texto legacy', () => {
  initEncryptionKey({ encryptionKey: 'clave-maestra-super-segura-v2.1' });

  const enc = encryptSecret('mi-password-mikrotik', 'router-casa');
  assert.equal(isEncryptedSecret(enc), true);
  assert.notEqual(enc.data, 'mi-password-mikrotik');

  assert.equal(decryptSecret(enc, 'router-casa'), 'mi-password-mikrotik');
  assert.throws(() => decryptSecret(enc, 'otro-router-id'), /Error descifrando/);

  // Compatibilidad con documentos legacy en texto plano
  assert.equal(decryptSecret('legacy-plain-pass', 'router-casa'), 'legacy-plain-pass');
  assert.equal(encryptSecret('', 'router-casa'), '');
  assert.equal(decryptSecret('', 'router-casa'), '');
});

test('validateMikroTikTarget permite LAN/WAN y bloquea destinos internos/SSRF', () => {
  assert.equal(validateMikroTikTarget('192.168.88.1', 8729).valid, true);
  assert.equal(validateMikroTikTarget('10.20.30.1', 8729).valid, true);
  assert.equal(validateMikroTikTarget('router.example.com', 8729).valid, true);

  assert.equal(validateMikroTikTarget('127.0.0.1', 8728).valid, false);
  assert.equal(validateMikroTikTarget('169.254.169.254', 80).valid, false);
  assert.equal(validateMikroTikTarget('0.0.0.0', 8728).valid, false);
  assert.equal(validateMikroTikTarget('224.0.0.1', 8728).valid, false);
  assert.equal(validateMikroTikTarget('mikrovigia-db', 27017).valid, false);
  assert.equal(validateMikroTikTarget('localhost', 8728).valid, false);
  assert.equal(validateMikroTikTarget('::1', 8729).valid, false);
  assert.equal(validateMikroTikTarget('192.168.88.1', 70000).valid, false);
  assert.equal(validateMikroTikTarget('192.168.88.1/24', 8729).valid, false);

  assert.equal(
    validateMikroTikTarget('192.168.88.1', 8729, { allowedCidrs: '192.168.88.0/24,10.0.0.0/8' }).valid,
    true
  );
  assert.equal(
    validateMikroTikTarget('172.16.5.1', 8729, { allowedCidrs: '192.168.88.0/24,10.0.0.0/8' }).valid,
    false
  );
});

test('MikroTikAPI _decodeWords maneja longitudes uint32 y rechaza palabras o buffers excesivos', () => {
  const api = new MikroTikAPI({
    host: '192.168.88.1',
    maxWordBytes: 64,
    maxBufferBytes: 128,
  });

  // 0xf0 con 0x80000005 (>2GB) debe interpretarse sin signo y rechazarse por maxWordBytes
  api.buffer = Buffer.from([0xf0, 0x80, 0x00, 0x00, 0x05, 0x41]);
  assert.throws(() => api._decodeWords(), /exceeds maximum/);

  // Buffer mayor a maxBufferBytes debe cerrar socket y rechazar _pending
  const api2 = new MikroTikAPI({ host: '192.168.88.1', maxBufferBytes: 32 });
  let rejectedErr = null;
  api2._pending = {
    sentences: [],
    currentSentence: [],
    resolve: () => {},
    reject: (err) => { rejectedErr = err; },
  };
  api2._onData(Buffer.alloc(64, 0x41));
  assert.ok(rejectedErr);
  assert.match(rejectedErr.message, /maximum buffer size/);
});

test('MikroTikService rechaza reutilizar password guardada al cambiar destino, usuario o bajar TLS', async () => {
  const svc = new MikroTikService({
    id: 'r1',
    host: '192.168.88.1',
    port: 8729,
    user: 'mikrovigia',
    password: 'SecretRouterPassword123',
    useTls: true,
    enabled: false,
  });

  await assert.rejects(
    () => svc.testConnection({ host: '192.168.88.99', port: 8729, user: 'mikrovigia', password: '' }),
    /Por seguridad/
  );
  await assert.rejects(
    () => svc.testConnection({ host: '192.168.88.1', port: 8728, useTls: false, password: '' }),
    /Por seguridad/
  );
  assert.throws(
    () => svc.updateConfig({ host: '192.168.88.99', password: '' }),
    /Por seguridad/
  );
  assert.throws(
    () => svc.updateConfig({ useTls: false, password: '' }),
    /Por seguridad/
  );
  svc.stopPolling();
});

test('filterConnections resiste parametros HPP no-string (arrays/objetos)', () => {
  const svc = new MikroTikService({ id: 'r1', host: '', enabled: false });
  svc.state.connections = [
    { protocol: 'tcp', srcIp: '192.168.88.10', srcPort: '50000', dstIp: '1.1.1.1', dstPort: '443', direction: 'internet', totalBytes: 100 },
  ];
  const res = svc.filterConnections({
    direction: ['internet', 'internal'],
    protocol: { bad: true },
    srcIp: ['192.168.88.10'],
    dstIp: null,
    port: ['443'],
  });
  assert.equal(res.connections.length, 1);
});

test('createTlsAskValidator bloquea 0.0.0.0/multicast y respeta MIKROVIGIA_ALLOWED_HOSTS y limite dinamico', () => {
  const defaultValidator = createTlsAskValidator({ maxDynamicHosts: 2 });
  assert.equal(defaultValidator('localhost'), true);
  assert.equal(defaultValidator('192.168.88.10'), true);
  assert.equal(defaultValidator('mikrovigia.lan'), true);
  assert.equal(defaultValidator('mikrovigia2.lan'), false); // supera maxDynamicHosts=2
  assert.equal(defaultValidator('0.0.0.0'), false);
  assert.equal(defaultValidator('169.254.1.1'), false);
  assert.equal(defaultValidator('224.0.0.1'), false);
  assert.equal(defaultValidator('evil.example.com'), false);

  const strictValidator = createTlsAskValidator({ allowedHostsEnv: 'panel.mihogar.lan,10.0.0.5' });
  assert.equal(strictValidator('panel.mihogar.lan'), true);
  assert.equal(strictValidator('10.0.0.5'), true);
  assert.equal(strictValidator('192.168.88.10'), false);
  assert.equal(strictValidator('172.19.0.3', '::ffff:172.19.0.3'), true);
  assert.equal(strictValidator('172.19.0.4', '::ffff:172.19.0.3'), false);

  // TTL expiration frees dynamic slots (SEC-04)
  let fakeNow = 1000000;
  const ttlValidator = createTlsAskValidator({
    maxDynamicHosts: 1,
    dynamicTtlMs: 60000,
    nowFn: () => fakeNow,
  });
  assert.equal(ttlValidator('192.168.88.10'), true);
  assert.equal(ttlValidator('192.168.88.11'), false);
  fakeNow += 61000;
  assert.equal(ttlValidator('192.168.88.11'), true);
});

test('createAdminPasswordVerifier valida con scrypt tanto password plano como ADMIN_PASSWORD_HASH', () => {
  const verifyPlain = createAdminPasswordVerifier({ password: 'MiClaveSegura2026!' });
  assert.equal(verifyPlain('MiClaveSegura2026!'), true);
  assert.equal(verifyPlain('otra-clave'), false);

  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync('HashPassword2026!', salt, 64);
  const encoded = `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
  const verifyHash = createAdminPasswordVerifier({ passwordHash: encoded });
  assert.equal(verifyHash('HashPassword2026!'), true);
  assert.equal(verifyHash('incorrecta'), false);

  assert.equal(normalizeFingerprint('sha256:aa:bb:' + 'cc'.repeat(30)), ('AA:BB:' + 'CC:'.repeat(30)).slice(0, 95));
  assert.equal(asQueryString(['arr'], 20), '');
  assert.equal(asQueryString('  hola  ', 20), 'hola');
});


test('initEncryptionKey exige MIKROVIGIA_ENCRYPTION_KEY dedicada sin fallback a ADMIN_PASSWORD', () => {
  assert.throws(
    () => initEncryptionKey({ adminPassword: 'MiClaveSegura2026!' }),
    /MIKROVIGIA_ENCRYPTION_KEY/
  );
});

test('createAdminPasswordVerifier exige al menos 12 caracteres en password plano', () => {
  assert.throws(
    () => createAdminPasswordVerifier({ password: 'corta123' }),
    /12 caracteres/
  );
});

test('validateMikroTikTarget bloquea IPv6 ULA fc00::/7 y mapeos IPv4 expandidos', () => {
  assert.equal(validateMikroTikTarget('fd12:3456::1', 8729).valid, false);
  assert.equal(validateMikroTikTarget('fc00::1', 8729).valid, false);
  assert.equal(validateMikroTikTarget('0:0:0:0:0:ffff:7f00:1', 8729).valid, false);
  assert.equal(validateMikroTikTarget('0000:0000:0000:0000:0000:ffff:127.0.0.1', 8729).valid, false);
});

test('validateMikroTikTarget bloquea subredes Docker 172.16.0.0/12 sin MIKROTIK_ALLOWED_CIDRS', () => {
  assert.equal(validateMikroTikTarget('172.17.0.2', 8729, { allowedCidrs: '' }).valid, false);
  assert.equal(validateMikroTikTarget('172.17.0.2', 8729, { allowedCidrs: '172.17.0.0/16' }).valid, true);
});

test('evictExpiredOrOldest y createRateLimiter evictan por TTL/LRU sin borrado global', () => {
  const { evictExpiredOrOldest, createRateLimiter } = require('../lib/middleware/auth');
  const map = new Map();
  map.set('old-expired', { start: 100 });
  map.set('active-1', { start: 1000 });
  map.set('active-2', { start: 1000 });
  evictExpiredOrOldest(map, 3, (v, now) => now - v.start >= 500, 1100);
  assert.equal(map.has('old-expired'), false);
  assert.equal(map.has('active-1'), true);
  assert.equal(map.has('active-2'), true);

  // Cuando todas siguen activas, solo evicta las necesarias para respetar maxSize
  evictExpiredOrOldest(map, 2, () => false, 1100);
  assert.equal(map.size, 1);
  assert.equal(map.has('active-2'), true);

  const limiter = createRateLimiter({ windowMs: 60000, max: 1 });
  let statusSent = 200;
  let nextCalled = 0;
  limiter({ ip: '1.1.1.1' }, { status: () => ({ json: () => {} }) }, () => { nextCalled += 1; });
  limiter(
    { ip: '1.1.1.1' },
    { status: (s) => { statusSent = s; return { json: () => {} }; } },
    () => { nextCalled += 1; }
  );
  assert.equal(nextCalled, 1);
  assert.equal(statusSent, 429);
});
