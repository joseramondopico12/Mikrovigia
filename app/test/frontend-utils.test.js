'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

async function loadPublicModule(relPath) {
  const fullPath = path.resolve(__dirname, '..', 'public', relPath);
  return import(pathToFileURL(fullPath).href);
}

test('public/utils.js unifica escapeHtml, formatBytes, formatBps, isPrivateIp y eventBus', async () => {
  const utils = await loadPublicModule('utils.js');

  assert.equal(utils.escapeHtml('<script>"\'&</script>'), '&lt;script&gt;&quot;&#39;&amp;&lt;/script&gt;');
  assert.equal(utils.escapeHtml(null), '');

  assert.equal(utils.formatBytes(0), '0 B');
  assert.equal(utils.formatBytes(-50), '0 B');
  assert.equal(utils.formatBytes(512), '512 B');
  assert.equal(utils.formatBytes(1536), '1.5 KB');
  assert.equal(utils.formatBytes(2 * 1024 * 1024), '2.00 MB');

  assert.equal(utils.formatBps(0), '0 bps');
  assert.equal(utils.formatBps(800), '800 bps');
  assert.equal(utils.formatBps(1500), '1.50 Kbps');
  assert.equal(utils.formatBps(125000000), '125.0 Mbps');
  assert.equal(utils.formatBps(2500000000), '2.50 Gbps');

  assert.equal(utils.isPrivateIp('192.168.88.1'), true);
  assert.equal(utils.isPrivateIp('10.0.0.5'), true);
  assert.equal(utils.isPrivateIp('172.16.0.1'), true);
  assert.equal(utils.isPrivateIp('8.8.8.8'), false);

  assert.equal(utils.isValidIpv4OrCidr('192.168.88.0/24'), true);
  assert.equal(utils.isValidIpv4OrCidr('1.2.3.4/33'), false);

  let received = null;
  const off = utils.eventBus.on('test:evt', (payload) => { received = payload; });
  utils.eventBus.emit('test:evt', { ok: 42 });
  assert.deepEqual(received, { ok: 42 });
  off();
  utils.eventBus.emit('test:evt', { ok: 99 });
  assert.deepEqual(received, { ok: 42 });
});

test('public/oui-vendors.js identifica fabricantes OUI y MACs aleatorias', async () => {
  const { lookupMacVendor } = await loadPublicModule('oui-vendors.js');

  assert.deepEqual(lookupMacVendor('D4:CA:6D:11:22:33'), { vendor: 'MikroTik', suggestedIcon: 'router' });
  assert.deepEqual(lookupMacVendor('02:11:22:33:44:55'), { vendor: 'MAC Privada / Aleatoria', suggestedIcon: 'phone' });
  assert.deepEqual(lookupMacVendor(''), { vendor: null, suggestedIcon: null });
});

test('public/modals.js sanitizeCsvCell previene CSV Formula Injection', async () => {
  const { sanitizeCsvCell } = await loadPublicModule('modals.js');

  assert.equal(sanitizeCsvCell('=CMD("calc")'), '\'=CMD(""calc"")');
  assert.equal(sanitizeCsvCell('+1+1'), '\'+1+1');
  assert.equal(sanitizeCsvCell('-2+3'), '\'-2+3');
  assert.equal(sanitizeCsvCell('@SUM(A1)'), '\'@SUM(A1)');
  assert.equal(sanitizeCsvCell('hola "mundo"'), 'hola ""mundo""');
});

test('public/state.js inicializa sharedState y bridge sin dependencias DOM', async () => {
  const { sharedState, bridge } = await loadPublicModule('state.js');
  assert.equal(sharedState.activeRouterId, 'default');
  assert.ok(sharedState.deviceTrafficMap instanceof Map);
  assert.equal(bridge.getActiveRouterId(), 'default');
});
