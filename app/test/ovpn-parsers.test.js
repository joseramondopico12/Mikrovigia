'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  buildConnectionKey,
  parseRouterOsTimestamp,
  parseOvpnLogs,
  reconcileOvpnConnections,
  buildOvpnSummary,
  filterAndCompareOvpn,
  formatCsvCell,
} = require('../lib/ovpn-parsers');

test('parseRouterOsTimestamp soporta formatos v6, v7, log actual y descarta centinelas 1970/never', () => {
  const refNow = new Date(2026, 11, 16, 18, 30, 0);

  assert.equal(parseRouterOsTimestamp('never', refNow), null);
  assert.equal(parseRouterOsTimestamp('--', refNow), null);
  assert.equal(parseRouterOsTimestamp('', refNow), null);
  assert.equal(parseRouterOsTimestamp('jan/01/1970 00:00:00', refNow), null);
  assert.equal(parseRouterOsTimestamp('1970-01-01 00:00:00', refNow), null);

  const v7 = parseRouterOsTimestamp('2026-12-15 10:20:30', refNow);
  assert.ok(v7 && v7.startsWith('2026-12-15'));

  const v6 = parseRouterOsTimestamp('dec/14/2026 08:05:00', refNow);
  assert.ok(v6 && v6.startsWith('2026-12-14'));

  const sameYear = parseRouterOsTimestamp('dec/10 12:00:00', refNow);
  assert.ok(sameYear && sameYear.startsWith('2026-12-10'));

  const todayOnly = parseRouterOsTimestamp('09:15:00', refNow);
  assert.ok(todayOnly && todayOnly.startsWith('2026-12-16'));
});

test('parseOvpnLogs extrae eventos connect, disconnect y auth_failed y mapa de actividad', () => {
  const refNow = new Date('2026-12-16T18:00:00Z');
  const rawLogs = [
    { '.id': '*1', time: '2026-12-16 17:00:00', topics: 'ovpn,info', message: 'sede1 logged in, 10.80.0.10 from 88.14.22.10' },
    { '.id': '*2', time: '2026-12-16 17:30:00', topics: 'ovpn,info', message: '<ovpn-sede2>: terminating... - peer disconnected' },
    { '.id': '*3', time: '2026-12-16 17:45:00', topics: 'ovpn,error', message: 'hacker: authentication failed' },
    { '.id': '*4', time: '2026-12-16 17:50:00', topics: 'system,info', message: 'user admin logged in' },
  ];

  const { events, lastActivityByName } = parseOvpnLogs(rawLogs, 'r1', 'Core', refNow);
  assert.equal(events.length, 3);
  assert.equal(events[0].eventType, 'connect');
  assert.equal(events[0].name, 'sede1');
  assert.equal(events[0].callerId, '88.14.22.10');
  assert.equal(events[1].eventType, 'disconnect');
  assert.equal(events[1].name, 'sede2');
  assert.equal(events[1].reason, 'peer disconnected');
  assert.equal(events[2].eventType, 'auth_failed');

  const act1 = lastActivityByName.get('sede1');
  assert.ok(act1 && act1.lastConnectedAt);
  assert.equal(act1.lastCallerId, '88.14.22.10');
});

test('reconcileOvpnConnections concilia server_user (ovpn, any, RADIUS, static) y client_tunnel con ultima conexion', () => {
  const nowMs = Date.parse('2026-12-16T18:00:00.000Z');
  const secrets = [
    { name: 'user-online', service: 'ovpn', profile: 'ovpn-sedes', disabled: 'false', 'remote-address': '10.80.0.10' },
    { name: 'user-offline', service: 'ovpn', profile: 'ovpn-sedes', disabled: 'false', 'last-logged-out': '2026-12-15 12:00:00', 'last-caller-id': '203.0.113.5', 'last-disconnect-reason': 'peer disconnected' },
    { name: 'user-any', service: 'any', profile: 'default', disabled: 'false', 'last-logged-out': 'jan/01/1970 00:00:00' },
    { name: 'user-l2tp', service: 'l2tp', profile: 'default', disabled: 'false' },
    { name: 'user-disabled', service: 'ovpn', profile: 'default', disabled: 'true' },
  ];
  const pppActive = [
    { name: 'user-online', service: 'ovpn', 'caller-id': '88.14.22.10', address: '10.80.0.10', uptime: '2h30m', encoding: 'AES-256-GCM' },
    { name: 'radius-user', service: 'ovpn', 'caller-id': '198.51.100.77', address: '10.80.0.99', uptime: '15m', encoding: 'AES-256-CBC' },
  ];
  const ovpnBindings = [
    { name: 'ovpn-static1', user: 'static-site', running: 'false', disabled: 'false', 'client-address': '198.51.100.12' },
  ];
  const ovpnClients = [
    { name: 'ovpn-out-cpd', 'connect-to': '198.51.100.40', port: '1194', protocol: 'tcp', running: 'true', disabled: 'false', uptime: '1d2h' },
    { name: 'ovpn-out-dr', 'connect-to': '203.0.113.99', port: '1194', protocol: 'tcp', running: 'false', disabled: 'false' },
  ];
  const interfaces = [
    { name: '<ovpn-user-online>', type: 'ovpn-in', running: 'true', disabled: 'false', rxBps: 150000, txBps: 80000, 'rx-byte': '1000', 'tx-byte': '500' },
    { name: 'ovpn-out-cpd', type: 'ovpn-out', running: 'true', disabled: 'false', rxBps: 300000, txBps: 200000, 'rx-byte': '2000', 'tx-byte': '1000' },
    { name: 'ovpn-out-dr', type: 'ovpn-out', running: 'false', disabled: 'false', 'last-link-up-time': '2026-12-10 08:00:00' },
  ];

  const persistedHistoryMap = new Map([
    [buildConnectionKey('r1', 'server_user', 'user-offline'), { totalSessions: 7, onlineSamples: 8, totalSamples: 10 }],
  ]);

  const conns = reconcileOvpnConnections({
    routerId: 'r1',
    routerName: 'Core',
    secrets,
    pppActive,
    ovpnBindings,
    ovpnClients,
    interfaces,
    persistedHistoryMap,
    includeAnyService: true,
    nowMs,
  });

  // Should exclude user-l2tp
  assert.equal(conns.some((c) => c.name === 'user-l2tp'), false);

  const onlineUser = conns.find((c) => c.name === 'user-online');
  assert.equal(onlineUser.status, 'online');
  assert.equal(onlineUser.rxBps, 150000);
  assert.equal(onlineUser.lastConnectionSource, 'live');
  assert.equal(onlineUser.inactivitySeconds, 0);

  const offlineUser = conns.find((c) => c.name === 'user-offline');
  assert.equal(offlineUser.status, 'offline');
  assert.equal(offlineUser.lastConnectionSource, 'secret_logout');
  assert.equal(offlineUser.lastDisconnectReason, 'peer disconnected');
  assert.equal(offlineUser.availabilityPct, 80);

  const anyUser = conns.find((c) => c.name === 'user-any');
  assert.ok(anyUser);
  assert.equal(anyUser.lastConnectedAt, null);
  assert.equal(anyUser.lastConnectionSource, 'never');

  const radiusUser = conns.find((c) => c.name === 'radius-user');
  assert.equal(radiusUser.origin, 'dynamic_active');
  assert.equal(radiusUser.status, 'online');

  const clientDr = conns.find((c) => c.name === 'ovpn-out-dr');
  assert.equal(clientDr.role, 'client_tunnel');
  assert.equal(clientDr.status, 'offline');
  assert.equal(clientDr.lastConnectionSource, 'interface');

  const summary = buildOvpnSummary(conns, { enabled: 'true', port: '1194', protocol: 'tcp' }, nowMs);
  assert.equal(summary.online, 3); // user-online, radius-user, ovpn-out-cpd
  assert.equal(summary.disabled, 1); // user-disabled
  assert.equal(summary.total, 8);
  assert.equal(summary.serverConfig.enabled, true);

  const cmp = filterAndCompareOvpn(conns, { includeAny: false, status: 'offline' }, nowMs);
  assert.equal(cmp.all.some((c) => c.name === 'user-any'), false);
  assert.ok(cmp.offline.length >= 2);
});

test('formatCsvCell neutraliza inyeccion de formulas y escapa comillas', () => {
  assert.equal(formatCsvCell('=CMD|calc'), '"\'=CMD|calc"');
  assert.equal(formatCsvCell('+1+1'), '"\'+1+1"');
  assert.equal(formatCsvCell('-2+3'), '"\'-2+3"');
  assert.equal(formatCsvCell('@SUM(A1)'), '"\'@SUM(A1)"');
  assert.equal(formatCsvCell('hola "mundo"'), '"hola ""mundo"""');
});
