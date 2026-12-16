'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  DEFAULT_VIEWER_VISIBILITY,
  FULL_ADMIN_VISIBILITY,
  matchesAdGroup,
  resolveAdUserAuthorization,
  projectConnectionForViewer,
  projectSnapshotForUser,
  validateAndMergeAccessConfig,
} = require('../lib/access-control');

test('matchesAdGroup compara tanto CN corto como DN completo sin distinguir mayusculas', () => {
  const userGroups = [
    'CN=OVPN-Operadores,OU=Grupos,DC=empresa,DC=local',
    'CN=VPN-Madrid,OU=Sedes,DC=empresa,DC=local',
  ];
  assert.equal(matchesAdGroup(userGroups, 'ovpn-operadores'), true);
  assert.equal(matchesAdGroup(userGroups, 'CN=VPN-Madrid,OU=Sedes,DC=empresa,DC=local'), true);
  assert.equal(matchesAdGroup(userGroups, 'OVPN-Admins'), false);
});

test('resolveAdUserAuthorization asigna admin, viewer con reglas combinadas o deniega sin grupo', () => {
  const cfg = {
    ad: {
      enabled: true,
      domain: 'empresa.local',
      adminGroups: ['OVPN-Admins'],
    },
    rules: [
      {
        id: 'r1',
        name: 'Operadores Madrid',
        enabled: true,
        adGroup: 'OVPN-Madrid',
        domain: '',
        allowedRouters: ['router-madrid'],
        connectionFilter: 'sede-*',
        visibility: { ...DEFAULT_VIEWER_VISIBILITY },
      },
      {
        id: 'r2',
        name: 'Soporte Uptime',
        enabled: true,
        adGroup: 'OVPN-Soporte',
        domain: 'empresa.local',
        allowedRouters: ['router-bcn'],
        connectionFilter: '',
        visibility: { ...DEFAULT_VIEWER_VISIBILITY, showUptime: true },
      },
    ],
  };

  const adminRes = resolveAdUserAuthorization(
    { upn: 'boss@empresa.local', groups: ['CN=OVPN-Admins,DC=empresa,DC=local'] },
    cfg
  );
  assert.equal(adminRes.authorized, true);
  assert.equal(adminRes.role, 'admin');
  assert.deepEqual(adminRes.visibility, FULL_ADMIN_VISIBILITY);

  const statusOnlyRes = resolveAdUserAuthorization(
    { upn: 'op@empresa.local', groups: ['CN=OVPN-Madrid,DC=empresa,DC=local'] },
    cfg
  );
  assert.equal(statusOnlyRes.authorized, true);
  assert.equal(statusOnlyRes.role, 'viewer');
  assert.deepEqual(statusOnlyRes.allowedRouters, ['router-madrid']);
  assert.deepEqual(statusOnlyRes.connectionFilters, ['sede-*']);
  assert.deepEqual(statusOnlyRes.visibility, DEFAULT_VIEWER_VISIBILITY);

  const combinedRes = resolveAdUserAuthorization(
    { upn: 'multi@empresa.local', groups: ['OVPN-Madrid', 'OVPN-Soporte'] },
    cfg
  );
  assert.equal(combinedRes.authorized, true);
  assert.deepEqual(combinedRes.allowedRouters.sort(), ['router-bcn', 'router-madrid']);
  assert.equal(combinedRes.visibility.showUptime, true);
  assert.equal(combinedRes.visibility.showIps, false);

  const deniedRes = resolveAdUserAuthorization(
    { upn: 'guest@empresa.local', groups: ['Domain Users'] },
    cfg
  );
  assert.equal(deniedRes.authorized, false);
});

test('projectConnectionForViewer y projectSnapshotForUser ocultan todos los campos sensibles en modo solo estado', () => {
  const fullConn = {
    key: 'r1::server_user::sede-madrid',
    routerId: 'r1',
    routerName: 'Core-Madrid',
    role: 'server_user',
    roleLabel: 'Usuario OVPN (Server)',
    name: 'sede-madrid',
    status: 'online',
    online: true,
    disabled: false,
    profile: 'ovpn-sedes',
    callerId: '88.14.22.10',
    remoteAddress: '10.80.0.10',
    uptime: '3h10m',
    rxBps: 50000,
    txBps: 20000,
    lastConnectedAt: '2026-12-16T15:00:00.000Z',
    comment: 'Secreto interno',
  };

  const statusOnlyConn = projectConnectionForViewer(fullConn, DEFAULT_VIEWER_VISIBILITY, 'comment');
  assert.deepEqual(statusOnlyConn, {
    key: 'r1::server_user::sede-madrid',
    routerId: 'r1',
    routerName: 'Core-Madrid',
    name: 'sede-madrid',
    displayLabel: 'Secreto interno',
    status: 'online',
    online: true,
    disabled: false,
    ovpnIp: '10.80.0.10',
  });

  const cfg = {
    ad: { enabled: true, adminGroups: [] },
    rules: [
      {
        id: 'rule1',
        name: 'Solo Madrid',
        enabled: true,
        adGroup: 'OVPN-View',
        allowedRouters: ['r1'],
        connectionFilter: 'sede-*',
        cardTitleField: 'name_comment',
        visibility: { ...DEFAULT_VIEWER_VISIBILITY },
      },
    ],
  };

  const viewerUser = {
    username: 'juan',
    upn: 'juan@empresa.local',
    role: 'viewer',
    authSource: 'ad',
    matchedGroups: ['OVPN-View'],
  };

  const snap = {
    routerId: 'all',
    routerName: 'Flota',
    status: 'connected',
    system: { 'cpu-load': '20' },
    ovpnServerConfig: { port: 1194 },
    ovpnConnections: [
      fullConn,
      { ...fullConn, key: 'r1::server_user::vip-ceo', name: 'vip-ceo' },
      { ...fullConn, key: 'r2::server_user::sede-bcn', routerId: 'r2', routerName: 'Bcn', name: 'sede-bcn' },
    ],
    recentMetrics: [{ ts: 1, online: 3, offline: 0 }],
  };

  const projected = projectSnapshotForUser(snap, viewerUser, cfg);
  assert.equal(projected.system, undefined);
  assert.equal(projected.ovpnServerConfig, undefined);
  assert.deepEqual(projected.recentMetrics, []);
  assert.equal(projected.ovpnConnections.length, 1);
  assert.equal(projected.ovpnConnections[0].name, 'sede-madrid');
  assert.equal(projected.ovpnConnections[0].displayLabel, 'sede-madrid — Secreto interno');
  assert.equal(projected.ovpnConnections[0].ovpnIp, '10.80.0.10');
  assert.equal(projected.ovpnConnections[0].callerId, undefined);
  assert.equal(projected.ovpnSummary.total, 1);
  assert.equal(projected.ovpnSummary.totalRxBps, 0);
});

test('validateAndMergeAccessConfig conserva bindPassword existente si se omite en actualizacion', () => {
  const current = {
    ad: { enabled: true, servers: 'ldaps://dc1.local', bindPassword: 'SecretPassword!', adminGroups: [] },
    rules: [],
  };
  const next = validateAndMergeAccessConfig(current, {
    ad: { enabled: true, servers: 'ldaps://dc1.local', adminGroups: 'OVPN-Admins' },
    rules: [{ name: 'Soporte', adGroup: 'OVPN-View', allowedRouters: ['r1'] }],
  });
  assert.equal(next.ad.bindPassword, 'SecretPassword!');
  assert.deepEqual(next.ad.adminGroups, ['OVPN-Admins']);
  assert.equal(next.rules.length, 1);
  assert.equal(next.rules[0].visibility.showIps, false);
});
