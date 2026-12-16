'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const MikroTikManager = require('../lib/mikrotik-manager');

test('MikroTikManager gestiona CRUD de routers y router por defecto', () => {
  const mgr = new MikroTikManager();
  assert.equal(mgr.listRouters().length, 0);
  assert.equal(mgr.getDefaultRouterId(), 'default');

  const svc1 = mgr.upsertRouter('casa', { name: 'Casa', host: '', port: 8729, useTls: true });
  const svc2 = mgr.upsertRouter('oficina', { name: 'Oficina', host: '', port: 8729, useTls: true, enabled: false });

  assert.equal(svc1.config.id, 'casa');
  assert.equal(svc2.config.enabled, false);
  assert.equal(mgr.listRouters().length, 2);
  assert.equal(mgr.getDefaultRouterId(), 'casa');
  assert.equal(mgr.getService('oficina').config.name, 'Oficina');
  assert.equal(mgr.getService('inexistente'), null);

  assert.equal(mgr.deleteRouter('oficina'), true);
  assert.equal(mgr.deleteRouter('oficina'), false);
  assert.equal(mgr.listRouters().length, 1);
  mgr.stopAll();
});

test('MikroTikManager getFleetSnapshot agrega conexiones OVPN y compareOvpn filtra flota', () => {
  const mgr = new MikroTikManager();
  const r1 = mgr.upsertRouter('r1', { name: 'Casa', host: '', port: 8729, useTls: true });
  const r2 = mgr.upsertRouter('r2', { name: 'Oficina', host: '', port: 8729, useTls: true });

  r1.state.status = 'connected';
  r1.state.ovpnConnections = [
    { key: 'r1::server_user::u1', routerId: 'r1', routerName: 'Casa', role: 'server_user', status: 'online', online: true, disabled: false, name: 'u1', profile: 'p1', service: 'ovpn', callerId: '1.1.1.1', remoteAddress: '10.80.0.10', localAddress: '', connectTo: '', comment: '', interfaceName: '', rxBps: 1000, txBps: 500, rxBytes: 100, txBytes: 50, inactivitySeconds: 0 },
  ];
  r1.state.ovpnSummary = { total: 1, online: 1, offline: 0, disabled: 0, operationalPct: 100, totalRxBps: 1000, totalTxBps: 500 };

  r2.state.status = 'connected';
  r2.state.ovpnConnections = [
    { key: 'r2::client_tunnel::c1', routerId: 'r2', routerName: 'Oficina', role: 'client_tunnel', status: 'offline', online: false, disabled: false, name: 'c1', profile: 'default', service: 'ovpn-client', callerId: '2.2.2.2:1194', remoteAddress: '2.2.2.2', localAddress: '', connectTo: '2.2.2.2', comment: '', interfaceName: 'c1', rxBps: 0, txBps: 0, rxBytes: 0, txBytes: 0, inactivitySeconds: 7200 },
  ];
  r2.state.ovpnSummary = { total: 1, online: 0, offline: 1, disabled: 0, operationalPct: 0, totalRxBps: 0, totalTxBps: 0 };

  const fleet = mgr.getFleetSnapshot();
  assert.equal(fleet.mode, 'fleet');
  assert.equal(fleet.ovpnConnections.length, 2);
  assert.equal(fleet.ovpnSummary.online, 1);
  assert.equal(fleet.ovpnSummary.offline, 1);
  assert.equal(fleet.ovpnSummary.totalRxBps, 1000);

  const cmp = mgr.compareOvpn('all', { role: 'client_tunnel' });
  assert.equal(cmp.all.length, 1);
  assert.equal(cmp.offline.length, 1);
  assert.equal(cmp.all[0].name, 'c1');

  mgr.stopAll();
});

test('MikroTikManager hydrateOvpnHistory y propaga setOnCriticalEvent', () => {
  const mgr = new MikroTikManager();
  const events = [];
  mgr.setOnCriticalEvent((ev) => events.push(ev));

  const svc = mgr.upsertRouter('r1', { name: 'Casa', host: '' });
  mgr.hydrateOvpnHistory([
    { key: 'r1::server_user::demo', routerId: 'r1', role: 'server_user', name: 'demo', totalSessions: 3 },
  ]);
  assert.equal(svc._persistedHistory.get('r1::server_user::demo')?.totalSessions, 3);

  svc._onCriticalEvent({ type: 'OVPN-DOWN', routerId: 'r1', connectionName: 'demo' });
  assert.equal(events.length, 1);
  assert.equal(events[0].type, 'OVPN-DOWN');
  mgr.stopAll();
});
