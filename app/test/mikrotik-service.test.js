'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { MikroTikService } = require('../lib/mikrotik-service');

test('MikroTikService hidrata historial OVPN y detecta transiciones OVPN-DOWN / OVPN-UP', () => {
  const svc = new MikroTikService({ id: 'r1', name: 'Core' });
  const criticalEvents = [];
  svc.setOnCriticalEvent((ev) => criticalEvents.push(ev));

  svc.hydrateOvpnHistory([
    {
      key: 'r1::server_user::sede1',
      role: 'server_user',
      name: 'sede1',
      totalSessions: 5,
      onlineSamples: 9,
      totalSamples: 10,
      lastConnectedAt: '2026-12-16T10:00:00.000Z',
    },
  ]);

  // First seed poll: online
  const connOnline = [
    {
      key: 'r1::server_user::sede1',
      routerId: 'r1',
      routerName: 'Core',
      role: 'server_user',
      roleLabel: 'Usuario OVPN (Server)',
      name: 'sede1',
      status: 'online',
      online: true,
      disabled: false,
      callerId: '88.14.22.10',
      remoteAddress: '10.80.0.10',
      lastConnectedAt: '2026-12-16T12:00:00.000Z',
      lastSeenAt: '2026-12-16T12:00:00.000Z',
      lastDisconnectReason: '',
    },
  ];

  const first = svc._trackHistoryAndTransitions(connOnline, Date.parse('2026-12-16T12:00:00.000Z'));
  assert.equal(first.transitionEvents.length, 0);
  assert.equal(criticalEvents.length, 0);

  // Second poll: transitions to offline -> fires OVPN-DOWN
  const connOffline = [
    {
      ...connOnline[0],
      status: 'offline',
      online: false,
      lastDisconnectReason: 'keepalive timeout',
    },
  ];
  const second = svc._trackHistoryAndTransitions(connOffline, Date.parse('2026-12-16T12:01:00.000Z'));
  assert.equal(second.hasStatusChange, true);
  assert.equal(second.transitionEvents.length, 1);
  assert.equal(second.transitionEvents[0].eventType, 'state_down');
  assert.equal(criticalEvents.length, 1);
  assert.equal(criticalEvents[0].type, 'OVPN-DOWN');

  // Third poll: returns online -> fires OVPN-UP and increments totalSessions
  const third = svc._trackHistoryAndTransitions([{ ...connOnline[0] }], Date.parse('2026-12-16T12:02:00.000Z'));
  assert.equal(third.transitionEvents[0].eventType, 'state_up');
  assert.equal(criticalEvents[1].type, 'OVPN-UP');
  assert.equal(third.recordsToPersist[0].totalSessions, 6);
});

test('MikroTikService getSnapshot y compareOvpn devuelven estructura OVPN esperada', () => {
  const svc = new MikroTikService({ id: 'r1', name: 'Sucursal' });
  svc.state.ovpnConnections = [
    { key: 'r1::server_user::a', name: 'a', role: 'server_user', status: 'online', online: true, disabled: false, profile: 'default', service: 'ovpn', callerId: '1.1.1.1', remoteAddress: '10.80.0.2', localAddress: '', connectTo: '', comment: '', interfaceName: '', routerName: 'Sucursal', rxBps: 100, txBps: 50 },
    { key: 'r1::server_user::b', name: 'b', role: 'server_user', status: 'offline', online: false, disabled: false, profile: 'default', service: 'ovpn', callerId: '2.2.2.2', remoteAddress: '10.80.0.3', localAddress: '', connectTo: '', comment: '', interfaceName: '', routerName: 'Sucursal', rxBps: 0, txBps: 0, inactivitySeconds: 300 },
  ];

  const snap = svc.getSnapshot();
  assert.equal(snap.routerId, 'r1');
  assert.equal(snap.ovpnConnections.length, 2);

  const cmp = svc.compareOvpn({ status: 'offline' });
  assert.equal(cmp.offline.length, 1);
  assert.equal(cmp.offline[0].name, 'b');
});
