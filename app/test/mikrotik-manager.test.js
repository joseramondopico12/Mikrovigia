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

test('MikroTikManager loadFromConfigs soporta doc legacy _id=default y envFallback', () => {
  const mgr = new MikroTikManager();
  mgr.loadFromConfigs([{ _id: 'default', host: '', name: 'Principal', port: 8729, useTls: true }], null);
  assert.equal(mgr.listRouters().length, 1);
  assert.equal(mgr.getService('default').config.name, 'Principal');

  mgr.loadFromConfigs([], { host: '', port: 8728, user: 'mikrovigia', password: '' });
  assert.equal(mgr.listRouters().length, 0);

  const mgr2 = new MikroTikManager();
  const s = mgr2.upsertRouter('default', { host: '', name: 'EnvRouter' });
  assert.equal(s.getSnapshot().routerId, 'default');
  mgr2.stopAll();
});

test('MikroTikManager getFleetSnapshot agrega dispositivos, interfaces, conexiones y blacklist', () => {
  const mgr = new MikroTikManager();
  const r1 = mgr.upsertRouter('r1', { name: 'Casa', host: '', port: 8729, useTls: true });
  const r2 = mgr.upsertRouter('r2', { name: 'Oficina', host: '', port: 8729, useTls: true });

  r1.state.status = 'connected';
  r1.state.routerIdentity = 'RB5009-Casa';
  r1.state.wanIp = '198.51.100.10';
  r1.state.system = { 'cpu-load': '10', 'total-memory': '1000', 'free-memory': '400', 'total-hdd-space': '1000', 'free-hdd-space': '500', 'board-name': 'RB5009', version: '7.16' };
  r1.state.devices = [{ ip: '192.168.88.10', active: true }];
  r1.state.interfaces = [{ name: 'ether1', isWan: true, running: true, disabled: false, rxBps: 1000, txBps: 500 }];
  r1.state.blacklist = { total: 3, items: [{ list: 'bl', address: '203.0.113.1' }] };
  r1.state.summary = { internetBytes: 100, internalBytes: 50, internetConnections: 2, internalConnections: 1, inboundCount: 0, outboundCount: 2, lateralCount: 1, totalConnections: 3, topTalkers: [{ ip: '192.168.88.10', bytes: 100 }], topDestinations: [{ ip: '1.1.1.1', bytes: 100 }], protocols: { tcp: 150 } };

  r2.state.status = 'connected';
  r2.state.routerIdentity = 'hAP-Oficina';
  r2.state.wanIp = '203.0.113.20';
  r2.state.system = { 'cpu-load': '30', 'total-memory': '1000', 'free-memory': '600', 'total-hdd-space': '1000', 'free-hdd-space': '500', 'board-name': 'hAP ax3', version: '7.16' };
  r2.state.devices = [{ ip: '10.10.0.20', active: true }];
  r2.state.interfaces = [{ name: 'ether1', isWan: true, running: true, disabled: false, rxBps: 2000, txBps: 1500 }];
  r2.state.blacklist = { total: 4, items: [{ list: 'bl', address: '198.51.100.99' }] };
  r2.state.summary = { internetBytes: 200, internalBytes: 100, internetConnections: 4, internalConnections: 2, inboundCount: 1, outboundCount: 3, lateralCount: 2, totalConnections: 6, topTalkers: [{ ip: '10.10.0.20', bytes: 200 }], topDestinations: [{ ip: '1.1.1.1', bytes: 200 }], protocols: { tcp: 200, udp: 100 } };

  const fleet = mgr.getFleetSnapshot();
  assert.equal(fleet.mode, 'fleet');
  assert.equal(fleet.routerId, 'all');
  assert.equal(fleet.status, 'connected');
  assert.equal(fleet.devices.length, 2);
  assert.equal(fleet.devices[0].sourceRouterName, 'Casa');
  assert.equal(fleet.devices[1].sourceRouterName, 'Oficina');
  assert.equal(fleet.interfaces.length, 2);
  assert.equal(fleet.blacklist.total, 7);
  assert.equal(fleet.summary.totalConnections, 9);
  assert.equal(fleet.summary.internetBytes, 300);
  assert.equal(fleet.summary.topDestinations[0].ip, '1.1.1.1');
  assert.equal(fleet.summary.topDestinations[0].bytes, 300);
  assert.equal(fleet.system['cpu-load'], '20');

  mgr.stopAll();
});

test('MikroTikService _processLogs preserva routerId (.id de RouterOS) y añade sourceRouterId', () => {
  const mgr = new MikroTikManager();
  const captured = [];
  mgr.setOnLogs((logs) => captured.push(...logs));

  const svc = mgr.upsertRouter('sede2', { name: 'Sede 2', host: '' });
  svc._processLogs([{ '.id': '*1A', time: '10:00:00', topics: 'system,info', message: 'router rebooted' }], 'RB4011');

  assert.equal(captured.length, 1);
  assert.equal(captured[0].routerId, '*1A');
  assert.equal(captured[0].sourceRouterId, 'sede2');
  assert.equal(captured[0].sourceRouterName, 'Sede 2');
  assert.equal(captured[0].host, 'Sede 2');
  assert.ok(captured[0].id.startsWith('sede2:'));
  mgr.stopAll();
});

test('MikroTikManager propaga setOnCriticalEvent desde MikroTikService hijos', () => {
  const mgr = new MikroTikManager();
  const events = [];
  mgr.setOnCriticalEvent((ev) => events.push(ev));

  const svc = mgr.upsertRouter('r1', { name: 'Casa', host: '' });
  assert.equal(typeof svc._onCriticalEvent, 'function');

  svc._onCriticalEvent({ type: 'WAN-IP-CHANGE', routerId: 'r1', oldIp: '198.51.100.1', newIp: '198.51.100.2' });
  svc._onCriticalEvent({ type: 'NETWATCH-DOWN', routerId: 'r1', host: '1.1.1.1' });

  assert.equal(events.length, 2);
  assert.equal(events[0].type, 'WAN-IP-CHANGE');
  assert.equal(events[1].type, 'NETWATCH-DOWN');
  mgr.stopAll();
});

test('MikroTikManager rechaza ID reservado all en upsertRouter y filtra conexiones en flota', () => {
  const mgr = new MikroTikManager();
  assert.throws(() => mgr.upsertRouter('all', { host: '' }), /reservado/);

  const r1 = mgr.upsertRouter('r1', { name: 'R1', host: '', enabled: false });
  r1.state.connections = [
    { protocol: 'tcp', srcIp: '192.168.88.10', srcPort: '50000', dstIp: '1.1.1.1', dstPort: '443', direction: 'internet', totalBytes: 500 },
    { protocol: 'udp', srcIp: '192.168.88.11', srcPort: '50001', dstIp: '8.8.8.8', dstPort: '53', direction: 'internet', totalBytes: 100 },
  ];

  const filtered = mgr.filterConnections('all', { protocol: 'tcp', port: '443' });
  assert.equal(filtered.totalMatched, 1);
  assert.equal(filtered.connections[0].sourceRouterId, 'r1');
  mgr.stopAll();
});

test('MikroTikManager getRouterSummary expone recursos, IP WAN, sensores e interfaces sin MAC', () => {
  const mgr = new MikroTikManager();
  const svc = mgr.upsertRouter('noc1', {
    name: 'Sede Norte',
    host: '',
    overviewInterfaces: ['ether1', 'wg-sede'],
    enabled: false,
  });
  svc.state.status = 'connected';
  svc.state.wanIp = '198.51.100.77';
  svc.state.system = {
    'board-name': 'RB5009UG+S+',
    'architecture-name': 'arm64',
    'cpu-count': '4',
    'cpu-load': '18',
    'total-memory': '1073741824',
    'free-memory': '536870912',
    'total-hdd-space': '1000000000',
    'free-hdd-space': '800000000',
    version: '7.16.1',
    uptime: '3d12h',
  };
  svc.state.health = [{ name: 'cpu-temperature', value: '46', type: 'C' }];
  svc.state.interfaces = [
    {
      name: 'ether1',
      type: 'ether',
      running: true,
      disabled: false,
      isWan: true,
      monitored: true,
      macAddress: 'D4:CA:6D:11:22:33',
      rxBps: 15000000,
      txBps: 4000000,
      rxBytes: 104857600,
      txBytes: 52428800,
    },
  ];

  const summary = mgr.getRouterSummary(svc);
  assert.equal(summary.wanIp, '198.51.100.77');
  assert.equal(summary.cpuLoad, 18);
  assert.equal(summary.memUsedPct, 50);
  assert.equal(summary.diskUsedPct, 20);
  assert.deepEqual(summary.health, [{ name: 'cpu-temperature', value: '46', type: 'C' }]);
  assert.deepEqual(summary.overviewInterfaces, ['ether1', 'wg-sede']);
  assert.equal(summary.interfaces.length, 1);
  assert.equal(summary.interfaces[0].rxBps, 15000000);
  assert.equal('macAddress' in summary.interfaces[0], false);
  mgr.stopAll();
});

test('MikroTikManager propaga setRealtimeMode a routers existentes y nuevos', () => {
  const mgr = new MikroTikManager();
  const r1 = mgr.upsertRouter('r1', { name: 'R1', host: '', enabled: false });
  assert.equal(mgr.isRealtimeMode(), false);
  assert.equal(r1.isRealtimeMode(), false);

  mgr.setRealtimeMode(true);
  assert.equal(mgr.isRealtimeMode(), true);
  assert.equal(r1.isRealtimeMode(), true);
  assert.equal(r1.getEffectivePollIntervalMs(), 1000);

  const r2 = mgr.upsertRouter('r2', { name: 'R2', host: '', enabled: false });
  assert.equal(r2.isRealtimeMode(), true);
  assert.equal(r2.getEffectivePollIntervalMs(), 1000);

  mgr.setRealtimeMode(false);
  assert.equal(mgr.isRealtimeMode(), false);
  assert.equal(r1.isRealtimeMode(), false);
  assert.equal(r2.isRealtimeMode(), false);
  assert.equal(r1.getEffectivePollIntervalMs(), 5000);

  mgr.stopAll();
});

test('MikroTikManager pollNow ejecuta pollOnce sobre router concreto o flota', async () => {
  const mgr = new MikroTikManager();
  const r1 = mgr.upsertRouter('r1', { name: 'R1', host: '192.168.88.1', enabled: false });
  r1.config.enabled = true;
  const r2 = mgr.upsertRouter('r2', { name: 'R2', host: '192.168.88.2', enabled: false });

  let r1Calls = 0;
  let r2Calls = 0;
  r1.pollOnce = async () => { r1Calls += 1; };
  r2.pollOnce = async () => { r2Calls += 1; };

  assert.deepEqual(await mgr.pollNow('no-existe'), { found: false, polled: 0 });
  assert.deepEqual(await mgr.pollNow('r2'), { found: true, polled: 0 });
  assert.deepEqual(await mgr.pollNow('r1'), { found: true, polled: 1 });
  assert.deepEqual(await mgr.pollNow('all'), { found: true, polled: 1 });
  assert.equal(r1Calls, 2);
  assert.equal(r2Calls, 0);

  mgr.stopAll();
});
