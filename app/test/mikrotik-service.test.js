const test = require('node:test');
const assert = require('node:assert/strict');
const mikrotikService = require('../lib/mikrotik-service');

const {
  MikroTikService,
  parseRouterOsDurationSeconds,
  parseRouterOsRatePair,
  estimatePoolSize,
  isIpInRanges,
} = mikrotikService;

test('parseRouterOsDurationSeconds convierte duraciones RouterOS correctamente', () => {
  assert.equal(parseRouterOsDurationSeconds('45s'), 45);
  assert.equal(parseRouterOsDurationSeconds('2m10s'), 130);
  assert.equal(parseRouterOsDurationSeconds('1h5m'), 3900);
  assert.equal(parseRouterOsDurationSeconds('1w2d3h4m5s'), 604800 + 172800 + 10800 + 240 + 5);
  assert.equal(parseRouterOsDurationSeconds('never'), null);
  assert.equal(parseRouterOsDurationSeconds(''), null);
});

test('parseRouterOsRatePair parsea tasas con sufijos k/M/G', () => {
  assert.deepEqual(parseRouterOsRatePair('100M/300M'), { upload: 100000000, download: 300000000 });
  assert.deepEqual(parseRouterOsRatePair('12345/67890'), { upload: 12345, download: 67890 });
  assert.deepEqual(parseRouterOsRatePair('1.5G/500k'), { upload: 1500000000, download: 500000 });
  assert.deepEqual(parseRouterOsRatePair(''), { upload: 0, download: 0 });
});

test('estimatePoolSize e isIpInRanges calculan rangos IPv4 con seguridad', () => {
  assert.equal(estimatePoolSize('192.168.88.10-192.168.88.254'), 245);
  assert.equal(estimatePoolSize('10.0.0.10-10.0.0.20,10.0.0.30-10.0.0.35'), 17);
  assert.equal(estimatePoolSize('2001:db8::/64'), 0);
  assert.equal(estimatePoolSize('invalid-range'), 0);

  assert.equal(isIpInRanges('192.168.88.50', '192.168.88.10-192.168.88.254'), true);
  assert.equal(isIpInRanges('192.168.88.5', '192.168.88.10-192.168.88.254'), false);
  assert.equal(isIpInRanges('10.0.1.5', '10.0.1.0/24'), true);
});

test('_buildDeviceInventory enriquece equipos con Wi-Fi y flags DHCP estatico/dinamico', () => {
  const svc = new MikroTikService();
  const leases = [
    {
      address: '192.168.88.20',
      'mac-address': 'aa:bb:cc:11:22:33',
      'host-name': 'iPhone-Test',
      server: 'dhcp-lan',
      status: 'bound',
      dynamic: 'true',
      'expires-after': '9m30s',
    },
    {
      address: '192.168.88.50',
      'mac-address': '00:11:32:aa:bb:cc',
      'host-name': 'NAS-Synology',
      server: 'dhcp-lan',
      status: 'bound',
      dynamic: 'false',
    },
  ];
  const wifi = svc._normalizeWirelessClients(
    [{ 'mac-address': 'AA:BB:CC:11:22:33', interface: 'wifi1', ssid: 'Casa-5G', signal: '-58', band: '5ghz-ax' }],
    []
  );
  const devices = svc._buildDeviceInventory(leases, [], [], wifi);
  const iphone = devices.find((d) => d.ip === '192.168.88.20');
  const nas = devices.find((d) => d.ip === '192.168.88.50');

  assert.equal(iphone.dhcpDynamic, true);
  assert.equal(iphone.dhcpExpiresAfter, '9m30s');
  assert.equal(iphone.wifi.ssid, 'Casa-5G');
  assert.equal(iphone.wifi.signal, -58);
  assert.equal(nas.dhcpDynamic, false);
  assert.equal(nas.wifi, null);
});

test('_buildIpPools, _buildDnsTopDomains y _buildFirewallNat construyen vistas correctamente', () => {
  const svc = new MikroTikService();
  const pools = svc._buildIpPools(
    [{ name: 'dhcp_pool0', ranges: '192.168.88.10-192.168.88.20' }],
    [
      { 'active-address': '192.168.88.10', status: 'bound' },
      { 'active-address': '192.168.88.15', status: 'bound' },
      { 'active-address': '192.168.88.99', status: 'bound' },
    ]
  );
  assert.equal(pools[0].totalIps, 11);
  assert.equal(pools[0].usedIps, 2);
  assert.equal(pools[0].usedPct, 18);

  const dns = svc._buildDnsTopDomains([
    { name: 'api.github.com', type: 'A', data: '140.82.121.6' },
    { name: 'API.GITHUB.COM', type: 'A', data: '140.82.121.6' },
    { name: 'dns.google', type: 'A', data: '8.8.8.8' },
  ]);
  assert.equal(dns[0].name, 'api.github.com');
  assert.equal(dns[0].count, 2);

  const nat = svc._buildFirewallNat([
    { chain: 'dstnat', action: 'dst-nat', protocol: 'tcp', 'dst-port': '443', 'to-addresses': '192.168.88.50', 'to-ports': '443', packets: '10', bytes: '1024' },
    { chain: 'srcnat', action: 'masquerade', packets: '50', bytes: '5000' },
  ]);
  assert.equal(nat[0].isPortForward, true);
  assert.equal(nat[1].isPortForward, false);
});

test('getMetricsHistory filtra muestras por ventana temporal', () => {
  const svc = new MikroTikService();
  const now = Date.now();
  svc._metricsHistory = [
    { ts: now - 40 * 60 * 1000, cpuLoad: 5 },
    { ts: now - 5 * 60 * 1000, cpuLoad: 15 },
    { ts: now - 1 * 60 * 1000, cpuLoad: 25 },
  ];
  const recent = svc.getMetricsHistory(15 * 60 * 1000);
  assert.equal(recent.length, 2);
  assert.equal(recent[0].cpuLoad, 15);
  assert.equal(recent[1].cpuLoad, 25);
});

test('_buildEoipTunnels cruza trafico con interfaces y no expone ipsec-secret', () => {
  const svc = new MikroTikService();
  const tunnels = svc._buildEoipTunnels(
    [
      {
        name: 'eoip-sede',
        'tunnel-id': '101',
        'remote-address': '203.0.113.50',
        'local-address': '198.51.100.10',
        running: 'true',
        disabled: 'false',
        'ipsec-secret': 'SuperSecretPSK!',
        keepalive: '10s,10',
        comment: 'Enlace sede',
      },
      {
        name: 'eoip-backup',
        'tunnel-id': '102',
        'remote-address': '203.0.113.51',
        running: 'false',
        disabled: 'true',
      },
    ],
    [
      {
        name: 'eoip-sede',
        running: true,
        disabled: false,
        rxBps: 1500000,
        txBps: 800000,
        rxBytes: 1048576,
        txBytes: 524288,
        linkDowns: 2,
      },
    ]
  );

  assert.equal(tunnels.length, 2);
  assert.equal(tunnels[0].name, 'eoip-sede');
  assert.equal(tunnels[0].tunnelId, 101);
  assert.equal(tunnels[0].running, true);
  assert.equal(tunnels[0].hasIpsec, true);
  assert.equal('ipsec-secret' in tunnels[0], false);
  assert.equal('ipsecSecret' in tunnels[0], false);
  assert.equal(tunnels[0].rxBps, 1500000);
  assert.equal(tunnels[0].txBps, 800000);
  assert.equal(tunnels[0].rxBytes, 1048576);
  assert.equal(tunnels[0].linkDowns, 2);

  assert.equal(tunnels[1].disabled, true);
  assert.equal(tunnels[1].running, false);
  assert.equal(tunnels[1].hasIpsec, false);
});

test('MikroTikService activa useTls=true (puerto 8729) por defecto cuando se omite useTls', () => {
  const svc = new MikroTikService({ id: 'tls-default', host: '192.168.88.1', enabled: false });
  assert.equal(svc.config.useTls, true);
  assert.equal(svc.config.port, 8729);
  svc.stopPolling();
});

test('MikroTikService soporta modo tiempo real temporal a 1s sin mutar pollIntervalMs', () => {
  const svc = new MikroTikService({ id: 'rt-1', host: '192.168.88.1', pollIntervalMs: 5000, enabled: false });
  assert.equal(svc.isRealtimeMode(), false);
  assert.equal(svc.getEffectivePollIntervalMs(), 5000);

  svc.setRealtimeMode(true);
  assert.equal(svc.isRealtimeMode(), true);
  assert.equal(svc.getEffectivePollIntervalMs(), 1000);
  assert.equal(svc.config.pollIntervalMs, 5000);

  svc.setRealtimeMode(false);
  assert.equal(svc.isRealtimeMode(), false);
  assert.equal(svc.getEffectivePollIntervalMs(), 5000);

  const fastSvc = new MikroTikService({ id: 'rt-2', host: '192.168.88.1', pollIntervalMs: 1000, enabled: false });
  assert.equal(fastSvc.config.pollIntervalMs, 1000);
  assert.equal(fastSvc.getEffectivePollIntervalMs(), 1000);

  svc.stopPolling();
  fastSvc.stopPolling();
});

test('MikroTikService _computeDeltaTrafficBps calcula bps por delta y maneja reinicios/interfaces caidas', () => {
  const svc = new MikroTikService({ id: 'delta-1', host: '', enabled: false });
  const t0 = 1000000;

  assert.deepEqual(svc._computeDeltaTrafficBps('ether1', 1000, 500, true, false, t0), { rxBps: 0, txBps: 0 });

  svc._prevIfaceCounters.set('ether1', { rxBytes: 10000, txBytes: 5000, ts: t0 });
  const t1 = t0 + 1000; // 1 segundo despues: +125000 bytes Rx = 1 Mbps, +25000 bytes Tx = 200 kbps
  assert.deepEqual(
    svc._computeDeltaTrafficBps('ether1', 135000, 30000, true, false, t1),
    { rxBps: 1000000, txBps: 200000 }
  );

  // Reinicio de contador (valor actual < anterior) -> 0
  assert.deepEqual(
    svc._computeDeltaTrafficBps('ether1', 500, 100, true, false, t1),
    { rxBps: 0, txBps: 0 }
  );

  // Interfaz caida o deshabilitada -> 0
  assert.deepEqual(
    svc._computeDeltaTrafficBps('ether1', 135000, 30000, false, false, t1),
    { rxBps: 0, txBps: 0 }
  );
  assert.deepEqual(
    svc._computeDeltaTrafficBps('ether1', 135000, 30000, true, true, t1),
    { rxBps: 0, txBps: 0 }
  );

  svc.stopPolling();
});
