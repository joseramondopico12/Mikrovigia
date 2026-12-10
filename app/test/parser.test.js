const test = require('node:test');
const assert = require('node:assert/strict');
const {
  isPrivateOrReservedIpv4,
  classifyFlowDirection,
  extractFlowFromMessage,
  extractDhcpFromMessage,
  parseMikroTikTime,
  parseMikroTikApiLog,
  parseSyslogLine
} = require('../lib/parser');

test('isPrivateOrReservedIpv4 identifica IPs privadas y públicas', () => {
  assert.equal(isPrivateOrReservedIpv4('192.168.88.1'), true);
  assert.equal(isPrivateOrReservedIpv4('10.0.0.1'), true);
  assert.equal(isPrivateOrReservedIpv4('172.16.5.4'), true);
  assert.equal(isPrivateOrReservedIpv4('8.8.8.8'), false);
  assert.equal(isPrivateOrReservedIpv4('999.999.999.999'), true);
});

test('classifyFlowDirection clasifica inbound, outbound y lateral', () => {
  assert.equal(classifyFlowDirection('45.33.32.156', '192.168.88.10'), 'inbound');
  assert.equal(classifyFlowDirection('192.168.88.10', '8.8.8.8'), 'outbound');
  assert.equal(classifyFlowDirection('192.168.88.10', '192.168.88.1'), 'lateral');
});

test('extractFlowFromMessage detecta dropped/blocked/rejected correctamente', () => {
  const f1 = extractFlowFromMessage('forward: in:ether1 out:bridge, proto TCP (SYN), 45.33.32.156:54321->192.168.88.10:22, dropped', 'info');
  assert.equal(f1.action, 'drop');
  assert.equal(f1.dstPort, 22);

  const f2 = extractFlowFromMessage('input: in:ether1 out:(unknown 0), proto UDP, 1.2.3.4:1234->192.168.88.1:53, new-conn blocked', 'info');
  assert.equal(f2.action, 'drop');

  const f3 = extractFlowFromMessage('forward: in:bridge out:ether1, proto TCP, 192.168.88.10:50000->8.8.8.8:443, accept', 'info');
  assert.equal(f3.action, 'accept');
  assert.equal(f3.direction, 'outbound');
});

test('extractDhcpFromMessage parsea asignaciones DHCP', () => {
  const d = extractDhcpFromMessage('dhcp1 assigned 192.168.88.50 for AA:BB:CC:DD:EE:FF laptop-juan');
  assert.equal(d.action, 'assigned');
  assert.equal(d.ip, '192.168.88.50');
  assert.equal(d.mac, 'AA:BB:CC:DD:EE:FF');
  assert.equal(d.hostname, 'laptop-juan');
});

test('parseSyslogLine parsea línea syslog MikroTik completa', () => {
  const parsed = parseSyslogLine('2026-12-03T12:00:00Z MikroTik-Core firewall,info: forward: in:ether1 out:bridge, proto TCP, 185.220.101.1:4444->192.168.88.20:8291, drop');
  assert.equal(parsed.host, 'MikroTik-Core');
  assert.equal(parsed.severity, 'firewall');
  assert.equal(parsed.flow.action, 'drop');
  assert.equal(parsed.flow.dstPort, 8291);
});

test('parseMikroTikTime convierte formatos de tiempo de RouterOS', () => {
  const isoYmd = parseMikroTikTime('2026-12-10 09:15:22');
  assert.equal(Number.isNaN(new Date(isoYmd).getTime()), false);
  assert.equal(isoYmd.startsWith('2026-12-10'), true);

  const isoMmm = parseMikroTikTime('dec/05 14:30:00');
  assert.equal(Number.isNaN(new Date(isoMmm).getTime()), false);

  const isoHms = parseMikroTikTime('08:05:01');
  assert.equal(Number.isNaN(new Date(isoHms).getTime()), false);
});

test('parseMikroTikApiLog parsea eventos de /log/print (firewall, dhcp, vpn)', () => {
  const fw = parseMikroTikApiLog({
    '.id': '*1F',
    time: '2026-12-10 09:15:22',
    topics: 'firewall,info',
    message: 'WAN-DROP input: in:ether1 out:(unknown 0), proto TCP (SYN), 45.146.164.110:49821->192.168.88.1:8291, len 60'
  }, 'MikroTik-Casa');
  assert.equal(fw.host, 'MikroTik-Casa');
  assert.equal(fw.routerId, '*1F');
  assert.equal(fw.severity, 'firewall');
  assert.equal(fw.flow.action, 'drop');
  assert.equal(fw.flow.srcIp, '45.146.164.110');
  assert.equal(fw.flow.dstPort, 8291);

  const dhcp = parseMikroTikApiLog({
    '.id': '*20',
    time: '09:16:00',
    topics: 'dhcp,info',
    message: 'dhcp-lan assigned 192.168.88.15 for AA:BB:CC:11:22:01 Portatil-Salon'
  }, 'MikroTik-Casa');
  assert.equal(dhcp.severity, 'dhcp');
  assert.equal(dhcp.dhcp.ip, '192.168.88.15');
  assert.equal(dhcp.dhcp.mac, 'AA:BB:CC:11:22:01');
  assert.equal(dhcp.dhcp.hostname, 'Portatil-Salon');

  const vpn = parseMikroTikApiLog({
    '.id': '*21',
    time: 'dec/10 09:17:00',
    topics: 'wireguard,info',
    message: 'wg-casa: peer connected from 198.51.100.88:51820'
  }, 'MikroTik-Casa');
  assert.equal(vpn.severity, 'vpn');
});
