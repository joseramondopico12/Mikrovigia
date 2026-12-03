const test = require('node:test');
const assert = require('node:assert/strict');
const {
  isPrivateOrReservedIpv4,
  classifyFlowDirection,
  extractFlowFromMessage,
  extractDhcpFromMessage,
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
