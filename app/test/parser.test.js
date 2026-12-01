const test = require('node:test');
const assert = require('node:assert/strict');

function isValidIpv4(ip) {
  const octets = String(ip).trim().split('.').map(Number);
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && octets.every(o => o >= 0 && o <= 255);
}

function isValidRotationTime(val) {
  return typeof val === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(val);
}

test('Validación estricta de IPv4', () => {
  assert.equal(isValidIpv4('192.168.88.1'), true);
  assert.equal(isValidIpv4('8.8.8.8'), true);
  assert.equal(isValidIpv4('999.999.999.999'), false);
  assert.equal(isValidIpv4('256.0.0.1'), false);
  assert.equal(isValidIpv4('abc.def.ghi.jkl'), false);
});

test('Validación estricta de rotationTime', () => {
  assert.equal(isValidRotationTime('00:00'), true);
  assert.equal(isValidRotationTime('23:59'), true);
  assert.equal(isValidRotationTime('99:99'), false);
  assert.equal(isValidRotationTime('24:00'), false);
});
