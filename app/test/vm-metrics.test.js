'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { getVmMetrics } = require('../lib/vm-metrics');

test('getVmMetrics devuelve estructura de telemetria valida', () => {
  const metrics = getVmMetrics();
  assert.equal(typeof metrics.hostname, 'string');
  assert.equal(typeof metrics.platform, 'string');
  assert.equal(typeof metrics.uptimeSeconds, 'number');
  assert.equal(typeof metrics.cpuCount, 'number');
  assert.ok(metrics.cpuCount >= 1);
  assert.equal(typeof metrics.cpuUsagePercent, 'number');
  assert.ok(Array.isArray(metrics.loadAvg));
  assert.equal(typeof metrics.memory.totalBytes, 'number');
  assert.ok(metrics.memory.totalBytes > 0);
  assert.equal(typeof metrics.memory.usedPercent, 'number');
  assert.equal(typeof metrics.disk.usedPercent, 'number');
  assert.ok(!Number.isNaN(Date.parse(metrics.timestamp)));
});
