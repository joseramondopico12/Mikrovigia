'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  BUCKET_MS,
  ARCHIVE_RANGES,
  floorBucketTs,
  MetricsArchiveAggregator,
  mergeDbAndLiveBuckets,
  aggregateFleetBuckets,
  downsampleArchiveBuckets,
  computeArchiveSummary,
} = require('../lib/metrics-archive');

function makeMockArchiveCollection() {
  const store = new Map();
  return {
    store,
    async updateOne(filter, update) {
      const id = filter._id;
      const prev = store.get(id) || {};
      store.set(id, { _id: id, ...prev, ...(update.$set || {}) });
      return { acknowledged: true };
    },
    find(query = {}) {
      let docs = Array.from(store.values());
      if (query.routerId) {
        docs = docs.filter((d) => d.routerId === query.routerId);
      }
      if (query.bucketTs) {
        if (query.bucketTs.$gte !== undefined) docs = docs.filter((d) => d.bucketTs >= query.bucketTs.$gte);
        if (query.bucketTs.$lte !== undefined) docs = docs.filter((d) => d.bucketTs <= query.bucketTs.$lte);
      }
      return {
        sort() {
          docs.sort((a, b) => a.bucketTs - b.bucketTs);
          return this;
        },
        limit(n) {
          docs = docs.slice(0, n);
          return this;
        },
        async toArray() {
          return docs;
        },
      };
    },
  };
}

test('MetricsArchiveAggregator agrega muestras en bloques de 15m, calcula deltas y persiste al cambiar bloque', async () => {
  const col = makeMockArchiveCollection();
  const agg = new MetricsArchiveAggregator({ getCollection: () => col, retentionDays: 180 });

  assert.equal(Object.keys(ARCHIVE_RANGES).length, 11);
  const baseTs = floorBucketTs(Date.UTC(2026, 5, 1, 10, 0, 0));

  await agg.ingest({
    routerId: 'r1',
    routerName: 'Sede Principal',
    ts: baseTs + 60_000,
    cpuLoad: 20,
    memUsedPct: 40,
    diskUsedPct: 30,
    wanRxBps: 1000,
    wanTxBps: 500,
    totalRxBps: 1200,
    totalTxBps: 600,
    activeConns: 50,
    devicesCount: 12,
    wanIp: '198.51.100.10',
    health: [{ name: 'cpu-temp', value: '45', type: 'C' }, { name: 'psu-state', value: 'ok', type: '' }],
    archiveInterfaces: [{ name: 'ether1', isWan: true, running: true, rxBps: 1000, txBps: 500, rxBytes: 10000, txBytes: 5000 }],
  });

  // Segunda muestra en el mismo bloque: sube CPU/WAN, cambia IP WAN, suma bytes delta
  await agg.ingest({
    routerId: 'r1',
    routerName: 'Sede Principal',
    ts: baseTs + 120_000,
    cpuLoad: 60,
    memUsedPct: 50,
    diskUsedPct: 30,
    wanRxBps: 3000,
    wanTxBps: 1500,
    totalRxBps: 3200,
    totalTxBps: 1600,
    activeConns: 90,
    devicesCount: 14,
    wanIp: '198.51.100.11',
    health: [{ name: 'cpu-temp', value: '55', type: 'C' }, { name: 'psu-state', value: 'ok', type: '' }],
    archiveInterfaces: [{ name: 'ether1', isWan: true, running: true, rxBps: 3000, txBps: 1500, rxBytes: 25000, txBytes: 9000 }],
  });

  const live = agg.getLiveBuckets('r1', baseTs, baseTs + BUCKET_MS);
  assert.equal(live.length, 1);
  assert.equal(live[0].samples, 2);
  assert.equal(live[0].cpuAvg, 40);
  assert.equal(live[0].cpuMax, 60);
  assert.equal(live[0].memAvg, 45);
  assert.equal(live[0].memMax, 50);
  assert.deepEqual(live[0].wanIps, ['198.51.100.10', '198.51.100.11']);
  assert.equal(live[0].sensors[0].avg, 50);
  assert.equal(live[0].sensors[0].max, 55);
  assert.equal(live[0].sensors[1].avg, null);
  assert.equal(live[0].sensors[1].last, 'ok');
  assert.equal(live[0].interfaces[0].rxBytes, 15000);
  assert.equal(live[0].interfaces[0].txBytes, 4000);

  // Siguiente bloque de 15m -> fuerza persistencia final del bloque anterior y maneja reinicio de contador
  await agg.ingest({
    routerId: 'r1',
    routerName: 'Sede Principal',
    ts: baseTs + BUCKET_MS + 30_000,
    cpuLoad: 10,
    memUsedPct: 35,
    diskUsedPct: 30,
    wanRxBps: 500,
    wanTxBps: 200,
    activeConns: 20,
    wanIp: '198.51.100.11',
    archiveInterfaces: [{ name: 'ether1', isWan: true, running: true, rxBps: 500, txBps: 200, rxBytes: 100, txBytes: 50 }],
  });

  const firstPersisted = col.store.get(`r1:${baseTs}`);
  assert.equal(firstPersisted.samples, 2);
  assert.equal(firstPersisted.interfaces[0].rxBytes, 15000);

  const secondPersisted = col.store.get(`r1:${baseTs + BUCKET_MS}`);
  assert.equal(secondPersisted.samples, 1);
  // Reinicio de contador (100 < 25000) no produce bytes negativos ni gigantes
  assert.equal(secondPersisted.interfaces[0].rxBytes, 0);
});

test('mergeDbAndLiveBuckets, aggregateFleetBuckets, downsampleArchiveBuckets y computeArchiveSummary', () => {
  const b0 = floorBucketTs(Date.UTC(2026, 5, 1, 0, 0, 0));
  const merged = mergeDbAndLiveBuckets(
    [{ routerId: 'r1', routerName: 'Casa', bucketTs: b0, samples: 1, cpuAvg: 10, cpuMax: 10, wanIp: '198.51.100.1' }],
    [
      { routerId: 'r1', routerName: 'Casa', bucketTs: b0, samples: 3, cpuAvg: 20, cpuMax: 40, memAvg: 50, memMax: 60, diskAvg: 20, connsAvg: 10, connsMax: 20, wanRxAvg: 1000, wanRxMax: 2000, wanTxAvg: 500, wanTxMax: 800, wanIp: '198.51.100.1', wanIps: ['198.51.100.1'], sensors: [{ name: 'temp', unit: 'C', avg: 40, max: 42, last: 41 }], interfaces: [{ name: 'ether1', isWan: true, running: true, rxAvg: 1000, rxMax: 2000, txAvg: 500, txMax: 800, rxBytes: 5000, txBytes: 2500 }] },
      { routerId: 'r2', routerName: 'Oficina', bucketTs: b0, samples: 2, cpuAvg: 40, cpuMax: 80, memAvg: 70, memMax: 80, diskAvg: 40, connsAvg: 30, connsMax: 40, wanRxAvg: 2000, wanRxMax: 5000, wanTxAvg: 1000, wanTxMax: 2000, wanIp: '203.0.113.5', wanIps: ['203.0.113.5'], sensors: [{ name: 'temp', unit: 'C', avg: 50, max: 52, last: 51 }], interfaces: [{ name: 'ether1', isWan: true, running: true, rxAvg: 2000, rxMax: 5000, txAvg: 1000, txMax: 2000, rxBytes: 8000, txBytes: 4000 }] },
    ]
  );

  assert.equal(merged.length, 2);
  assert.equal(merged[0].samples, 3);

  const fleet = aggregateFleetBuckets(merged);
  assert.equal(fleet.length, 1);
  assert.equal(fleet[0].cpuAvg, 30);
  assert.equal(fleet[0].cpuMax, 80);
  assert.equal(fleet[0].wanRxAvg, 3000);
  assert.equal(fleet[0].connsAvg, 40);
  assert.equal(fleet[0].interfaces[0].name, 'Casa · ether1');
  assert.equal(fleet[0].interfaces[1].name, 'Oficina · ether1');

  // Downsample preservando picos y suma exacta de bytes
  const many = [];
  for (let i = 0; i < 400; i += 1) {
    many.push({
      routerId: 'r1',
      routerName: 'Casa',
      bucketTs: b0 + i * BUCKET_MS,
      samples: 10,
      cpuAvg: i === 200 ? 90 : 10,
      cpuMax: i === 200 ? 99 : 15,
      memAvg: 40,
      memMax: 50,
      diskAvg: 25,
      connsAvg: 20,
      connsMax: 30,
      wanRxAvg: 1000,
      wanRxMax: i === 150 ? 999999 : 2000,
      wanTxAvg: 500,
      wanTxMax: 1000,
      wanIp: i < 200 ? '198.51.100.1' : '198.51.100.2',
      wanIps: [i < 200 ? '198.51.100.1' : '198.51.100.2'],
      sensors: [{ name: 'temp', unit: 'C', avg: 42, max: i === 100 ? 75 : 44, last: 42 }],
      interfaces: [{ name: 'ether1', isWan: true, running: true, rxAvg: 1000, rxMax: 2000, txAvg: 500, txMax: 1000, rxBytes: 100, txBytes: 50 }],
    });
  }

  const down = downsampleArchiveBuckets(many, 100);
  assert.equal(down.length, 100);
  assert.equal(Math.max(...down.map((p) => p.cpuMax)), 99);
  assert.equal(Math.max(...down.map((p) => p.wanRxMax)), 999999);

  const summary = computeArchiveSummary(many);
  assert.equal(summary.bucketCount, 400);
  assert.equal(summary.cpuMax, 99);
  assert.equal(summary.wanRxMax, 999999);
  assert.equal(summary.wanChangesCount, 1);
  assert.deepEqual(summary.wanIps, ['198.51.100.1', '198.51.100.2']);
  assert.equal(summary.wanRxBytes, 40000);
  assert.equal(summary.wanTxBytes, 20000);
});
