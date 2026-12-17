'use strict';

const BUCKET_MS = 15 * 60 * 1000;
const FLUSH_INTERVAL_MS = 5 * 60 * 1000;
const DEFAULT_RETENTION_DAYS = 180;
const MAX_SENSORS_PER_BUCKET = 16;
const MAX_IFACES_PER_BUCKET = 16;
const MAX_WAN_IPS_PER_BUCKET = 6;

const ARCHIVE_RANGES = {
  '6h': 6 * 3600000,
  '12h': 12 * 3600000,
  '24h': 24 * 3600000,
  '48h': 48 * 3600000,
  '3d': 3 * 86400000,
  '7d': 7 * 86400000,
  '15d': 15 * 86400000,
  '30d': 30 * 86400000,
  '60d': 60 * 86400000,
  '90d': 90 * 86400000,
  '6m': 180 * 86400000,
};

function floorBucketTs(ts) {
  const n = Number(ts);
  const safeTs = Number.isFinite(n) && n > 0 ? n : Date.now();
  return Math.floor(safeTs / BUCKET_MS) * BUCKET_MS;
}

function round1(val) {
  const n = Number(val);
  if (!Number.isFinite(n)) return 0;
  return Math.round(n * 10) / 10;
}

function parseSensorNumeric(value) {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : null;
  }
  const str = String(value ?? '').trim();
  if (!str) return null;
  const match = str.match(/-?\d+(?:\.\d+)?/);
  if (!match) return null;
  const num = Number(match[0]);
  return Number.isFinite(num) ? num : null;
}

function createEmptyAccumulator(routerId, routerName, bucketTs, sampleTs) {
  return {
    routerId,
    routerName: routerName || routerId,
    bucketTs,
    firstSampleTs: sampleTs,
    lastSampleTs: sampleTs,
    lastFlushAt: 0,
    samples: 0,
    cpuSum: 0,
    cpuMax: 0,
    memSum: 0,
    memMax: 0,
    diskSum: 0,
    connsSum: 0,
    connsMax: 0,
    devicesSum: 0,
    wanRxSum: 0,
    wanRxMax: 0,
    wanTxSum: 0,
    wanTxMax: 0,
    totalRxSum: 0,
    totalTxSum: 0,
    wanIp: null,
    wanIps: [],
    sensorMap: new Map(),
    ifaceMap: new Map(),
  };
}

class MetricsArchiveAggregator {
  constructor({ getCollection = null, retentionDays = DEFAULT_RETENTION_DAYS } = {}) {
    this._getCollection = typeof getCollection === 'function' ? getCollection : () => null;
    const rawDays = Number(retentionDays);
    this.retentionDays = Number.isFinite(rawDays)
      ? Math.max(1, Math.min(365, Math.round(rawDays)))
      : DEFAULT_RETENTION_DAYS;
    this._buckets = new Map();
    this._prevIfaceBytes = new Map();
  }

  _serializeBucket(acc) {
    const count = Math.max(1, acc.samples);
    const sensors = [];
    for (const s of acc.sensorMap.values()) {
      if (sensors.length >= MAX_SENSORS_PER_BUCKET) break;
      const isNumeric = s.numCount > 0;
      sensors.push({
        name: s.name,
        unit: s.unit,
        avg: isNumeric ? round1(s.sum / s.numCount) : null,
        max: isNumeric ? round1(s.max) : null,
        last: isNumeric ? round1(s.lastNum) : s.lastRaw,
      });
    }

    const interfaces = [];
    for (const iface of acc.ifaceMap.values()) {
      if (interfaces.length >= MAX_IFACES_PER_BUCKET) break;
      const iCount = Math.max(1, iface.samples);
      interfaces.push({
        name: iface.name,
        isWan: Boolean(iface.isWan),
        running: Boolean(iface.running),
        rxAvg: Math.round(iface.rxSum / iCount),
        rxMax: Math.round(iface.rxMax),
        txAvg: Math.round(iface.txSum / iCount),
        txMax: Math.round(iface.txMax),
        rxBytes: Math.max(0, Math.round(iface.rxBytes)),
        txBytes: Math.max(0, Math.round(iface.txBytes)),
      });
    }

    return {
      _id: `${acc.routerId}:${acc.bucketTs}`,
      routerId: acc.routerId,
      routerName: acc.routerName || acc.routerId,
      bucketTs: acc.bucketTs,
      createdAt: new Date(acc.bucketTs),
      updatedAt: new Date(acc.lastSampleTs || acc.bucketTs),
      samples: acc.samples,
      cpuAvg: round1(acc.cpuSum / count),
      cpuMax: round1(acc.cpuMax),
      memAvg: round1(acc.memSum / count),
      memMax: round1(acc.memMax),
      diskAvg: round1(acc.diskSum / count),
      connsAvg: Math.round(acc.connsSum / count),
      connsMax: Math.round(acc.connsMax),
      devicesAvg: Math.round(acc.devicesSum / count),
      wanRxAvg: Math.round(acc.wanRxSum / count),
      wanRxMax: Math.round(acc.wanRxMax),
      wanTxAvg: Math.round(acc.wanTxSum / count),
      wanTxMax: Math.round(acc.wanTxMax),
      totalRxAvg: Math.round(acc.totalRxSum / count),
      totalTxAvg: Math.round(acc.totalTxSum / count),
      wanIp: acc.wanIp || null,
      wanIps: acc.wanIps.slice(0, MAX_WAN_IPS_PER_BUCKET),
      sensors,
      interfaces,
    };
  }

  async _persistBucket(doc) {
    const col = this._getCollection();
    if (!col || !doc) return;
    try {
      const { _id, ...fields } = doc;
      await col.updateOne({ _id }, { $set: fields }, { upsert: true });
    } catch (err) {
      console.warn('[MetricsArchive] Error guardando bloque 15m:', err?.message || err);
    }
  }

  async ingest(sample) {
    if (!sample || typeof sample !== 'object') return;
    const routerId = String(sample.routerId || 'default').trim() || 'default';
    const routerName = String(sample.routerName || routerId).trim().slice(0, 64) || routerId;
    const sampleTs = Number.isFinite(Number(sample.ts)) ? Number(sample.ts) : Date.now();
    const bucketTs = floorBucketTs(sampleTs);

    let pendingPrevDoc = null;
    let acc = this._buckets.get(routerId);
    if (acc && acc.bucketTs !== bucketTs) {
      pendingPrevDoc = this._serializeBucket(acc);
      acc = null;
    }

    if (!acc) {
      acc = createEmptyAccumulator(routerId, routerName, bucketTs, sampleTs);
      this._buckets.set(routerId, acc);
    }

    acc.routerName = routerName;
    acc.lastSampleTs = Math.max(acc.lastSampleTs, sampleTs);
    acc.samples += 1;

    const cpu = Math.max(0, Number(sample.cpuLoad) || 0);
    const mem = Math.max(0, Number(sample.memUsedPct) || 0);
    const disk = Math.max(0, Number(sample.diskUsedPct) || 0);
    const conns = Math.max(0, Number(sample.activeConns) || 0);
    const devicesCount = Math.max(0, Number(sample.devicesCount) || 0);
    const wanRx = Math.max(0, Number(sample.wanRxBps) || 0);
    const wanTx = Math.max(0, Number(sample.wanTxBps) || 0);
    const totalRx = Math.max(0, Number(sample.totalRxBps) || 0);
    const totalTx = Math.max(0, Number(sample.totalTxBps) || 0);

    acc.cpuSum += cpu;
    acc.cpuMax = Math.max(acc.cpuMax, cpu);
    acc.memSum += mem;
    acc.memMax = Math.max(acc.memMax, mem);
    acc.diskSum += disk;
    acc.connsSum += conns;
    acc.connsMax = Math.max(acc.connsMax, conns);
    acc.devicesSum += devicesCount;
    acc.wanRxSum += wanRx;
    acc.wanRxMax = Math.max(acc.wanRxMax, wanRx);
    acc.wanTxSum += wanTx;
    acc.wanTxMax = Math.max(acc.wanTxMax, wanTx);
    acc.totalRxSum += totalRx;
    acc.totalTxSum += totalTx;

    const wanIp = typeof sample.wanIp === 'string' && sample.wanIp.trim() ? sample.wanIp.trim().slice(0, 64) : null;
    if (wanIp) {
      acc.wanIp = wanIp;
      if (!acc.wanIps.includes(wanIp) && acc.wanIps.length < MAX_WAN_IPS_PER_BUCKET) {
        acc.wanIps.push(wanIp);
      }
    }

    const healthList = Array.isArray(sample.health) ? sample.health.slice(0, MAX_SENSORS_PER_BUCKET) : [];
    for (const h of healthList) {
      if (!h || !h.name) continue;
      const name = String(h.name).trim().slice(0, 48);
      if (!name) continue;
      const unit = String(h.type || '').trim().slice(0, 16);
      const numVal = parseSensorNumeric(h.value);
      const rawVal = String(h.value ?? '').trim().slice(0, 32);

      let entry = acc.sensorMap.get(name);
      if (!entry) {
        if (acc.sensorMap.size >= MAX_SENSORS_PER_BUCKET) continue;
        entry = {
          name,
          unit,
          numCount: 0,
          sum: 0,
          max: -Infinity,
          lastNum: 0,
          lastRaw: rawVal,
        };
        acc.sensorMap.set(name, entry);
      }
      if (unit && !entry.unit) entry.unit = unit;
      entry.lastRaw = rawVal;
      if (numVal !== null) {
        entry.numCount += 1;
        entry.sum += numVal;
        entry.max = Math.max(entry.max, numVal);
        entry.lastNum = numVal;
      }
    }

    const ifaceList = Array.isArray(sample.archiveInterfaces) ? sample.archiveInterfaces.slice(0, MAX_IFACES_PER_BUCKET) : [];
    for (const iface of ifaceList) {
      if (!iface || !iface.name) continue;
      const name = String(iface.name).trim().slice(0, 64);
      if (!name) continue;
      const rxBps = Math.max(0, Number(iface.rxBps) || 0);
      const txBps = Math.max(0, Number(iface.txBps) || 0);
      const rxBytes = Math.max(0, Number(iface.rxBytes) || 0);
      const txBytes = Math.max(0, Number(iface.txBytes) || 0);

      const counterKey = `${routerId}::${name}`;
      const prev = this._prevIfaceBytes.get(counterKey);
      let rxDelta = 0;
      let txDelta = 0;
      if (prev) {
        rxDelta = rxBytes >= prev.rxBytes ? rxBytes - prev.rxBytes : 0;
        txDelta = txBytes >= prev.txBytes ? txBytes - prev.txBytes : 0;
      }
      this._prevIfaceBytes.set(counterKey, { rxBytes, txBytes });

      let entry = acc.ifaceMap.get(name);
      if (!entry) {
        if (acc.ifaceMap.size >= MAX_IFACES_PER_BUCKET) continue;
        entry = {
          name,
          isWan: Boolean(iface.isWan),
          running: Boolean(iface.running),
          samples: 0,
          rxSum: 0,
          rxMax: 0,
          txSum: 0,
          txMax: 0,
          rxBytes: 0,
          txBytes: 0,
        };
        acc.ifaceMap.set(name, entry);
      }
      entry.isWan = Boolean(iface.isWan);
      entry.running = Boolean(iface.running);
      entry.samples += 1;
      entry.rxSum += rxBps;
      entry.rxMax = Math.max(entry.rxMax, rxBps);
      entry.txSum += txBps;
      entry.txMax = Math.max(entry.txMax, txBps);
      entry.rxBytes += rxDelta;
      entry.txBytes += txDelta;
    }

    const shouldFlushCurrent = acc.samples === 1 || (sampleTs - acc.lastFlushAt >= FLUSH_INTERVAL_MS);
    let currentDoc = null;
    if (shouldFlushCurrent) {
      acc.lastFlushAt = sampleTs;
      currentDoc = this._serializeBucket(acc);
    }

    if (pendingPrevDoc) {
      await this._persistBucket(pendingPrevDoc);
    }
    if (currentDoc) {
      await this._persistBucket(currentDoc);
    }
  }

  getLiveBuckets(routerId, fromMs, toMs) {
    const reqId = typeof routerId === 'string' ? routerId.trim() : '';
    const out = [];
    for (const acc of this._buckets.values()) {
      if (reqId && reqId !== 'all' && acc.routerId !== reqId) continue;
      if (acc.bucketTs < fromMs || acc.bucketTs > toMs) continue;
      out.push(this._serializeBucket(acc));
    }
    return out.sort((a, b) => a.bucketTs - b.bucketTs);
  }

  async flushAll() {
    const docs = [];
    for (const acc of this._buckets.values()) {
      acc.lastFlushAt = acc.lastSampleTs || Date.now();
      docs.push(this._serializeBucket(acc));
    }
    for (const doc of docs) {
      await this._persistBucket(doc);
    }
    return docs.length;
  }
}

function mergeDbAndLiveBuckets(dbDocs = [], liveDocs = []) {
  const byKey = new Map();
  for (const doc of [...(Array.isArray(dbDocs) ? dbDocs : []), ...(Array.isArray(liveDocs) ? liveDocs : [])]) {
    if (!doc || !Number.isFinite(Number(doc.bucketTs))) continue;
    const rid = String(doc.routerId || 'default');
    const ts = Number(doc.bucketTs);
    const key = `${rid}:${ts}`;
    const existing = byKey.get(key);
    if (!existing || (Number(doc.samples) || 0) >= (Number(existing.samples) || 0)) {
      byKey.set(key, { ...doc, routerId: rid, bucketTs: ts });
    }
  }
  return Array.from(byKey.values()).sort((a, b) => {
    if (a.bucketTs !== b.bucketTs) return a.bucketTs - b.bucketTs;
    return String(a.routerId).localeCompare(String(b.routerId));
  });
}

function aggregateFleetBuckets(docs = []) {
  if (!Array.isArray(docs) || docs.length === 0) return [];
  const distinctRouters = new Set(docs.map((d) => String(d.routerId || 'default')));
  const multiRouter = distinctRouters.size > 1;

  const byTs = new Map();
  for (const doc of docs) {
    const ts = Number(doc.bucketTs);
    if (!Number.isFinite(ts)) continue;
    let group = byTs.get(ts);
    if (!group) {
      group = [];
      byTs.set(ts, group);
    }
    group.push(doc);
  }

  const out = [];
  for (const [bucketTs, group] of Array.from(byTs.entries()).sort((a, b) => a[0] - b[0])) {
    const n = group.length;
    let cpuSum = 0;
    let cpuMax = 0;
    let memSum = 0;
    let memMax = 0;
    let diskSum = 0;
    let connsAvg = 0;
    let connsMax = 0;
    let devicesAvg = 0;
    let wanRxAvg = 0;
    let wanRxMax = 0;
    let wanTxAvg = 0;
    let wanTxMax = 0;
    let totalRxAvg = 0;
    let totalTxAvg = 0;
    let samples = 0;
    const wanIps = [];
    const sensors = [];
    const interfaces = [];

    for (const d of group) {
      const rName = d.routerName || d.routerId || 'MikroTik';
      samples += Number(d.samples) || 1;
      cpuSum += Number(d.cpuAvg) || 0;
      cpuMax = Math.max(cpuMax, Number(d.cpuMax) || 0);
      memSum += Number(d.memAvg) || 0;
      memMax = Math.max(memMax, Number(d.memMax) || 0);
      diskSum += Number(d.diskAvg) || 0;
      connsAvg += Number(d.connsAvg) || 0;
      connsMax += Number(d.connsMax) || 0;
      devicesAvg += Number(d.devicesAvg) || 0;
      wanRxAvg += Number(d.wanRxAvg) || 0;
      wanRxMax += Number(d.wanRxMax) || 0;
      wanTxAvg += Number(d.wanTxAvg) || 0;
      wanTxMax += Number(d.wanTxMax) || 0;
      totalRxAvg += Number(d.totalRxAvg) || 0;
      totalTxAvg += Number(d.totalTxAvg) || 0;

      for (const ip of (Array.isArray(d.wanIps) ? d.wanIps : (d.wanIp ? [d.wanIp] : []))) {
        if (ip && !wanIps.includes(ip) && wanIps.length < 12) {
          wanIps.push(ip);
        }
      }

      for (const s of Array.isArray(d.sensors) ? d.sensors : []) {
        if (sensors.length >= 24) break;
        sensors.push({
          name: multiRouter ? `${rName} · ${s.name}` : s.name,
          unit: s.unit || '',
          avg: s.avg,
          max: s.max,
          last: s.last,
        });
      }

      for (const iface of Array.isArray(d.interfaces) ? d.interfaces : []) {
        if (interfaces.length >= 32) break;
        interfaces.push({
          name: multiRouter ? `${rName} · ${iface.name}` : iface.name,
          isWan: Boolean(iface.isWan),
          running: Boolean(iface.running),
          rxAvg: Number(iface.rxAvg) || 0,
          rxMax: Number(iface.rxMax) || 0,
          txAvg: Number(iface.txAvg) || 0,
          txMax: Number(iface.txMax) || 0,
          rxBytes: Number(iface.rxBytes) || 0,
          txBytes: Number(iface.txBytes) || 0,
        });
      }
    }

    out.push({
      routerId: 'all',
      routerName: `Flota (${n})`,
      bucketTs,
      samples,
      routerCount: n,
      cpuAvg: round1(cpuSum / n),
      cpuMax: round1(cpuMax),
      memAvg: round1(memSum / n),
      memMax: round1(memMax),
      diskAvg: round1(diskSum / n),
      connsAvg: Math.round(connsAvg),
      connsMax: Math.round(connsMax),
      devicesAvg: Math.round(devicesAvg),
      wanRxAvg: Math.round(wanRxAvg),
      wanRxMax: Math.round(wanRxMax),
      wanTxAvg: Math.round(wanTxAvg),
      wanTxMax: Math.round(wanTxMax),
      totalRxAvg: Math.round(totalRxAvg),
      totalTxAvg: Math.round(totalTxAvg),
      wanIp: wanIps[0] || null,
      wanIps,
      sensors,
      interfaces,
    });
  }

  return out;
}

function mergeBucketChunk(chunk) {
  if (chunk.length === 1) return chunk[0];
  let totalWeight = 0;
  let cpuWeighted = 0;
  let cpuMax = 0;
  let memWeighted = 0;
  let memMax = 0;
  let diskWeighted = 0;
  let connsWeighted = 0;
  let connsMax = 0;
  let devicesWeighted = 0;
  let wanRxWeighted = 0;
  let wanRxMax = 0;
  let wanTxWeighted = 0;
  let wanTxMax = 0;
  let totalRxWeighted = 0;
  let totalTxWeighted = 0;
  let wanIp = null;
  const wanIps = [];
  const sensorAcc = new Map();
  const ifaceAcc = new Map();

  for (const b of chunk) {
    const w = Math.max(1, Number(b.samples) || 1);
    totalWeight += w;
    cpuWeighted += (Number(b.cpuAvg) || 0) * w;
    cpuMax = Math.max(cpuMax, Number(b.cpuMax) || 0);
    memWeighted += (Number(b.memAvg) || 0) * w;
    memMax = Math.max(memMax, Number(b.memMax) || 0);
    diskWeighted += (Number(b.diskAvg) || 0) * w;
    connsWeighted += (Number(b.connsAvg) || 0) * w;
    connsMax = Math.max(connsMax, Number(b.connsMax) || 0);
    devicesWeighted += (Number(b.devicesAvg) || 0) * w;
    wanRxWeighted += (Number(b.wanRxAvg) || 0) * w;
    wanRxMax = Math.max(wanRxMax, Number(b.wanRxMax) || 0);
    wanTxWeighted += (Number(b.wanTxAvg) || 0) * w;
    wanTxMax = Math.max(wanTxMax, Number(b.wanTxMax) || 0);
    totalRxWeighted += (Number(b.totalRxAvg) || 0) * w;
    totalTxWeighted += (Number(b.totalTxAvg) || 0) * w;
    if (b.wanIp) wanIp = b.wanIp;
    for (const ip of Array.isArray(b.wanIps) ? b.wanIps : (b.wanIp ? [b.wanIp] : [])) {
      if (ip && !wanIps.includes(ip) && wanIps.length < 12) wanIps.push(ip);
    }

    for (const s of Array.isArray(b.sensors) ? b.sensors : []) {
      const key = `${s.name}|${s.unit || ''}`;
      let sa = sensorAcc.get(key);
      if (!sa) {
        sa = { name: s.name, unit: s.unit || '', weight: 0, avgSum: 0, max: -Infinity, numCount: 0, last: s.last };
        sensorAcc.set(key, sa);
      }
      sa.last = s.last;
      if (typeof s.avg === 'number' && Number.isFinite(s.avg)) {
        sa.weight += w;
        sa.avgSum += s.avg * w;
        sa.max = Math.max(sa.max, typeof s.max === 'number' ? s.max : s.avg);
        sa.numCount += 1;
      }
    }

    for (const iface of Array.isArray(b.interfaces) ? b.interfaces : []) {
      let ia = ifaceAcc.get(iface.name);
      if (!ia) {
        ia = {
          name: iface.name,
          isWan: Boolean(iface.isWan),
          running: Boolean(iface.running),
          weight: 0,
          rxWeighted: 0,
          rxMax: 0,
          txWeighted: 0,
          txMax: 0,
          rxBytes: 0,
          txBytes: 0,
        };
        ifaceAcc.set(iface.name, ia);
      }
      ia.isWan = ia.isWan || Boolean(iface.isWan);
      ia.running = Boolean(iface.running);
      ia.weight += w;
      ia.rxWeighted += (Number(iface.rxAvg) || 0) * w;
      ia.rxMax = Math.max(ia.rxMax, Number(iface.rxMax) || 0);
      ia.txWeighted += (Number(iface.txAvg) || 0) * w;
      ia.txMax = Math.max(ia.txMax, Number(iface.txMax) || 0);
      ia.rxBytes += Number(iface.rxBytes) || 0;
      ia.txBytes += Number(iface.txBytes) || 0;
    }
  }

  const sensors = Array.from(sensorAcc.values()).slice(0, 24).map((sa) => ({
    name: sa.name,
    unit: sa.unit,
    avg: sa.numCount > 0 ? round1(sa.avgSum / sa.weight) : null,
    max: sa.numCount > 0 ? round1(sa.max) : null,
    last: sa.last,
  }));

  const interfaces = Array.from(ifaceAcc.values()).slice(0, 32).map((ia) => ({
    name: ia.name,
    isWan: ia.isWan,
    running: ia.running,
    rxAvg: Math.round(ia.rxWeighted / Math.max(1, ia.weight)),
    rxMax: Math.round(ia.rxMax),
    txAvg: Math.round(ia.txWeighted / Math.max(1, ia.weight)),
    txMax: Math.round(ia.txMax),
    rxBytes: Math.round(ia.rxBytes),
    txBytes: Math.round(ia.txBytes),
  }));

  const last = chunk[chunk.length - 1];
  return {
    routerId: last.routerId,
    routerName: last.routerName,
    bucketTs: chunk[0].bucketTs,
    spanEndTs: last.bucketTs,
    samples: totalWeight,
    cpuAvg: round1(cpuWeighted / totalWeight),
    cpuMax: round1(cpuMax),
    memAvg: round1(memWeighted / totalWeight),
    memMax: round1(memMax),
    diskAvg: round1(diskWeighted / totalWeight),
    connsAvg: Math.round(connsWeighted / totalWeight),
    connsMax: Math.round(connsMax),
    devicesAvg: Math.round(devicesWeighted / totalWeight),
    wanRxAvg: Math.round(wanRxWeighted / totalWeight),
    wanRxMax: Math.round(wanRxMax),
    wanTxAvg: Math.round(wanTxWeighted / totalWeight),
    wanTxMax: Math.round(wanTxMax),
    totalRxAvg: Math.round(totalRxWeighted / totalWeight),
    totalTxAvg: Math.round(totalTxWeighted / totalWeight),
    wanIp,
    wanIps,
    sensors,
    interfaces,
  };
}

function downsampleArchiveBuckets(buckets = [], maxPoints = 320) {
  if (!Array.isArray(buckets) || buckets.length === 0) return [];
  if (buckets.length <= maxPoints) return buckets;

  const limit = Math.max(2, Number(maxPoints) || 320);
  const out = [];
  for (let i = 0; i < limit; i += 1) {
    const start = Math.floor((i * buckets.length) / limit);
    const end = Math.floor(((i + 1) * buckets.length) / limit);
    const chunk = buckets.slice(start, Math.max(start + 1, end));
    if (chunk.length > 0) {
      out.push(mergeBucketChunk(chunk));
    }
  }
  return out;
}

function computeArchiveSummary(buckets = []) {
  if (!Array.isArray(buckets) || buckets.length === 0) {
    return {
      bucketCount: 0,
      firstTs: null,
      lastTs: null,
      cpuAvg: 0,
      cpuMax: 0,
      memAvg: 0,
      memMax: 0,
      diskAvg: 0,
      connsAvg: 0,
      connsMax: 0,
      wanRxAvg: 0,
      wanRxMax: 0,
      wanTxAvg: 0,
      wanTxMax: 0,
      wanRxBytes: 0,
      wanTxBytes: 0,
      totalRxBytes: 0,
      totalTxBytes: 0,
      wanIps: [],
      wanChangesCount: 0,
      sensors: [],
      interfaces: [],
    };
  }

  let totalWeight = 0;
  let cpuWeighted = 0;
  let cpuMax = 0;
  let memWeighted = 0;
  let memMax = 0;
  let diskWeighted = 0;
  let connsWeighted = 0;
  let connsMax = 0;
  let wanRxWeighted = 0;
  let wanRxMax = 0;
  let wanTxWeighted = 0;
  let wanTxMax = 0;
  const wanIps = [];
  let prevWanIp = null;
  let wanChangesCount = 0;

  const sensorAcc = new Map();
  const ifaceAcc = new Map();

  for (const b of buckets) {
    const w = Math.max(1, Number(b.samples) || 1);
    totalWeight += w;
    cpuWeighted += (Number(b.cpuAvg) || 0) * w;
    cpuMax = Math.max(cpuMax, Number(b.cpuMax) || 0);
    memWeighted += (Number(b.memAvg) || 0) * w;
    memMax = Math.max(memMax, Number(b.memMax) || 0);
    diskWeighted += (Number(b.diskAvg) || 0) * w;
    connsWeighted += (Number(b.connsAvg) || 0) * w;
    connsMax = Math.max(connsMax, Number(b.connsMax) || 0);
    wanRxWeighted += (Number(b.wanRxAvg) || 0) * w;
    wanRxMax = Math.max(wanRxMax, Number(b.wanRxMax) || 0);
    wanTxWeighted += (Number(b.wanTxAvg) || 0) * w;
    wanTxMax = Math.max(wanTxMax, Number(b.wanTxMax) || 0);

    if (b.wanIp) {
      if (prevWanIp && b.wanIp !== prevWanIp) {
        wanChangesCount += 1;
      }
      prevWanIp = b.wanIp;
    }
    for (const ip of Array.isArray(b.wanIps) ? b.wanIps : (b.wanIp ? [b.wanIp] : [])) {
      if (ip && !wanIps.includes(ip) && wanIps.length < 20) {
        wanIps.push(ip);
      }
    }

    for (const s of Array.isArray(b.sensors) ? b.sensors : []) {
      const key = `${s.name}|${s.unit || ''}`;
      let sa = sensorAcc.get(key);
      if (!sa) {
        sa = { name: s.name, unit: s.unit || '', weight: 0, avgSum: 0, max: -Infinity, numCount: 0, last: s.last };
        sensorAcc.set(key, sa);
      }
      sa.last = s.last;
      if (typeof s.avg === 'number' && Number.isFinite(s.avg)) {
        sa.weight += w;
        sa.avgSum += s.avg * w;
        sa.max = Math.max(sa.max, typeof s.max === 'number' ? s.max : s.avg);
        sa.numCount += 1;
      }
    }

    for (const iface of Array.isArray(b.interfaces) ? b.interfaces : []) {
      let ia = ifaceAcc.get(iface.name);
      if (!ia) {
        ia = {
          name: iface.name,
          isWan: Boolean(iface.isWan),
          weight: 0,
          rxWeighted: 0,
          rxMax: 0,
          txWeighted: 0,
          txMax: 0,
          rxBytes: 0,
          txBytes: 0,
        };
        ifaceAcc.set(iface.name, ia);
      }
      ia.isWan = ia.isWan || Boolean(iface.isWan);
      ia.weight += w;
      ia.rxWeighted += (Number(iface.rxAvg) || 0) * w;
      ia.rxMax = Math.max(ia.rxMax, Number(iface.rxMax) || 0);
      ia.txWeighted += (Number(iface.txAvg) || 0) * w;
      ia.txMax = Math.max(ia.txMax, Number(iface.txMax) || 0);
      ia.rxBytes += Number(iface.rxBytes) || 0;
      ia.txBytes += Number(iface.txBytes) || 0;
    }
  }

  const interfaces = Array.from(ifaceAcc.values())
    .map((ia) => ({
      name: ia.name,
      isWan: ia.isWan,
      rxAvg: Math.round(ia.rxWeighted / Math.max(1, ia.weight)),
      rxMax: Math.round(ia.rxMax),
      txAvg: Math.round(ia.txWeighted / Math.max(1, ia.weight)),
      txMax: Math.round(ia.txMax),
      rxBytes: Math.round(ia.rxBytes),
      txBytes: Math.round(ia.txBytes),
    }))
    .sort((a, b) => (b.rxBytes + b.txBytes) - (a.rxBytes + a.txBytes));

  let wanRxBytes = 0;
  let wanTxBytes = 0;
  let totalRxBytes = 0;
  let totalTxBytes = 0;
  for (const iface of interfaces) {
    totalRxBytes += iface.rxBytes;
    totalTxBytes += iface.txBytes;
    if (iface.isWan) {
      wanRxBytes += iface.rxBytes;
      wanTxBytes += iface.txBytes;
    }
  }

  const sensors = Array.from(sensorAcc.values()).map((sa) => ({
    name: sa.name,
    unit: sa.unit,
    avg: sa.numCount > 0 ? round1(sa.avgSum / sa.weight) : null,
    max: sa.numCount > 0 ? round1(sa.max) : null,
    last: sa.last,
  }));

  return {
    bucketCount: buckets.length,
    firstTs: buckets[0].bucketTs,
    lastTs: buckets[buckets.length - 1].bucketTs,
    cpuAvg: round1(cpuWeighted / totalWeight),
    cpuMax: round1(cpuMax),
    memAvg: round1(memWeighted / totalWeight),
    memMax: round1(memMax),
    diskAvg: round1(diskWeighted / totalWeight),
    connsAvg: Math.round(connsWeighted / totalWeight),
    connsMax: Math.round(connsMax),
    wanRxAvg: Math.round(wanRxWeighted / totalWeight),
    wanRxMax: Math.round(wanRxMax),
    wanTxAvg: Math.round(wanTxWeighted / totalWeight),
    wanTxMax: Math.round(wanTxMax),
    wanRxBytes,
    wanTxBytes,
    totalRxBytes,
    totalTxBytes,
    wanIps,
    wanChangesCount,
    sensors,
    interfaces,
  };
}

module.exports = {
  BUCKET_MS,
  FLUSH_INTERVAL_MS,
  DEFAULT_RETENTION_DAYS,
  ARCHIVE_RANGES,
  floorBucketTs,
  parseSensorNumeric,
  MetricsArchiveAggregator,
  mergeDbAndLiveBuckets,
  aggregateFleetBuckets,
  downsampleArchiveBuckets,
  computeArchiveSummary,
};
