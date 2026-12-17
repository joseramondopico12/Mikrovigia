'use strict';

const express = require('express');
const MikroTikManager = require('../mikrotik-manager');
const { validateMikroTikTarget, asQueryString, auditLog } = require('../security');
const {
  createRateLimiter,
  hasNetworkScope,
  redactSnapshotForStatsScope,
  redactDeviceTrafficForStatsScope,
  sanitizeNetworkError,
} = require('../middleware/auth');
const {
  ARCHIVE_RANGES,
  mergeDbAndLiveBuckets,
  aggregateFleetBuckets,
  downsampleArchiveBuckets,
  computeArchiveSummary,
} = require('../metrics-archive');

const MAX_ROUTERS = 50;
const VALID_TLS_MODES = new Set(['tofu', 'strict', 'pin', 'insecure']);

function validateRouterPayloadFields(body) {
  if (!body || typeof body !== 'object') return null;
  if (body.pollIntervalMs !== undefined && body.pollIntervalMs !== null && body.pollIntervalMs !== '') {
    const interval = Number(body.pollIntervalMs);
    if (!Number.isFinite(interval) || interval < 1000 || interval > 3600000) {
      return 'El intervalo de polling (pollIntervalMs) debe estar entre 1000 y 3600000 ms.';
    }
  }
  if (body.tlsVerifyMode !== undefined && body.tlsVerifyMode !== null && body.tlsVerifyMode !== '') {
    const mode = String(body.tlsVerifyMode).trim().toLowerCase();
    if (!VALID_TLS_MODES.has(mode)) {
      return 'Modo de verificacion TLS invalido (usa tofu, strict, pin o insecure).';
    }
  }
  return null;
}

function aggregateMetricsBuckets(dbDocs) {
  const buckets = new Map();
  for (const doc of dbDocs) {
    const ts = doc.ts || (doc.createdAt ? new Date(doc.createdAt).getTime() : Date.now());
    const bucketKey = Math.floor(ts / 30000) * 30000;
    let b = buckets.get(bucketKey);
    if (!b) {
      b = { ts: bucketKey, cpuSum: 0, memSum: 0, rxSum: 0, txSum: 0, wanRxSum: 0, wanTxSum: 0, connsSum: 0, count: 0 };
      buckets.set(bucketKey, b);
    }
    b.cpuSum += doc.cpuLoad || 0;
    b.memSum += doc.memUsedPct || 0;
    b.rxSum += doc.totalRxBps || 0;
    b.txSum += doc.totalTxBps || 0;
    b.wanRxSum += doc.wanRxBps || 0;
    b.wanTxSum += doc.wanTxBps || 0;
    b.connsSum += doc.activeConns || 0;
    b.count += 1;
  }
  return Array.from(buckets.values())
    .sort((a, b) => a.ts - b.ts)
    .map((b) => ({
      ts: b.ts,
      cpuLoad: Math.round(b.cpuSum / b.count),
      memUsedPct: Math.round((b.memSum / b.count) * 10) / 10,
      totalRxBps: b.rxSum,
      totalTxBps: b.txSum,
      wanRxBps: b.wanRxSum,
      wanTxBps: b.wanTxSum,
      activeConns: b.connsSum,
      interfaces: {},
    }));
}

function buildDeviceTrafficFilter(routerId) {
  const base = { _id: { $ne: '__meta__' } };
  if (!routerId || routerId === 'all') return base;
  if (routerId === 'default') {
    return { ...base, $or: [{ routerId: 'default' }, { routerId: { $exists: false } }] };
  }
  return { ...base, routerId };
}

function createMikroTikRouter({
  authCtx,
  mikrotikManager,
  serializeRouterConfigForDb,
  broadcastWs,
  getMikrotikConfigCollection,
  getMetricsHistoryCollection,
  getMetricsArchiveCollection = () => null,
  metricsArchive = null,
  getDeviceTrafficCollection,
  ensure24hWindow,
}) {
  const router = express.Router();
  const { requireAdminAuth } = authCtx;
  const testRateLimiter = createRateLimiter({
    windowMs: 60000,
    max: 15,
    message: 'Demasiadas pruebas de conexion. Espera un minuto.',
  });
  const refreshRateLimiter = createRateLimiter({
    windowMs: 60000,
    max: 30,
    message: 'Demasiadas actualizaciones manuales. Espera un momento.',
  });

  router.get('/mikrotik/routers', (req, res) => {
    res.json({
      success: true,
      defaultRouterId: mikrotikManager.getDefaultRouterId(),
      routers: mikrotikManager.listRouters(),
    });
  });

  router.get('/mikrotik/fleet', (req, res) => {
    const fleet = redactSnapshotForStatsScope(mikrotikManager.getFleetSnapshot(), req.auth);
    res.json({ success: true, ...fleet });
  });

  router.post('/mikrotik/routers', requireAdminAuth, async (req, res) => {
    try {
      if (mikrotikManager.services.size >= MAX_ROUTERS) {
        return res.status(400).json({ success: false, error: `Limite maximo de ${MAX_ROUTERS} routers alcanzado.` });
      }
      const body = req.body || {};
      if (body.overviewInterfaces !== undefined && !Array.isArray(body.overviewInterfaces) && typeof body.overviewInterfaces !== 'string') {
        return res.status(400).json({ success: false, error: 'El campo "overviewInterfaces" debe ser una lista o cadena separada por comas.' });
      }
      const fieldError = validateRouterPayloadFields(body);
      if (fieldError) {
        return res.status(400).json({ success: false, error: fieldError });
      }
      const useTls = body.useTls !== undefined ? Boolean(body.useTls) : true;
      const host = typeof body.host === 'string' ? body.host.trim().slice(0, 120) : '';
      const port = Number(body.port) || (useTls ? 8729 : 8728);
      const targetCheck = validateMikroTikTarget(host, port);
      if (!targetCheck.valid) {
        return res.status(400).json({ success: false, error: targetCheck.error });
      }
      const id = mikrotikManager.services.size === 0 ? 'default' : MikroTikManager.generateId();
      const svc = mikrotikManager.upsertRouter(id, { ...body, host: targetCheck.host, port: targetCheck.port, useTls, enabled: body.enabled !== false });
      const mikrotikConfigCollection = getMikrotikConfigCollection();
      if (mikrotikConfigCollection) {
        await mikrotikConfigCollection.updateOne(
          { _id: svc.config.id },
          { $set: serializeRouterConfigForDb(svc.config, new Date()) },
          { upsert: true }
        );
      }
      auditLog('router_created', { routerId: svc.config.id, host: svc.config.host, port: svc.config.port, useTls: svc.config.useTls });
      broadcastWs({
        type: 'mikrotik_fleet',
        routers: mikrotikManager.listRouters(),
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
      });
      res.status(201).json({
        success: true,
        router: mikrotikManager.getRouterSummary(svc),
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
        routers: mikrotikManager.listRouters(),
      });
    } catch (err) {
      console.error('[MikroTik] Error creando router:', err.message);
      res.status(500).json({ success: false, error: 'Error interno al guardar el router.' });
    }
  });

  router.put('/mikrotik/routers/:id', requireAdminAuth, async (req, res) => {
    try {
      const id = asQueryString(req.params.id, 64);
      if (!id || !mikrotikManager.services.has(id)) {
        return res.status(404).json({ success: false, error: 'Router no encontrado.' });
      }
      const body = req.body || {};
      if (body.overviewInterfaces !== undefined && !Array.isArray(body.overviewInterfaces) && typeof body.overviewInterfaces !== 'string') {
        return res.status(400).json({ success: false, error: 'El campo "overviewInterfaces" debe ser una lista o cadena separada por comas.' });
      }
      const fieldError = validateRouterPayloadFields(body);
      if (fieldError) {
        return res.status(400).json({ success: false, error: fieldError });
      }
      let svc;
      try {
        svc = mikrotikManager.upsertRouter(id, body);
      } catch (valErr) {
        return res.status(400).json({ success: false, error: valErr.message });
      }
      const mikrotikConfigCollection = getMikrotikConfigCollection();
      if (mikrotikConfigCollection) {
        await mikrotikConfigCollection.updateOne(
          { _id: svc.config.id },
          { $set: serializeRouterConfigForDb(svc.config) },
          { upsert: true }
        );
      }
      auditLog('router_updated', { routerId: svc.config.id, host: svc.config.host, port: svc.config.port, useTls: svc.config.useTls });
      broadcastWs({
        type: 'mikrotik_fleet',
        routers: mikrotikManager.listRouters(),
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
      });
      res.json({
        success: true,
        router: mikrotikManager.getRouterSummary(svc),
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
        routers: mikrotikManager.listRouters(),
      });
    } catch (err) {
      console.error('[MikroTik] Error actualizando router:', err.message);
      res.status(500).json({ success: false, error: 'Error interno al actualizar el router.' });
    }
  });

  router.delete('/mikrotik/routers/:id', requireAdminAuth, async (req, res) => {
    try {
      const id = asQueryString(req.params.id, 64);
      if (!id || !mikrotikManager.services.has(id)) {
        return res.status(404).json({ success: false, error: 'Router no encontrado.' });
      }
      mikrotikManager.deleteRouter(id);
      const mikrotikConfigCollection = getMikrotikConfigCollection();
      if (mikrotikConfigCollection) {
        await mikrotikConfigCollection.deleteOne({ _id: id });
      }
      auditLog('router_deleted', { routerId: id });
      broadcastWs({
        type: 'mikrotik_fleet',
        routers: mikrotikManager.listRouters(),
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
      });
      res.json({
        success: true,
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
        routers: mikrotikManager.listRouters(),
      });
    } catch (err) {
      console.error('[MikroTik] Error eliminando router:', err.message);
      res.status(500).json({ success: false, error: 'Error interno al eliminar el router.' });
    }
  });

  router.post('/mikrotik/routers/:id/test', requireAdminAuth, testRateLimiter, async (req, res) => {
    try {
      const id = asQueryString(req.params.id, 64);
      if (!id || !mikrotikManager.services.has(id)) {
        return res.status(404).json({ success: false, error: 'Router no encontrado.' });
      }
      const fieldError = validateRouterPayloadFields(req.body || {});
      if (fieldError) {
        return res.status(400).json({ success: false, error: fieldError });
      }
      const result = await mikrotikManager.testConnection(req.body || {}, id);
      res.json({
        success: Boolean(result?.ok ?? true),
        system: result?.system || null,
        tlsFingerprint: result?.tlsFingerprint || null,
      });
    } catch (err) {
      res.status(400).json({ success: false, error: sanitizeNetworkError(err) });
    }
  });

  router.get('/mikrotik/config', (req, res) => {
    const routerId = asQueryString(req.query.routerId, 64);
    const svc = mikrotikManager.getService(routerId);
    if (svc) {
      return res.json({ success: true, ...svc.getPublicConfig() });
    }
    res.json({
      success: true,
      id: 'default',
      name: '',
      host: '',
      port: 8729,
      user: 'mikrovigia',
      hasPassword: false,
      useTls: true,
      tlsVerifyMode: 'tofu',
      tlsFingerprint: '',
      hasCaCert: false,
      wanInterfaces: ['ether1', 'pppoe-out1'],
      monitoredInterfaces: [],
      overviewInterfaces: [],
      pollIntervalMs: 5000,
      enabled: true,
    });
  });

  router.post('/mikrotik/config', requireAdminAuth, async (req, res) => {
    try {
      const body = req.body || {};
      if (body.overviewInterfaces !== undefined && !Array.isArray(body.overviewInterfaces) && typeof body.overviewInterfaces !== 'string') {
        return res.status(400).json({ success: false, error: 'El campo "overviewInterfaces" debe ser una lista o cadena separada por comas.' });
      }
      const fieldError = validateRouterPayloadFields(body);
      if (fieldError) {
        return res.status(400).json({ success: false, error: fieldError });
      }
      const targetId = asQueryString(body.routerId || body.id, 64) || mikrotikManager.getDefaultRouterId() || 'default';
      if (targetId.toLowerCase() === 'all' || targetId === '__new__') {
        return res.status(400).json({ success: false, error: 'El identificador de router "all" esta reservado.' });
      }
      if (!mikrotikManager.services.has(targetId) && mikrotikManager.services.size >= MAX_ROUTERS) {
        return res.status(400).json({ success: false, error: `Limite maximo de ${MAX_ROUTERS} routers alcanzado.` });
      }
      if (body.host !== undefined && String(body.host).trim()) {
        const useTls = body.useTls !== undefined ? Boolean(body.useTls) : true;
        const port = Number(body.port) || (useTls ? 8729 : 8728);
        const targetCheck = validateMikroTikTarget(String(body.host).trim(), port);
        if (!targetCheck.valid) {
          return res.status(400).json({ success: false, error: targetCheck.error });
        }
      }
      let svc;
      try {
        svc = mikrotikManager.upsertRouter(targetId, body);
      } catch (valErr) {
        return res.status(400).json({ success: false, error: valErr.message });
      }
      const mikrotikConfigCollection = getMikrotikConfigCollection();
      if (mikrotikConfigCollection) {
        await mikrotikConfigCollection.updateOne(
          { _id: svc.config.id },
          { $set: serializeRouterConfigForDb(svc.config) },
          { upsert: true }
        );
      }
      auditLog('router_updated', { routerId: svc.config.id, via: 'config' });
      res.json({ success: true, config: svc.getPublicConfig() });
    } catch (err) {
      console.error('[MikroTik] Error en /api/mikrotik/config:', err.message);
      res.status(500).json({ success: false, error: 'Error interno al guardar la configuracion.' });
    }
  });

  router.post('/mikrotik/test', requireAdminAuth, testRateLimiter, async (req, res) => {
    try {
      const body = req.body || {};
      if (body.overviewInterfaces !== undefined && !Array.isArray(body.overviewInterfaces) && typeof body.overviewInterfaces !== 'string') {
        return res.status(400).json({ success: false, error: 'El campo "overviewInterfaces" debe ser una lista o cadena separada por comas.' });
      }
      const fieldError = validateRouterPayloadFields(body);
      if (fieldError) {
        return res.status(400).json({ success: false, error: fieldError });
      }
      const targetId = asQueryString(body.routerId, 64) || null;
      const result = await mikrotikManager.testConnection(body, targetId);
      res.json({
        success: Boolean(result?.ok ?? true),
        system: result?.system || null,
        tlsFingerprint: result?.tlsFingerprint || null,
      });
    } catch (err) {
      res.status(400).json({ success: false, error: sanitizeNetworkError(err) });
    }
  });

  router.get('/mikrotik/snapshot', (req, res) => {
    const routerId = asQueryString(req.query.routerId, 64);
    const snap = redactSnapshotForStatsScope(mikrotikManager.getSnapshot(routerId), req.auth);
    res.json({ success: true, ...snap });
  });

  router.get('/mikrotik/metrics-history', async (req, res) => {
    try {
      const rangeMap = {
        '15m': 15 * 60 * 1000,
        '1h': 60 * 60 * 1000,
        '6h': 6 * 60 * 60 * 1000,
        '24h': 24 * 60 * 60 * 1000,
      };
      const rangeKey = asQueryString(req.query.range, 16);
      if (req.query.range !== undefined && rangeKey !== '' && !rangeMap[rangeKey]) {
        return res.status(400).json({ success: false, error: 'Parametro "range" invalido (usa 15m, 1h, 6h o 24h).' });
      }
      const range = rangeMap[rangeKey] ? rangeKey : '15m';
      const rangeMs = rangeMap[range];
      const iface = asQueryString(req.query.iface, 64) || 'all';
      const rawRouterId = asQueryString(req.query.routerId, 64);
      const routerId = rawRouterId || mikrotikManager.getDefaultRouterId();
      const since = new Date(Date.now() - rangeMs);

      let rawSamples = [];
      if (range === '15m') {
        rawSamples = mikrotikManager.getMetricsHistory(routerId, rangeMs);
      }

      const metricsHistoryCollection = getMetricsHistoryCollection();
      if ((range !== '15m' || rawSamples.length < 5) && metricsHistoryCollection) {
        const dbFilter = { createdAt: { $gte: since } };
        if (routerId !== 'all') {
          if (routerId === 'default') {
            dbFilter.$or = [{ routerId: 'default' }, { routerId: { $exists: false } }];
          } else {
            dbFilter.routerId = routerId;
          }
        }
        const dbDocs = await metricsHistoryCollection
          .find(dbFilter)
          .sort({ createdAt: 1 })
          .limit(4500)
          .toArray();
        if (dbDocs.length > 0) {
          const preparedDb = routerId === 'all' ? aggregateMetricsBuckets(dbDocs) : dbDocs;
          const lastDbTs = preparedDb[preparedDb.length - 1].ts || new Date(preparedDb[preparedDb.length - 1].createdAt).getTime();
          const memTail = mikrotikManager.getMetricsHistory(routerId, rangeMs).filter((m) => m.ts > lastDbTs);
          rawSamples = [...preparedDb, ...memTail];
        } else if (rawSamples.length === 0) {
          rawSamples = mikrotikManager.getMetricsHistory(routerId, rangeMs);
        }
      }

      const maxPoints = 180;
      let sampled = rawSamples;
      if (rawSamples.length > maxPoints) {
        const step = (rawSamples.length - 1) / (maxPoints - 1);
        sampled = [];
        for (let i = 0; i < maxPoints - 1; i++) {
          sampled.push(rawSamples[Math.round(i * step)]);
        }
        sampled.push(rawSamples[rawSamples.length - 1]);
      }

      const points = sampled.map((s) => {
        const ifaceStats = iface !== 'all' ? (s.interfaces?.[iface] || { rxBps: 0, txBps: 0 }) : null;
        const point = {
          ts: s.ts || (s.createdAt ? new Date(s.createdAt).getTime() : Date.now()),
          cpuLoad: s.cpuLoad || 0,
          memUsedPct: s.memUsedPct || 0,
          rxBps: ifaceStats ? (ifaceStats.rxBps || 0) : (s.totalRxBps || 0),
          txBps: ifaceStats ? (ifaceStats.txBps || 0) : (s.totalTxBps || 0),
          wanRxBps: s.wanRxBps || 0,
          wanTxBps: s.wanTxBps || 0,
          activeConns: s.activeConns || 0,
        };
        if (iface === 'all') {
          point.interfaces = s.interfaces && typeof s.interfaces === 'object' ? s.interfaces : {};
        }
        return point;
      });

      res.json({ success: true, range, iface, routerId, points });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error consultando historial de metricas.' });
    }
  });

  router.get('/mikrotik/traffic', (req, res) => {
    const direction = asQueryString(req.query.direction, 32);
    const srcIp = asQueryString(req.query.srcIp, 64);
    const dstIp = asQueryString(req.query.dstIp, 64);
    const protocol = asQueryString(req.query.protocol, 32);
    const port = asQueryString(req.query.port, 16);
    const routerId = asQueryString(req.query.routerId, 64);
    const result = redactSnapshotForStatsScope(
      mikrotikManager.filterConnections(routerId, { direction, srcIp, dstIp, protocol, port }),
      req.auth
    );
    res.json({ success: true, ...result });
  });

  router.get('/mikrotik/device-traffic', async (req, res) => {
    const deviceTrafficCollection = getDeviceTrafficCollection();
    if (!deviceTrafficCollection) {
      return res.status(503).json({ success: false, error: 'Base de datos no disponible.' });
    }
    try {
      const windowStart = await ensure24hWindow();
      const rawRange = asQueryString(req.query.range, 16);
      if (req.query.range !== undefined && rawRange !== '' && rawRange !== '24h' && rawRange !== 'total') {
        return res.status(400).json({ success: false, error: 'Parametro "range" invalido (usa 24h o total).' });
      }
      const range = rawRange === 'total' ? 'total' : '24h';
      const rawRouterId = asQueryString(req.query.routerId, 64);
      const routerId = rawRouterId || mikrotikManager.getDefaultRouterId();
      const sortField = range === 'total' ? 'bytesTotal' : 'bytes24h';
      const docs = await deviceTrafficCollection
        .find(buildDeviceTrafficFilter(routerId))
        .sort({ [sortField]: -1 })
        .limit(100)
        .toArray();

      const devices = docs.map((d) => {
        const rid = d.routerId || 'default';
        const svc = mikrotikManager.services.get(rid);
        const rname = svc ? (svc.config.name || svc.state?.routerIdentity || rid) : rid;
        return {
          ip: d.ip || (String(d._id).includes('::') ? String(d._id).split('::').slice(1).join('::') : d._id),
          routerId: rid,
          routerName: rname,
          bytes: range === 'total' ? (d.bytesTotal || 0) : (d.bytes24h || 0),
          wanBytes: range === 'total' ? (d.wanBytesTotal || 0) : (d.wanBytes24h || 0),
          lanBytes: range === 'total' ? (d.lanBytesTotal || 0) : (d.lanBytes24h || 0),
          bytes24h: d.bytes24h || 0,
          bytesTotal: d.bytesTotal || 0,
          lastSeen: d.lastSeen || null,
        };
      });

      const payload = redactDeviceTrafficForStatsScope(
        { success: true, range, routerId, windowStart, devices },
        req.auth
      );
      res.json(payload);
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error al consultar trafico por equipo.' });
    }
  });

  router.post('/mikrotik/device-traffic/reset', requireAdminAuth, async (req, res) => {
    const deviceTrafficCollection = getDeviceTrafficCollection();
    if (!deviceTrafficCollection) {
      return res.status(503).json({ success: false, error: 'Base de datos no disponible.' });
    }
    try {
      const rawScope = req.body?.scope;
      if (rawScope !== undefined && rawScope !== '24h' && rawScope !== 'all') {
        return res.status(400).json({ success: false, error: 'Parametro "scope" invalido (usa 24h o all).' });
      }
      const scope = rawScope === 'all' ? 'all' : '24h';
      const routerId = typeof req.body?.routerId === 'string' ? req.body.routerId.trim() : '';
      const filter = buildDeviceTrafficFilter(routerId);
      const now = new Date();
      if (scope === 'all') {
        await deviceTrafficCollection.deleteMany(filter);
      } else {
        await deviceTrafficCollection.updateMany(
          filter,
          { $set: { bytes24h: 0, wanBytes24h: 0, lanBytes24h: 0 } }
        );
      }
      await deviceTrafficCollection.updateOne(
        { _id: '__meta__' },
        { $set: { windowStart: now } },
        { upsert: true }
      );
      auditLog('device_traffic_reset', { scope, routerId: routerId || 'all' });
      res.json({ success: true, scope, windowStart: now });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error al reiniciar contadores.' });
    }
  });

  router.get('/mikrotik/archive', async (req, res) => {
    try {
      const rawRouterId = asQueryString(req.query.routerId, 64);
      const routerId = rawRouterId || 'all';
      const rangeKey = asQueryString(req.query.range, 16);
      const fromRaw = asQueryString(req.query.from, 40);
      const toRaw = asQueryString(req.query.to, 40);

      if (rangeKey && !ARCHIVE_RANGES[rangeKey]) {
        return res.status(400).json({
          success: false,
          error: 'Parametro "range" invalido (usa 6h, 12h, 24h, 48h, 3d, 7d, 15d, 30d, 60d, 90d o 6m).',
        });
      }

      const now = Date.now();
      let fromMs;
      let toMs;

      if (fromRaw || toRaw) {
        toMs = toRaw ? Date.parse(toRaw) : now;
        fromMs = fromRaw ? Date.parse(fromRaw) : (toMs - (ARCHIVE_RANGES[rangeKey || '24h']));
        if (!Number.isFinite(fromMs) || !Number.isFinite(toMs)) {
          return res.status(400).json({ success: false, error: 'Parametros "from" / "to" con fecha invalida.' });
        }
        if (fromMs > toMs) {
          return res.status(400).json({ success: false, error: 'La fecha "from" no puede ser posterior a "to".' });
        }
        if (toMs - fromMs > 186 * 86400000) {
          return res.status(400).json({ success: false, error: 'El rango maximo de consulta es de 6 meses (186 dias).' });
        }
      } else {
        const rangeMs = ARCHIVE_RANGES[rangeKey || '24h'];
        toMs = now;
        fromMs = now - rangeMs;
      }

      let dbDocs = [];
      const col = typeof getMetricsArchiveCollection === 'function' ? getMetricsArchiveCollection() : null;
      if (col) {
        const dbFilter = { bucketTs: { $gte: fromMs, $lte: toMs } };
        if (routerId !== 'all') {
          dbFilter.routerId = routerId;
        }
        dbDocs = await col
          .find(dbFilter)
          .sort({ bucketTs: 1 })
          .limit(200000)
          .toArray();
      }

      const liveDocs = metricsArchive ? metricsArchive.getLiveBuckets(routerId, fromMs, toMs) : [];
      const merged = mergeDbAndLiveBuckets(dbDocs, liveDocs);
      const prepared = routerId === 'all' ? aggregateFleetBuckets(merged) : merged;

      const summary = computeArchiveSummary(prepared);
      const points = downsampleArchiveBuckets(prepared, 320);

      const allowNetworkDetails = hasNetworkScope(req.auth);
      const safePoints = allowNetworkDetails
        ? points
        : points.map((p) => ({ ...p, wanIp: null, wanIps: [] }));
      const safeSummary = allowNetworkDetails
        ? summary
        : { ...summary, wanIps: [] };

      res.json({
        success: true,
        routerId,
        from: new Date(fromMs).toISOString(),
        to: new Date(toMs).toISOString(),
        bucketMinutes: 15,
        retentionDays: metricsArchive ? metricsArchive.retentionDays : 180,
        totalBuckets: prepared.length,
        summary: safeSummary,
        points: safePoints,
      });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error al consultar el historico de metricas.' });
    }
  });

  router.get('/mikrotik/realtime', (req, res) => {
    const enabled = mikrotikManager.isRealtimeMode();
    res.json({
      success: true,
      realtime: enabled,
      intervalMs: enabled ? 1000 : null,
    });
  });

  router.post('/mikrotik/realtime', requireAdminAuth, (req, res) => {
    if (typeof req.body?.enabled !== 'boolean') {
      return res.status(400).json({
        success: false,
        error: 'El campo "enabled" debe ser booleano (true o false).',
      });
    }
    const active = mikrotikManager.setRealtimeMode(req.body.enabled);
    res.json({
      success: true,
      realtime: active,
      intervalMs: active ? 1000 : null,
    });
  });

  router.post('/mikrotik/refresh', requireAdminAuth, refreshRateLimiter, async (req, res) => {
    try {
      const routerId = asQueryString(req.body?.routerId, 64) || 'all';
      const result = await mikrotikManager.pollNow(routerId);
      if (routerId !== 'all' && !result.found) {
        return res.status(404).json({ success: false, error: 'Router no encontrado.' });
      }
      res.json({
        success: true,
        routerId,
        polled: result.polled,
      });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error al actualizar datos desde RouterOS.' });
    }
  });

  return router;
}

module.exports = { createMikroTikRouter };
