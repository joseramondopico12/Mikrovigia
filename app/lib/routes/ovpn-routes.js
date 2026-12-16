'use strict';

const express = require('express');
const { asQueryString } = require('../security');
const { redactSnapshotForStatsScope } = require('../middleware/auth');
const { formatCsvCell } = require('../ovpn-parsers');
const {
  getEffectiveUserPolicy,
  isRouterAllowedForUser,
  matchesConnectionFilter,
  projectSnapshotForUser,
  projectCompareForUser,
  projectConnectionForViewer,
} = require('../access-control');

function aggregateOvpnMetricsBuckets(dbDocs) {
  const buckets = new Map();
  for (const doc of dbDocs) {
    const ts = doc.ts || (doc.createdAt ? new Date(doc.createdAt).getTime() : Date.now());
    const bucketKey = Math.floor(ts / 30000) * 30000;
    let b = buckets.get(bucketKey);
    if (!b) {
      b = {
        ts: bucketKey,
        onlineSum: 0,
        offlineSum: 0,
        disabledSum: 0,
        totalSum: 0,
        serverOnlineSum: 0,
        clientOnlineSum: 0,
        rxSum: 0,
        txSum: 0,
        cpuSum: 0,
        memSum: 0,
        count: 0,
      };
      buckets.set(bucketKey, b);
    }
    b.onlineSum += doc.online || 0;
    b.offlineSum += doc.offline || 0;
    b.disabledSum += doc.disabled || 0;
    b.totalSum += doc.total || 0;
    b.serverOnlineSum += doc.serverOnline || 0;
    b.clientOnlineSum += doc.clientOnline || 0;
    b.rxSum += doc.totalRxBps || 0;
    b.txSum += doc.totalTxBps || 0;
    b.cpuSum += doc.cpuLoad || 0;
    b.memSum += doc.memUsedPct || 0;
    b.count += 1;
  }
  return Array.from(buckets.values())
    .sort((a, b) => a.ts - b.ts)
    .map((b) => ({
      ts: b.ts,
      online: b.onlineSum,
      offline: b.offlineSum,
      disabled: b.disabledSum,
      total: b.totalSum,
      serverOnline: b.serverOnlineSum,
      clientOnline: b.clientOnlineSum,
      totalRxBps: b.rxSum,
      totalTxBps: b.txSum,
      cpuLoad: Math.round(b.cpuSum / b.count),
      memUsedPct: Math.round((b.memSum / b.count) * 10) / 10,
    }));
}

function resolveViewerRouterTarget(requestedRouterId, mikrotikManager, eff) {
  if (!eff || eff.role !== 'viewer') {
    return { allowed: true, routerId: requestedRouterId || mikrotikManager.getDefaultRouterId() };
  }
  if (eff.revokedByPolicy || !Array.isArray(eff.allowedRouters) || eff.allowedRouters.length === 0) {
    return { allowed: false, routerId: null };
  }
  const reqId = requestedRouterId || '';
  if (reqId === 'all') {
    return { allowed: true, routerId: 'all' };
  }
  if (reqId && reqId !== 'default') {
    if (!isRouterAllowedForUser(eff, reqId)) {
      return { allowed: false, routerId: null };
    }
    return { allowed: true, routerId: reqId };
  }
  const defId = mikrotikManager.getDefaultRouterId();
  if (isRouterAllowedForUser(eff, defId)) {
    return { allowed: true, routerId: defId };
  }
  if (eff.allowedRouters.includes('*')) {
    return { allowed: true, routerId: defId };
  }
  return {
    allowed: true,
    routerId: eff.allowedRouters.length > 1 ? 'all' : eff.allowedRouters[0],
  };
}

function createOvpnRouter({
  mikrotikManager,
  inMemoryEvents,
  getAccessConfig = () => null,
  getOvpnConnectionsCollection,
  getOvpnEventsCollection,
  getMetricsHistoryCollection,
}) {
  const router = express.Router();

  function getEffViewer(req) {
    if (req.auth?.type !== 'session' || req.auth?.role !== 'viewer') return null;
    return getEffectiveUserPolicy(req.auth.user, getAccessConfig());
  }

  router.get('/ovpn/snapshot', (req, res) => {
    const requestedRouterId = asQueryString(req.query.routerId, 64);
    const eff = getEffViewer(req);
    if (eff) {
      const target = resolveViewerRouterTarget(requestedRouterId, mikrotikManager, eff);
      if (!target.allowed) {
        return res.status(403).json({ success: false, error: 'Sin acceso a este router.' });
      }
      const rawSnap = mikrotikManager.getSnapshot(target.routerId);
      const projected = projectSnapshotForUser(rawSnap, eff, getAccessConfig());
      return res.json({ success: true, ...projected });
    }
    const snap = redactSnapshotForStatsScope(mikrotikManager.getSnapshot(requestedRouterId), req.auth);
    res.json({ success: true, ...snap });
  });

  router.get('/ovpn/compare', (req, res) => {
    const requestedRouterId = asQueryString(req.query.routerId, 64);
    const eff = getEffViewer(req);
    let routerId = requestedRouterId || mikrotikManager.getDefaultRouterId();
    if (eff) {
      const target = resolveViewerRouterTarget(requestedRouterId, mikrotikManager, eff);
      if (!target.allowed) {
        return res.status(403).json({ success: false, error: 'Sin acceso a este router.' });
      }
      routerId = target.routerId;
    }

    const role = asQueryString(req.query.role, 32) || 'all';
    const status = asQueryString(req.query.status, 32) || 'all';
    const inactivity = asQueryString(req.query.inactivity, 32) || 'all';
    const profile = asQueryString(req.query.profile, 64) || 'all';
    const search = asQueryString(req.query.search, 120);
    const sort = asQueryString(req.query.sort, 32) || 'status_online';
    const includeAny = req.query.includeAny === undefined ? true : asQueryString(req.query.includeAny, 16) !== 'false';

    const rawCompared = mikrotikManager.compareOvpn(routerId, {
      role,
      status,
      inactivity,
      profile,
      search,
      sort,
      includeAny,
    });

    if (eff) {
      const projected = projectCompareForUser(rawCompared, eff, getAccessConfig());
      return res.json({ success: true, routerId, ...projected });
    }

    const compared = redactSnapshotForStatsScope(rawCompared, req.auth);
    res.json({ success: true, routerId, ...compared });
  });

  router.get('/ovpn/connections/:key/history', async (req, res) => {
    try {
      const eff = getEffViewer(req);
      if (eff && !eff.visibility?.showLastConnection && !eff.visibility?.showEventsTab) {
        return res.status(403).json({ success: false, error: 'Tu rol no tiene permiso para ver historial de conexiones.' });
      }

      const key = decodeURIComponent(asQueryString(req.params.key, 200));
      if (!key) {
        return res.status(400).json({ success: false, error: 'Clave de conexion invalida.' });
      }
      const limit = Math.min(200, Math.max(10, parseInt(req.query.limit, 10) || 50));
      const routerId = asQueryString(req.query.routerId, 64) || 'all';

      const snap = mikrotikManager.getSnapshot(routerId);
      const live = (snap.ovpnConnections || []).find((c) => c.key === key) || null;
      const keyRouterId = live?.routerId || key.split('::')[0] || '';
      const keyName = live?.name || key.split('::').slice(2).join('::') || '';

      if (eff && (!isRouterAllowedForUser(eff, keyRouterId) || !matchesConnectionFilter(keyName, eff.connectionFilters))) {
        return res.status(403).json({ success: false, error: 'Sin acceso a esta conexion.' });
      }

      let persisted = null;
      const connCol = getOvpnConnectionsCollection();
      if (connCol && (!eff || eff.visibility.showLastConnection)) {
        persisted = await connCol.findOne({ _id: key }).catch(() => null);
      }

      let events = [];
      if (!eff || eff.visibility.showEventsTab) {
        const eventsCol = getOvpnEventsCollection();
        if (eventsCol) {
          const orClauses = [{ connectionKey: key }];
          if (live?.name) {
            orClauses.push({ routerId: live.routerId, name: live.name });
          }
          events = await eventsCol
            .find({ $or: orClauses })
            .sort({ createdAt: -1 })
            .limit(limit)
            .toArray()
            .catch(() => []);
        }

        if (events.length === 0 && Array.isArray(inMemoryEvents)) {
          const targetName = (live?.name || persisted?.name || key.split('::').pop() || '').toLowerCase();
          const targetRid = live?.routerId || persisted?.routerId || '';
          events = inMemoryEvents
            .filter((e) => {
              if (e.connectionKey === key) return true;
              if (targetName && String(e.name || '').toLowerCase() === targetName) {
                return !targetRid || e.routerId === targetRid;
              }
              return false;
            })
            .slice(0, limit);
        }
      }

      const safeLive = eff
        ? projectConnectionForViewer(live, eff.visibility, eff.cardTitleField || 'name')
        : (live ? redactSnapshotForStatsScope({ ovpnConnections: [live] }, req.auth).ovpnConnections[0] : null);
      res.json({
        success: true,
        key,
        connection: safeLive,
        persisted,
        events,
      });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error consultando historial de conexion OVPN.' });
    }
  });

  router.get('/ovpn/events', async (req, res) => {
    try {
      const eff = getEffViewer(req);
      if (eff && !eff.visibility?.showEventsTab) {
        return res.status(403).json({ success: false, error: 'Tu rol no tiene permiso para ver eventos OVPN.' });
      }

      const requestedRouterId = asQueryString(req.query.routerId, 64) || 'all';
      if (eff && requestedRouterId !== 'all' && !isRouterAllowedForUser(eff, requestedRouterId)) {
        return res.status(403).json({ success: false, error: 'Sin acceso a este router.' });
      }
      const routerId = requestedRouterId;
      const type = asQueryString(req.query.type, 32) || 'all';
      const search = asQueryString(req.query.search, 120).toLowerCase();
      const limit = Math.min(500, Math.max(10, parseInt(req.query.limit, 10) || 150));

      const eventsCol = getOvpnEventsCollection();
      let events = [];

      if (eventsCol) {
        const query = {};
        if (routerId && routerId !== 'all') query.routerId = routerId;
        if (type && type !== 'all') query.eventType = type;
        if (search) {
          const escaped = search.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const rx = new RegExp(escaped, 'i');
          query.$or = [{ name: rx }, { message: rx }, { callerId: rx }, { address: rx }, { reason: rx }];
        }
        events = await eventsCol
          .find(query)
          .sort({ createdAt: -1 })
          .limit(limit)
          .toArray()
          .catch(() => []);
      }

      if (events.length === 0 && Array.isArray(inMemoryEvents)) {
        events = inMemoryEvents
          .filter((ev) => {
            if (routerId && routerId !== 'all' && ev.routerId !== routerId) return false;
            if (type && type !== 'all' && ev.eventType !== type) return false;
            if (search) {
              const hay = `${ev.name || ''} ${ev.message || ''} ${ev.callerId || ''} ${ev.address || ''} ${ev.reason || ''}`.toLowerCase();
              if (!hay.includes(search)) return false;
            }
            return true;
          })
          .slice(0, limit);
      }

      if (eff) {
        events = events
          .filter((ev) => isRouterAllowedForUser(eff, ev.routerId) && matchesConnectionFilter(ev.name, eff.connectionFilters))
          .map((ev) => ({
            ...ev,
            callerId: eff.visibility.showIps ? ev.callerId : '',
            address: eff.visibility.showIps ? ev.address : '',
          }));
      }

      res.json({ success: true, total: events.length, events });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error consultando eventos OVPN.' });
    }
  });

  router.get('/ovpn/metrics-history', async (req, res) => {
    try {
      const eff = getEffViewer(req);
      if (eff && !eff.visibility?.showCharts) {
        return res.status(403).json({ success: false, error: 'Tu rol no tiene permiso para ver graficos historicos.' });
      }

      const rangeMap = {
        '15m': 15 * 60 * 1000,
        '1h': 60 * 60 * 1000,
        '6h': 6 * 60 * 60 * 1000,
        '24h': 24 * 60 * 60 * 1000,
      };
      const rangeKey = asQueryString(req.query.range, 16);
      const range = rangeMap[rangeKey] ? rangeKey : '15m';
      const rangeMs = rangeMap[range];
      const rawRouterId = asQueryString(req.query.routerId, 64);
      let routerId = rawRouterId || mikrotikManager.getDefaultRouterId();
      if (eff) {
        const target = resolveViewerRouterTarget(rawRouterId, mikrotikManager, eff);
        if (!target.allowed) {
          return res.status(403).json({ success: false, error: 'Sin acceso a este router.' });
        }
        routerId = target.routerId;
      }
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
          .toArray()
          .catch(() => []);

        if (dbDocs.length > 0) {
          const preparedDb = routerId === 'all' ? aggregateOvpnMetricsBuckets(dbDocs) : dbDocs;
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

      const points = sampled.map((s) => ({
        ts: s.ts || (s.createdAt ? new Date(s.createdAt).getTime() : Date.now()),
        online: s.online || 0,
        offline: s.offline || 0,
        disabled: s.disabled || 0,
        total: s.total || 0,
        serverOnline: s.serverOnline || 0,
        clientOnline: s.clientOnline || 0,
        totalRxBps: (eff && !eff.visibility.showTraffic) ? 0 : (s.totalRxBps || 0),
        totalTxBps: (eff && !eff.visibility.showTraffic) ? 0 : (s.totalTxBps || 0),
        cpuLoad: eff ? 0 : (s.cpuLoad || 0),
        memUsedPct: eff ? 0 : (s.memUsedPct || 0),
      }));

      res.json({ success: true, range, routerId, points });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error consultando historial de metricas OVPN.' });
    }
  });

  router.get('/ovpn/export.csv', (req, res) => {
    const eff = getEffViewer(req);
    if (eff && !eff.visibility?.allowExportCsv) {
      return res.status(403).json({ success: false, error: 'Tu rol no tiene permiso para exportar CSV.' });
    }

    const rawRouterId = asQueryString(req.query.routerId, 64);
    let routerId = rawRouterId || mikrotikManager.getDefaultRouterId();
    if (eff) {
      const target = resolveViewerRouterTarget(rawRouterId, mikrotikManager, eff);
      if (!target.allowed) {
        return res.status(403).json({ success: false, error: 'Sin acceso a este router.' });
      }
      routerId = target.routerId;
    }

    const role = asQueryString(req.query.role, 32) || 'all';
    const status = asQueryString(req.query.status, 32) || 'all';
    const inactivity = asQueryString(req.query.inactivity, 32) || 'all';
    const search = asQueryString(req.query.search, 120);
    const sort = asQueryString(req.query.sort, 32) || 'status_online';

    const rawCompared = mikrotikManager.compareOvpn(routerId, { role, status, inactivity, search, sort });
    const compared = eff
      ? projectCompareForUser(rawCompared, eff, getAccessConfig())
      : redactSnapshotForStatsScope(rawCompared, req.auth);

    const vis = eff ? eff.visibility : null;
    const columns = [
      { header: 'Router', get: (c) => c.routerName, show: true },
      { header: 'Nombre', get: (c) => c.name, show: true },
      { header: 'Estado', get: (c) => c.status, show: true },
      { header: 'Rol', get: (c) => c.roleLabel || c.role, show: !vis || vis.showRoleProfile },
      { header: 'Perfil', get: (c) => c.profile, show: !vis || vis.showRoleProfile },
      { header: 'Servicio', get: (c) => c.service, show: !vis || vis.showRoleProfile },
      { header: 'IP Cliente / Destino', get: (c) => c.callerId || c.connectTo, show: !vis || vis.showIps },
      { header: 'IP VPN Remota', get: (c) => c.remoteAddress, show: !vis || vis.showIps },
      { header: 'IP Local', get: (c) => c.localAddress, show: !vis || vis.showIps },
      { header: 'Uptime', get: (c) => c.uptime, show: !vis || vis.showUptime },
      { header: 'Ultima Conexion', get: (c) => c.lastConnectedAt || '', show: !vis || vis.showLastConnection },
      { header: 'Ultima Desconexion', get: (c) => c.lastDisconnectedAt || '', show: !vis || vis.showLastConnection },
      { header: 'Fuente Ultima Conexion', get: (c) => c.lastConnectionSource, show: !vis || vis.showLastConnection },
      { header: 'Motivo Desconexion', get: (c) => c.lastDisconnectReason, show: !vis || vis.showLastConnection },
      { header: 'Cifrado', get: (c) => c.encoding, show: !vis || vis.showRoleProfile },
      { header: 'RX bps', get: (c) => c.rxBps, show: !vis || vis.showTraffic },
      { header: 'TX bps', get: (c) => c.txBps, show: !vis || vis.showTraffic },
      { header: 'RX Bytes', get: (c) => c.rxBytes, show: !vis || vis.showTraffic },
      { header: 'TX Bytes', get: (c) => c.txBytes, show: !vis || vis.showTraffic },
      { header: 'Sesiones', get: (c) => c.totalSessions, show: !vis || vis.showLastConnection },
      { header: 'Disponibilidad %', get: (c) => (c.availabilityPct === null || c.availabilityPct === undefined ? '' : c.availabilityPct), show: !vis || vis.showLastConnection },
      { header: 'Comentario', get: (c) => c.comment, show: !vis || vis.showComment },
    ].filter((col) => col.show);

    const rows = [columns.map((col) => formatCsvCell(col.header)).join(',')];
    for (const c of compared.all) {
      rows.push(columns.map((col) => formatCsvCell(col.get(c))).join(','));
    }

    const csvContent = `\uFEFF${rows.join('\r\n')}\r\n`;
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="mikrovigia-ovpn-conexiones.csv"');
    res.send(csvContent);
  });

  return router;
}

module.exports = { createOvpnRouter, aggregateOvpnMetricsBuckets };
