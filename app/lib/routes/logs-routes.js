'use strict';

const express = require('express');
const WebSocket = require('ws');
const { asQueryString, auditLog } = require('../security');
const { isPrivateOrReservedIpv4, parseSyslogLine } = require('../parser');
const { createRateLimiter, evictExpiredOrOldest, hasNetworkScope } = require('../middleware/auth');

function parseBoundedPositiveInt(raw, { defaultValue, min, max, name }) {
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return { valid: true, value: defaultValue };
  }
  const clean = String(raw).trim();
  if (!/^\d+$/.test(clean)) {
    return { valid: false, error: `Parametro "${name}" debe ser un entero entre ${min} y ${max}.` };
  }
  const num = Number(clean);
  if (!Number.isInteger(num) || num < min || num > max) {
    return { valid: false, error: `Parametro "${name}" fuera de rango (${min}..${max}).` };
  }
  return { valid: true, value: num };
}

function createLogsRouter({
  authCtx,
  env = process.env,
  appVersion,
  inMemoryLogs,
  inMemoryLogKeys,
  getLogDedupKey,
  pushLogToMemory,
  broadcastLog,
  getWss,
  getLogsCollection,
  getGeoipCollection,
  mikrotikManager,
}) {
  const router = express.Router();
  const { requireAdminAuth, isValidToken } = authCtx;
  const historyRateLimiter = createRateLimiter({
    windowMs: 60000,
    max: 30,
    message: 'Demasiadas consultas al historico. Espera unos segundos.',
  });

  const geoIpMemCache = new Map();
  const GEOIP_MEM_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
  const geoIpUpstreamLimits = new Map();
  const MAX_GEOIP_UPSTREAM_PER_MIN = 60;

  function getCachedGeoIp(ip) {
    const entry = geoIpMemCache.get(ip);
    if (!entry) return null;
    if (Date.now() >= entry.expiresAt) {
      geoIpMemCache.delete(ip);
      return null;
    }
    return entry.data;
  }

  function setCachedGeoIp(ip, data) {
    const now = Date.now();
    if (geoIpMemCache.has(ip)) geoIpMemCache.delete(ip);
    evictExpiredOrOldest(geoIpMemCache, 2000, (v, ts) => ts >= v.expiresAt, now);
    geoIpMemCache.set(ip, { data, expiresAt: now + GEOIP_MEM_CACHE_TTL_MS });
  }

  function checkGeoIpRateLimit(clientKey) {
    const now = Date.now();
    const entry = geoIpUpstreamLimits.get(clientKey);
    if (!entry || now - entry.windowStart >= 60000) {
      if (entry) geoIpUpstreamLimits.delete(clientKey);
      evictExpiredOrOldest(geoIpUpstreamLimits, 1000, (v, ts) => ts - v.windowStart >= 60000, now);
      geoIpUpstreamLimits.set(clientKey, { windowStart: now, count: 1 });
      return true;
    }
    if (entry.count >= MAX_GEOIP_UPSTREAM_PER_MIN) return false;
    entry.count += 1;
    geoIpUpstreamLimits.delete(clientKey);
    geoIpUpstreamLimits.set(clientKey, entry);
    return true;
  }

  function filterMemoryLogsByRouter(logs, routerId) {
    if (!routerId || routerId === 'all') return logs;
    const defId = mikrotikManager.getDefaultRouterId();
    return logs.filter((l) => {
      if (l.sourceRouterId) return l.sourceRouterId === routerId;
      return routerId === defId || routerId === 'default';
    });
  }

  router.get('/geoip/:ip', async (req, res) => {
    const ip = asQueryString(req.params.ip, 45);
    const octets = ip.split('.').map(Number);
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) || octets.some((o) => o < 0 || o > 255)) {
      return res.status(400).json({ success: false, error: 'Direccion IPv4 invalida.' });
    }
    if (isPrivateOrReservedIpv4(ip)) {
      return res.json({
        success: true,
        private: true,
        ip,
        country: 'LAN',
        country_name: 'Red Local',
        city: 'LAN',
        org: 'Private Network',
        latitude: null,
        longitude: null,
      });
    }

    const memCached = getCachedGeoIp(ip);
    if (memCached) {
      return res.json({ success: true, cached: 'memory', ...memCached });
    }

    const geoipCollection = getGeoipCollection();
    try {
      if (geoipCollection) {
        const cachedDoc = await geoipCollection.findOne({ ip });
        if (cachedDoc && cachedDoc.latitude !== undefined) {
          const result = {
            ip,
            country: cachedDoc.country || 'UNK',
            country_name: cachedDoc.country_name || 'Desconocido',
            city: cachedDoc.city || '',
            org: cachedDoc.org || '',
            latitude: cachedDoc.latitude,
            longitude: cachedDoc.longitude,
          };
          setCachedGeoIp(ip, result);
          return res.json({ success: true, cached: 'db', ...result });
        }
      }
    } catch (e) {
      console.error('GeoIP DB cache read error:', e.message);
    }

    if (String(env.GEOIP_EXTERNAL_ENABLED || 'true').toLowerCase() === 'false') {
      return res.json({
        success: true,
        disabled: true,
        ip,
        country: 'UNK',
        country_name: 'GeoIP externo deshabilitado',
        city: '',
        org: '',
        latitude: null,
        longitude: null,
      });
    }

    const rateKey = req.auth?.id || req.ip || 'anon';
    if (!checkGeoIpRateLimit(rateKey)) {
      return res.status(429).json({ success: false, error: 'Limite de consultas GeoIP alcanzado. Intentalo en 1 minuto.' });
    }

    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 5000);
      const upstream = await fetch(`https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`, {
        signal: controller.signal,
        headers: { 'User-Agent': `MikroVigia/${appVersion}` },
      });
      clearTimeout(timeoutId);

      if (!upstream.ok) {
        return res.status(502).json({ success: false, error: 'Servicio GeoIP no disponible.' });
      }
      const raw = await upstream.json();
      const lat = parseFloat(raw.latitude);
      const lon = parseFloat(raw.longitude);
      const result = {
        ip,
        country: raw.country_code || 'UNK',
        country_name: raw.country || 'Desconocido',
        city: raw.city || '',
        org: raw.organization_name || raw.organization || '',
        latitude: Number.isFinite(lat) ? lat : null,
        longitude: Number.isFinite(lon) ? lon : null,
      };

      setCachedGeoIp(ip, result);

      if (geoipCollection) {
        geoipCollection.updateOne(
          { ip },
          { $set: { ...result, updatedAt: new Date() } },
          { upsert: true }
        ).catch(() => {});
      }

      return res.json({ success: true, cached: 'upstream', ...result });
    } catch (_) {
      return res.status(504).json({ success: false, error: 'Timeout consultando GeoIP.' });
    }
  });

  router.post('/test-demo-pack', requireAdminAuth, (req, res) => {
    const now = Date.now();
    const ts = (minsAgo) => new Date(now - minsAgo * 60000).toISOString();
    const demoLines = [
      `${ts(45)} MikroTik-Casa dhcp,info dhcp-lan assigned 192.168.88.15 for AA:BB:CC:11:22:01 Portatil-Salon`,
      `${ts(40)} MikroTik-Casa dhcp,info dhcp-lan assigned 192.168.88.24 for AA:BB:CC:11:22:02 SmartTV-LG`,
      `${ts(35)} MikroTik-Casa dhcp,info dhcp-lan assigned 192.168.88.31 for AA:BB:CC:11:22:03 Movil-Android`,
      `${ts(30)} MikroTik-Casa dhcp,info dhcp-iot assigned 192.168.20.12 for AA:BB:CC:11:22:04 Camara-Entrada`,
      `${ts(25)} MikroTik-Casa dhcp,info dhcp-lan assigned 192.168.88.50 for AA:BB:CC:11:22:05 NAS-Domestico`,
      `${ts(22)} MikroTik-Casa firewall,info WAN-DROP input: in:ether1-WAN out:(unknown 0), proto TCP (SYN), 185.220.101.4:54112->192.168.88.1:22, len 60`,
      `${ts(20)} MikroTik-Casa firewall,info WAN-DROP input: in:ether1-WAN out:(unknown 0), proto TCP (SYN), 45.146.164.110:49821->192.168.88.1:8291, len 60`,
      `${ts(18)} MikroTik-Casa firewall,info WAN-DROP input: in:ether1-WAN out:(unknown 0), proto TCP (SYN), 198.51.100.25:60120->192.168.88.1:3389, len 60`,
      `${ts(15)} MikroTik-Casa firewall,info WAN-DROP input: in:ether1-WAN out:(unknown 0), proto TCP (SYN), 91.134.128.44:44210->192.168.88.1:23, len 60`,
      `${ts(12)} MikroTik-Casa firewall,info WAN-DROP input: in:ether1-WAN out:(unknown 0), proto UDP, 103.21.244.15:51002->192.168.88.1:53, len 72`,
      `${ts(10)} MikroTik-Casa firewall,info NEW-CONN accept forward: in:bridge-LAN out:ether1-WAN, proto TCP (SYN), 192.168.88.15:52310->1.1.1.1:443, len 60`,
      `${ts(9)} MikroTik-Casa firewall,info NEW-CONN accept forward: in:bridge-LAN out:ether1-WAN, proto UDP, 192.168.88.24:41200->8.8.8.8:53, len 68`,
      `${ts(7)} MikroTik-Casa firewall,info NEW-CONN accept forward: in:bridge-LAN out:ether1-WAN, proto TCP (SYN), 192.168.88.31:55120->142.250.184.14:443, len 60`,
      `${ts(6)} MikroTik-Casa firewall,info NEW-CONN accept forward: in:bridge-LAN out:ether1-WAN, proto UDP, 192.168.88.50:51820->198.51.100.88:51820, len 148`,
      `${ts(5)} MikroTik-Casa firewall,warning VLAN-BLOCK forward: in:vlan-IoT out:bridge-LAN, proto TCP (SYN), 192.168.20.12:48210->192.168.88.50:445, len 60`,
      `${ts(4)} MikroTik-Casa firewall,warning MGMT-DENIED input: in:vlan-IoT out:(unknown 0), proto TCP (SYN), 192.168.20.12:49100->192.168.20.1:8291, len 60`,
      `${ts(3)} MikroTik-Casa script,info NETWATCH-WAN: status=up host=1.1.1.1`,
      `${ts(2)} MikroTik-Casa script,info MK-HEALTH: cpu=12% mem_free=380MiB hdd_free=92MiB uptime=8d14:22:10 bl_total=42`,
      `${ts(1)} MikroTik-Casa script,warning WAN-IP-CHANGE: iface=ether1-WAN old=198.51.100.10 new=198.51.100.42`,
    ];

    const logsCollection = getLogsCollection();
    const injected = [];
    for (const line of demoLines) {
      const parsed = parseSyslogLine(line);
      if (parsed) {
        pushLogToMemory(parsed);
        broadcastLog(parsed);
        if (logsCollection) {
          const dt = new Date(parsed.timestamp);
          const { id, ...doc } = parsed;
          doc.createdAt = !isNaN(dt.getTime()) ? dt : new Date();
          doc.isDemo = true;
          logsCollection.insertOne(doc).catch(() => {});
        }
        injected.push(parsed);
      }
    }
    res.json({ success: true, count: injected.length, logs: injected });
  });

  router.get('/logs', (req, res) => {
    try {
      const limitCheck = parseBoundedPositiveInt(req.query.limit, {
        defaultValue: 1000,
        min: 1,
        max: 10000,
        name: 'limit',
      });
      if (!limitCheck.valid) {
        return res.status(400).json({ success: false, error: limitCheck.error });
      }
      const limit = limitCheck.value;
      const routerId = asQueryString(req.query.routerId, 64);
      const logs = filterMemoryLogsByRouter(inMemoryLogs, routerId).slice(0, limit);
      res.json({ success: true, count: logs.length, logs });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error interno al leer logs' });
    }
  });

  router.get('/stats', (req, res) => {
    try {
      const routerId = asQueryString(req.query.routerId, 64);
      const sample = filterMemoryLogsByRouter(inMemoryLogs, routerId).slice(0, 1000);
      const snap = mikrotikManager.getSnapshot(routerId);
      const stats = {
        total: sample.length,
        firewall: sample.filter((l) => l.severity === 'firewall').length,
        dhcp: sample.filter((l) => l.severity === 'dhcp').length,
        warning: sample.filter((l) => l.severity === 'warning').length,
        error: sample.filter((l) => l.severity === 'error' || l.severity === 'critical').length,
        hosts: [...new Set(sample.map((l) => l.host).filter(Boolean))],
        devicesCount: Array.isArray(snap.devices) ? snap.devices.length : 0,
        activeConnections: snap.summary?.totalConnections || 0,
        blacklistCount: snap.blacklist?.total || 0,
      };
      res.json({ success: true, stats });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error interno al calcular estadisticas' });
    }
  });

  router.get('/telemetry', (req, res) => {
    const canViewNetwork = hasNetworkScope(req.auth);
    const routers = [];
    for (const svc of mikrotikManager.services.values()) {
      const snap = svc.getSnapshot();
      if (snap.status !== 'connected' || !snap.system) continue;
      const sys = snap.system;
      routers.push({
        routerId: snap.routerId,
        host: snap.routerName || snap.routerIdentity || sys['board-name'] || 'MikroTik',
        status: snap.status,
        wanIp: canViewNetwork ? snap.wanIp : null,
        system: sys,
        health: snap.health,
        netwatch: canViewNetwork ? snap.netwatch : [],
        blacklistCount: snap.blacklist?.total || 0,
        updatedAt: snap.lastUpdated,
      });
    }
    res.json({ success: true, count: routers.length, routers });
  });

  router.get('/history', historyRateLimiter, async (req, res) => {
    const logsCollection = getLogsCollection();
    if (!logsCollection) {
      return res.status(503).json({ success: false, error: 'Base de datos historica no conectada.' });
    }
    try {
      const from = asQueryString(req.query.from, 64);
      const to = asQueryString(req.query.to, 64);
      const q = asQueryString(req.query.q, 100);
      const includeDemo = asQueryString(req.query.includeDemo, 10);
      const rid = asQueryString(req.query.routerId, 64);
      const pageCheck = parseBoundedPositiveInt(req.query.page, {
        defaultValue: 1,
        min: 1,
        max: 100000,
        name: 'page',
      });
      if (!pageCheck.valid) {
        return res.status(400).json({ success: false, error: pageCheck.error });
      }
      const limitCheck = parseBoundedPositiveInt(req.query.limit, {
        defaultValue: 200,
        min: 1,
        max: 1000,
        name: 'limit',
      });
      if (!limitCheck.valid) {
        return res.status(400).json({ success: false, error: limitCheck.error });
      }
      const page = pageCheck.value;
      const limit = limitCheck.value;
      const skip = (page - 1) * limit;
      const filter = {};
      if (includeDemo !== 'true') {
        filter.isDemo = { $ne: true };
      }
      if (rid && rid !== 'all') {
        if (rid === 'default') {
          filter.$or = [{ sourceRouterId: 'default' }, { sourceRouterId: { $exists: false } }];
        } else {
          filter.sourceRouterId = rid;
        }
      }

      if (from || to) {
        filter.createdAt = {};
        if (from) {
          const dFrom = new Date(from);
          if (isNaN(dFrom.getTime())) {
            return res.status(400).json({ success: false, error: 'Parametro "from" no es una fecha valida.' });
          }
          filter.createdAt.$gte = dFrom;
        }
        if (to) {
          const dTo = new Date(to);
          if (isNaN(dTo.getTime())) {
            return res.status(400).json({ success: false, error: 'Parametro "to" no es una fecha valida.' });
          }
          filter.createdAt.$lte = dTo;
        }
      }

      if (q) {
        const safeQ = q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').trim().slice(0, 100);
        if (safeQ) {
          const searchOr = [
            { raw: { $regex: safeQ, $options: 'i' } },
            { host: { $regex: safeQ, $options: 'i' } },
            { severity: { $regex: safeQ, $options: 'i' } },
          ];
          if (filter.$or) {
            filter.$and = [{ $or: filter.$or }, { $or: searchOr }];
            delete filter.$or;
          } else {
            filter.$or = searchOr;
          }
        }
      }

      const [results, total] = await Promise.all([
        logsCollection.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).maxTimeMS(3000).toArray(),
        logsCollection.countDocuments(filter, { maxTimeMS: 3000 }),
      ]);
      res.json({ success: true, count: results.length, total, page, limit, logs: results });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error consultando el historico.' });
    }
  });

  router.post('/logs/clear', requireAdminAuth, (req, res) => {
    try {
      const routerId = asQueryString(req.body?.routerId || req.query?.routerId || '', 64);
      if (!routerId || routerId === 'all') {
        inMemoryLogs.length = 0;
        inMemoryLogKeys.clear();
      } else {
        const defId = mikrotikManager.getDefaultRouterId();
        for (let i = inMemoryLogs.length - 1; i >= 0; i--) {
          const log = inMemoryLogs[i];
          const logRouterId = log.sourceRouterId || (routerId === defId ? routerId : 'default');
          if (logRouterId === routerId) {
            const k = getLogDedupKey(log);
            if (k) inMemoryLogKeys.delete(k);
            inMemoryLogs.splice(i, 1);
          }
        }
      }

      const clearMsg = JSON.stringify({ type: 'sys_clear_panel', routerId: routerId || 'all' });
      const wss = getWss();
      if (wss && wss.clients) {
        wss.clients.forEach((client) => {
          if (client.readyState === WebSocket.OPEN && isValidToken(client.sessionToken)) {
            client.send(clearMsg);
          }
        });
      }

      auditLog('logs_cleared', { ip: req.ip || req.socket?.remoteAddress || '127.0.0.1', routerId: routerId || 'all' });
      res.json({ success: true, routerId: routerId || 'all', message: 'Panel de logs vaciado.' });
    } catch (_) {
      res.status(500).json({ success: false, error: 'No se pudo vaciar el panel.' });
    }
  });

  return router;
}

module.exports = { createLogsRouter, parseBoundedPositiveInt };
