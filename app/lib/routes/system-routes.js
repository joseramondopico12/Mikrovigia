'use strict';

const express = require('express');
const { asQueryString, auditLog } = require('../security');
const { getVmMetrics } = require('../vm-metrics');
const { createRateLimiter } = require('../middleware/auth');

const ALLOWED_DEVICE_ICONS = new Set([
  'pc', 'phone', 'tv', 'camera', 'iot', 'router', 'server', 'console', 'printer', 'generic',
]);

function isValidDeviceKey(key) {
  if (typeof key !== 'string') return false;
  const k = key.trim();
  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(k) && k.split('.').every((n) => Number(n) >= 0 && Number(n) <= 255);
  const isMac = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(k);
  return isIpv4 || isMac;
}

function createSystemRouter({
  authCtx,
  isAllowedTlsHost,
  getAppSettings,
  saveSettingsToDisk,
  getDb,
  mikrotikManager,
  webhookNotifier,
  aiReportService = null,
  appVersion = '',
  getWss = null,
}) {
  const router = express.Router();
  const { requireAdminAuth } = authCtx;
  const webhookTestLimiter = createRateLimiter({
    windowMs: 60000,
    max: 5,
    message: 'Demasiadas pruebas de webhook. Espera un minuto.',
  });

  router.get('/tls-ask', (req, res) => {
    const domain = asQueryString(req.query.domain, 253).toLowerCase();
    const requesterIp = req.socket?.remoteAddress || '';
    if (!isAllowedTlsHost(domain, requesterIp)) {
      return res.status(403).send('Forbidden');
    }
    return res.status(200).send('OK');
  });

  router.get('/health', (req, res) => {
    res.json({ success: true, status: 'ok' });
  });

  router.get('/health/deep', async (req, res) => {
    const db = getDb();
    let mongoConnected = false;
    let mongoUnavailable = false;
    let mongoStats = null;
    if (db) {
      try {
        if (typeof db.command === 'function') {
          await db.command({ ping: 1 });
        } else {
          await db.admin().ping();
        }
        mongoConnected = true;
        if (typeof db.command === 'function') {
          try {
            const stats = await db.command({ dbStats: 1 });
            const logsCount = typeof db.collection === 'function'
              ? await db.collection('logs').estimatedDocumentCount().catch(() => null)
              : null;
            const archiveCount = typeof db.collection === 'function'
              ? await db.collection('metrics_archive').estimatedDocumentCount().catch(() => null)
              : null;
            mongoStats = {
              dataSizeBytes: Number(stats?.dataSize) || 0,
              storageSizeBytes: Number(stats?.storageSize) || 0,
              logsCount,
              archiveCount,
            };
          } catch (_) {}
        }
      } catch (err) {
        mongoUnavailable = true;
        console.warn('[Health] MongoDB ping error:', err?.message || err);
      }
    }

    const routersList = mikrotikManager.listRouters();
    let connected = 0;
    let error = 0;
    let enabled = 0;
    for (const r of routersList) {
      if (r.enabled !== false) enabled += 1;
      if (r.status === 'connected') connected += 1;
      else if (r.status === 'error') error += 1;
    }

    const overallStatus = mongoConnected && (enabled === 0 || connected > 0 || error < enabled)
      ? 'ok'
      : 'degraded';

    const memUsage = process.memoryUsage();
    const wss = typeof getWss === 'function' ? getWss() : null;
    let wsClients = 0;
    if (wss && wss.clients) {
      wss.clients.forEach((c) => {
        if (c.readyState === 1) wsClients += 1;
      });
    }

    res.json({
      success: true,
      status: overallStatus,
      uptimeSec: Math.floor(process.uptime()),
      appVersion: appVersion || null,
      process: {
        nodeVersion: process.version,
        rssBytes: memUsage.rss || 0,
        heapUsedBytes: memUsage.heapUsed || 0,
        wsClients,
      },
      mongo: {
        connected: mongoConnected,
        ...(mongoStats ? { stats: mongoStats } : {}),
        ...(mongoUnavailable ? { error: 'Base de datos no disponible.' } : {}),
      },
      pollers: {
        total: routersList.length,
        enabled,
        connected,
        error,
      },
      webhooks: {
        enabled: webhookNotifier ? webhookNotifier.isEnabled() : false,
        secretConfigured: webhookNotifier && typeof webhookNotifier.hasSecret === 'function' ? webhookNotifier.hasSecret() : false,
      },
      ai: aiReportService && typeof aiReportService.getHealthSummary === 'function'
        ? aiReportService.getHealthSummary()
        : { enabled: false, schedule: 'off' },
    });
  });

  router.post('/webhooks/test', requireAdminAuth, webhookTestLimiter, async (req, res) => {
    if (!webhookNotifier || !webhookNotifier.isEnabled()) {
      return res.status(400).json({ success: false, error: 'WEBHOOK_URL no esta configurada en el entorno.' });
    }
    const result = await webhookNotifier.sendTest();
    auditLog('webhook_test', { ok: result.ok, status: result.status || null });
    if (!result.ok) {
      const statusCode = result.status && result.status >= 400 && result.status < 500 ? 400 : 502;
      return res.status(statusCode).json({
        success: false,
        status: result.status || statusCode,
        error: result.error || 'Error entregando webhook de prueba.',
      });
    }
    return res.json({ success: true, status: result.status || 200 });
  });

  router.get('/settings', (req, res) => {
    res.json({ success: true, settings: getAppSettings() });
  });

  router.post('/settings', requireAdminAuth, (req, res) => {
    try {
      const appSettings = getAppSettings();
      const body = req.body || {};
      if (body.homeCoords !== undefined) {
        if (!body.homeCoords || typeof body.homeCoords !== 'object') {
          return res.status(400).json({ success: false, error: 'Coordenadas invalidas.' });
        }
        const lat = parseFloat(body.homeCoords.lat);
        const lng = parseFloat(body.homeCoords.lng);
        const label = typeof body.homeCoords.label === 'string'
          ? body.homeCoords.label.trim().slice(0, 40)
          : appSettings.homeCoords.label;
        if (!Number.isFinite(lat) || lat < -85 || lat > 85 || !Number.isFinite(lng) || lng < -180 || lng > 180) {
          return res.status(400).json({ success: false, error: 'Coordenadas fuera de rango (lat: -85..85, lng: -180..180).' });
        }
        appSettings.homeCoords = { lat, lng, label: label || 'Mi Router' };
      }
      if (body.portAliases && typeof body.portAliases === 'object' && !Array.isArray(body.portAliases)) {
        const cleanPorts = {};
        const entries = Object.entries(body.portAliases).slice(0, 100);
        for (const [port, name] of entries) {
          const pStr = String(port).trim();
          const pNum = parseInt(pStr, 10);
          if (/^\d{1,5}$/.test(pStr) && pNum >= 1 && pNum <= 65535 && typeof name === 'string' && name.trim()) {
            cleanPorts[pStr] = name.trim().slice(0, 32);
          }
        }
        appSettings.portAliases = cleanPorts;
      }
      saveSettingsToDisk();
      res.json({ success: true, settings: appSettings });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error interno al guardar ajustes.' });
    }
  });

  router.post('/devices/alias', requireAdminAuth, (req, res) => {
    const appSettings = getAppSettings();
    const { key, name, icon, routerId } = req.body || {};
    if (!isValidDeviceKey(key)) {
      return res.status(400).json({ success: false, error: 'Clave de dispositivo invalida (debe ser IPv4 o MAC).' });
    }
    const cleanKey = key.trim().toUpperCase().includes(':') ? key.trim().toUpperCase() : key.trim();
    const cleanRouterId = typeof routerId === 'string' ? routerId.trim() : '';
    if (cleanRouterId && cleanRouterId !== 'default' && cleanRouterId !== 'all') {
      if (
        !/^[a-zA-Z0-9._-]{1,64}$/.test(cleanRouterId) ||
        cleanRouterId === '__proto__' ||
        cleanRouterId === 'constructor' ||
        cleanRouterId === 'prototype'
      ) {
        return res.status(400).json({ success: false, error: 'routerId invalido.' });
      }
      if (mikrotikManager?.services instanceof Map && !mikrotikManager.services.has(cleanRouterId)) {
        return res.status(400).json({ success: false, error: `Router "${cleanRouterId}" no encontrado.` });
      }
    }
    const scopedKey = cleanRouterId && cleanRouterId !== 'all'
      ? `${cleanRouterId}::${cleanKey}`
      : cleanKey;
    const cleanName = typeof name === 'string' ? name.trim().slice(0, 40) : '';
    const cleanIcon = typeof icon === 'string' && ALLOWED_DEVICE_ICONS.has(icon.trim()) ? icon.trim() : 'generic';

    if (!cleanName) {
      delete appSettings.deviceAliases[scopedKey];
      if (!cleanRouterId || cleanRouterId === 'default') {
        delete appSettings.deviceAliases[cleanKey];
      }
    } else {
      if (!appSettings.deviceAliases[scopedKey] && Object.keys(appSettings.deviceAliases).length >= 250) {
        return res.status(400).json({ success: false, error: 'Limite maximo de 250 alias de equipos alcanzado.' });
      }
      appSettings.deviceAliases[scopedKey] = { name: cleanName, icon: cleanIcon };
      if (cleanRouterId === 'default' && appSettings.deviceAliases[cleanKey]) {
        delete appSettings.deviceAliases[cleanKey];
      }
    }

    saveSettingsToDisk();
    res.json({ success: true, deviceAliases: appSettings.deviceAliases });
  });

  router.get('/vm/metrics', (req, res) => {
    res.json({ success: true, ...getVmMetrics() });
  });

  return router;
}

module.exports = { createSystemRouter, isValidDeviceKey };
