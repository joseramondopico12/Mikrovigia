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
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_DEVICE_ICONS = new Set([
  'pc', 'phone', 'tv', 'camera', 'iot', 'router', 'server', 'console', 'printer', 'generic',
]);

function isValidDeviceAliasKey(rawKey) {
  if (typeof rawKey !== 'string') return false;
  const trimmed = rawKey.trim();
  if (!trimmed || trimmed.length > 96) return false;
  const parts = trimmed.split('::');
  if (parts.length > 2) return false;
  let hostPart = trimmed;
  if (parts.length === 2) {
    const rid = parts[0].trim();
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(rid) || FORBIDDEN_KEYS.has(rid)) return false;
    hostPart = parts[1].trim();
  }
  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostPart) && hostPart.split('.').every((n) => Number(n) >= 0 && Number(n) <= 255);
  const isMac = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(hostPart);
  return isIpv4 || isMac;
}

function buildExportableRouterConfig(cfg) {
  return {
    id: cfg.id,
    name: cfg.name || '',
    host: cfg.host || '',
    port: cfg.port,
    user: cfg.user || 'mikrovigia',
    useTls: Boolean(cfg.useTls),
    tlsVerifyMode: cfg.tlsVerifyMode || 'tofu',
    tlsCaCert: cfg.tlsCaCert || '',
    wanInterfaces: Array.isArray(cfg.wanInterfaces) ? [...cfg.wanInterfaces] : [],
    monitoredInterfaces: Array.isArray(cfg.monitoredInterfaces) ? [...cfg.monitoredInterfaces] : [],
    overviewInterfaces: Array.isArray(cfg.overviewInterfaces) ? [...cfg.overviewInterfaces] : [],
    pollIntervalMs: cfg.pollIntervalMs || 5000,
    enabled: cfg.enabled !== false,
  };
}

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
  getAppSettings = null,
  saveSettingsToDisk = null,
  appVersion = '',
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

  router.get('/mikrotik/config/export', requireAdminAuth, (req, res) => {
    const routers = Array.from(mikrotikManager.services.values()).map((svc) =>
      buildExportableRouterConfig(svc.config)
    );
    const appSettings = typeof getAppSettings === 'function' ? getAppSettings() : null;
    const settings = appSettings
      ? {
          homeCoords: appSettings.homeCoords ? { ...appSettings.homeCoords } : undefined,
          portAliases: appSettings.portAliases ? { ...appSettings.portAliases } : {},
          deviceAliases: appSettings.deviceAliases ? { ...appSettings.deviceAliases } : {},
        }
      : undefined;

    const exportPayload = {
      format: 'mikrovigia-config',
      schemaVersion: 1,
      ...(appVersion ? { appVersion } : {}),
      exportedAt: new Date().toISOString(),
      redactedFields: ['password', 'tlsFingerprint'],
      routers,
      ...(settings ? { settings } : {}),
    };

    auditLog('config_exported', { routersCount: routers.length });
    res.json({ success: true, config: exportPayload });
  });

  router.post('/mikrotik/config/import', requireAdminAuth, async (req, res) => {
    try {
      const body = req.body || {};
      const payload = body.config && typeof body.config === 'object' && !Array.isArray(body.config)
        ? body.config
        : body;

      const hasRouters = payload.routers !== undefined;
      const hasSettings = payload.settings !== undefined;
      if (!hasRouters && !hasSettings) {
        return res.status(400).json({
          success: false,
          error: 'El archivo de configuracion no contiene routers ni ajustes validos.',
        });
      }

      const pauseImported = body.pauseImported !== undefined
        ? Boolean(body.pauseImported)
        : true;

      const validatedRouters = [];
      if (hasRouters) {
        if (!Array.isArray(payload.routers)) {
          return res.status(400).json({ success: false, error: 'El campo "routers" debe ser una lista.' });
        }
        if (payload.routers.length > MAX_ROUTERS) {
          return res.status(400).json({ success: false, error: `Limite maximo de ${MAX_ROUTERS} routers alcanzado.` });
        }

        const seenIds = new Set();
        let newCount = 0;

        for (let idx = 0; idx < payload.routers.length; idx++) {
          const item = payload.routers[idx];
          if (!item || typeof item !== 'object' || Array.isArray(item)) {
            return res.status(400).json({ success: false, error: `Router en posicion ${idx + 1} invalido.` });
          }
          if (item.overviewInterfaces !== undefined && !Array.isArray(item.overviewInterfaces) && typeof item.overviewInterfaces !== 'string') {
            return res.status(400).json({ success: false, error: `Router #${idx + 1}: "overviewInterfaces" debe ser una lista o cadena separada por comas.` });
          }
          const fieldError = validateRouterPayloadFields(item);
          if (fieldError) {
            return res.status(400).json({ success: false, error: `Router #${idx + 1}: ${fieldError}` });
          }

          let rawId = typeof item.id === 'string' ? item.id.trim() : '';
          if (rawId) {
            if (
              rawId.toLowerCase() === 'all' ||
              rawId === '__new__' ||
              FORBIDDEN_KEYS.has(rawId) ||
              !/^[a-zA-Z0-9._-]{1,64}$/.test(rawId)
            ) {
              return res.status(400).json({ success: false, error: `Router #${idx + 1}: identificador "${rawId}" invalido.` });
            }
            if (seenIds.has(rawId)) {
              return res.status(400).json({ success: false, error: `Identificador de router duplicado en el archivo: "${rawId}".` });
            }
            seenIds.add(rawId);
          } else {
            rawId = (mikrotikManager.services.size === 0 && newCount === 0 && !seenIds.has('default'))
              ? 'default'
              : MikroTikManager.generateId();
            seenIds.add(rawId);
          }

          const useTls = item.useTls !== undefined ? Boolean(item.useTls) : true;
          const host = typeof item.host === 'string' ? item.host.trim().slice(0, 120) : '';
          const port = Number(item.port) || (useTls ? 8729 : 8728);
          const targetCheck = validateMikroTikTarget(host, port);
          if (!targetCheck.valid) {
            return res.status(400).json({ success: false, error: `Router "${item.name || rawId}": ${targetCheck.error}` });
          }

          if (!mikrotikManager.services.has(rawId)) {
            newCount += 1;
          }

          validatedRouters.push({
            id: rawId,
            name: typeof item.name === 'string' ? item.name.trim().slice(0, 48) : '',
            host: targetCheck.host,
            port: targetCheck.port,
            user: typeof item.user === 'string' && item.user.trim() ? item.user.trim().slice(0, 64) : 'mikrovigia',
            useTls,
            tlsVerifyMode: item.tlsVerifyMode ? String(item.tlsVerifyMode).trim().toLowerCase() : 'tofu',
            tlsCaCert: typeof item.tlsCaCert === 'string' ? item.tlsCaCert.trim().slice(0, 16384) : '',
            wanInterfaces: item.wanInterfaces !== undefined ? item.wanInterfaces : ['ether1', 'pppoe-out1'],
            monitoredInterfaces: item.monitoredInterfaces !== undefined ? item.monitoredInterfaces : [],
            overviewInterfaces: item.overviewInterfaces !== undefined ? item.overviewInterfaces : [],
            pollIntervalMs: item.pollIntervalMs !== undefined ? Number(item.pollIntervalMs) : 5000,
            enabled: item.enabled !== false,
          });
        }

        if (mikrotikManager.services.size + newCount > MAX_ROUTERS) {
          return res.status(400).json({ success: false, error: `Limite maximo de ${MAX_ROUTERS} routers alcanzado.` });
        }
      }

      // Apply routers
      const mikrotikConfigCollection = getMikrotikConfigCollection();
      let createdCount = 0;
      let updatedCount = 0;

      for (const entry of validatedRouters) {
        const existing = mikrotikManager.services.get(entry.id);
        let svc;
        if (!existing) {
          const initialEnabled = pauseImported ? false : entry.enabled;
          svc = mikrotikManager.upsertRouter(entry.id, {
            ...entry,
            password: '',
            tlsFingerprint: '',
            enabled: initialEnabled,
          });
          createdCount += 1;
        } else {
          // Preserve existing password and tlsFingerprint; only update sensitive fields if router has no password yet
          const patch = existing.config.password
            ? {
                name: entry.name,
                wanInterfaces: entry.wanInterfaces,
                monitoredInterfaces: entry.monitoredInterfaces,
                overviewInterfaces: entry.overviewInterfaces,
                pollIntervalMs: entry.pollIntervalMs,
              }
            : {
                ...entry,
                password: '',
                tlsFingerprint: existing.config.tlsFingerprint || '',
                enabled: pauseImported ? false : entry.enabled,
              };
          svc = mikrotikManager.upsertRouter(entry.id, patch);
          updatedCount += 1;
        }

        if (mikrotikConfigCollection) {
          await mikrotikConfigCollection.updateOne(
            { _id: svc.config.id },
            { $set: serializeRouterConfigForDb(svc.config, existing ? null : new Date()) },
            { upsert: true }
          );
        }
      }

      // Apply safe app settings if present
      let settingsImported = false;
      if (hasSettings && payload.settings && typeof payload.settings === 'object' && !Array.isArray(payload.settings) && typeof getAppSettings === 'function') {
        const appSettings = getAppSettings();
        const s = payload.settings;
        if (s.homeCoords && typeof s.homeCoords === 'object') {
          const lat = parseFloat(s.homeCoords.lat);
          const lng = parseFloat(s.homeCoords.lng);
          const label = typeof s.homeCoords.label === 'string'
            ? s.homeCoords.label.trim().slice(0, 40)
            : (appSettings.homeCoords?.label || 'Mi Router');
          if (Number.isFinite(lat) && lat >= -85 && lat <= 85 && Number.isFinite(lng) && lng >= -180 && lng <= 180) {
            appSettings.homeCoords = { lat, lng, label: label || 'Mi Router' };
            settingsImported = true;
          }
        }
        if (s.portAliases && typeof s.portAliases === 'object' && !Array.isArray(s.portAliases)) {
          const cleanPorts = {};
          for (const [port, name] of Object.entries(s.portAliases).slice(0, 100)) {
            if (FORBIDDEN_KEYS.has(port)) continue;
            const pStr = String(port).trim();
            const pNum = parseInt(pStr, 10);
            if (/^\d{1,5}$/.test(pStr) && pNum >= 1 && pNum <= 65535 && typeof name === 'string' && name.trim()) {
              cleanPorts[pStr] = name.trim().slice(0, 32);
            }
          }
          appSettings.portAliases = cleanPorts;
          settingsImported = true;
        }
        if (s.deviceAliases && typeof s.deviceAliases === 'object' && !Array.isArray(s.deviceAliases)) {
          const cleanDevices = { ...(appSettings.deviceAliases || {}) };
          for (const [k, val] of Object.entries(s.deviceAliases)) {
            if (Object.keys(cleanDevices).length >= 250 && !Object.prototype.hasOwnProperty.call(cleanDevices, k)) break;
            if (FORBIDDEN_KEYS.has(k) || !isValidDeviceAliasKey(k)) continue;
            if (!val || typeof val !== 'object') continue;
            const cleanName = typeof val.name === 'string' ? val.name.trim().slice(0, 40) : '';
            if (!cleanName) continue;
            const cleanIcon = typeof val.icon === 'string' && ALLOWED_DEVICE_ICONS.has(val.icon.trim())
              ? val.icon.trim()
              : 'generic';
            cleanDevices[k] = { name: cleanName, icon: cleanIcon };
          }
          appSettings.deviceAliases = cleanDevices;
          settingsImported = true;
        }
        if (settingsImported && typeof saveSettingsToDisk === 'function') {
          saveSettingsToDisk();
        }
      }

      auditLog('config_imported', {
        created: createdCount,
        updated: updatedCount,
        pauseImported,
        settingsImported,
      });

      broadcastWs({
        type: 'mikrotik_fleet',
        routers: mikrotikManager.listRouters(),
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
      });

      res.json({
        success: true,
        imported: {
          created: createdCount,
          updated: updatedCount,
          paused: pauseImported,
          settingsImported,
        },
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
        routers: mikrotikManager.listRouters(),
      });
    } catch (err) {
      console.error('[MikroTik] Error importando configuracion:', err.message);
      res.status(500).json({ success: false, error: 'Error interno al importar la configuracion.' });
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
