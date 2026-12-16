'use strict';

const express = require('express');
const MikroTikManager = require('../mikrotik-manager');
const { validateMikroTikTarget, asQueryString, auditLog } = require('../security');
const {
  createRateLimiter,
  redactSnapshotForStatsScope,
  sanitizeNetworkError,
} = require('../middleware/auth');
const {
  getEffectiveUserPolicy,
  isRouterAllowedForUser,
  projectRouterListForUser,
  projectSnapshotForUser,
} = require('../access-control');

const MAX_ROUTERS = 50;

function createMikroTikRouter({
  authCtx,
  mikrotikManager,
  serializeRouterConfigForDb,
  broadcastWs,
  getMikrotikConfigCollection,
  getAccessConfig = () => null,
}) {
  const router = express.Router();
  const { requireAdminAuth } = authCtx;
  const testRateLimiter = createRateLimiter({
    windowMs: 60000,
    max: 15,
    message: 'Demasiadas pruebas de conexion. Espera un minuto.',
  });

  router.get('/mikrotik/routers', (req, res) => {
    const allRouters = mikrotikManager.listRouters();
    if (req.auth?.type === 'session' && req.auth?.role === 'viewer') {
      const eff = getEffectiveUserPolicy(req.auth.user, getAccessConfig());
      const allowedRouters = projectRouterListForUser(allRouters, eff, getAccessConfig());
      const defId = allowedRouters[0]?.id || 'default';
      return res.json({
        success: true,
        ok: true,
        defaultRouterId: defId,
        routers: allowedRouters,
      });
    }
    res.json({
      success: true,
      ok: true,
      defaultRouterId: mikrotikManager.getDefaultRouterId(),
      routers: allRouters,
    });
  });

  router.get('/mikrotik/fleet', (req, res) => {
    const rawFleet = mikrotikManager.getFleetSnapshot();
    if (req.auth?.type === 'session' && req.auth?.role === 'viewer') {
      const eff = getEffectiveUserPolicy(req.auth.user, getAccessConfig());
      const projected = projectSnapshotForUser(rawFleet, eff, getAccessConfig());
      return res.json({ success: true, ok: true, ...projected });
    }
    const fleet = redactSnapshotForStatsScope(rawFleet, req.auth);
    res.json({ success: true, ok: true, ...fleet });
  });

  router.post('/mikrotik/routers', requireAdminAuth, async (req, res) => {
    try {
      if (mikrotikManager.services.size >= MAX_ROUTERS) {
        return res.status(400).json({ success: false, ok: false, error: `Limite maximo de ${MAX_ROUTERS} routers alcanzado.` });
      }
      const body = req.body || {};
      const useTls = body.useTls !== undefined ? Boolean(body.useTls) : true;
      const host = typeof body.host === 'string' ? body.host.trim().slice(0, 120) : '';
      const port = Number(body.port) || (useTls ? 8729 : 8728);
      const targetCheck = validateMikroTikTarget(host, port);
      if (!targetCheck.valid) {
        return res.status(400).json({ success: false, ok: false, error: targetCheck.error });
      }
      const id = mikrotikManager.services.size === 0 ? 'default' : MikroTikManager.generateId();
      let svc;
      try {
        svc = mikrotikManager.upsertRouter(id, { ...body, host: targetCheck.host, port: targetCheck.port, useTls, enabled: body.enabled !== false });
      } catch (valErr) {
        return res.status(400).json({ success: false, ok: false, error: valErr.message });
      }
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
        ok: true,
        router: mikrotikManager.getRouterSummary(svc),
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
        routers: mikrotikManager.listRouters(),
      });
    } catch (err) {
      console.error('[MikroTik] Error creando router:', err.message);
      res.status(500).json({ success: false, ok: false, error: 'Error interno al guardar el router.' });
    }
  });

  router.put('/mikrotik/routers/:id', requireAdminAuth, async (req, res) => {
    try {
      const id = asQueryString(req.params.id, 64);
      if (!id || !mikrotikManager.services.has(id)) {
        return res.status(404).json({ success: false, ok: false, error: 'Router no encontrado.' });
      }
      const body = req.body || {};
      let svc;
      try {
        svc = mikrotikManager.upsertRouter(id, body);
      } catch (valErr) {
        return res.status(400).json({ success: false, ok: false, error: valErr.message });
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
        ok: true,
        router: mikrotikManager.getRouterSummary(svc),
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
        routers: mikrotikManager.listRouters(),
      });
    } catch (err) {
      console.error('[MikroTik] Error actualizando router:', err.message);
      res.status(500).json({ success: false, ok: false, error: 'Error interno al actualizar el router.' });
    }
  });

  router.delete('/mikrotik/routers/:id', requireAdminAuth, async (req, res) => {
    try {
      const id = asQueryString(req.params.id, 64);
      if (!id || !mikrotikManager.services.has(id)) {
        return res.status(404).json({ success: false, ok: false, error: 'Router no encontrado.' });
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
        ok: true,
        defaultRouterId: mikrotikManager.getDefaultRouterId(),
        routers: mikrotikManager.listRouters(),
      });
    } catch (err) {
      console.error('[MikroTik] Error eliminando router:', err.message);
      res.status(500).json({ success: false, ok: false, error: 'Error interno al eliminar el router.' });
    }
  });

  router.post('/mikrotik/routers/:id/test', requireAdminAuth, testRateLimiter, async (req, res) => {
    try {
      const id = asQueryString(req.params.id, 64);
      const result = await mikrotikManager.testConnection(req.body || {}, id || null);
      res.json({ success: Boolean(result?.ok ?? true), ...result });
    } catch (err) {
      res.status(400).json({ success: false, ok: false, error: sanitizeNetworkError(err) });
    }
  });

  router.get('/mikrotik/config', requireAdminAuth, (req, res) => {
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
      includeAnyService: true,
      pollIntervalMs: 5000,
      enabled: true,
    });
  });

  router.post('/mikrotik/config', requireAdminAuth, async (req, res) => {
    try {
      const body = req.body || {};
      const targetId = asQueryString(body.routerId || body.id, 64) || mikrotikManager.getDefaultRouterId() || 'default';
      if (body.host !== undefined && String(body.host).trim()) {
        const useTls = body.useTls !== undefined ? Boolean(body.useTls) : true;
        const port = Number(body.port) || (useTls ? 8729 : 8728);
        const targetCheck = validateMikroTikTarget(String(body.host).trim(), port);
        if (!targetCheck.valid) {
          return res.status(400).json({ success: false, ok: false, error: targetCheck.error });
        }
      }
      let svc;
      try {
        svc = mikrotikManager.upsertRouter(targetId, body);
      } catch (valErr) {
        return res.status(400).json({ success: false, ok: false, error: valErr.message });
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
      res.json({ success: true, ok: true, config: svc.getPublicConfig() });
    } catch (err) {
      console.error('[MikroTik] Error en /api/mikrotik/config:', err.message);
      res.status(500).json({ success: false, ok: false, error: 'Error interno al guardar la configuracion.' });
    }
  });

  router.post('/mikrotik/test', requireAdminAuth, testRateLimiter, async (req, res) => {
    try {
      const body = req.body || {};
      const targetId = asQueryString(body.routerId, 64) || null;
      const result = await mikrotikManager.testConnection(body, targetId);
      res.json({ success: Boolean(result?.ok ?? true), ...result });
    } catch (err) {
      res.status(400).json({ success: false, ok: false, error: sanitizeNetworkError(err) });
    }
  });

  router.get('/mikrotik/snapshot', (req, res) => {
    const routerId = asQueryString(req.query.routerId, 64);
    if (req.auth?.type === 'session' && req.auth?.role === 'viewer') {
      const eff = getEffectiveUserPolicy(req.auth.user, getAccessConfig());
      if (routerId && routerId !== 'all' && routerId !== 'default' && !isRouterAllowedForUser(eff, routerId)) {
        return res.status(403).json({ success: false, error: 'Sin acceso a este router.' });
      }
      const projected = projectSnapshotForUser(mikrotikManager.getSnapshot(routerId), eff, getAccessConfig());
      return res.json({ success: true, ...projected });
    }
    const snap = redactSnapshotForStatsScope(mikrotikManager.getSnapshot(routerId), req.auth);
    res.json({ success: true, ...snap });
  });

  return router;
}

module.exports = { createMikroTikRouter };
