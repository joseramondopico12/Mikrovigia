'use strict';

const express = require('express');
const { asQueryString, auditLog } = require('../security');
const { getVmMetrics } = require('../vm-metrics');
const { createRateLimiter } = require('../middleware/auth');

function createSystemRouter({
  authCtx,
  isAllowedTlsHost,
  getAppSettings,
  saveSettingsToDisk,
  getDb,
  mikrotikManager,
  webhookNotifier,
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
    let mongoError = null;
    if (db) {
      try {
        await db.admin().ping();
        mongoConnected = true;
      } catch (err) {
        mongoError = err.message;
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

    res.json({
      success: true,
      status: overallStatus,
      uptimeSec: Math.floor(process.uptime()),
      mongo: {
        connected: mongoConnected,
        ...(mongoError ? { error: mongoError } : {}),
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
    });
  });

  router.post('/webhooks/test', requireAdminAuth, webhookTestLimiter, async (req, res) => {
    if (!webhookNotifier || !webhookNotifier.isEnabled()) {
      return res.status(400).json({ success: false, ok: false, error: 'WEBHOOK_URL no esta configurada en el entorno.' });
    }
    const result = await webhookNotifier.sendTest();
    auditLog('webhook_test', { ok: result.ok, status: result.status || null });
    if (!result.ok) {
      const statusCode = result.status && result.status >= 400 && result.status < 500 ? 400 : 502;
      return res.status(statusCode).json({ success: false, ...result });
    }
    return res.json({ success: true, ...result });
  });

  router.get('/settings', (req, res) => {
    res.json({ success: true, settings: getAppSettings() });
  });

  router.post('/settings', requireAdminAuth, (req, res) => {
    try {
      const appSettings = getAppSettings();
      const body = req.body || {};
      if (body.staleDaysThreshold !== undefined) {
        const days = parseInt(body.staleDaysThreshold, 10);
        if (!Number.isInteger(days) || days < 1 || days > 365) {
          return res.status(400).json({ success: false, error: 'Umbral de inactividad invalido (1..365 dias).' });
        }
        appSettings.staleDaysThreshold = days;
      }
      if (body.defaultRefreshMs !== undefined) {
        const ms = parseInt(body.defaultRefreshMs, 10);
        if (!Number.isInteger(ms) || ms < 2000 || ms > 1800000) {
          return res.status(400).json({ success: false, error: 'Intervalo de refresco invalido.' });
        }
        appSettings.defaultRefreshMs = ms;
      }
      if (body.includeAnyServiceDefault !== undefined) {
        appSettings.includeAnyServiceDefault = Boolean(body.includeAnyServiceDefault);
      }
      saveSettingsToDisk();
      res.json({ success: true, settings: appSettings });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error interno al guardar ajustes.' });
    }
  });

  router.get('/vm/metrics', (req, res) => {
    res.json({ success: true, ...getVmMetrics() });
  });

  return router;
}

module.exports = { createSystemRouter };
