'use strict';

const express = require('express');
const { auditLog, encryptSecret } = require('../security');
const { createRateLimiter } = require('../middleware/auth');
const {
  authenticateActiveDirectory,
  testActiveDirectoryConnection,
} = require('../ldap-client');
const {
  sanitizeAccessConfigForClient,
  validateAndMergeAccessConfig,
  resolveAdUserAuthorization,
} = require('../access-control');

function createAccessRouter({
  authCtx,
  mikrotikManager,
  getAccessConfig,
  setAccessConfig,
  getAccessConfigCollection,
  broadcastWs,
  testAdImpl = testActiveDirectoryConnection,
  authenticateAdImpl = authenticateActiveDirectory,
}) {
  const router = express.Router();
  const { requireAdminAuth } = authCtx;
  const adTestLimiter = createRateLimiter({
    windowMs: 60000,
    max: 15,
    message: 'Demasiadas pruebas de Active Directory. Espera un minuto.',
  });

  router.get('/access/config', requireAdminAuth, (req, res) => {
    const cfg = getAccessConfig();
    res.json({
      success: true,
      config: sanitizeAccessConfigForClient(cfg),
      routers: mikrotikManager.listRouters().map((r) => ({
        id: r.id,
        displayName: r.displayName,
        status: r.status,
      })),
    });
  });

  router.put('/access/config', requireAdminAuth, async (req, res) => {
    try {
      const current = getAccessConfig();
      const nextCfg = validateAndMergeAccessConfig(current, req.body || {});
      setAccessConfig(nextCfg);

      const col = getAccessConfigCollection();
      if (col) {
        const dbDoc = {
          _id: 'default',
          ad: {
            ...nextCfg.ad,
            bindPassword: nextCfg.ad.bindPassword
              ? encryptSecret(nextCfg.ad.bindPassword, 'ad-bind')
              : '',
          },
          rules: nextCfg.rules,
          updatedAt: new Date(),
        };
        await col.updateOne({ _id: 'default' }, { $set: dbDoc }, { upsert: true });
      }

      auditLog('access_policy_updated', {
        adEnabled: nextCfg.ad.enabled,
        rulesCount: nextCfg.rules.length,
        adminGroupsCount: nextCfg.ad.adminGroups.length,
        by: req.auth?.user?.username || 'admin',
      });

      if (typeof broadcastWs === 'function') {
        broadcastWs({ type: 'access_policy_updated' });
      }

      res.json({
        success: true,
        config: sanitizeAccessConfigForClient(nextCfg),
      });
    } catch (err) {
      res.status(400).json({ success: false, error: err.message });
    }
  });

  router.post('/access/ad/test', requireAdminAuth, adTestLimiter, async (req, res) => {
    try {
      const current = getAccessConfig();
      const merged = validateAndMergeAccessConfig(current, { ad: req.body?.ad || req.body || {} });
      const result = await testAdImpl(merged);
      res.json({ success: true, ...result });
    } catch (err) {
      res.status(400).json({ success: false, error: err.message });
    }
  });

  router.post('/access/ad/test-user', requireAdminAuth, adTestLimiter, async (req, res) => {
    try {
      const body = req.body || {};
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      if (!username || !password) {
        return res.status(400).json({ success: false, error: 'Introduce usuario y contrasena para probar.' });
      }
      const current = getAccessConfig();
      const merged = body.ad ? validateAndMergeAccessConfig(current, { ad: body.ad, rules: body.rules }) : current;
      const adResult = await authenticateAdImpl({ config: merged, username, password });
      const authz = resolveAdUserAuthorization(adResult.user, merged);
      res.json({
        success: true,
        user: adResult.user,
        authorization: authz,
      });
    } catch (err) {
      res.status(400).json({ success: false, error: err.message });
    }
  });

  return router;
}

module.exports = { createAccessRouter };
