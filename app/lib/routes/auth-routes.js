'use strict';

const express = require('express');
const crypto = require('crypto');
const { auditLog } = require('../security');
const { VALID_API_SCOPES, hashApiKey, createRateLimiter } = require('../middleware/auth');

function createAuthRouter({
  authCtx,
  verifyAdminPassword,
  getApiTokensCollection,
  globalLoginLimit = { windowMs: 15 * 60 * 1000, max: 120 },
}) {
  const router = express.Router();
  const globalLoginLimiter = createRateLimiter({
    windowMs: globalLoginLimit.windowMs,
    max: globalLoginLimit.max,
    message: 'Demasiados intentos globales de acceso. Intentalo mas tarde.',
    keyGenerator: () => 'global_login',
  });
  const {
    requireAdminAuth,
    checkLoginRateLimit,
    recordFailedLogin,
    clearFailedLogins,
    loginAttemptsMap,
    issueSessionToken,
    setSessionCookie,
    clearSessionCookie,
    extractAuthToken,
    revokeSession,
    revokeAllSessions,
  } = authCtx;

  router.get('/auth/me', requireAdminAuth, (req, res) => {
    res.json({ success: true, authenticated: true });
  });

  router.post('/login', globalLoginLimiter, (req, res) => {
    const clientIp = req.ip || req.socket?.remoteAddress || '127.0.0.1';
    const limit = checkLoginRateLimit(clientIp);
    if (!limit.allowed) {
      auditLog('login_lockout', { ip: clientIp });
      return res.status(429).json({ success: false, error: limit.error });
    }

    const { password } = req.body || {};
    if (verifyAdminPassword(password)) {
      if (typeof clearFailedLogins === 'function') {
        clearFailedLogins(clientIp);
      } else {
        loginAttemptsMap.delete(clientIp);
      }
      const sessionToken = issueSessionToken();
      setSessionCookie(req, res, sessionToken);
      auditLog('login_success', { ip: clientIp });
      return res.json({ success: true });
    }

    recordFailedLogin(clientIp);
    auditLog('login_failed', { ip: clientIp });
    return res.status(401).json({ success: false, error: 'Contrasena incorrecta.' });
  });

  router.post('/logout', requireAdminAuth, (req, res) => {
    const allSessions = Boolean(req.body?.allSessions || req.query?.all === 'true');
    const clientIp = req.ip || req.socket?.remoteAddress || '127.0.0.1';
    if (allSessions) {
      revokeAllSessions();
      clearSessionCookie(req, res);
      auditLog('logout_all', { ip: clientIp });
      return res.json({ success: true, allSessions: true, message: 'Todas las sesiones cerradas.' });
    }
    const token = extractAuthToken(req);
    revokeSession(token);
    clearSessionCookie(req, res);
    auditLog('logout', { ip: clientIp });
    return res.json({ success: true, message: 'Sesion cerrada.' });
  });

  router.get('/tokens', requireAdminAuth, async (req, res) => {
    const apiTokensCollection = getApiTokensCollection();
    if (!apiTokensCollection) {
      return res.status(503).json({ success: false, error: 'Base de datos no disponible.' });
    }
    try {
      const tokens = await apiTokensCollection
        .find({}, { projection: { tokenHash: 0 } })
        .sort({ createdAt: -1 })
        .toArray();
      res.json({ success: true, tokens });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error al listar tokens.' });
    }
  });

  router.post('/tokens', requireAdminAuth, async (req, res) => {
    const apiTokensCollection = getApiTokensCollection();
    if (!apiTokensCollection) {
      return res.status(503).json({ success: false, error: 'Base de datos no disponible.' });
    }
    try {
      const { name, scopes, expiresInDays } = req.body || {};
      const cleanName = String(name || '').trim().slice(0, 64);
      if (!cleanName) {
        return res.status(400).json({ success: false, error: 'El nombre del token es obligatorio.' });
      }
      let finalScopes = ['read:stats'];
      if (scopes !== undefined) {
        if (!Array.isArray(scopes) || scopes.length === 0) {
          return res.status(400).json({ success: false, error: 'Debes indicar al menos un scope valido.' });
        }
        const invalidScopes = scopes.filter((s) => typeof s !== 'string' || !VALID_API_SCOPES.has(s));
        if (invalidScopes.length > 0) {
          return res.status(400).json({
            success: false,
            error: `Scopes invalidos: ${invalidScopes.map((s) => String(s)).join(', ')}`,
          });
        }
        finalScopes = [...new Set(scopes)];
      }

      let days = 0;
      if (expiresInDays !== undefined && expiresInDays !== null && expiresInDays !== '') {
        days = Number(expiresInDays);
        if (!Number.isFinite(days) || days < 0 || days > 3650) {
          return res.status(400).json({
            success: false,
            error: 'El parametro "expiresInDays" debe ser un numero entre 0 y 3650.',
          });
        }
      }

      const rawKey = `mv_${crypto.randomBytes(32).toString('hex')}`;
      const tokenHash = hashApiKey(rawKey);
      const prefix = rawKey.slice(0, 10);
      const now = new Date();
      const expiresAt = days > 0 ? new Date(now.getTime() + days * 86400000) : null;

      const doc = {
        id: crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(16).toString('hex'),
        name: cleanName,
        prefix,
        tokenHash,
        scopes: finalScopes,
        createdAt: now,
        expiresAt,
        lastUsedAt: null,
      };
      await apiTokensCollection.insertOne(doc);
      auditLog('token_created', { id: doc.id, name: doc.name, scopes: doc.scopes });

      res.status(201).json({
        success: true,
        token: rawKey,
        meta: {
          id: doc.id,
          name: doc.name,
          prefix: doc.prefix,
          scopes: doc.scopes,
          createdAt: doc.createdAt,
          expiresAt: doc.expiresAt,
        },
      });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error al crear el token.' });
    }
  });

  router.delete('/tokens/:id', requireAdminAuth, async (req, res) => {
    const apiTokensCollection = getApiTokensCollection();
    if (!apiTokensCollection) {
      return res.status(503).json({ success: false, error: 'Base de datos no disponible.' });
    }
    try {
      const result = await apiTokensCollection.deleteOne({ id: String(req.params.id) });
      if (result.deletedCount === 0) {
        return res.status(404).json({ success: false, error: 'Token no encontrado.' });
      }
      auditLog('token_revoked', { id: String(req.params.id) });
      res.json({ success: true });
    } catch (_) {
      res.status(500).json({ success: false, error: 'Error al revocar el token.' });
    }
  });

  return router;
}

module.exports = { createAuthRouter };
