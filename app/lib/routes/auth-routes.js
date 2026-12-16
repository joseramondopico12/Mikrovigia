'use strict';

const express = require('express');
const crypto = require('crypto');
const { auditLog } = require('../security');
const { VALID_API_SCOPES, hashApiKey } = require('../middleware/auth');
const { authenticateActiveDirectory } = require('../ldap-client');
const {
  FULL_ADMIN_VISIBILITY,
  resolveAdUserAuthorization,
  getEffectiveUserPolicy,
} = require('../access-control');

function createAuthRouter({
  authCtx,
  verifyAdminPassword,
  localAdminUsername = 'admin',
  getAccessConfig = () => null,
  authenticateAdImpl = authenticateActiveDirectory,
  getApiTokensCollection,
}) {
  const router = express.Router();
  const {
    requireSessionAuth,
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

  const cleanLocalAdmin = String(localAdminUsername || 'admin').trim().toLowerCase() || 'admin';

  router.get('/auth/info', (req, res) => {
    const cfg = getAccessConfig();
    const adEnabled = Boolean(cfg?.ad?.enabled);
    res.json({
      success: true,
      adEnabled,
      domain: adEnabled ? String(cfg?.ad?.domain || '') : '',
    });
  });

  router.get('/auth/me', requireSessionAuth, (req, res) => {
    const cfg = getAccessConfig();
    const effective = getEffectiveUserPolicy(req.auth.user, cfg);
    if (!effective || effective.revokedByPolicy) {
      return res.status(403).json({
        success: false,
        authenticated: false,
        error: 'Tu acceso ha sido revocado por la politica de grupos.',
      });
    }
    res.json({
      success: true,
      authenticated: true,
      user: effective,
    });
  });

  router.post('/login', async (req, res) => {
    const clientIp = req.ip || req.socket?.remoteAddress || '127.0.0.1';
    const limit = checkLoginRateLimit(clientIp);
    if (!limit.allowed) {
      auditLog('login_lockout', { ip: clientIp });
      return res.status(429).json({ success: false, error: limit.error });
    }

    const { username, password } = req.body || {};
    const rawUser = typeof username === 'string' ? username.trim() : '';
    const normUser = rawUser.toLowerCase();
    const isLocalAdminCandidate = !rawUser || normUser === cleanLocalAdmin;

    // 1. Local Admin authentication
    if (isLocalAdminCandidate) {
      if (verifyAdminPassword(password)) {
        if (typeof clearFailedLogins === 'function') {
          clearFailedLogins(clientIp);
        } else {
          loginAttemptsMap.delete(clientIp);
        }
        const adminUser = {
          username: cleanLocalAdmin,
          displayName: 'Administrador Local',
          role: 'admin',
          authSource: 'local',
          allowedRouters: ['*'],
          connectionFilters: [],
          visibility: { ...FULL_ADMIN_VISIBILITY },
        };
        const sessionToken = issueSessionToken(adminUser);
        setSessionCookie(req, res, sessionToken);
        auditLog('login_success', { ip: clientIp, username: cleanLocalAdmin, authSource: 'local', role: 'admin' });
        return res.json({ success: true, user: adminUser });
      }
      // If username was explicitly local admin (or blank), do not fall back to AD
      recordFailedLogin(clientIp);
      auditLog('login_failed', { ip: clientIp, username: rawUser || cleanLocalAdmin, authSource: 'local' });
      return res.status(401).json({ success: false, error: 'Usuario o contrasena incorrectos.' });
    }

    // 2. Active Directory authentication
    const cfg = getAccessConfig();
    if (!cfg?.ad?.enabled) {
      recordFailedLogin(clientIp);
      auditLog('login_failed', { ip: clientIp, username: rawUser, reason: 'ad_disabled' });
      return res.status(401).json({ success: false, error: 'Usuario o contrasena incorrectos.' });
    }

    if (typeof password !== 'string' || !password) {
      recordFailedLogin(clientIp);
      return res.status(401).json({ success: false, error: 'Usuario o contrasena incorrectos.' });
    }

    try {
      const adResult = await authenticateAdImpl({ config: cfg, username: rawUser, password });
      const adUser = adResult.user;
      const authz = resolveAdUserAuthorization(adUser, cfg);

      if (!authz.authorized) {
        auditLog('login_ad_denied', {
          ip: clientIp,
          username: adUser.username,
          upn: adUser.upn,
          groupsCount: (adUser.groups || []).length,
        });
        return res.status(403).json({ success: false, error: authz.error });
      }

      if (typeof clearFailedLogins === 'function') {
        clearFailedLogins(clientIp);
      } else {
        loginAttemptsMap.delete(clientIp);
      }

      const sessionUser = {
        username: adUser.username,
        upn: adUser.upn,
        displayName: adUser.displayName || adUser.username,
        role: authz.role,
        authSource: 'ad',
        matchedGroups: authz.matchedGroups,
        matchedRuleNames: authz.matchedRuleNames,
        allowedRouters: authz.allowedRouters,
        connectionFilters: authz.connectionFilters,
        cardTitleField: authz.cardTitleField || 'name',
        visibility: authz.visibility,
      };
      const sessionToken = issueSessionToken(sessionUser);
      setSessionCookie(req, res, sessionToken);
      auditLog('login_success', {
        ip: clientIp,
        username: sessionUser.username,
        authSource: 'ad',
        role: sessionUser.role,
        rules: sessionUser.matchedRuleNames,
      });
      return res.json({ success: true, user: sessionUser });
    } catch (err) {
      recordFailedLogin(clientIp);
      auditLog('login_failed', { ip: clientIp, username: rawUser, authSource: 'ad', error: err.message });
      return res.status(401).json({ success: false, error: 'Credenciales de Active Directory invalidas o DC inaccesible.' });
    }
  });

  router.post('/logout', requireSessionAuth, (req, res) => {
    const allSessions = Boolean(req.body?.allSessions || req.query?.all === 'true');
    const clientIp = req.ip || req.socket?.remoteAddress || '127.0.0.1';
    if (allSessions) {
      if (req.auth?.role !== 'admin') {
        return res.status(403).json({ success: false, error: 'Solo un administrador puede cerrar todas las sesiones.' });
      }
      revokeAllSessions();
      clearSessionCookie(req, res);
      auditLog('logout_all', { ip: clientIp });
      return res.json({ success: true, allSessions: true, message: 'Todas las sesiones cerradas.' });
    }
    const token = extractAuthToken(req);
    revokeSession(token);
    clearSessionCookie(req, res);
    auditLog('logout', { ip: clientIp, username: req.auth?.user?.username || 'unknown' });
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
      const requestedScopes = Array.isArray(scopes) ? scopes.filter((s) => VALID_API_SCOPES.has(s)) : [];
      const finalScopes = requestedScopes.length > 0 ? [...new Set(requestedScopes)] : ['read:stats'];

      const rawKey = `mv_${crypto.randomBytes(32).toString('hex')}`;
      const tokenHash = hashApiKey(rawKey);
      const prefix = rawKey.slice(0, 10);
      const now = new Date();
      const days = Number(expiresInDays);
      const expiresAt = Number.isFinite(days) && days > 0 ? new Date(now.getTime() + days * 86400000) : null;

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
