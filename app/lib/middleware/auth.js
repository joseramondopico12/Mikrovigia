'use strict';

const crypto = require('crypto');
const WebSocket = require('ws');
const { auditLog } = require('../security');

const { FULL_ADMIN_VISIBILITY } = require('../access-control');

const VALID_API_SCOPES = new Set(['read:stats', 'read:logs', 'read:settings', 'read:network']);

function defaultAdminSessionUser(username = 'admin') {
  return {
    username,
    displayName: 'Administrador Local',
    role: 'admin',
    authSource: 'local',
    allowedRouters: ['*'],
    connectionFilters: [],
    visibility: { ...FULL_ADMIN_VISIBILITY },
  };
}

function hashApiKey(rawKey) {
  return crypto.createHash('sha256').update(String(rawKey)).digest('hex');
}

function extractApiKey(req) {
  const xApiKey = req.headers['x-api-key'];
  if (xApiKey) return String(xApiKey).trim();
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer mv_')) {
    return authHeader.slice(7).trim();
  }
  return null;
}

function parseCookieHeader(cookieHeader) {
  const cookies = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try { cookies[k] = decodeURIComponent(v); } catch (_) { cookies[k] = v; }
    }
  }
  return cookies;
}

function isSecureRequest(req) {
  return Boolean(req.secure || String(req.headers['x-forwarded-proto'] || '').toLowerCase() === 'https');
}

function extractAuthToken(req) {
  const cookies = parseCookieHeader(req.headers['cookie']);
  if (cookies.mikrovigia_session) return cookies.mikrovigia_session;
  const authHeader = req.headers['authorization'];
  if (authHeader) {
    return authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : authHeader.trim();
  }
  if (req.headers['x-auth-token']) {
    return String(req.headers['x-auth-token']).trim();
  }
  return null;
}

function getRequiredScopeForRequest(req) {
  if (req.method !== 'GET') return 'admin';
  const reqPath = req.path || '';
  if (reqPath.startsWith('/tokens') || reqPath === '/auth/me') return 'admin';
  if (
    reqPath === '/vm/metrics' ||
    reqPath === '/mikrotik/snapshot' ||
    reqPath === '/mikrotik/fleet' ||
    reqPath === '/ovpn/snapshot' ||
    reqPath === '/ovpn/compare' ||
    reqPath === '/ovpn/metrics-history' ||
    reqPath === '/ovpn/export.csv' ||
    reqPath === '/health/deep'
  ) {
    return 'read:stats';
  }
  if (
    reqPath === '/ovpn/events' ||
    (reqPath.startsWith('/ovpn/connections/') && reqPath.endsWith('/history'))
  ) {
    return 'read:logs';
  }
  if (reqPath === '/settings' || reqPath === '/mikrotik/config' || reqPath === '/mikrotik/routers') {
    return 'read:settings';
  }
  return 'admin';
}

function redactSnapshotForStatsScope(snap, auth) {
  if (!snap || !auth || auth.type !== 'api_key') return snap;
  if (Array.isArray(auth.scopes) && auth.scopes.includes('read:network')) return snap;
  const redactConn = (c) => ({
    ...c,
    callerId: c.callerId ? '[REDACTED]' : '',
    remoteAddress: c.remoteAddress ? '[REDACTED]' : '',
    localAddress: c.localAddress ? '[REDACTED]' : '',
    connectTo: c.connectTo ? '[REDACTED]' : '',
  });
  return {
    ...snap,
    ovpnConnections: Array.isArray(snap.ovpnConnections) ? snap.ovpnConnections.map(redactConn) : [],
    all: Array.isArray(snap.all) ? snap.all.map(redactConn) : snap.all,
    online: Array.isArray(snap.online) ? snap.online.map(redactConn) : snap.online,
    offline: Array.isArray(snap.offline) ? snap.offline.map(redactConn) : snap.offline,
    disabled: Array.isArray(snap.disabled) ? snap.disabled.map(redactConn) : snap.disabled,
  };
}

function sanitizeNetworkError(err) {
  const msg = String(err?.message || 'Error de conexion con el router.');
  if (msg.includes('Por seguridad') || msg.includes('bloqueado') || msg.includes('bloqueada') || msg.includes('MIKROTIK_ALLOWED_CIDRS')) {
    return msg;
  }
  if (/ECONNREFUSED|ENOTFOUND|ETIMEDOUT|EHOSTUNREACH|ECONNRESET|timeout/i.test(msg)) {
    return 'No se pudo conectar al router (timeout o destino inaccesible).';
  }
  if (/TLS|certificate|Huella|fingerprint|SSL/i.test(msg)) {
    return 'Error de verificacion TLS con el router. Revisa el modo TLS, huella o certificado CA.';
  }
  if (/invalid user|authentication|cannot log in|MD5/i.test(msg)) {
    return 'Error de autenticacion en RouterOS (usuario o contrasena incorrectos).';
  }
  return 'Error de conexion con el router.';
}

function createRateLimiter({ windowMs = 60000, max = 30, message = 'Demasiadas peticiones. Intentalo mas tarde.' } = {}) {
  const hits = new Map();
  return function rateLimiter(req, res, next) {
    const key = req.auth?.id || req.ip || req.socket?.remoteAddress || '127.0.0.1';
    const now = Date.now();
    const rec = hits.get(key);
    if (!rec || now - rec.start >= windowMs) {
      if (hits.size > 5000) hits.clear();
      hits.set(key, { start: now, count: 1 });
      return next();
    }
    rec.count += 1;
    if (rec.count > max) {
      return res.status(429).json({ success: false, ok: false, error: message });
    }
    return next();
  };
}

function createAuthContext({
  allowedOrigins = [],
  getWss = () => null,
  getApiTokensCollection = () => null,
  getSessionsCollection = () => null,
  getLoginAttemptsCollection = () => null,
} = {}) {
  const activeTokens = new Map();
  const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
  const MAX_ACTIVE_SESSIONS = 50;

  const loginAttemptsMap = new Map();
  const MAX_LOGIN_ATTEMPTS = 5;
  const LOCKOUT_MS = 60 * 1000;
  const MAX_LOCKOUT_MS = 30 * 60 * 1000;
  const LOCKOUT_RECORD_TTL_MS = 24 * 60 * 60 * 1000;
  const MAX_LOGIN_ATTEMPTS_MAP_SIZE = 10000;

  const apiKeyFailMap = new Map();

  const tokenCleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [t, entry] of activeTokens.entries()) {
      const exp = typeof entry === 'number' ? entry : entry?.expiresAt;
      if (!exp || now > exp) activeTokens.delete(t);
    }
    for (const [ip, rec] of loginAttemptsMap.entries()) {
      if (now - (rec.lastAttempt || rec.firstAttempt) > LOCKOUT_RECORD_TTL_MS) {
        loginAttemptsMap.delete(ip);
      }
    }
    for (const [ip, rec] of apiKeyFailMap.entries()) {
      if (now - rec.start >= 60000) apiKeyFailMap.delete(ip);
    }
  }, 5 * 60 * 1000);
  tokenCleanupTimer.unref();

  function getSessionUser(token) {
    if (!token || typeof token !== 'string') return null;
    const tokenHash = hashApiKey(token);
    const entry = activeTokens.get(tokenHash);
    if (!entry) return null;
    const expiresAt = typeof entry === 'number' ? entry : entry.expiresAt;
    if (!expiresAt || Date.now() > expiresAt) {
      activeTokens.delete(tokenHash);
      const sessionsCol = getSessionsCollection();
      if (sessionsCol) sessionsCol.deleteOne({ _id: tokenHash }).catch(() => {});
      return null;
    }
    return (typeof entry === 'object' && entry.user) ? entry.user : defaultAdminSessionUser();
  }

  function isValidToken(token) {
    return Boolean(getSessionUser(token));
  }

  function setSessionCookie(req, res, token) {
    const parts = [
      `mikrovigia_session=${encodeURIComponent(token)}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Strict',
      `Max-Age=${Math.floor(TOKEN_TTL_MS / 1000)}`,
    ];
    if (isSecureRequest(req)) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
  }

  function clearSessionCookie(req, res) {
    const parts = [
      'mikrovigia_session=',
      'Path=/',
      'HttpOnly',
      'SameSite=Strict',
      'Max-Age=0',
    ];
    if (isSecureRequest(req)) parts.push('Secure');
    res.setHeader('Set-Cookie', parts.join('; '));
  }

  function checkLoginRateLimit(ip) {
    const now = Date.now();
    const record = loginAttemptsMap.get(ip);
    if (!record) return { allowed: true };
    if (record.lockedUntil && now < record.lockedUntil) {
      const remaining = Math.ceil((record.lockedUntil - now) / 1000);
      return { allowed: false, error: `Demasiados intentos fallidos. Intentalo de nuevo en ${remaining}s.` };
    }
    if (record.lockedUntil && now >= record.lockedUntil) {
      record.lockedUntil = null;
      record.firstAttempt = now;
      return { allowed: true };
    }
    if (now - (record.lastAttempt || record.firstAttempt) > LOCKOUT_RECORD_TTL_MS) {
      loginAttemptsMap.delete(ip);
      return { allowed: true };
    }
    return { allowed: true };
  }

  function recordFailedLogin(ip) {
    const now = Date.now();
    const loginAttemptsCol = getLoginAttemptsCollection();
    if (!loginAttemptsMap.has(ip) && loginAttemptsMap.size >= MAX_LOGIN_ATTEMPTS_MAP_SIZE) {
      const oldestKey = loginAttemptsMap.keys().next().value;
      if (oldestKey) loginAttemptsMap.delete(oldestKey);
    }
    const record = loginAttemptsMap.get(ip) || { count: 0, firstAttempt: now, lastAttempt: now, lockedUntil: null, lockouts: 0 };
    record.count += 1;
    record.lastAttempt = now;
    if (record.count >= MAX_LOGIN_ATTEMPTS) {
      record.lockouts = (record.lockouts || 0) + 1;
      const backoff = Math.min(LOCKOUT_MS * Math.pow(2, record.lockouts - 1), MAX_LOCKOUT_MS);
      record.lockedUntil = now + backoff;
      record.count = 0;
    }
    loginAttemptsMap.set(ip, record);
    if (loginAttemptsCol) {
      loginAttemptsCol.updateOne(
        { _id: ip },
        { $set: { ...record, updatedAt: new Date(now) } },
        { upsert: true }
      ).catch(() => {});
    }
  }

  function clearFailedLogins(ip) {
    loginAttemptsMap.delete(ip);
    const loginAttemptsCol = getLoginAttemptsCollection();
    if (loginAttemptsCol) {
      loginAttemptsCol.deleteOne({ _id: ip }).catch(() => {});
    }
  }

  function issueSessionToken(user = null) {
    const now = Date.now();
    const sessionsCol = getSessionsCollection();
    for (const [t, entry] of activeTokens.entries()) {
      const exp = typeof entry === 'number' ? entry : entry?.expiresAt;
      if (!exp || now > exp) activeTokens.delete(t);
    }
    while (activeTokens.size >= MAX_ACTIVE_SESSIONS) {
      const oldestHash = activeTokens.keys().next().value;
      if (!oldestHash) break;
      activeTokens.delete(oldestHash);
      if (sessionsCol) sessionsCol.deleteOne({ _id: oldestHash }).catch(() => {});
    }
    const sessionUser = (user && typeof user === 'object') ? user : defaultAdminSessionUser();
    const sessionToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = hashApiKey(sessionToken);
    const expiresAt = now + TOKEN_TTL_MS;
    activeTokens.set(tokenHash, { expiresAt, user: sessionUser });
    if (sessionsCol) {
      sessionsCol.updateOne(
        { _id: tokenHash },
        { $set: { tokenHash, user: sessionUser, createdAt: new Date(now), expiresAt: new Date(expiresAt) } },
        { upsert: true }
      ).catch(() => {});
    }
    return sessionToken;
  }

  function revokeSession(token) {
    if (!token) return;
    const tokenHash = hashApiKey(token);
    activeTokens.delete(tokenHash);
    const sessionsCol = getSessionsCollection();
    if (sessionsCol) {
      sessionsCol.deleteOne({ _id: tokenHash }).catch(() => {});
    }
    const wss = getWss();
    if (wss && wss.clients) {
      wss.clients.forEach((client) => {
        if (client.sessionToken === token) {
          try {
            if (client.readyState === WebSocket.OPEN) {
              client.send(JSON.stringify({ type: 'auth_error', message: 'Sesion cerrada' }));
            }
            client.close(4001, 'Session revoked');
          } catch (_) {}
        }
      });
    }
  }

  function revokeAllSessions() {
    activeTokens.clear();
    const sessionsCol = getSessionsCollection();
    if (sessionsCol) {
      sessionsCol.deleteMany({}).catch(() => {});
    }
    const wss = getWss();
    if (wss && wss.clients) {
      wss.clients.forEach((client) => {
        try {
          if (client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify({ type: 'auth_error', message: 'Todas las sesiones cerradas' }));
          }
          client.close(4001, 'All sessions revoked');
        } catch (_) {}
      });
    }
  }

  async function hydrateFromDb() {
    const now = Date.now();
    const sessionsCol = getSessionsCollection();
    if (sessionsCol) {
      try {
        const docs = await sessionsCol
          .find({ expiresAt: { $gt: new Date(now) } })
          .sort({ expiresAt: 1 })
          .limit(MAX_ACTIVE_SESSIONS)
          .toArray();
        for (const doc of docs) {
          const hash = doc.tokenHash || doc._id;
          const exp = new Date(doc.expiresAt).getTime();
          if (hash && Number.isFinite(exp) && exp > now) {
            activeTokens.set(hash, {
              expiresAt: exp,
              user: (doc.user && typeof doc.user === 'object') ? doc.user : defaultAdminSessionUser(),
            });
          }
        }
      } catch (_) {}
    }

    const loginAttemptsCol = getLoginAttemptsCollection();
    if (loginAttemptsCol) {
      try {
        const docs = await loginAttemptsCol.find({}).limit(MAX_LOGIN_ATTEMPTS_MAP_SIZE).toArray();
        for (const doc of docs) {
          const ip = doc._id;
          const lastAttempt = doc.lastAttempt || doc.firstAttempt || now;
          if (ip && now - lastAttempt <= LOCKOUT_RECORD_TTL_MS && !loginAttemptsMap.has(ip)) {
            loginAttemptsMap.set(ip, {
              count: doc.count || 0,
              firstAttempt: doc.firstAttempt || now,
              lastAttempt,
              lockedUntil: doc.lockedUntil || null,
              lockouts: doc.lockouts || 0,
            });
          }
        }
      } catch (_) {}
    }
  }

  function requireSessionAuth(req, res, next) {
    const token = extractAuthToken(req);
    const user = getSessionUser(token);
    if (!user) {
      return res.status(401).json({ success: false, error: 'Autenticacion requerida.' });
    }
    req.auth = { type: 'session', role: user.role, user };
    next();
  }

  function requireAdminAuth(req, res, next) {
    const token = extractAuthToken(req);
    const user = getSessionUser(token);
    if (!user) {
      return res.status(401).json({ success: false, error: 'Autenticacion requerida.' });
    }
    if (user.role !== 'admin') {
      return res.status(403).json({ success: false, error: 'Se requiere rol de administrador.' });
    }
    req.auth = { type: 'session', role: 'admin', user };
    next();
  }

  function isTrustedRequestOrigin(req) {
    const origin = req.headers.origin;
    if (origin) {
      if (allowedOrigins.length > 0 && allowedOrigins.includes(origin)) return true;
      try {
        const u = new URL(origin);
        const reqHost = (req.headers.host || '').split(',')[0].trim();
        if (reqHost && u.host === reqHost) return true;
      } catch (_) {}
      return false;
    }
    const secFetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
    if (secFetchSite) {
      return secFetchSite === 'same-origin' || secFetchSite === 'none';
    }
    return true;
  }

  function csrfMiddleware(req, res, next) {
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS' || req.path === '/login') {
      return next();
    }
    const cookies = parseCookieHeader(req.headers['cookie']);
    const hasSessionCookie = Boolean(cookies.mikrovigia_session);
    const hasExplicitHeaderAuth = Boolean(req.headers['x-api-key'] || req.headers['authorization'] || req.headers['x-auth-token']);
    if (hasSessionCookie && !hasExplicitHeaderAuth && !isTrustedRequestOrigin(req)) {
      return res.status(403).json({ success: false, error: 'Origen no permitido para esta operacion.' });
    }
    next();
  }

  function checkApiKeyFailLimit(ip) {
    const now = Date.now();
    const rec = apiKeyFailMap.get(ip);
    if (!rec || now - rec.start >= 60000) return true;
    return rec.count < 10;
  }

  function recordApiKeyFail(ip) {
    const now = Date.now();
    const rec = apiKeyFailMap.get(ip);
    if (!rec || now - rec.start >= 60000) {
      if (apiKeyFailMap.size > 5000) apiKeyFailMap.clear();
      apiKeyFailMap.set(ip, { start: now, count: 1 });
    } else {
      rec.count += 1;
    }
  }

  async function apiAuthMiddleware(req, res, next) {
    if (
      req.path === '/health' ||
      req.path === '/tls-ask' ||
      req.path === '/login' ||
      req.path === '/logout' ||
      req.path === '/auth/me' ||
      req.path === '/auth/info'
    ) {
      return next();
    }
    const token = extractAuthToken(req);
    const user = getSessionUser(token);
    if (user) {
      req.auth = { type: 'session', role: user.role, user };
      return next();
    }

    const apiKey = extractApiKey(req);
    const apiTokensCollection = getApiTokensCollection();
    if (apiKey && apiKey.startsWith('mv_') && apiTokensCollection) {
      const clientIp = req.ip || req.socket?.remoteAddress || '127.0.0.1';
      if (!checkApiKeyFailLimit(clientIp)) {
        auditLog('api_key_rate_limited', { ip: clientIp });
        return res.status(429).json({ success: false, error: 'Demasiados intentos de API Key fallidos.' });
      }
      try {
        const tokenHash = hashApiKey(apiKey);
        const doc = await apiTokensCollection.findOne({ tokenHash, revoked: { $ne: true } });
        if (doc && (!doc.expiresAt || new Date(doc.expiresAt) > new Date())) {
          const requiredScope = getRequiredScopeForRequest(req);
          if (requiredScope === 'admin' || !Array.isArray(doc.scopes) || !doc.scopes.includes(requiredScope)) {
            return res.status(403).json({ success: false, error: 'Permisos insuficientes para este endpoint.' });
          }
          apiTokensCollection.updateOne({ _id: doc._id }, { $set: { lastUsedAt: new Date() } }).catch(() => {});
          req.auth = { type: 'api_key', id: doc.id, name: doc.name, scopes: doc.scopes };
          return next();
        }
        recordApiKeyFail(clientIp);
        auditLog('api_key_invalid', { ip: clientIp });
      } catch (_) {
        // Fall through to 401
      }
    }

    return res.status(401).json({ success: false, error: 'No autorizado.' });
  }

  return {
    activeTokens,
    loginAttemptsMap,
    tokenCleanupTimer,
    getSessionUser,
    isValidToken,
    setSessionCookie,
    clearSessionCookie,
    extractAuthToken,
    checkLoginRateLimit,
    recordFailedLogin,
    clearFailedLogins,
    issueSessionToken,
    revokeSession,
    revokeAllSessions,
    hydrateFromDb,
    requireSessionAuth,
    requireAdminAuth,
    csrfMiddleware,
    apiAuthMiddleware,
    stopTimers: () => clearInterval(tokenCleanupTimer),
  };
}

module.exports = {
  VALID_API_SCOPES,
  hashApiKey,
  extractApiKey,
  redactSnapshotForStatsScope,
  sanitizeNetworkError,
  createRateLimiter,
  createAuthContext,
};
