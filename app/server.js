const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const crypto = require('crypto');
const { MongoClient } = require('mongodb');
const { version: APP_VERSION } = require('./package.json');
const MikroTikManager = require('./lib/mikrotik-manager');
const { getVmMetrics } = require('./lib/vm-metrics');

const mikrotikManager = new MikroTikManager();
const ENV_FALLBACK_ROUTER = process.env.MIKROTIK_HOST
  ? {
      id: 'default',
      name: '',
      host: process.env.MIKROTIK_HOST || '',
      port: Number(process.env.MIKROTIK_PORT) || 8728,
      user: process.env.MIKROTIK_USER || 'admin',
      password: process.env.MIKROTIK_PASSWORD || '',
      useTls: String(process.env.MIKROTIK_TLS || 'false').toLowerCase() === 'true',
      wanInterfaces: process.env.MIKROTIK_WAN_INTERFACES || 'ether1,pppoe-out1',
      monitoredInterfaces: process.env.MIKROTIK_MONITORED_INTERFACES || '',
      pollIntervalMs: Number(process.env.MIKROTIK_POLL_MS) || 5000,
      enabled: true,
    }
  : null;
const {
  isPrivateOrReservedIpv4,
  parseSyslogLine
} = require('./lib/parser');

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
const server = http.createServer(app);
const wss = new WebSocket.Server({ server, path: '/ws/logs', maxPayload: 64 * 1024 });

const PORT = process.env.PORT || 8080;
const DATA_DIR = process.env.DATA_DIR || '/app/data';
const MONGO_URL = process.env.MONGO_URL || 'mongodb://mikrovigia-db:27017/mikrovigia';
const SETTINGS_FILE = path.join(DATA_DIR, 'mikrovigia-settings.json');

const DEFAULT_HOME_LAT = Number.isFinite(parseFloat(process.env.HOME_LAT)) ? parseFloat(process.env.HOME_LAT) : 40.4168;
const DEFAULT_HOME_LNG = Number.isFinite(parseFloat(process.env.HOME_LNG)) ? parseFloat(process.env.HOME_LNG) : -3.7038;
const DEFAULT_HOME_LABEL = (process.env.HOME_LABEL || 'Mi Router').trim().slice(0, 40) || 'Mi Router';

// Ensure data directory exists
try {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
} catch (e) {
  console.warn('No se pudo crear DATA_DIR:', e.message);
}

// Ring buffer en memoria para logs en vivo procedentes de la API de MikroTik
const MAX_IN_MEMORY_LOGS = 5000;
const inMemoryLogs = [];
const inMemoryLogKeys = new Set();

function getLogDedupKey(log) {
  if (!log) return '';
  const srcId = log.sourceRouterId || 'default';
  if (log.routerId) return `${srcId}|${log.host || 'MikroTik'}|${log.routerId}|${log.timestamp}|${String(log.message || '').slice(0, 120)}`;
  return log.id || `${srcId}|${log.host || 'MikroTik'}|${log.timestamp}|${String(log.message || '').slice(0, 120)}`;
}

function pushLogToMemory(log) {
  const key = getLogDedupKey(log);
  if (!key || inMemoryLogKeys.has(key)) return false;
  inMemoryLogKeys.add(key);
  inMemoryLogs.unshift(log);
  if (inMemoryLogs.length > MAX_IN_MEMORY_LOGS) {
    const removed = inMemoryLogs.pop();
    const removedKey = getLogDedupKey(removed);
    if (removedKey) inMemoryLogKeys.delete(removedKey);
  }
  return true;
}

// MongoDB Connection
let mongoClient, db, logsCollection, geoipCollection, mikrotikConfigCollection, apiTokensCollection, deviceTrafficCollection, metricsHistoryCollection;
MongoClient.connect(MONGO_URL)
  .then(async client => {
    mongoClient = client;
    const dbName = MONGO_URL.split('/').pop().split('?')[0] || 'mikrovigia';
    db = client.db(dbName);
    logsCollection = db.collection('logs');
    geoipCollection = db.collection('geoip_cache');
    mikrotikConfigCollection = db.collection('mikrotik_config');
    apiTokensCollection = db.collection('api_tokens');
    deviceTrafficCollection = db.collection('device_traffic_stats');
    metricsHistoryCollection = db.collection('metrics_history');
    apiTokensCollection.createIndex({ tokenHash: 1 }, { unique: true }).catch(() => {});
    metricsHistoryCollection.createIndex({ createdAt: 1 }, { expireAfterSeconds: 604800 }).catch(() => {});
    metricsHistoryCollection.createIndex({ createdAt: -1 }).catch(() => {});
    metricsHistoryCollection.createIndex({ routerId: 1, createdAt: -1 }).catch(() => {});
    deviceTrafficCollection.createIndex({ routerId: 1, bytes24h: -1 }).catch(() => {});
    console.log('Conectado a MongoDB:', dbName);

    // Indice TTL de 90 dias (7776000 segundos)
    logsCollection.createIndex({ createdAt: 1 }, { expireAfterSeconds: 7776000 })
      .then(() => console.log('Indice TTL verificado (retencion 90 dias)'))
      .catch(err => console.error('Error creando indice TTL:', err.message));

    // Indices para consultas de historico y deduplicacion
    logsCollection.createIndex({ createdAt: -1 }).catch(() => {});
    logsCollection.createIndex({ host: 1, createdAt: -1 }).catch(() => {});
    logsCollection.createIndex({ sourceRouterId: 1, createdAt: -1 }).catch(() => {});
    logsCollection.createIndex({ severity: 1, createdAt: -1 }).catch(() => {});
    logsCollection.createIndex({ isDemo: 1, createdAt: -1 }).catch(() => {});
    logsCollection.createIndex({ routerLogKey: 1 }, { unique: true, sparse: true }).catch(() => {});

    // Hidratar logs recientes desde MongoDB
    try {
      const recentDocs = await logsCollection
        .find({ isDemo: { $ne: true } })
        .sort({ createdAt: -1 })
        .limit(500)
        .toArray();
      for (let i = recentDocs.length - 1; i >= 0; i--) {
        const doc = recentDocs[i];
        pushLogToMemory({
          ...doc,
          id: doc.id || String(doc._id),
          timestamp: doc.timestamp || (doc.createdAt ? new Date(doc.createdAt).toISOString() : new Date().toISOString()),
        });
      }
    } catch (err) {
      console.warn('No se pudieron hidratar logs iniciales desde MongoDB:', err.message);
    }

    // Cargar configuraciones de MikroTik API desde MongoDB (o fallback .env)
    try {
      const savedDocs = await mikrotikConfigCollection.find({}).sort({ createdAt: 1, _id: 1 }).toArray();
      mikrotikManager.loadFromConfigs(savedDocs, ENV_FALLBACK_ROUTER);
    } catch (err) {
      console.error('Error cargando config MikroTik API:', err.message);
      if (ENV_FALLBACK_ROUTER) {
        mikrotikManager.loadFromConfigs([], ENV_FALLBACK_ROUTER);
      }
    }

    // Cache GeoIP (7 dias)
    geoipCollection.createIndex({ updatedAt: 1 }, { expireAfterSeconds: 604800 }).catch(() => {});
    geoipCollection.createIndex({ ip: 1 }, { unique: true }).catch(() => {});
  })
  .catch(err => {
    console.error('Error conectando a MongoDB:', err.message);
    if (ENV_FALLBACK_ROUTER) {
      mikrotikManager.loadFromConfigs([], ENV_FALLBACK_ROUTER);
    }
  });

// Content-Security-Policy (OWASP / CIS)
const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self' https://cdn.jsdelivr.net https://unpkg.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://unpkg.com",
  "font-src 'self' https://fonts.gstatic.com data:",
  "img-src 'self' data: blob: https://tile.openstreetmap.org https://*.tile.openstreetmap.org https://unpkg.com",
  "connect-src 'self' ws: wss:",
  "frame-ancestors 'self'",
  "base-uri 'self'",
  "form-action 'self'"
].join('; ');

app.use((req, res, next) => {
  res.removeHeader('X-Powered-By');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Content-Security-Policy', CSP_POLICY);
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  next();
});

// Bloqueo proactivo de rutas sensibles y escaneos automatizados
app.use((req, res, next) => {
  let normPath = '';
  try {
    normPath = decodeURIComponent(req.path || '').toLowerCase();
  } catch (e) {
    return res.status(400).json({ success: false, error: 'Ruta malformada.' });
  }
  if (
    normPath.startsWith('/.') ||
    normPath.includes('/.') ||
    normPath.includes('.env') ||
    normPath.includes('.git') ||
    normPath.includes('.svn') ||
    normPath.includes('.bak') ||
    normPath.includes('.conf') ||
    normPath.includes('docker-compose') ||
    normPath.includes('dockerfile')
  ) {
    return res.status(403).json({ success: false, error: 'Acceso prohibido.' });
  }
  if (
    normPath.includes('swagger') ||
    normPath.includes('actuator') ||
    normPath.includes('api-docs') ||
    normPath.startsWith('/wp-')
  ) {
    return res.status(404).json({ success: false, error: 'Recurso no encontrado.' });
  }
  next();
});

const ALLOWED_ORIGINS = (process.env.CORS_ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
app.use(cors((req, callback) => {
  const origin = req.headers.origin;
  if (!origin) return callback(null, { origin: true });
  if (ALLOWED_ORIGINS.length > 0 && ALLOWED_ORIGINS.includes(origin)) {
    return callback(null, { origin: true });
  }
  try {
    const u = new URL(origin);
    const reqHost = (req.headers.host || '').split(',')[0].trim();
    if (reqHost && u.host === reqHost) {
      return callback(null, { origin: true });
    }
  } catch (e) {}
  return callback(null, { origin: false });
}));

app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: '15m',
  etag: true,
  dotfiles: 'deny'
}));

// Healthcheck estandarizado
app.get('/api/tls-ask', (req, res) => {
  const domain = String(req.query.domain || '').trim().toLowerCase();
  if (!domain) return res.status(403).send('Forbidden');
  if (domain === 'localhost' || domain === '127.0.0.1' || domain.endsWith('.local') || domain.endsWith('.lan')) {
    return res.status(200).send('OK');
  }
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(domain) && isPrivateOrReservedIpv4(domain)) {
    return res.status(200).send('OK');
  }
  const allowed = (process.env.CORS_ALLOWED_ORIGINS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
  const isAllowedDomain = allowed.some(o => {
    try {
      return new URL(o).hostname.toLowerCase() === domain;
    } catch (e) {
      return o === domain;
    }
  });
  if (isAllowedDomain) {
    return res.status(200).send('OK');
  }
  return res.status(403).send('Forbidden');
});

app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'mikrovigia_ui',
    version: APP_VERSION,
    uptime: Math.floor(process.uptime()),
    timestamp: new Date().toISOString()
  });
});

// =============================================================================
// AUTENTICACION Y PROTECCION ANTI-FUERZA BRUTA
// =============================================================================
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
if (!ADMIN_PASSWORD || ADMIN_PASSWORD === 'cambia-esta-clave-segura' || ADMIN_PASSWORD.length < 8) {
  console.error('[SEGURIDAD] ADMIN_PASSWORD invalida o no definida (minimo 8 caracteres y distinta del ejemplo).');
  process.exit(1);
}

const activeTokens = new Map(); // token -> expiresAt
const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const tokenCleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [t, exp] of activeTokens.entries()) {
    if (now > exp) activeTokens.delete(t);
  }
}, 5 * 60 * 1000);

const loginAttemptsMap = new Map();
const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_MS = 60 * 1000;
const MAX_LOCKOUT_MS = 30 * 60 * 1000;
const LOCKOUT_RECORD_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS_MAP_SIZE = 10000;

setInterval(() => {
  const now = Date.now();
  for (const [ip, rec] of loginAttemptsMap.entries()) {
    if (now - (rec.lastAttempt || rec.firstAttempt) > LOCKOUT_RECORD_TTL_MS) {
      loginAttemptsMap.delete(ip);
    }
  }
}, 10 * 60 * 1000);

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
}

function verifyAdminPassword(inputPassword) {
  if (typeof inputPassword !== 'string') return false;
  const inputHash = crypto.createHash('sha256').update(inputPassword, 'utf8').digest();
  const adminHash = crypto.createHash('sha256').update(ADMIN_PASSWORD, 'utf8').digest();
  return crypto.timingSafeEqual(inputHash, adminHash);
}

function isValidToken(token) {
  if (!token || typeof token !== 'string') return false;
  const expiresAt = activeTokens.get(token);
  if (!expiresAt) return false;
  if (Date.now() > expiresAt) {
    activeTokens.delete(token);
    return false;
  }
  return true;
}

function parseCookieHeader(cookieHeader) {
  const cookies = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try { cookies[k] = decodeURIComponent(v); } catch (e) { cookies[k] = v; }
    }
  }
  return cookies;
}

function isSecureRequest(req) {
  return Boolean(req.secure || String(req.headers['x-forwarded-proto'] || '').toLowerCase() === 'https');
}

function setSessionCookie(req, res, token) {
  const parts = [
    `mikrovigia_session=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${Math.floor(TOKEN_TTL_MS / 1000)}`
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
    'Max-Age=0'
  ];
  if (isSecureRequest(req)) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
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

function requireAdminAuth(req, res, next) {
  const token = extractAuthToken(req);
  if (!isValidToken(token)) {
    return res.status(401).json({ success: false, error: 'Autenticacion requerida.' });
  }
  next();
}

app.get('/api/auth/me', requireAdminAuth, (req, res) => {
  res.json({ success: true, authenticated: true });
});

app.post('/api/login', (req, res) => {
  const clientIp = req.ip || req.socket.remoteAddress || '127.0.0.1';
  const limit = checkLoginRateLimit(clientIp);
  if (!limit.allowed) {
    return res.status(429).json({ success: false, error: limit.error });
  }

  const { password } = req.body || {};
  if (verifyAdminPassword(password)) {
    loginAttemptsMap.delete(clientIp);
    const sessionToken = crypto.randomBytes(32).toString('hex');
    activeTokens.set(sessionToken, Date.now() + TOKEN_TTL_MS);

    if (activeTokens.size > 200) {
      const now = Date.now();
      for (const [t, exp] of activeTokens.entries()) {
        if (now > exp) activeTokens.delete(t);
      }
    }
    setSessionCookie(req, res, sessionToken);
    return res.json({ success: true });
  }

  recordFailedLogin(clientIp);
  return res.status(401).json({ success: false, error: 'Contrasena incorrecta.' });
});

app.post('/api/logout', requireAdminAuth, (req, res) => {
  const token = extractAuthToken(req);
  if (token) activeTokens.delete(token);
  clearSessionCookie(req, res);
  res.json({ success: true, message: 'Sesion cerrada.' });
});

const VALID_API_SCOPES = new Set(['read:stats', 'read:logs', 'read:settings']);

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

function getRequiredScopeForRequest(req) {
  if (req.method !== 'GET') return 'admin';
  const path = req.path || '';
  if (path.startsWith('/tokens') || path === '/auth/me') return 'admin';
  if (path === '/stats' || path === '/telemetry' || path === '/vm/metrics' || path === '/mikrotik/snapshot' || path === '/mikrotik/fleet' || path === '/mikrotik/traffic' || path === '/mikrotik/device-traffic' || path === '/mikrotik/metrics-history') {
    return 'read:stats';
  }
  if (path === '/logs' || path === '/history' || path.startsWith('/geoip/')) {
    return 'read:logs';
  }
  if (path === '/settings' || path === '/views' || path === '/mikrotik/config' || path === '/mikrotik/routers') {
    return 'read:settings';
  }
  return 'admin';
}

// Gestion de API Keys (solo sesion admin)
app.get('/api/tokens', requireAdminAuth, async (req, res) => {
  if (!apiTokensCollection) return res.status(503).json({ success: false, error: 'Base de datos no disponible.' });
  try {
    const tokens = await apiTokensCollection
      .find({}, { projection: { tokenHash: 0 } })
      .sort({ createdAt: -1 })
      .toArray();
    res.json({ success: true, tokens });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error al listar tokens.' });
  }
});

app.post('/api/tokens', requireAdminAuth, async (req, res) => {
  if (!apiTokensCollection) return res.status(503).json({ success: false, error: 'Base de datos no disponible.' });
  try {
    const { name, scopes, expiresInDays } = req.body || {};
    const cleanName = String(name || '').trim().slice(0, 64);
    if (!cleanName) {
      return res.status(400).json({ success: false, error: 'El nombre del token es obligatorio.' });
    }
    const requestedScopes = Array.isArray(scopes) ? scopes.filter(s => VALID_API_SCOPES.has(s)) : [];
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
      lastUsedAt: null
    };
    await apiTokensCollection.insertOne(doc);

    res.status(201).json({
      success: true,
      token: rawKey,
      meta: { id: doc.id, name: doc.name, prefix: doc.prefix, scopes: doc.scopes, createdAt: doc.createdAt, expiresAt: doc.expiresAt }
    });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error al crear el token.' });
  }
});

app.delete('/api/tokens/:id', requireAdminAuth, async (req, res) => {
  if (!apiTokensCollection) return res.status(503).json({ success: false, error: 'Base de datos no disponible.' });
  try {
    const result = await apiTokensCollection.deleteOne({ id: String(req.params.id) });
    if (result.deletedCount === 0) {
      return res.status(404).json({ success: false, error: 'Token no encontrado.' });
    }
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error al revocar el token.' });
  }
});

// Proteger el resto de rutas /api (sesion admin o API Key con scope)
app.use('/api', async (req, res, next) => {
  const token = extractAuthToken(req);
  if (isValidToken(token)) {
    req.auth = { type: 'admin', scopes: ['*'] };
    return next();
  }

  const apiKey = extractApiKey(req);
  if (apiKey && apiTokensCollection) {
    try {
      const tokenHash = hashApiKey(apiKey);
      const doc = await apiTokensCollection.findOne({ tokenHash });
      if (doc && (!doc.expiresAt || new Date(doc.expiresAt) > new Date())) {
        const requiredScope = getRequiredScopeForRequest(req);
        if (requiredScope === 'admin' || !Array.isArray(doc.scopes) || !doc.scopes.includes(requiredScope)) {
          return res.status(403).json({ success: false, error: 'Permisos insuficientes para este endpoint.' });
        }
        apiTokensCollection.updateOne({ _id: doc._id }, { $set: { lastUsedAt: new Date() } }).catch(() => {});
        req.auth = { type: 'api_key', id: doc.id, name: doc.name, scopes: doc.scopes };
        return next();
      }
    } catch (_) {
      // Fall through to 401
    }
  }

  res.status(401).json({ success: false, error: 'No autorizado.' });
});

// Proteger conexiones WebSocket (via cookie HttpOnly + Origin)
function isAllowedWsOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  if (ALLOWED_ORIGINS.length > 0 && ALLOWED_ORIGINS.includes(origin)) return true;
  try {
    const u = new URL(origin);
    const reqHost = (req.headers.host || '').split(',')[0].trim();
    if (reqHost && u.host === reqHost) return true;
  } catch (e) {}
  return false;
}

const wsHeartbeatTimer = setInterval(() => {
  wss.clients.forEach((client) => {
    if (client.isAlive === false) return client.terminate();
    client.isAlive = false;
    client.ping();
  });
}, 30000);

wss.on('connection', (ws, req) => {
  if (!isAllowedWsOrigin(req)) {
    ws.close(4003, 'Forbidden Origin');
    return;
  }
  const token = extractAuthToken(req);
  if (!isValidToken(token)) {
    ws.send(JSON.stringify({ type: 'auth_error', message: 'No autorizado' }));
    ws.close(4001, 'Unauthorized');
    return;
  }
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
});

// =============================================================================
// AJUSTES Y ALIAS DE PUERTOS / EQUIPOS
// =============================================================================
const ALLOWED_DEVICE_ICONS = new Set([
  'pc', 'phone', 'tv', 'camera', 'iot', 'router', 'server', 'console', 'printer', 'generic'
]);

const DEFAULT_PORT_ALIASES = {
  '22': 'SSH',
  '23': 'Telnet',
  '53': 'DNS',
  '80': 'HTTP',
  '123': 'NTP',
  '443': 'HTTPS',
  '445': 'SMB',
  '3389': 'RDP',
  '8080': 'HTTP Alt',
  '8291': 'WinBox',
  '51820': 'WireGuard'
};

let appSettings = {
  enableRotation: true,
  rotationTime: '23:59',
  homeCoords: {
    lat: DEFAULT_HOME_LAT,
    lng: DEFAULT_HOME_LNG,
    label: DEFAULT_HOME_LABEL
  },
  portAliases: { ...DEFAULT_PORT_ALIASES },
  deviceAliases: {}
};

function saveSettingsToDisk() {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(SETTINGS_FILE, JSON.stringify(appSettings, null, 2), 'utf8');
  } catch (err) {
    console.error('Error guardando ajustes:', err.message);
  }
}

if (fs.existsSync(SETTINGS_FILE)) {
  try {
    const raw = fs.readFileSync(SETTINGS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    appSettings = {
      ...appSettings,
      ...parsed,
      homeCoords: { ...appSettings.homeCoords, ...(parsed.homeCoords || {}) },
      portAliases: parsed.portAliases !== undefined ? parsed.portAliases : { ...DEFAULT_PORT_ALIASES },
      deviceAliases: (parsed.deviceAliases && typeof parsed.deviceAliases === 'object') ? parsed.deviceAliases : {}
    };
  } catch (e) {
    console.error('Error cargando ajustes:', e.message);
  }
}

app.get('/api/settings', (req, res) => {
  res.json({ success: true, settings: appSettings });
});

app.post('/api/settings', requireAdminAuth, (req, res) => {
  try {
    const body = req.body || {};
    if (typeof body.enableRotation === 'boolean') {
      appSettings.enableRotation = body.enableRotation;
    }
    if (body.rotationTime !== undefined) {
      if (typeof body.rotationTime !== 'string' || !/^([01]\d|2[0-3]):[0-5]\d$/.test(body.rotationTime)) {
        return res.status(400).json({ success: false, error: 'Formato de hora invalido (esperado HH:MM de 00:00 a 23:59).' });
      }
      appSettings.rotationTime = body.rotationTime;
    }
    if (body.homeCoords !== undefined) {
      if (!body.homeCoords || typeof body.homeCoords !== 'object') {
        return res.status(400).json({ success: false, error: 'Coordenadas invalidas.' });
      }
      const lat = parseFloat(body.homeCoords.lat);
      const lng = parseFloat(body.homeCoords.lng);
      const label = typeof body.homeCoords.label === 'string' ? body.homeCoords.label.trim().slice(0, 40) : appSettings.homeCoords.label;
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
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error interno al guardar ajustes.' });
  }
});

// Alias e icono de equipo (validacion estricta)
function isValidDeviceKey(key) {
  if (typeof key !== 'string') return false;
  const k = key.trim();
  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(k) && k.split('.').every(n => Number(n) >= 0 && Number(n) <= 255);
  const isMac = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(k);
  return isIpv4 || isMac;
}

app.post('/api/devices/alias', requireAdminAuth, (req, res) => {
  const { key, name, icon } = req.body || {};
  if (!isValidDeviceKey(key)) {
    return res.status(400).json({ success: false, error: 'Clave de dispositivo invalida (debe ser IPv4 o MAC).' });
  }
  const cleanKey = key.trim().toUpperCase().includes(':') ? key.trim().toUpperCase() : key.trim();
  const cleanName = typeof name === 'string' ? name.trim().slice(0, 40) : '';
  const cleanIcon = typeof icon === 'string' && ALLOWED_DEVICE_ICONS.has(icon.trim()) ? icon.trim() : 'generic';

  if (!cleanName) {
    delete appSettings.deviceAliases[cleanKey];
  } else {
    if (!appSettings.deviceAliases[cleanKey] && Object.keys(appSettings.deviceAliases).length >= 250) {
      return res.status(400).json({ success: false, error: 'Limite maximo de 250 alias de equipos alcanzado.' });
    }
    appSettings.deviceAliases[cleanKey] = { name: cleanName, icon: cleanIcon };
  }

  saveSettingsToDisk();
  res.json({ success: true, deviceAliases: appSettings.deviceAliases });
});

// =============================================================================
// GEOIP CACHE (Memoria + MongoDB TTL 7d, proteccion anti-SSRF)
// =============================================================================
const geoIpMemCache = new Map();

app.get('/api/geoip/:ip', requireAdminAuth, async (req, res) => {
  const ip = String(req.params.ip || '').trim();
  const octets = ip.split('.').map(Number);
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) || octets.some(o => o < 0 || o > 255)) {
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
      longitude: null
    });
  }

  if (geoIpMemCache.has(ip)) {
    return res.json({ success: true, cached: 'memory', ...geoIpMemCache.get(ip) });
  }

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
          longitude: cachedDoc.longitude
        };
        geoIpMemCache.set(ip, result);
        return res.json({ success: true, cached: 'db', ...result });
      }
    }
  } catch (e) {
    console.error('GeoIP DB cache read error:', e.message);
  }

  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000);
    const upstream = await fetch(`https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`, {
      signal: controller.signal,
      headers: { 'User-Agent': 'MikroVigia/1.1' }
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
      longitude: Number.isFinite(lon) ? lon : null
    };

    if (geoIpMemCache.size > 2000) {
      const firstKey = geoIpMemCache.keys().next().value;
      geoIpMemCache.delete(firstKey);
    }
    geoIpMemCache.set(ip, result);

    if (geoipCollection) {
      geoipCollection.updateOne(
        { ip },
        { $set: { ...result, updatedAt: new Date() } },
        { upsert: true }
      ).catch(() => {});
    }

    return res.json({ success: true, cached: 'upstream', ...result });
  } catch (err) {
    return res.status(504).json({ success: false, error: 'Timeout consultando GeoIP.' });
  }
});

// =============================================================================
// PARSER ENRIQUECIDO MIKROTIK (DHCP, FLUJOS Y TELEMETRIA)
// =============================================================================

// =============================================================================
// SIMULADORES DIDACTICOS (PRUEBAS PARA PRINCIPIANTES)
// =============================================================================
function injectDemoLines(lines) {
  const injected = [];
  for (const line of lines) {
    const parsed = parseSyslogLine(line);
    if (parsed) {
      pushLogToMemory(parsed);
      broadcastLog(parsed);
      if (logsCollection) {
        const dt = new Date(parsed.timestamp);
        const { id, ...doc } = parsed;
        doc.createdAt = !isNaN(dt.getTime()) ? dt : new Date();
        doc.isDemo = true;
        logsCollection.insertOne(doc).catch(err => {
          console.error('[MongoDB] Error insertando log demo:', err.message);
        });
      }
      injected.push(parsed);
    }
  }
  return injected;
}

app.post('/api/test-demo-pack', requireAdminAuth, (req, res) => {
  const now = Date.now();
  const ts = (minsAgo) => new Date(now - minsAgo * 60000).toISOString();

  const demoLines = [
    // 1. Concesiones DHCP de equipos domesticos
    `${ts(45)} MikroTik-Casa dhcp,info dhcp-lan assigned 192.168.88.15 for AA:BB:CC:11:22:01 Portatil-Salon`,
    `${ts(40)} MikroTik-Casa dhcp,info dhcp-lan assigned 192.168.88.24 for AA:BB:CC:11:22:02 SmartTV-LG`,
    `${ts(35)} MikroTik-Casa dhcp,info dhcp-lan assigned 192.168.88.31 for AA:BB:CC:11:22:03 Movil-Android`,
    `${ts(30)} MikroTik-Casa dhcp,info dhcp-iot assigned 192.168.20.12 for AA:BB:CC:11:22:04 Camara-Entrada`,
    `${ts(25)} MikroTik-Casa dhcp,info dhcp-lan assigned 192.168.88.50 for AA:BB:CC:11:22:05 NAS-Domestico`,

    // 2. Bloqueos entrantes desde Internet (WAN -> Router)
    `${ts(22)} MikroTik-Casa firewall,info WAN-DROP input: in:ether1-WAN out:(unknown 0), proto TCP (SYN), 185.220.101.4:54112->192.168.88.1:22, len 60`,
    `${ts(20)} MikroTik-Casa firewall,info WAN-DROP input: in:ether1-WAN out:(unknown 0), proto TCP (SYN), 45.146.164.110:49821->192.168.88.1:8291, len 60`,
    `${ts(18)} MikroTik-Casa firewall,info WAN-DROP input: in:ether1-WAN out:(unknown 0), proto TCP (SYN), 198.51.100.25:60120->192.168.88.1:3389, len 60`,
    `${ts(15)} MikroTik-Casa firewall,info WAN-DROP input: in:ether1-WAN out:(unknown 0), proto TCP (SYN), 91.134.128.44:44210->192.168.88.1:23, len 60`,
    `${ts(12)} MikroTik-Casa firewall,info WAN-DROP input: in:ether1-WAN out:(unknown 0), proto UDP, 103.21.244.15:51002->192.168.88.1:53, len 72`,

    // 3. Trafico saliente normal (LAN -> WAN)
    `${ts(10)} MikroTik-Casa firewall,info NEW-CONN accept forward: in:bridge-LAN out:ether1-WAN, proto TCP (SYN), 192.168.88.15:52310->1.1.1.1:443, len 60`,
    `${ts(9)} MikroTik-Casa firewall,info NEW-CONN accept forward: in:bridge-LAN out:ether1-WAN, proto UDP, 192.168.88.24:41200->8.8.8.8:53, len 68`,
    `${ts(7)} MikroTik-Casa firewall,info NEW-CONN accept forward: in:bridge-LAN out:ether1-WAN, proto TCP (SYN), 192.168.88.31:55120->142.250.184.14:443, len 60`,
    `${ts(6)} MikroTik-Casa firewall,info NEW-CONN accept forward: in:bridge-LAN out:ether1-WAN, proto UDP, 192.168.88.50:51820->198.51.100.88:51820, len 148`,

    // 4. Trafico lateral bloqueado (IoT intentando acceder a LAN / gestion)
    `${ts(5)} MikroTik-Casa firewall,warning VLAN-BLOCK forward: in:vlan-IoT out:bridge-LAN, proto TCP (SYN), 192.168.20.12:48210->192.168.88.50:445, len 60`,
    `${ts(4)} MikroTik-Casa firewall,warning MGMT-DENIED input: in:vlan-IoT out:(unknown 0), proto TCP (SYN), 192.168.20.12:49100->192.168.20.1:8291, len 60`,

    // 5. Telemetria del router
    `${ts(3)} MikroTik-Casa script,info NETWATCH-WAN: status=up host=1.1.1.1`,
    `${ts(2)} MikroTik-Casa script,info MK-HEALTH: cpu=12% mem_free=380MiB hdd_free=92MiB uptime=8d14:22:10 bl_total=42`,
    `${ts(1)} MikroTik-Casa script,warning WAN-IP-CHANGE: iface=ether1-WAN old=198.51.100.10 new=198.51.100.42`
  ];

  const injected = injectDemoLines(demoLines);
  res.json({ success: true, count: injected.length, logs: injected });
});

// =============================================================================
// LECTURA DE LOGS VIA API MIKROTIK E HISTORICO MONGODB
// =============================================================================
function filterMemoryLogsByRouter(logs, routerId) {
  if (!routerId || routerId === 'all') return logs;
  const defId = mikrotikManager.getDefaultRouterId();
  return logs.filter((l) => {
    if (l.sourceRouterId) return l.sourceRouterId === routerId;
    return routerId === defId || routerId === 'default';
  });
}

app.get('/api/logs', (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 1000, 1), 10000);
    const routerId = typeof req.query.routerId === 'string' ? req.query.routerId.trim() : '';
    const logs = filterMemoryLogsByRouter(inMemoryLogs, routerId).slice(0, limit);
    res.json({ success: true, count: logs.length, logs });
  } catch (err) {
    console.error('Error en GET /api/logs:', err.message);
    res.status(500).json({ success: false, error: 'Error interno al leer logs' });
  }
});

app.get('/api/stats', (req, res) => {
  try {
    const routerId = typeof req.query.routerId === 'string' ? req.query.routerId.trim() : '';
    const sample = filterMemoryLogsByRouter(inMemoryLogs, routerId).slice(0, 1000);
    const snap = mikrotikManager.getSnapshot(routerId);
    const stats = {
      total: sample.length,
      firewall: sample.filter(l => l.severity === 'firewall').length,
      dhcp: sample.filter(l => l.severity === 'dhcp').length,
      warning: sample.filter(l => l.severity === 'warning').length,
      error: sample.filter(l => l.severity === 'error' || l.severity === 'critical').length,
      hosts: [...new Set(sample.map(l => l.host).filter(Boolean))],
      devicesCount: Array.isArray(snap.devices) ? snap.devices.length : 0,
      activeConnections: snap.summary?.totalConnections || 0,
      blacklistCount: snap.blacklist?.total || 0
    };
    res.json({ success: true, stats });
  } catch (err) {
    console.error('Error en GET /api/stats:', err.message);
    res.status(500).json({ success: false, error: 'Error interno al calcular estadisticas' });
  }
});

app.get('/api/telemetry', (req, res) => {
  const routers = [];
  for (const svc of mikrotikManager.services.values()) {
    const snap = svc.getSnapshot();
    if (snap.status !== 'connected' || !snap.system) continue;
    const sys = snap.system;
    routers.push({
      routerId: snap.routerId,
      host: snap.routerName || snap.routerIdentity || sys['board-name'] || 'MikroTik',
      status: snap.status,
      wanIp: snap.wanIp,
      system: sys,
      health: snap.health,
      netwatch: snap.netwatch,
      blacklistCount: snap.blacklist?.total || 0,
      updatedAt: snap.lastUpdated
    });
  }
  res.json({ success: true, count: routers.length, routers });
});

app.get('/api/history', async (req, res) => {
  if (!logsCollection) {
    return res.status(503).json({ success: false, error: 'Base de datos historica no conectada.' });
  }
  try {
    const { from, to, q, includeDemo, routerId } = req.query;
    const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 200, 1), 1000);
    const skip = (page - 1) * limit;
    const filter = {};
    if (includeDemo !== 'true') {
      filter.isDemo = { $ne: true };
    }
    if (typeof routerId === 'string' && routerId.trim() && routerId.trim() !== 'all') {
      const rid = routerId.trim();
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
      const safeQ = String(q).replace(/[.*+?^${}()|[\]\\]/g, '\\$&').trim().slice(0, 100);
      if (safeQ) {
        const searchOr = [
          { raw: { $regex: safeQ, $options: 'i' } },
          { host: { $regex: safeQ, $options: 'i' } },
          { severity: { $regex: safeQ, $options: 'i' } }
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
      logsCollection.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray(),
      logsCollection.countDocuments(filter)
    ]);
    res.json({ success: true, count: results.length, total, page, limit, logs: results });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error consultando el historico.' });
  }
});

app.post('/api/logs/clear', requireAdminAuth, (req, res) => {
  try {
    inMemoryLogs.length = 0;
    inMemoryLogKeys.clear();

    const clearMsg = JSON.stringify({ type: 'sys_clear_panel' });
    wss.clients.forEach(client => {
      if (client.readyState === WebSocket.OPEN) client.send(clearMsg);
    });

    res.json({ success: true, message: 'Panel de logs vaciado.' });
  } catch (err) {
    res.status(500).json({ success: false, error: 'No se pudo vaciar el panel.' });
  }
});

function broadcastLog(logObj) {
  const payload = JSON.stringify(logObj);
  wss.clients.forEach(client => {
    if (client.readyState === WebSocket.OPEN) {
      client.send(payload);
    }
  });
}

// ============================================================================
// MIKROTIK API v2 ENDPOINTS (MULTI-ROUTER & FLEET)
// ============================================================================
function broadcastWs(payloadObj) {
  const msg = JSON.stringify(payloadObj);
  wss.clients.forEach((client) => {
    if (client.readyState === WebSocket.OPEN) {
      client.send(msg);
    }
  });
}

mikrotikManager.setOnLogs((newLogs, meta = {}) => {
  if (!Array.isArray(newLogs) || newLogs.length === 0) return;
  const mongoBatch = [];
  for (const log of newLogs) {
    const added = pushLogToMemory(log);
    if (!added) continue;
    if (!meta.isInitial) {
      broadcastLog(log);
    }
    if (logsCollection) {
      const dt = new Date(log.timestamp);
      const { id, ...mongoDoc } = log;
      mongoDoc.id = id;
      mongoDoc.sourceRouterId = log.sourceRouterId || meta.routerId || 'default';
      mongoDoc.createdAt = !isNaN(dt.getTime()) ? dt : new Date();
      if (log.routerId) {
        mongoDoc.routerLogKey = `${mongoDoc.sourceRouterId}|${log.host || 'MikroTik'}|${log.routerId}|${log.timestamp}|${String(log.message || '').slice(0, 120)}`;
      }
      mongoBatch.push(mongoDoc);
    }
  }
  if (logsCollection && mongoBatch.length > 0) {
    logsCollection.insertMany(mongoBatch, { ordered: false }).catch(err => {
      if (err?.code !== 11000 && !String(err?.message || '').includes('E11000')) {
        console.error('[MongoDB] Error insertando lote de logs API:', err.message);
      }
    });
  }
});

mikrotikManager.setOnUpdate((snapshot) => {
  broadcastWs({ type: 'mikrotik_update', routerId: snapshot.routerId, data: snapshot });
});

mikrotikManager.setOnFleetChange((routers) => {
  broadcastWs({
    type: 'mikrotik_fleet',
    routers,
    defaultRouterId: mikrotikManager.getDefaultRouterId(),
  });
});

app.get('/api/mikrotik/routers', (req, res) => {
  res.json({
    ok: true,
    defaultRouterId: mikrotikManager.getDefaultRouterId(),
    routers: mikrotikManager.listRouters(),
  });
});

app.get('/api/mikrotik/fleet', (req, res) => {
  res.json({ ok: true, ...mikrotikManager.getFleetSnapshot() });
});

app.post('/api/mikrotik/routers', requireAdminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const host = String(body.host || '').trim().slice(0, 120);
    if (!host) {
      return res.status(400).json({ ok: false, error: 'El Host / IP del router es obligatorio.' });
    }
    const id = mikrotikManager.services.size === 0 ? 'default' : MikroTikManager.generateId();
    const svc = mikrotikManager.upsertRouter(id, { ...body, host, enabled: body.enabled !== false });
    if (mikrotikConfigCollection) {
      const now = new Date();
      const toSave = { ...svc.config, _id: svc.config.id, createdAt: now, updatedAt: now };
      await mikrotikConfigCollection.updateOne({ _id: svc.config.id }, { $set: toSave }, { upsert: true });
    }
    broadcastWs({
      type: 'mikrotik_fleet',
      routers: mikrotikManager.listRouters(),
      defaultRouterId: mikrotikManager.getDefaultRouterId(),
    });
    res.status(201).json({
      ok: true,
      router: mikrotikManager.getRouterSummary(svc),
      defaultRouterId: mikrotikManager.getDefaultRouterId(),
      routers: mikrotikManager.listRouters(),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.put('/api/mikrotik/routers/:id', requireAdminAuth, async (req, res) => {
  try {
    const id = String(req.params.id || '').trim();
    if (!id || !mikrotikManager.services.has(id)) {
      return res.status(404).json({ ok: false, error: 'Router no encontrado.' });
    }
    const body = req.body || {};
    const svc = mikrotikManager.upsertRouter(id, body);
    if (mikrotikConfigCollection) {
      const toSave = { ...svc.config, _id: svc.config.id, updatedAt: new Date() };
      await mikrotikConfigCollection.updateOne({ _id: svc.config.id }, { $set: toSave }, { upsert: true });
    }
    broadcastWs({
      type: 'mikrotik_fleet',
      routers: mikrotikManager.listRouters(),
      defaultRouterId: mikrotikManager.getDefaultRouterId(),
    });
    res.json({
      ok: true,
      router: mikrotikManager.getRouterSummary(svc),
      defaultRouterId: mikrotikManager.getDefaultRouterId(),
      routers: mikrotikManager.listRouters(),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.delete('/api/mikrotik/routers/:id', requireAdminAuth, async (req, res) => {
  try {
    const id = String(req.params.id || '').trim();
    if (!id || !mikrotikManager.services.has(id)) {
      return res.status(404).json({ ok: false, error: 'Router no encontrado.' });
    }
    mikrotikManager.deleteRouter(id);
    if (mikrotikConfigCollection) {
      await mikrotikConfigCollection.deleteOne({ _id: id });
    }
    broadcastWs({
      type: 'mikrotik_fleet',
      routers: mikrotikManager.listRouters(),
      defaultRouterId: mikrotikManager.getDefaultRouterId(),
    });
    res.json({
      ok: true,
      defaultRouterId: mikrotikManager.getDefaultRouterId(),
      routers: mikrotikManager.listRouters(),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.post('/api/mikrotik/routers/:id/test', requireAdminAuth, async (req, res) => {
  try {
    const id = String(req.params.id || '').trim();
    const result = await mikrotikManager.testConnection(req.body || {}, id || null);
    res.json(result);
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

app.get('/api/mikrotik/config', (req, res) => {
  const routerId = typeof req.query.routerId === 'string' ? req.query.routerId.trim() : '';
  const svc = mikrotikManager.getService(routerId);
  if (svc) {
    return res.json(svc.getPublicConfig());
  }
  res.json({
    id: 'default',
    name: '',
    host: '',
    port: 8728,
    user: 'mikrovigia',
    hasPassword: false,
    useTls: false,
    wanInterfaces: ['ether1', 'pppoe-out1'],
    monitoredInterfaces: [],
    pollIntervalMs: 5000,
    enabled: true,
  });
});

app.post('/api/mikrotik/config', requireAdminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const targetId = String(body.routerId || body.id || mikrotikManager.getDefaultRouterId() || 'default').trim();
    const svc = mikrotikManager.upsertRouter(targetId, body);
    if (mikrotikConfigCollection) {
      const toSave = { ...svc.config, _id: svc.config.id, updatedAt: new Date() };
      await mikrotikConfigCollection.updateOne({ _id: svc.config.id }, { $set: toSave }, { upsert: true });
    }
    res.json({ ok: true, config: svc.getPublicConfig() });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/mikrotik/test', requireAdminAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const targetId = body.routerId ? String(body.routerId).trim() : null;
    const result = await mikrotikManager.testConnection(body, targetId);
    res.json(result);
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message });
  }
});

app.get('/api/mikrotik/snapshot', (req, res) => {
  const routerId = typeof req.query.routerId === 'string' ? req.query.routerId.trim() : '';
  res.json(mikrotikManager.getSnapshot(routerId));
});

mikrotikManager.setOnMetricsSample(async (sample) => {
  if (!metricsHistoryCollection || !sample) return;
  try {
    await metricsHistoryCollection.insertOne({
      ...sample,
      routerId: sample.routerId || 'default',
      createdAt: new Date(sample.ts || Date.now()),
    });
  } catch (err) {
    console.warn('[MetricsHistory] Error guardando muestra:', err?.message || err);
  }
});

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

app.get('/api/mikrotik/metrics-history', async (req, res) => {
  try {
    const rangeMap = {
      '15m': 15 * 60 * 1000,
      '1h': 60 * 60 * 1000,
      '6h': 6 * 60 * 60 * 1000,
      '24h': 24 * 60 * 60 * 1000,
    };
    const range = rangeMap[req.query.range] ? String(req.query.range) : '15m';
    const rangeMs = rangeMap[range];
    const iface = typeof req.query.iface === 'string' && req.query.iface.trim() ? req.query.iface.trim() : 'all';
    const rawRouterId = typeof req.query.routerId === 'string' && req.query.routerId.trim() ? req.query.routerId.trim() : '';
    const routerId = rawRouterId || mikrotikManager.getDefaultRouterId();
    const since = new Date(Date.now() - rangeMs);

    let rawSamples = [];
    if (range === '15m') {
      rawSamples = mikrotikManager.getMetricsHistory(routerId, rangeMs);
    }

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
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error consultando historial de metricas.' });
  }
});

app.get('/api/vm/metrics', (req, res) => {
  res.json(getVmMetrics());
});

app.get('/api/mikrotik/traffic', (req, res) => {
  const { direction, srcIp, dstIp, protocol, port, routerId } = req.query;
  res.json(mikrotikManager.filterConnections(routerId, { direction, srcIp, dstIp, protocol, port }));
});

const TRAFFIC_WINDOW_MS = 24 * 60 * 60 * 1000;

async function ensure24hWindow() {
  if (!deviceTrafficCollection) return null;
  const now = new Date();
  const meta = await deviceTrafficCollection.findOne({ _id: '__meta__' });
  if (!meta || !meta.windowStart) {
    await deviceTrafficCollection.updateOne(
      { _id: '__meta__' },
      { $set: { windowStart: now } },
      { upsert: true }
    );
    return now;
  }
  const elapsed = now.getTime() - new Date(meta.windowStart).getTime();
  if (elapsed >= TRAFFIC_WINDOW_MS) {
    await deviceTrafficCollection.updateMany(
      { _id: { $ne: '__meta__' } },
      { $set: { bytes24h: 0, wanBytes24h: 0, lanBytes24h: 0 } }
    );
    await deviceTrafficCollection.updateOne(
      { _id: '__meta__' },
      { $set: { windowStart: now } }
    );
    return now;
  }
  return new Date(meta.windowStart);
}

mikrotikManager.setOnTrafficDeltas(async (deltas, routerId = 'default') => {
  if (!deviceTrafficCollection || !Array.isArray(deltas) || deltas.length === 0) return;
  try {
    await ensure24hWindow();
    const now = new Date();
    const rid = String(routerId || 'default');
    const ops = deltas.map((d) => ({
      updateOne: {
        filter: { _id: rid === 'default' ? d.ip : `${rid}::${d.ip}` },
        update: {
          $set: { ip: d.ip, routerId: rid, lastSeen: now },
          $inc: {
            bytes24h: d.totalBytes,
            wanBytes24h: d.wanBytes,
            lanBytes24h: d.lanBytes,
            bytesTotal: d.totalBytes,
            wanBytesTotal: d.wanBytes,
            lanBytesTotal: d.lanBytes,
          },
        },
        upsert: true,
      },
    }));
    await deviceTrafficCollection.bulkWrite(ops, { ordered: false });
  } catch (err) {
    console.warn('[DeviceTraffic] Error guardando deltas:', err?.message || err);
  }
});

function buildDeviceTrafficFilter(routerId) {
  const base = { _id: { $ne: '__meta__' } };
  if (!routerId || routerId === 'all') return base;
  if (routerId === 'default') {
    return { ...base, $or: [{ routerId: 'default' }, { routerId: { $exists: false } }] };
  }
  return { ...base, routerId };
}

app.get('/api/mikrotik/device-traffic', async (req, res) => {
  if (!deviceTrafficCollection) {
    return res.status(503).json({ success: false, error: 'Base de datos no disponible.' });
  }
  try {
    const windowStart = await ensure24hWindow();
    const range = req.query.range === 'total' ? 'total' : '24h';
    const rawRouterId = typeof req.query.routerId === 'string' && req.query.routerId.trim() ? req.query.routerId.trim() : '';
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

    res.json({ success: true, range, routerId, windowStart, devices });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error al consultar trafico por equipo.' });
  }
});

app.post('/api/mikrotik/device-traffic/reset', requireAdminAuth, async (req, res) => {
  if (!deviceTrafficCollection) {
    return res.status(503).json({ success: false, error: 'Base de datos no disponible.' });
  }
  try {
    const scope = req.body?.scope === 'all' ? 'all' : '24h';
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
    res.json({ success: true, scope, windowStart: now });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error al reiniciar contadores.' });
  }
});

server.listen(PORT, () => {
  console.log('=======================================================');
  console.log(`MikroVigia v${APP_VERSION} (Modo API MikroTik) escuchando en el puerto ${PORT}`);
  console.log('=======================================================');
});

function gracefulShutdown(signal) {
  console.log(`\nRecibida senal ${signal}, cerrando MikroVigia...`);
  mikrotikManager.stopAll();
  clearInterval(tokenCleanupTimer);
  clearInterval(wsHeartbeatTimer);
  wss.clients.forEach(client => {
    try { client.close(1001, 'Server shutting down'); } catch (_) {}
  });
  server.close(async () => {
    if (mongoClient) {
      try {
        await mongoClient.close();
        console.log('Conexion a MongoDB cerrada.');
      } catch (err) {
        console.error('Error cerrando MongoDB:', err.message);
      }
    }
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
