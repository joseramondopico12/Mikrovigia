const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const cors = require('cors');
const crypto = require('crypto');
const { MongoClient } = require('mongodb');
const { version: APP_VERSION } = require('./package.json');
const {
  isPrivateOrReservedIpv4,
  classifyFlowDirection,
  extractFlowFromMessage,
  extractDhcpFromMessage,
  parseSyslogLine
} = require('./lib/parser');

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
const server = http.createServer(app);
const wss = new WebSocket.Server({ server, path: '/ws/logs', maxPayload: 64 * 1024 });

const PORT = process.env.PORT || 8080;
const DATA_DIR = process.env.DATA_DIR || '/app/data';
const LOG_FILE = process.env.LOG_FILE || '/var/log/syslog/router.log';
const MONGO_URL = process.env.MONGO_URL || 'mongodb://mikrovigia-db:27017/mikrovigia';
const SETTINGS_FILE = path.join(DATA_DIR, 'mikrovigia-settings.json');
const CLEAR_OFFSET_FILE = path.join(DATA_DIR, 'clear-offset.json');

const DEFAULT_HOME_LAT = Number.isFinite(parseFloat(process.env.HOME_LAT)) ? parseFloat(process.env.HOME_LAT) : 40.4168;
const DEFAULT_HOME_LNG = Number.isFinite(parseFloat(process.env.HOME_LNG)) ? parseFloat(process.env.HOME_LNG) : -3.7038;
const DEFAULT_HOME_LABEL = (process.env.HOME_LABEL || 'Mi Router').trim().slice(0, 40) || 'Mi Router';

// Ensure data & log directories exist
try {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
} catch (e) {
  console.warn('No se pudo crear DATA_DIR:', e.message);
}

// MongoDB Connection
let mongoClient, db, logsCollection, geoipCollection, telemetryCollection;
MongoClient.connect(MONGO_URL)
  .then(client => {
    mongoClient = client;
    const dbName = MONGO_URL.split('/').pop().split('?')[0] || 'mikrovigia';
    db = client.db(dbName);
    logsCollection = db.collection('logs');
    geoipCollection = db.collection('geoip_cache');
    telemetryCollection = db.collection('router_telemetry');
    telemetryCollection.createIndex({ host: 1 }, { unique: true }).catch(() => {});
    console.log('Conectado a MongoDB:', dbName);

    // Indice TTL de 90 dias (7776000 segundos)
    logsCollection.createIndex({ createdAt: 1 }, { expireAfterSeconds: 7776000 })
      .then(() => console.log('Indice TTL verificado (retencion 90 dias)'))
      .catch(err => console.error('Error creando indice TTL:', err.message));

    // Indices para consultas de historico
    logsCollection.createIndex({ createdAt: -1 }).catch(() => {});
    logsCollection.createIndex({ host: 1, createdAt: -1 }).catch(() => {});
    logsCollection.createIndex({ severity: 1, createdAt: -1 }).catch(() => {});
    logsCollection.createIndex({ isDemo: 1, createdAt: -1 }).catch(() => {});

    // Cache GeoIP (7 dias)
    geoipCollection.createIndex({ updatedAt: 1 }, { expireAfterSeconds: 604800 }).catch(() => {});
    geoipCollection.createIndex({ ip: 1 }, { unique: true }).catch(() => {});
  })
  .catch(err => {
    console.error('Error conectando a MongoDB:', err.message);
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

// Proteger el resto de rutas /api
app.use('/api', (req, res, next) => {
  const token = extractAuthToken(req);
  if (isValidToken(token)) return next();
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
    lastRotatedDate = null;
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
// LECTURA DE LOGS, HISTORICO Y TAILING EN TIEMPO REAL
// =============================================================================
let clearOffset = 0;
try {
  if (fs.existsSync(CLEAR_OFFSET_FILE)) {
    const rawOffset = JSON.parse(fs.readFileSync(CLEAR_OFFSET_FILE, 'utf8'));
    if (Number.isFinite(rawOffset.clearOffset) && rawOffset.clearOffset >= 0) {
      clearOffset = rawOffset.clearOffset;
    }
  }
} catch (_) {}

function saveClearOffset(offset) {
  clearOffset = offset;
  try {
    fs.writeFileSync(CLEAR_OFFSET_FILE, JSON.stringify({ clearOffset: offset }), 'utf8');
  } catch (_) {}
}

async function getLastLogLinesAsync(maxLines = 5000) {
  const resultLines = [];
  let fh = null;
  try {
    const stats = await fsp.stat(LOG_FILE);
    if (clearOffset < stats.size) {
      const sizeToRead = stats.size - clearOffset;
      const actualReadSize = Math.min(sizeToRead, 10 * 1024 * 1024);
      const readOffset = stats.size - actualReadSize;

      const buffer = Buffer.alloc(actualReadSize);
      fh = await fsp.open(LOG_FILE, 'r');
      await fh.read(buffer, 0, actualReadSize, readOffset);
      await fh.close();
      fh = null;

      const data = buffer.toString('utf8').replace(/\0/g, '');
      const lines = data.split(/\r?\n/).filter(line => line.trim().length > 0);
      resultLines.push(...lines.slice(-maxLines));
    }
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error('Error leyendo archivo de logs:', err.message);
    }
  } finally {
    if (fh) {
      try { await fh.close(); } catch (_) {}
    }
  }
  return resultLines.slice(-maxLines);
}

app.get('/api/logs', async (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 1000, 1), 10000);
    const rawLines = await getLastLogLinesAsync(limit);
    const parsed = rawLines.map((line, idx) => parseSyslogLine(line, idx + 1)).filter(Boolean);
    res.json({ success: true, count: parsed.length, logs: parsed });
  } catch (err) {
    console.error('Error en GET /api/logs:', err.message);
    res.status(500).json({ success: false, error: 'Error interno al leer logs' });
  }
});

app.get('/api/stats', async (req, res) => {
  try {
    const rawLines = await getLastLogLinesAsync(1000);
    const parsed = rawLines.map((line, idx) => parseSyslogLine(line, idx + 1)).filter(Boolean);
    const stats = {
      total: parsed.length,
      firewall: parsed.filter(l => l.severity === 'firewall').length,
      dhcp: parsed.filter(l => l.severity === 'dhcp').length,
      warning: parsed.filter(l => l.severity === 'warning').length,
      error: parsed.filter(l => l.severity === 'error' || l.severity === 'critical').length,
      hosts: [...new Set(parsed.map(l => l.host))]
    };
    res.json({ success: true, stats });
  } catch (err) {
    console.error('Error en GET /api/stats:', err.message);
    res.status(500).json({ success: false, error: 'Error interno al calcular estadisticas' });
  }
});

app.get('/api/telemetry', async (req, res) => {
  if (!telemetryCollection) {
    return res.status(503).json({ success: false, error: 'Base de datos no conectada.' });
  }
  try {
    const routers = await telemetryCollection.find({}).sort({ updatedAt: -1 }).toArray();
    res.json({ success: true, count: routers.length, routers });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Error consultando telemetria.' });
  }
});

app.get('/api/history', async (req, res) => {
  if (!logsCollection) {
    return res.status(503).json({ success: false, error: 'Base de datos historica no conectada.' });
  }
  try {
    const { from, to, q, includeDemo } = req.query;
    const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 200, 1), 1000);
    const skip = (page - 1) * limit;
    const filter = {};
    if (includeDemo !== 'true') {
      filter.isDemo = { $ne: true };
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
        filter.$or = [
          { raw: { $regex: safeQ, $options: 'i' } },
          { host: { $regex: safeQ, $options: 'i' } },
          { severity: { $regex: safeQ, $options: 'i' } }
        ];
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
    if (fs.existsSync(LOG_FILE)) {
      try {
        fs.truncateSync(LOG_FILE, 0);
        filePosition = 0;
        saveClearOffset(0);
      } catch (e) {
        // Si el archivo no permite truncado por permisos, avanzamos el puntero logico
        const st = fs.statSync(LOG_FILE);
        filePosition = st.size;
        saveClearOffset(st.size);
      }
    }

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

// Deduplicador corto (1.5s) para evitar eventos repetidos por reglas solapadas
const recentLogFingerprints = new Map();
const DEDUP_WINDOW_MS = 1500;

function isDuplicateSyslogEvent(parsed) {
  if (!parsed || !parsed.message) return false;
  const now = Date.now();
  const key = `${parsed.host}|${parsed.message}`;
  const lastSeen = recentLogFingerprints.get(key);
  if (lastSeen && (now - lastSeen) < DEDUP_WINDOW_MS) return true;
  recentLogFingerprints.set(key, now);
  if (recentLogFingerprints.size > 500) {
    for (const [k, ts] of recentLogFingerprints.entries()) {
      if (now - ts >= DEDUP_WINDOW_MS) recentLogFingerprints.delete(k);
    }
  }
  return false;
}

// Polling de router.log
let filePosition = 0;
if (fs.existsSync(LOG_FILE)) {
  try {
    filePosition = fs.statSync(LOG_FILE).size;
  } catch (e) {}
}

let isTailing = false;
const tailerTimer = setInterval(async () => {
  if (isTailing) return;
  isTailing = true;
  let handle = null;
  try {
    const stats = await fs.promises.stat(LOG_FILE).catch(() => null);
    if (!stats) return;
    if (stats.size < filePosition) {
      filePosition = 0;
      saveClearOffset(0);
    }
    if (stats.size > filePosition) {
      const bufferSize = Math.min(stats.size - filePosition, 65536);
      const buffer = Buffer.alloc(bufferSize);
      handle = await fs.promises.open(LOG_FILE, 'r');
      const { bytesRead } = await handle.read(buffer, 0, bufferSize, filePosition);
      await handle.close();
      handle = null;

      if (bytesRead > 0) {
        const lastNewlineIdx = buffer.lastIndexOf(0x0a, bytesRead - 1);
        if (lastNewlineIdx === -1 && bytesRead < 65536) {
          return;
        }
        const completeBytes = lastNewlineIdx !== -1 ? lastNewlineIdx + 1 : bytesRead;
        filePosition += completeBytes;
        const cleanChunk = buffer.toString('utf8', 0, completeBytes).replace(/\0/g, '');
        const lines = cleanChunk.split(/\r?\n/);
        const mongoBatch = [];
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          const parsed = parseSyslogLine(trimmed);
          if (parsed && !isDuplicateSyslogEvent(parsed)) {
            broadcastLog(parsed);
            if (telemetryCollection && parsed.telemetry) {
              telemetryCollection.updateOne(
                { host: parsed.host },
                { $set: { host: parsed.host, telemetry: parsed.telemetry, updatedAt: new Date() } },
                { upsert: true }
              ).catch(err => console.error('[MongoDB] Error guardando telemetria:', err.message));
            }
            if (logsCollection) {
              const dt = new Date(parsed.timestamp);
              const { id, ...mongoDoc } = parsed;
              mongoDoc.createdAt = !isNaN(dt.getTime()) ? dt : new Date();
              mongoBatch.push(mongoDoc);
            }
          }
        }
        if (logsCollection && mongoBatch.length > 0) {
          logsCollection.insertMany(mongoBatch, { ordered: false }).catch(err => {
            console.error('[MongoDB] Error insertando lote de logs:', err.message);
          });
        }
      }
    }
  } catch (err) {
    console.error('Error leyendo stream de logs:', err.message);
  } finally {
    if (handle) await handle.close().catch(() => {});
    isTailing = false;
  }
}, 500);

async function pruneOldRotatedLogs(logDir, maxAgeDays = 90) {
  try {
    const entries = await fs.promises.readdir(logDir);
    const cutoff = Date.now() - maxAgeDays * 24 * 60 * 60 * 1000;
    for (const name of entries) {
      if (!/^router-\d{4}-\d{2}-\d{2}\.log$/.test(name)) continue;
      const fullPath = path.join(logDir, name);
      const st = await fs.promises.stat(fullPath).catch(() => null);
      if (st && st.mtimeMs < cutoff) {
        await fs.promises.unlink(fullPath).catch(() => {});
      }
    }
  } catch (e) {}
}

// Rotacion diaria programada
let lastRotatedDate = null;
let isRotating = false;
const rotationTimer = setInterval(async () => {
  if (isRotating || !appSettings.enableRotation || !appSettings.rotationTime) return;
  const now = new Date();
  const [rotHour, rotMin] = appSettings.rotationTime.split(':').map(Number);
  const yyyy = now.getFullYear();
  const mm = String(now.getMonth() + 1).padStart(2, '0');
  const dd = String(now.getDate()).padStart(2, '0');
  const currentDateStr = `${yyyy}-${mm}-${dd}`;
  const currentMinutes = now.getHours() * 60 + now.getMinutes();
  const targetMinutes = rotHour * 60 + rotMin;

  if (currentMinutes >= targetMinutes && (currentMinutes - targetMinutes) <= 2 && lastRotatedDate !== currentDateStr) {
    isRotating = true;
    try {
      const st = await fs.promises.stat(LOG_FILE).catch(() => null);
      if (st) {
        try {
          const archivePath = path.join(path.dirname(LOG_FILE), `router-${currentDateStr}.log`);
          await fs.promises.copyFile(LOG_FILE, archivePath);
          await fs.promises.truncate(LOG_FILE, 0);
          filePosition = 0;
          saveClearOffset(0);
        } catch (e) {
          const stNow = await fs.promises.stat(LOG_FILE);
          filePosition = stNow.size;
          saveClearOffset(stNow.size);
        }
        await pruneOldRotatedLogs(path.dirname(LOG_FILE), 90);
        lastRotatedDate = currentDateStr;
        const clearMsg = JSON.stringify({ type: 'sys_clear_panel' });
        wss.clients.forEach(client => {
          if (client.readyState === WebSocket.OPEN) client.send(clearMsg);
        });
        console.log(`[Rotacion] Panel reiniciado para el dia ${currentDateStr}`);
      }
    } catch (err) {
      console.error('[Rotacion] Error:', err.message);
    } finally {
      isRotating = false;
    }
  }
}, 5000);

server.listen(PORT, () => {
  console.log('=======================================================');
  console.log(`MikroVigia v${APP_VERSION} escuchando en el puerto ${PORT}`);
  console.log(`Archivo Syslog: ${LOG_FILE}`);
  console.log('=======================================================');
});

function gracefulShutdown(signal) {
  console.log(`\nRecibida senal ${signal}, cerrando MikroVigia...`);
  clearInterval(tokenCleanupTimer);
  clearInterval(wsHeartbeatTimer);
  clearInterval(tailerTimer);
  clearInterval(rotationTimer);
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
