'use strict';

const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const { MongoClient } = require('mongodb');
const { version: APP_VERSION } = require('./package.json');
const MikroTikManager = require('./lib/mikrotik-manager');
const {
  initEncryptionKey,
  encryptSecret,
  decryptSecret,
  isEncryptedSecret,
  createAdminPasswordVerifier,
  createTlsAskValidator,
  auditLog,
} = require('./lib/security');
const { createWebhookNotifier } = require('./lib/webhook-notifier');
const { createAuthContext } = require('./lib/middleware/auth');
const { createAuthRouter } = require('./lib/routes/auth-routes');
const { createSystemRouter } = require('./lib/routes/system-routes');
const { createMikroTikRouter } = require('./lib/routes/mikrotik-routes');
const { createOvpnRouter } = require('./lib/routes/ovpn-routes');
const { createAccessRouter } = require('./lib/routes/access-routes');
const {
  createDefaultAccessConfig,
  getEffectiveUserPolicy,
  isRouterAllowedForUser,
  matchesConnectionFilter,
  projectSnapshotForUser,
  projectRouterListForUser,
} = require('./lib/access-control');

const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self' data:",
  "img-src 'self' data: blob:",
  "connect-src 'self' wss:",
  "frame-ancestors 'self'",
  "base-uri 'self'",
  "form-action 'self'",
].join('; ');

function serializeRouterConfigForDb(cfg, createdAt = null) {
  const now = new Date();
  const doc = {
    ...cfg,
    _id: cfg.id,
    password: encryptSecret(cfg.password, cfg.id),
    updatedAt: now,
  };
  if (createdAt) {
    doc.createdAt = createdAt;
  }
  return doc;
}

function createApp(options = {}) {
  const env = options.env || process.env;
  const dataDir = options.dataDir || env.DATA_DIR || '/app/data';
  const settingsFile = path.join(dataDir, 'mikrovigia-ovpn-settings.json');
  const mikrotikManager = options.mikrotikManager || new MikroTikManager();

  const verifyAdminPassword = options.verifyAdminPassword || createAdminPasswordVerifier({
    password: env.ADMIN_PASSWORD || env.MIKROVIGIA_ADMIN_PASSWORD,
    passwordHash: env.ADMIN_PASSWORD_HASH || env.MIKROVIGIA_ADMIN_PASSWORD_HASH,
  });

  if (!options.skipEncryptionInit) {
    initEncryptionKey({
      encryptionKey: env.MIKROVIGIA_ENCRYPTION_KEY,
    });
  }

  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  const server = http.createServer(app);
  const wss = new WebSocket.Server({ server, path: '/ws/ovpn', maxPayload: 64 * 1024 });

  const collections = {
    db: options.db || null,
    mikrotikConfig: options.mikrotikConfigCollection || null,
    ovpnConnections: options.ovpnConnectionsCollection || null,
    ovpnEvents: options.ovpnEventsCollection || null,
    metricsHistory: options.metricsHistoryCollection || null,
    apiTokens: options.apiTokensCollection || null,
    authSessions: options.authSessionsCollection || null,
    loginLockouts: options.loginLockoutsCollection || null,
    accessConfig: options.accessConfigCollection || null,
  };

  let accessConfig = options.accessConfig || createDefaultAccessConfig(env);
  const getAccessConfig = () => accessConfig;
  const setAccessConfig = (nextCfg) => {
    accessConfig = nextCfg;
  };

  try {
    if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });
  } catch (e) {
    console.warn('No se pudo crear DATA_DIR:', e.message);
  }

  let appSettings = {
    staleDaysThreshold: 7,
    defaultRefreshMs: 5000,
    includeAnyServiceDefault: true,
  };

  function saveSettingsToDisk() {
    try {
      if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });
      const tmpFile = `${settingsFile}.tmp`;
      fs.writeFileSync(tmpFile, JSON.stringify(appSettings, null, 2), { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmpFile, settingsFile);
    } catch (err) {
      console.error('Error guardando ajustes:', err.message);
    }
  }

  if (fs.existsSync(settingsFile)) {
    try {
      const raw = fs.readFileSync(settingsFile, 'utf8');
      const parsed = JSON.parse(raw);
      appSettings = {
        ...appSettings,
        ...parsed,
      };
    } catch (e) {
      console.error('Error cargando ajustes:', e.message);
    }
  }

  const MAX_IN_MEMORY_EVENTS = 1500;
  const inMemoryEvents = [];
  const inMemoryEventKeys = new Set();

  function pushEventToMemory(ev) {
    if (!ev || !ev.id) return false;
    if (inMemoryEventKeys.has(ev.id)) return false;
    inMemoryEventKeys.add(ev.id);
    inMemoryEvents.unshift(ev);
    if (inMemoryEvents.length > MAX_IN_MEMORY_EVENTS) {
      const removed = inMemoryEvents.pop();
      if (removed?.id) inMemoryEventKeys.delete(removed.id);
    }
    return true;
  }

  const allowedOrigins = (env.CORS_ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const authCtx = createAuthContext({
    allowedOrigins,
    getWss: () => wss,
    getApiTokensCollection: () => collections.apiTokens,
    getSessionsCollection: () => collections.authSessions,
    getLoginAttemptsCollection: () => collections.loginLockouts,
  });

  const isAllowedTlsHost = createTlsAskValidator({
    allowedHostsEnv: env.MIKROVIGIA_ALLOWED_HOSTS,
    corsOriginsEnv: env.CORS_ALLOWED_ORIGINS,
  });

  const webhookNotifier = options.webhookNotifier || createWebhookNotifier({
    webhookUrl: env.WEBHOOK_URL || '',
    webhookEvents: env.WEBHOOK_EVENTS || '',
    webhookSecret: env.WEBHOOK_SECRET || '',
  });

  // Security headers & scanner blocking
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

  app.use((req, res, next) => {
    let normPath = '';
    try {
      normPath = decodeURIComponent(req.path || '').toLowerCase();
    } catch (_) {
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

  app.use(cors((req, callback) => {
    const origin = req.headers.origin;
    if (!origin) return callback(null, { origin: true });
    if (allowedOrigins.length > 0 && allowedOrigins.includes(origin)) {
      return callback(null, { origin: true });
    }
    try {
      const u = new URL(origin);
      const reqHost = (req.headers.host || '').split(',')[0].trim();
      if (reqHost && u.host === reqHost) {
        return callback(null, { origin: true });
      }
    } catch (_) {}
    return callback(null, { origin: false });
  }));

  app.use(express.json({ limit: '1mb' }));
  app.use(express.static(path.join(__dirname, 'public'), {
    maxAge: '15m',
    etag: true,
    dotfiles: 'deny',
  }));

  // CSRF & Auth middlewares for /api
  app.use('/api', authCtx.csrfMiddleware);
  app.use('/api', authCtx.apiAuthMiddleware);

  // WebSocket authentication & heartbeat
  function isAllowedWsOrigin(req) {
    const origin = req.headers.origin;
    if (!origin) return env.ALLOW_NO_ORIGIN_WS === 'true';
    if (allowedOrigins.length > 0 && allowedOrigins.includes(origin)) return true;
    try {
      const u = new URL(origin);
      const reqHost = (req.headers.host || '').split(',')[0].trim();
      if (reqHost && u.host === reqHost) return true;
    } catch (_) {}
    return false;
  }

  const wsHeartbeatTimer = setInterval(() => {
    wss.clients.forEach((client) => {
      if (!authCtx.isValidToken(client.sessionToken)) {
        try {
          if (client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify({ type: 'auth_error', message: 'Sesion expirada' }));
          }
          client.close(4001, 'Session expired');
        } catch (_) {}
        return;
      }
      if (client.isAlive === false) return client.terminate();
      client.isAlive = false;
      client.ping();
    });
  }, 30000);
  wsHeartbeatTimer.unref();

  wss.on('connection', (ws, req) => {
    if (!isAllowedWsOrigin(req)) {
      ws.close(4003, 'Forbidden Origin');
      return;
    }
    const token = authCtx.extractAuthToken(req);
    const sessionUser = authCtx.getSessionUser(token);
    if (!sessionUser) {
      ws.send(JSON.stringify({ type: 'auth_error', message: 'No autorizado' }));
      ws.close(4001, 'Unauthorized');
      return;
    }
    ws.sessionToken = token;
    ws.authUser = sessionUser;
    ws.isAlive = true;
    ws.on('pong', () => { ws.isAlive = true; });
  });

  function broadcastWs(payloadObj) {
    let adminMsg = null;
    wss.clients.forEach((client) => {
      if (client.readyState !== WebSocket.OPEN) return;
      const sessionUser = authCtx.getSessionUser(client.sessionToken);
      if (!sessionUser) {
        try { client.close(4001, 'Session expired'); } catch (_) {}
        return;
      }
      client.authUser = sessionUser;

      const eff = getEffectiveUserPolicy(sessionUser, accessConfig);
      if (!eff || eff.role === 'admin') {
        if (adminMsg === null) adminMsg = JSON.stringify(payloadObj);
        client.send(adminMsg);
        return;
      }

      if (eff.revokedByPolicy) return;

      if (payloadObj.type === 'access_policy_updated') {
        client.send(JSON.stringify({ type: 'access_policy_updated' }));
        return;
      }

      if (payloadObj.type === 'mikrotik_fleet') {
        const routers = projectRouterListForUser(payloadObj.routers || [], eff, accessConfig);
        client.send(JSON.stringify({
          type: 'mikrotik_fleet',
          routers,
          defaultRouterId: routers[0]?.id || 'default',
        }));
        return;
      }

      if (payloadObj.type === 'ovpn_update') {
        if (!isRouterAllowedForUser(eff, payloadObj.routerId)) return;
        const projected = projectSnapshotForUser(payloadObj.data, eff, accessConfig);
        client.send(JSON.stringify({ type: 'ovpn_update', routerId: payloadObj.routerId, data: projected }));
        return;
      }

      if (payloadObj.type === 'ovpn_events') {
        if (!eff.visibility?.showEventsTab) return;
        const filtered = (payloadObj.events || [])
          .filter((ev) => isRouterAllowedForUser(eff, ev.routerId) && matchesConnectionFilter(ev.name, eff.connectionFilters))
          .map((ev) => ({
            ...ev,
            callerId: eff.visibility.showIps ? ev.callerId : '',
            address: eff.visibility.showIps ? ev.address : '',
          }));
        if (filtered.length > 0) {
          client.send(JSON.stringify({ type: 'ovpn_events', events: filtered }));
        }
      }
    });
  }

  // Wire MikroTikManager callbacks
  mikrotikManager.setOnUpdate((snapshot) => {
    broadcastWs({ type: 'ovpn_update', routerId: snapshot.routerId, data: snapshot });
  });

  mikrotikManager.setOnFleetChange((routers) => {
    broadcastWs({
      type: 'mikrotik_fleet',
      routers,
      defaultRouterId: mikrotikManager.getDefaultRouterId(),
    });
  });

  mikrotikManager.setOnOvpnEvents((events) => {
    if (!Array.isArray(events) || events.length === 0) return;
    const mongoBatch = [];
    const newBroadcast = [];
    for (const ev of events) {
      if (!pushEventToMemory(ev)) continue;
      newBroadcast.push(ev);
      if (collections.ovpnEvents) {
        const dt = new Date(ev.timestamp);
        mongoBatch.push({
          ...ev,
          createdAt: !isNaN(dt.getTime()) ? dt : new Date(),
        });
      }
    }
    if (newBroadcast.length > 0) {
      broadcastWs({ type: 'ovpn_events', events: newBroadcast });
    }
    if (collections.ovpnEvents && mongoBatch.length > 0) {
      collections.ovpnEvents.insertMany(mongoBatch, { ordered: false }).catch((err) => {
        if (err?.code !== 11000 && !String(err?.message || '').includes('E11000')) {
          console.error('[MongoDB] Error insertando ovpn_events:', err.message);
        }
      });
    }
  });

  mikrotikManager.setOnOvpnStatePersist(async (routerId, records) => {
    if (!collections.ovpnConnections || !Array.isArray(records) || records.length === 0) return;
    try {
      const now = new Date();
      const ops = records.map((rec) => ({
        updateOne: {
          filter: { _id: rec.key },
          update: {
            $set: {
              ...rec,
              updatedAt: now,
            },
          },
          upsert: true,
        },
      }));
      await collections.ovpnConnections.bulkWrite(ops, { ordered: false });
    } catch (err) {
      console.warn('[OVPN] Error persistiendo historial en MongoDB:', err?.message || err);
    }
  });

  mikrotikManager.setOnConfigAutoUpdate(async (svc) => {
    if (!collections.mikrotikConfig || !svc?.config?.id) return;
    try {
      await collections.mikrotikConfig.updateOne(
        { _id: svc.config.id },
        { $set: { tlsFingerprint: svc.config.tlsFingerprint || '', updatedAt: new Date() } }
      );
      auditLog('router_tls_fingerprint_learned', { routerId: svc.config.id, fingerprint: svc.config.tlsFingerprint });
    } catch (err) {
      console.warn('[MikroTik] Error persistiendo huella TLS:', err?.message || err);
    }
  });

  mikrotikManager.setOnMetricsSample(async (sample) => {
    if (!collections.metricsHistory || !sample) return;
    try {
      await collections.metricsHistory.insertOne({
        ...sample,
        routerId: sample.routerId || 'default',
        createdAt: new Date(sample.ts || Date.now()),
      });
    } catch (err) {
      console.warn('[MetricsHistory] Error guardando muestra:', err?.message || err);
    }
  });

  mikrotikManager.setOnCriticalEvent((event) => {
    if (webhookNotifier.isEnabled()) {
      webhookNotifier.notify(event).catch(() => {});
    }
  });

  // Mount domain routers
  app.use('/api', createAuthRouter({
    authCtx,
    verifyAdminPassword,
    localAdminUsername: env.ADMIN_USERNAME || 'admin',
    getAccessConfig,
    authenticateAdImpl: options.authenticateAdImpl,
    getApiTokensCollection: () => collections.apiTokens,
  }));

  app.use('/api', createAccessRouter({
    authCtx,
    mikrotikManager,
    getAccessConfig,
    setAccessConfig,
    getAccessConfigCollection: () => collections.accessConfig,
    broadcastWs,
    testAdImpl: options.testAdImpl,
    authenticateAdImpl: options.authenticateAdImpl,
  }));

  app.use('/api', createSystemRouter({
    authCtx,
    isAllowedTlsHost,
    getAppSettings: () => appSettings,
    saveSettingsToDisk,
    getDb: () => collections.db,
    mikrotikManager,
    webhookNotifier,
  }));

  app.use('/api', createMikroTikRouter({
    authCtx,
    mikrotikManager,
    serializeRouterConfigForDb,
    broadcastWs,
    getMikrotikConfigCollection: () => collections.mikrotikConfig,
    getAccessConfig,
  }));

  app.use('/api', createOvpnRouter({
    mikrotikManager,
    inMemoryEvents,
    getAccessConfig,
    getOvpnConnectionsCollection: () => collections.ovpnConnections,
    getOvpnEventsCollection: () => collections.ovpnEvents,
    getMetricsHistoryCollection: () => collections.metricsHistory,
  }));

  return {
    app,
    server,
    wss,
    authCtx,
    collections,
    mikrotikManager,
    inMemoryEvents,
    pushEventToMemory,
    getAccessConfig,
    setAccessConfig,
    stopTimers: () => {
      authCtx.stopTimers();
      clearInterval(wsHeartbeatTimer);
    },
  };
}

if (require.main === module) {
  const PORT = process.env.PORT || 8080;
  const MONGO_URL = process.env.MONGO_URL || 'mongodb://mikrovigia-db:27017/mikrovigia';

  if (
    process.env.ALLOW_UNAUTHENTICATED_MONGO !== 'true' &&
    (MONGO_URL.includes('cambia-esta-clave-mongo') || !MONGO_URL.includes('@'))
  ) {
    console.error('[SEGURIDAD] MONGO_URL invalida: requiere credenciales reales y distintas del ejemplo.');
    process.exit(1);
  }

  let ctx;
  try {
    ctx = createApp();
  } catch (err) {
    console.error(`[SEGURIDAD] ${err.message}`);
    process.exit(1);
  }

  const { server, wss, authCtx, collections, mikrotikManager, setAccessConfig, stopTimers } = ctx;
  const ENV_USE_TLS = String(process.env.MIKROTIK_TLS || 'true').toLowerCase() === 'true';
  const ENV_FALLBACK_ROUTER = process.env.MIKROTIK_HOST
    ? {
        id: 'default',
        name: '',
        host: process.env.MIKROTIK_HOST || '',
        port: Number(process.env.MIKROTIK_PORT) || (ENV_USE_TLS ? 8729 : 8728),
        user: process.env.MIKROTIK_USER || 'admin',
        password: process.env.MIKROTIK_PASSWORD || '',
        useTls: ENV_USE_TLS,
        tlsVerifyMode: process.env.MIKROTIK_TLS_VERIFY || 'tofu',
        tlsFingerprint: process.env.MIKROTIK_TLS_FINGERPRINT || '',
        tlsCaCert: process.env.MIKROTIK_TLS_CA_CERT || '',
        includeAnyService: String(process.env.OVPN_INCLUDE_ANY_SERVICE || 'true').toLowerCase() !== 'false',
        pollIntervalMs: Number(process.env.MIKROTIK_POLL_MS) || 5000,
        enabled: true,
      }
    : null;

  let mongoClient = null;
  let mongoRetryTimer = null;
  let isShuttingDown = false;
  let fallbackLoaded = false;
  let retryAttempt = 0;

  async function initMongoCollections(client) {
    mongoClient = client;
    const dbName = MONGO_URL.split('/').pop().split('?')[0] || 'mikrovigia';
    const db = client.db(dbName);
    collections.db = db;
    collections.mikrotikConfig = db.collection('mikrotik_config');
    collections.ovpnConnections = db.collection('ovpn_connections');
    collections.ovpnEvents = db.collection('ovpn_events');
    collections.metricsHistory = db.collection('ovpn_metrics_history');
    collections.apiTokens = db.collection('api_tokens');
    collections.authSessions = db.collection('auth_sessions');
    collections.loginLockouts = db.collection('login_lockouts');
    collections.accessConfig = db.collection('access_config');
    console.log('Conectado a MongoDB correctamente.');

    collections.ovpnConnections.createIndex({ routerId: 1, lastSeenAt: -1 }).catch(() => {});
    collections.ovpnEvents.createIndex({ createdAt: 1 }, { expireAfterSeconds: 7776000 }).catch(() => {});
    collections.ovpnEvents.createIndex({ routerId: 1, createdAt: -1 }).catch(() => {});
    collections.ovpnEvents.createIndex({ connectionKey: 1, createdAt: -1 }).catch(() => {});
    collections.ovpnEvents.createIndex({ id: 1 }, { unique: true, sparse: true }).catch(() => {});
    collections.metricsHistory.createIndex({ createdAt: 1 }, { expireAfterSeconds: 604800 }).catch(() => {});
    collections.metricsHistory.createIndex({ routerId: 1, createdAt: -1 }).catch(() => {});
    collections.apiTokens.createIndex({ tokenHash: 1 }, { unique: true }).catch(() => {});
    collections.authSessions.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }).catch(() => {});
    collections.authSessions.createIndex({ tokenHash: 1 }, { unique: true }).catch(() => {});
    collections.loginLockouts.createIndex({ updatedAt: 1 }, { expireAfterSeconds: 86400 }).catch(() => {});

    await authCtx.hydrateFromDb();

    try {
      const accessDoc = await collections.accessConfig.findOne({ _id: 'default' });
      if (accessDoc && accessDoc.ad) {
        let plainBindPwd = '';
        if (isEncryptedSecret(accessDoc.ad.bindPassword)) {
          plainBindPwd = decryptSecret(accessDoc.ad.bindPassword, 'ad-bind');
        } else if (typeof accessDoc.ad.bindPassword === 'string') {
          plainBindPwd = accessDoc.ad.bindPassword;
        }
        setAccessConfig({
          ad: { ...accessDoc.ad, bindPassword: plainBindPwd },
          rules: Array.isArray(accessDoc.rules) ? accessDoc.rules : [],
        });
        console.log(`[AD/RBAC] Politica de acceso cargada (${(accessDoc.rules || []).length} regla(s), AD=${Boolean(accessDoc.ad.enabled)}).`);
      }
    } catch (accErr) {
      console.warn('[AD/RBAC] No se pudo leer access_config desde MongoDB:', accErr.message);
    }

    try {
      const docs = await collections.mikrotikConfig.find({}).toArray();
      const hydratedDocs = [];
      for (const doc of docs) {
        const id = String(doc._id || doc.id || 'default');
        let plainPassword = '';
        if (isEncryptedSecret(doc.password)) {
          plainPassword = decryptSecret(doc.password, id);
        } else if (typeof doc.password === 'string' && doc.password) {
          plainPassword = doc.password;
          collections.mikrotikConfig.updateOne(
            { _id: doc._id },
            { $set: { password: encryptSecret(plainPassword, id), updatedAt: new Date() } }
          ).catch(() => {});
        }
        hydratedDocs.push({ ...doc, password: plainPassword });
      }
      mikrotikManager.loadFromConfigs(hydratedDocs, ENV_FALLBACK_ROUTER);
      fallbackLoaded = true;
      console.log(`[MikroTik] Flota cargada: ${mikrotikManager.services.size} router(s) configurados.`);

      try {
        const histDocs = await collections.ovpnConnections.find({}).toArray();
        mikrotikManager.hydrateOvpnHistory(histDocs);
        console.log(`[OVPN] Historial hidratado: ${histDocs.length} registro(s).`);
      } catch (histErr) {
        console.warn('[OVPN] No se pudo hidratar historial desde MongoDB:', histErr.message);
      }
    } catch (cfgErr) {
      console.warn('No se pudo leer mikrotik_config desde MongoDB:', cfgErr.message);
      if (!fallbackLoaded && ENV_FALLBACK_ROUTER) {
        mikrotikManager.loadFromConfigs([], ENV_FALLBACK_ROUTER);
        fallbackLoaded = true;
      }
    }
  }

  async function connectMongoWithRetry() {
    if (isShuttingDown) return;
    try {
      const client = await MongoClient.connect(MONGO_URL);
      retryAttempt = 0;
      await initMongoCollections(client);
    } catch (err) {
      console.error('Error conectando a MongoDB:', err.message);
      if (!fallbackLoaded && ENV_FALLBACK_ROUTER) {
        mikrotikManager.loadFromConfigs([], ENV_FALLBACK_ROUTER);
        fallbackLoaded = true;
      }
      if (isShuttingDown) return;
      const delayMs = Math.min(2000 * Math.pow(2, retryAttempt), 30000);
      retryAttempt += 1;
      console.warn(`[MongoDB] Reintentando conexion en ${Math.round(delayMs / 1000)}s...`);
      mongoRetryTimer = setTimeout(connectMongoWithRetry, delayMs);
      mongoRetryTimer.unref();
    }
  }

  connectMongoWithRetry();

  server.listen(PORT, () => {
    console.log('=======================================================');
    console.log(`MikroVigia OVPN v${APP_VERSION} (Modo API MikroTik) escuchando en el puerto ${PORT}`);
    console.log('=======================================================');
  });

  function gracefulShutdown(signal) {
    console.log(`\nRecibida senal ${signal}, cerrando MikroVigia OVPN...`);
    isShuttingDown = true;
    if (mongoRetryTimer) {
      clearTimeout(mongoRetryTimer);
      mongoRetryTimer = null;
    }
    mikrotikManager.stopAll();
    stopTimers();
    wss.clients.forEach((client) => {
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
}

module.exports = { createApp, serializeRouterConfigForDb };
