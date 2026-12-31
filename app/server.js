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
const { createAiReportService } = require('./lib/ai-report-service');
const { createAiDecisionService } = require('./lib/ai-decision-service');
const { createAuthContext } = require('./lib/middleware/auth');
const { createAuthRouter } = require('./lib/routes/auth-routes');
const { createSystemRouter } = require('./lib/routes/system-routes');
const { createLogsRouter } = require('./lib/routes/logs-routes');
const { createMikroTikRouter } = require('./lib/routes/mikrotik-routes');
const { createAiRouter } = require('./lib/routes/ai-routes');
const { MetricsArchiveAggregator } = require('./lib/metrics-archive');

const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "font-src 'self' data:",
  "img-src 'self' data: blob: https://tile.openstreetmap.org https://*.tile.openstreetmap.org",
  "connect-src 'self' wss:",
  "frame-ancestors 'self'",
  "base-uri 'self'",
  "form-action 'self'",
].join('; ');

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
  '51820': 'WireGuard',
};

const TRAFFIC_WINDOW_MS = 24 * 60 * 60 * 1000;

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
  const settingsFile = path.join(dataDir, 'mikrovigia-settings.json');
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
  const rawTrustProxy = env.TRUST_PROXY !== undefined ? String(env.TRUST_PROXY).trim() : 'loopback, linklocal, uniquelocal';
  let trustProxyVal = rawTrustProxy;
  if (rawTrustProxy === 'false' || rawTrustProxy === '0' || rawTrustProxy === '') trustProxyVal = false;
  else if (rawTrustProxy === 'true') trustProxyVal = true;
  else if (/^\d+$/.test(rawTrustProxy)) trustProxyVal = Number(rawTrustProxy);
  app.set('trust proxy', trustProxyVal);
  app.disable('x-powered-by');
  const server = http.createServer(app);
  const wss = new WebSocket.Server({ server, path: '/ws/logs', maxPayload: 64 * 1024 });

  const collections = {
    db: options.db || null,
    logs: options.logsCollection || null,
    geoip: options.geoipCollection || null,
    mikrotikConfig: options.mikrotikConfigCollection || null,
    apiTokens: options.apiTokensCollection || null,
    deviceTraffic: options.deviceTrafficCollection || null,
    metricsHistory: options.metricsHistoryCollection || null,
    metricsArchive: options.metricsArchiveCollection || null,
    authSessions: options.authSessionsCollection || null,
    loginLockouts: options.loginLockoutsCollection || null,
    aiReports: options.aiReportsCollection || null,
    aiDecisions: options.aiDecisionsCollection || null,
    apiKeyFailures: options.apiKeyFailuresCollection || null,
  };

  try {
    if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32') {
      try { fs.chmodSync(dataDir, 0o700); } catch (_) {}
    }
  } catch (e) {
    console.warn('No se pudo crear DATA_DIR:', e.message);
  }

  const rawHomeLat = env.HOME_LAT !== undefined && env.HOME_LAT !== '' ? env.HOME_LAT : env.MIKROVIGIA_HOME_LAT;
  const rawHomeLng = env.HOME_LNG !== undefined && env.HOME_LNG !== '' ? env.HOME_LNG : env.MIKROVIGIA_HOME_LNG;
  const rawHomeLabel = env.HOME_LABEL || env.MIKROVIGIA_HOME_LABEL || 'Mi Router';
  const DEFAULT_HOME_LAT = Number.isFinite(parseFloat(rawHomeLat)) ? parseFloat(rawHomeLat) : 40.4168;
  const DEFAULT_HOME_LNG = Number.isFinite(parseFloat(rawHomeLng)) ? parseFloat(rawHomeLng) : -3.7038;
  const DEFAULT_HOME_LABEL = String(rawHomeLabel).trim().slice(0, 40) || 'Mi Router';

  let appSettings = {
    homeCoords: {
      lat: DEFAULT_HOME_LAT,
      lng: DEFAULT_HOME_LNG,
      label: DEFAULT_HOME_LABEL,
    },
    portAliases: { ...DEFAULT_PORT_ALIASES },
    deviceAliases: {},
  };

  function saveSettingsToDisk() {
    try {
      if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
      const tmpFile = `${settingsFile}.tmp`;
      fs.writeFileSync(tmpFile, JSON.stringify(appSettings, null, 2), { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmpFile, settingsFile);
      if (process.platform !== 'win32') {
        try { fs.chmodSync(dataDir, 0o700); } catch (_) {}
        try { fs.chmodSync(settingsFile, 0o600); } catch (_) {}
      }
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
        homeCoords: { ...appSettings.homeCoords, ...(parsed.homeCoords || {}) },
        portAliases: parsed.portAliases !== undefined ? parsed.portAliases : { ...DEFAULT_PORT_ALIASES },
        deviceAliases: (parsed.deviceAliases && typeof parsed.deviceAliases === 'object') ? parsed.deviceAliases : {},
      };
    } catch (e) {
      console.error('Error cargando ajustes:', e.message);
    }
  }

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

  const allowedOrigins = (env.CORS_ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const authCtx = createAuthContext({
    allowedOrigins,
    getWss: () => wss,
    getApiTokensCollection: () => collections.apiTokens,
    getSessionsCollection: () => collections.authSessions,
    getLoginAttemptsCollection: () => collections.loginLockouts,
    getApiKeyFailuresCollection: () => collections.apiKeyFailures,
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
    maxAge: 0,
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
    if (!authCtx.isValidToken(token)) {
      ws.send(JSON.stringify({ type: 'auth_error', message: 'No autorizado' }));
      ws.close(4001, 'Unauthorized');
      return;
    }
    ws.sessionToken = token;
    ws.isAlive = true;
    ws.on('pong', () => { ws.isAlive = true; });
    ws.on('close', () => {
      let hasOpenClients = false;
      wss.clients.forEach((client) => {
        if (client !== ws && client.readyState === WebSocket.OPEN) {
          hasOpenClients = true;
        }
      });
      if (!hasOpenClients && mikrotikManager.isRealtimeMode()) {
        mikrotikManager.setRealtimeMode(false);
      }
    });
  });

  function broadcastWs(payloadObj) {
    const msg = JSON.stringify(payloadObj);
    wss.clients.forEach((client) => {
      if (client.readyState !== WebSocket.OPEN) return;
      if (!authCtx.isValidToken(client.sessionToken)) {
        try { client.close(4001, 'Session expired'); } catch (_) {}
        return;
      }
      client.send(msg);
    });
  }

  function broadcastLog(logObj) {
    broadcastWs({ type: 'log', data: logObj });
  }

  async function ensure24hWindow() {
    const deviceTrafficCollection = collections.deviceTraffic;
    if (!deviceTrafficCollection) return null;
    const now = new Date();
    const cutoff = new Date(now.getTime() - TRAFFIC_WINDOW_MS);

    await deviceTrafficCollection.updateOne(
      { _id: '__meta__' },
      { $setOnInsert: { windowStart: now } },
      { upsert: true }
    );

    const claimed = await deviceTrafficCollection.findOneAndUpdate(
      {
        _id: '__meta__',
        $or: [
          { windowStart: { $lt: cutoff } },
          { windowStart: { $exists: false } },
        ],
      },
      { $set: { windowStart: now } },
      { returnDocument: 'after' }
    );
    const claimedDoc = claimed && claimed.value !== undefined ? claimed.value : claimed;
    if (claimedDoc) {
      await deviceTrafficCollection.updateMany(
        { _id: { $ne: '__meta__' } },
        { $set: { bytes24h: 0, wanBytes24h: 0, lanBytes24h: 0 } }
      );
      return now;
    }

    const meta = await deviceTrafficCollection.findOne({ _id: '__meta__' });
    return meta?.windowStart ? new Date(meta.windowStart) : now;
  }

  let aiDecisionService = null;

  // Wire MikroTikManager callbacks
  mikrotikManager.setOnLogs((newLogs, meta = {}) => {
    if (!Array.isArray(newLogs) || newLogs.length === 0) return;
    const mongoBatch = [];
    for (const log of newLogs) {
      const added = pushLogToMemory(log);
      if (!added) continue;
      if (!meta.isInitial) {
        broadcastLog(log);
        if (String(log.message || '').includes('MGMT-DENIED')) {
          const mgmtEvent = {
            type: 'MGMT-DENIED',
            routerId: log.sourceRouterId || meta.routerId || 'default',
            routerName: log.host || 'MikroTik',
            srcIp: log.flow?.srcIp || '',
            ip: log.flow?.srcIp || '',
            dstIp: log.flow?.dstIp || '',
            dstPort: log.flow?.dstPort || '',
            message: log.message,
            timestamp: log.timestamp,
          };
          if (webhookNotifier.isEnabled()) {
            webhookNotifier.notify(mgmtEvent).catch(() => {});
          }
          if (aiDecisionService && typeof aiDecisionService.handleCriticalEvent === 'function') {
            aiDecisionService.handleCriticalEvent(mgmtEvent).catch((err) => {
              console.warn('[AI Phase2] Error procesando evento MGMT-DENIED:', err?.message || err);
            });
          }
        }
      }
      if (collections.logs) {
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
    if (collections.logs && mongoBatch.length > 0) {
      collections.logs.insertMany(mongoBatch, { ordered: false }).catch((err) => {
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

  const rawArchiveDays = Number(env.METRICS_ARCHIVE_DAYS);
  const archiveRetentionDays = Number.isFinite(rawArchiveDays)
    ? Math.max(1, Math.min(365, Math.round(rawArchiveDays)))
    : 180;
  const metricsArchive = new MetricsArchiveAggregator({
    getCollection: () => collections.metricsArchive,
    retentionDays: archiveRetentionDays,
  });

  mikrotikManager.setOnMetricsSample(async (sample) => {
    if (!sample) return;
    metricsArchive.ingest(sample).catch(() => {});
    if (!collections.metricsHistory) return;
    try {
      const { archiveInterfaces: _ai, health: _h, wanIp: _w, devicesCount: _dc, routerName: _rn, ...lightSample } = sample;
      await collections.metricsHistory.insertOne({
        ...lightSample,
        routerId: sample.routerId || 'default',
        createdAt: new Date(sample.ts || Date.now()),
      });
    } catch (err) {
      console.warn('[MetricsHistory] Error guardando muestra:', err?.message || err);
    }
  });

  mikrotikManager.setOnTrafficDeltas(async (deltas, routerId = 'default') => {
    if (!collections.deviceTraffic || !Array.isArray(deltas) || deltas.length === 0) return;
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
      await collections.deviceTraffic.bulkWrite(ops, { ordered: false });
    } catch (err) {
      console.warn('[DeviceTraffic] Error guardando deltas:', err?.message || err);
    }
  });

  const aiReportService = options.aiReportService || createAiReportService({
    env,
    mikrotikManager,
    getAppSettings: () => appSettings,
    saveSettingsToDisk,
    inMemoryLogs,
    getLogsCollection: () => collections.logs,
    getMetricsHistoryCollection: () => collections.metricsHistory,
    getDeviceTrafficCollection: () => collections.deviceTraffic,
    getAiReportsCollection: () => collections.aiReports,
    webhookNotifier,
    broadcastWs,
    ...(options.aiClient ? { aiClient: options.aiClient } : {}),
  });

  aiDecisionService = options.aiDecisionService || createAiDecisionService({
    env,
    mikrotikManager,
    aiReportService,
    getAppSettings: () => appSettings,
    saveSettingsToDisk,
    getAiDecisionsCollection: () => collections.aiDecisions,
    webhookNotifier,
    broadcastWs,
    ...(options.aiClient ? { aiClient: options.aiClient } : {}),
    ...(options.apiClientFactory ? { apiClientFactory: options.apiClientFactory } : {}),
  });

  if (typeof mikrotikManager.setOnCriticalEvent === 'function') {
    mikrotikManager.setOnCriticalEvent((event) => {
      if (webhookNotifier.isEnabled()) {
        webhookNotifier.notify(event).catch(() => {});
      }
      aiDecisionService.handleCriticalEvent(event).catch((err) => {
        console.warn('[AI Phase2] Error procesando evento critico:', err?.message || err);
      });
    });
  }

  if (!options.disableAiScheduler) {
    aiReportService.startScheduler();
  }

  // Mount domain routers
  app.use('/api', createAuthRouter({
    authCtx,
    verifyAdminPassword,
    getApiTokensCollection: () => collections.apiTokens,
  }));

  app.use('/api', createSystemRouter({
    authCtx,
    isAllowedTlsHost,
    getAppSettings: () => appSettings,
    saveSettingsToDisk,
    getDb: () => collections.db,
    mikrotikManager,
    webhookNotifier,
    aiReportService,
    appVersion: APP_VERSION,
    getWss: () => wss,
  }));

  app.use('/api', createLogsRouter({
    env,
    authCtx,
    appVersion: APP_VERSION,
    inMemoryLogs,
    inMemoryLogKeys,
    getLogDedupKey,
    pushLogToMemory,
    broadcastLog,
    getWss: () => wss,
    getLogsCollection: () => collections.logs,
    getGeoipCollection: () => collections.geoip,
    mikrotikManager,
  }));

  app.use('/api', createMikroTikRouter({
    authCtx,
    mikrotikManager,
    serializeRouterConfigForDb,
    broadcastWs,
    getMikrotikConfigCollection: () => collections.mikrotikConfig,
    getMetricsHistoryCollection: () => collections.metricsHistory,
    getMetricsArchiveCollection: () => collections.metricsArchive,
    metricsArchive,
    getDeviceTrafficCollection: () => collections.deviceTraffic,
    ensure24hWindow,
    getAppSettings: () => appSettings,
    saveSettingsToDisk,
    appVersion: APP_VERSION,
  }));

  app.use('/api', createAiRouter({
    authCtx,
    aiReportService,
    aiDecisionService,
  }));

  return {
    app,
    server,
    wss,
    authCtx,
    collections,
    mikrotikManager,
    aiReportService,
    aiDecisionService,
    metricsArchive,
    archiveRetentionDays,
    ensure24hWindow,
    stopTimers: () => {
      authCtx.stopTimers();
      aiReportService.stopScheduler();
      clearInterval(wsHeartbeatTimer);
    },
  };
}

if (require.main === module) {
  const PORT = process.env.PORT || 8080;
  const MONGO_URL = process.env.MONGO_URL || process.env.MONGO_MIKROVIGIA_URL || 'mongodb://mikrovigia-db:27017/mikrovigia';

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

  const { server, wss, authCtx, collections, mikrotikManager, archiveRetentionDays, stopTimers } = ctx;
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
        wanInterfaces: process.env.MIKROTIK_WAN_INTERFACES || 'ether1,pppoe-out1',
        monitoredInterfaces: process.env.MIKROTIK_MONITORED_INTERFACES || '',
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
    collections.logs = db.collection('logs');
    collections.geoip = db.collection('geoip_cache');
    collections.mikrotikConfig = db.collection('mikrotik_config');
    collections.apiTokens = db.collection('api_tokens');
    collections.deviceTraffic = db.collection('device_traffic_stats');
    collections.metricsHistory = db.collection('metrics_history');
    collections.metricsArchive = db.collection('metrics_archive');
    collections.authSessions = db.collection('auth_sessions');
    collections.loginLockouts = db.collection('login_lockouts');
    collections.aiReports = db.collection('ai_reports');
    collections.aiDecisions = db.collection('ai_decisions');
    collections.apiKeyFailures = db.collection('api_key_failures');
    console.log('Conectado a MongoDB correctamente.');

    collections.logs.createIndex({ createdAt: 1 }, { expireAfterSeconds: 7776000 }).catch(() => {});
    collections.logs.createIndex({ sourceRouterId: 1, createdAt: -1 }).catch(() => {});
    collections.logs.createIndex({ routerLogKey: 1 }, { unique: true, sparse: true }).catch(() => {});
    collections.apiTokens.createIndex({ tokenHash: 1 }, { unique: true }).catch(() => {});
    collections.metricsHistory.createIndex({ createdAt: 1 }, { expireAfterSeconds: 172800 }).catch(() => {});
    collections.metricsHistory.createIndex({ routerId: 1, createdAt: -1 }).catch(() => {});
    collections.metricsArchive.createIndex({ createdAt: 1 }, { expireAfterSeconds: archiveRetentionDays * 86400 }).catch(() => {});
    collections.metricsArchive.createIndex({ routerId: 1, bucketTs: 1 }).catch(() => {});
    collections.deviceTraffic.createIndex({ routerId: 1, bytes24h: -1 }).catch(() => {});
    collections.deviceTraffic.createIndex({ routerId: 1, bytesTotal: -1 }).catch(() => {});
    collections.authSessions.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }).catch(() => {});
    collections.authSessions.createIndex({ tokenHash: 1 }, { unique: true }).catch(() => {});
    collections.loginLockouts.createIndex({ updatedAt: 1 }, { expireAfterSeconds: 86400 }).catch(() => {});
    collections.apiKeyFailures.createIndex({ updatedAt: 1 }, { expireAfterSeconds: 3600 }).catch(() => {});
    collections.geoip.createIndex({ updatedAt: 1 }, { expireAfterSeconds: 604800 }).catch(() => {});
    collections.geoip.createIndex({ ip: 1 }, { unique: true }).catch(() => {});
    collections.aiReports.createIndex({ createdAt: 1 }, { expireAfterSeconds: 15552000 }).catch(() => {});
    collections.aiReports.createIndex({ period: 1, createdAt: -1 }).catch(() => {});
    collections.aiDecisions.createIndex({ id: 1 }, { unique: true }).catch(() => {});
    collections.aiDecisions.createIndex({ status: 1, createdAt: -1 }).catch(() => {});
    collections.aiDecisions.createIndex({ routerId: 1, createdAt: -1 }).catch(() => {});

    await authCtx.hydrateFromDb();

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
    console.log(`MikroVigia v${APP_VERSION} (Modo API MikroTik) escuchando en el puerto ${PORT}`);
    console.log('=======================================================');
  });

  function gracefulShutdown(signal) {
    console.log(`\nRecibida senal ${signal}, cerrando MikroVigia...`);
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
