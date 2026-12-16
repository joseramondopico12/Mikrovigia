'use strict';

const MikroTikAPI = require('./mikrotik-api');
const { validateMikroTikTarget, normalizeFingerprint } = require('./security');
const {
  buildConnectionKey,
  parseOvpnLogs,
  reconcileOvpnConnections,
  buildOvpnSummary,
  filterAndCompareOvpn,
  normalizeServerConfig,
} = require('./ovpn-parsers');

const VALID_TLS_MODES = new Set(['tofu', 'strict', 'pin', 'insecure']);

class MikroTikService {
  constructor(initialConfig = null) {
    if (initialConfig && typeof initialConfig === 'object') {
      const useTls = Boolean(initialConfig.useTls);
      const envVerify = VALID_TLS_MODES.has(process.env.MIKROTIK_TLS_VERIFY) ? process.env.MIKROTIK_TLS_VERIFY : 'tofu';
      const tlsVerifyMode = VALID_TLS_MODES.has(initialConfig.tlsVerifyMode) ? initialConfig.tlsVerifyMode : envVerify;
      const defaultIncludeAny = String(process.env.OVPN_INCLUDE_ANY_SERVICE || 'true').toLowerCase() !== 'false';
      this.config = {
        id: String(initialConfig.id || initialConfig._id || 'default').trim() || 'default',
        name: String(initialConfig.name || '').trim().slice(0, 48),
        host: String(initialConfig.host || '').trim(),
        port: Number(initialConfig.port) || (useTls ? 8729 : 8728),
        user: String(initialConfig.user || 'admin').trim() || 'admin',
        password: String(initialConfig.password || ''),
        useTls,
        tlsVerifyMode,
        tlsFingerprint: normalizeFingerprint(initialConfig.tlsFingerprint || process.env.MIKROTIK_TLS_FINGERPRINT || ''),
        tlsCaCert: String(initialConfig.tlsCaCert || process.env.MIKROTIK_TLS_CA_CERT || '').trim().slice(0, 16384),
        includeAnyService: initialConfig.includeAnyService !== undefined
          ? Boolean(initialConfig.includeAnyService)
          : defaultIncludeAny,
        pollIntervalMs: Math.max(2000, Number(initialConfig.pollIntervalMs) || 5000),
        enabled: initialConfig.enabled !== false,
      };
    } else {
      const useTls = String(process.env.MIKROTIK_TLS || 'true').toLowerCase() === 'true';
      const envVerify = VALID_TLS_MODES.has(process.env.MIKROTIK_TLS_VERIFY) ? process.env.MIKROTIK_TLS_VERIFY : 'tofu';
      const defaultIncludeAny = String(process.env.OVPN_INCLUDE_ANY_SERVICE || 'true').toLowerCase() !== 'false';
      this.config = {
        id: 'default',
        name: '',
        host: process.env.MIKROTIK_HOST || '',
        port: Number(process.env.MIKROTIK_PORT) || (useTls ? 8729 : 8728),
        user: process.env.MIKROTIK_USER || 'admin',
        password: process.env.MIKROTIK_PASSWORD || '',
        useTls,
        tlsVerifyMode: envVerify,
        tlsFingerprint: normalizeFingerprint(process.env.MIKROTIK_TLS_FINGERPRINT || ''),
        tlsCaCert: String(process.env.MIKROTIK_TLS_CA_CERT || '').trim().slice(0, 16384),
        includeAnyService: defaultIncludeAny,
        pollIntervalMs: Math.max(2000, Number(process.env.MIKROTIK_POLL_MS) || 5000),
        enabled: true,
      };
    }

    if (this.config.host) {
      const targetCheck = validateMikroTikTarget(this.config.host, this.config.port);
      if (!targetCheck.valid) {
        throw new Error(targetCheck.error);
      }
    }

    this.state = {
      status: 'unconfigured', // unconfigured | connected | error | paused
      lastError: null,
      lastUpdated: null,
      routerIdentity: 'MikroTik',
      system: null,
      health: [],
      ovpnServerConfig: null,
      ovpnProfiles: [],
      ovpnConnections: [],
      ovpnSummary: buildOvpnSummary([], null),
      recentMetrics: [],
    };

    this._timer = null;
    this._startDelayTimer = null;
    this._polling = false;
    this._client = null;
    this._pollTick = 0;
    this._lastMediumAt = 0;
    this._lastSlowAt = 0;
    this._cache = {
      pppSecrets: [],
      ovpnBindings: [],
      ovpnClients: [],
      ipAddresses: [],
      clientMonitors: new Map(),
      ovpnServerConfig: null,
      pppProfiles: [],
      health: [],
      routerIdentity: null,
    };

    this._seenLogIds = new Set();
    this._seenLogOrder = [];
    this._logsSeeded = false;
    this._logActivityMap = new Map();

    // Keyed by connectionKey (routerId::role::name)
    this._persistedHistory = new Map();
    this._prevStatusMap = new Map();
    this._statusSeeded = false;
    this._lastHistoryPersistAt = 0;

    this._metricsHistory = [];
    this._lastMetricsPersistAt = 0;

    this._onUpdate = null;
    this._onOvpnEvents = null;
    this._onOvpnStatePersist = null;
    this._onMetricsSample = null;
    this._onConfigAutoUpdate = null;
    this._onCriticalEvent = null;
  }

  setOnUpdate(cb) {
    this._onUpdate = typeof cb === 'function' ? cb : null;
  }

  setOnOvpnEvents(cb) {
    this._onOvpnEvents = typeof cb === 'function' ? cb : null;
  }

  setOnOvpnStatePersist(cb) {
    this._onOvpnStatePersist = typeof cb === 'function' ? cb : null;
  }

  setOnMetricsSample(cb) {
    this._onMetricsSample = typeof cb === 'function' ? cb : null;
  }

  setOnConfigAutoUpdate(cb) {
    this._onConfigAutoUpdate = typeof cb === 'function' ? cb : null;
  }

  setOnCriticalEvent(cb) {
    this._onCriticalEvent = typeof cb === 'function' ? cb : null;
  }

  getMetricsHistory(rangeMs = 15 * 60 * 1000) {
    const cutoff = Date.now() - Math.max(60000, Number(rangeMs) || 15 * 60 * 1000);
    return this._metricsHistory.filter((m) => m.ts >= cutoff);
  }

  hydrateOvpnHistory(docs = []) {
    if (!Array.isArray(docs)) return;
    for (const doc of docs) {
      if (!doc) continue;
      const key = doc.key || doc._id || buildConnectionKey(this.config.id, doc.role || 'server_user', doc.name);
      if (!key) continue;
      this._persistedHistory.set(key, {
        key,
        routerId: this.config.id,
        role: doc.role || 'server_user',
        name: doc.name || '',
        firstSeenAt: doc.firstSeenAt || null,
        lastConnectedAt: doc.lastConnectedAt || null,
        lastDisconnectedAt: doc.lastDisconnectedAt || null,
        lastSeenAt: doc.lastSeenAt || null,
        connectedSince: doc.connectedSince || null,
        lastCallerId: doc.lastCallerId || '',
        lastAddress: doc.lastAddress || '',
        lastDisconnectReason: doc.lastDisconnectReason || '',
        lastEncoding: doc.lastEncoding || '',
        lastStatus: doc.lastStatus || 'offline',
        totalSessions: Number(doc.totalSessions) || 0,
        onlineSamples: Number(doc.onlineSamples) || 0,
        totalSamples: Number(doc.totalSamples) || 0,
      });
    }
  }

  _closeClient() {
    if (this._client) {
      try {
        this._client.close();
      } catch (_) {}
      this._client = null;
    }
  }

  getPublicConfig() {
    return {
      id: this.config.id,
      name: this.config.name,
      host: this.config.host,
      port: this.config.port,
      user: this.config.user,
      hasPassword: Boolean(this.config.password),
      useTls: this.config.useTls,
      tlsVerifyMode: this.config.tlsVerifyMode,
      tlsFingerprint: this.config.tlsFingerprint,
      hasCaCert: Boolean(this.config.tlsCaCert),
      includeAnyService: this.config.includeAnyService,
      pollIntervalMs: this.config.pollIntervalMs,
      enabled: this.config.enabled,
    };
  }

  updateConfig(newCfg = {}) {
    const nextUseTls = newCfg.useTls !== undefined ? Boolean(newCfg.useTls) : this.config.useTls;
    const nextHost = newCfg.host !== undefined ? String(newCfg.host).trim() : this.config.host;
    const nextPort = newCfg.port !== undefined ? (Number(newCfg.port) || (nextUseTls ? 8729 : 8728)) : this.config.port;
    const nextUser = newCfg.user !== undefined ? (String(newCfg.user).trim() || 'admin') : this.config.user;
    const reqVerify = newCfg.tlsVerifyMode !== undefined
      ? String(newCfg.tlsVerifyMode || '').trim().toLowerCase()
      : this.config.tlsVerifyMode;
    const nextVerifyMode = VALID_TLS_MODES.has(reqVerify) ? reqVerify : this.config.tlsVerifyMode;
    const nextCaCert = newCfg.tlsCaCert !== undefined
      ? String(newCfg.tlsCaCert || '').trim().slice(0, 16384)
      : this.config.tlsCaCert;
    const nextResetFp = newCfg.resetTlsFingerprint === true;
    const nextClearedFp = newCfg.tlsFingerprint !== undefined && !normalizeFingerprint(String(newCfg.tlsFingerprint || '')) && Boolean(this.config.tlsFingerprint);
    const tlsDowngraded =
      (this.config.tlsVerifyMode !== 'insecure' && nextVerifyMode === 'insecure') ||
      ((this.config.tlsVerifyMode === 'strict' || this.config.tlsVerifyMode === 'pin') && nextVerifyMode === 'tofu') ||
      nextCaCert !== this.config.tlsCaCert ||
      nextResetFp ||
      nextClearedFp;
    const hasNewPassword = typeof newCfg.password === 'string' && newCfg.password.length > 0;
    const sensitiveChanged =
      nextHost !== this.config.host ||
      nextPort !== this.config.port ||
      nextUser !== this.config.user ||
      (this.config.useTls && !nextUseTls) ||
      tlsDowngraded;

    if (sensitiveChanged && this.config.host && this.config.password && !hasNewPassword) {
      throw new Error('Por seguridad, debes introducir de nuevo la contrasena al cambiar host, puerto, usuario, certificado CA o degradar el modo TLS.');
    }

    if (nextHost) {
      const targetCheck = validateMikroTikTarget(nextHost, nextPort);
      if (!targetCheck.valid) {
        throw new Error(targetCheck.error);
      }
    }

    let connChanged = false;
    const hostOrPortChanged = nextHost !== this.config.host || nextPort !== this.config.port;
    if (newCfg.name !== undefined) {
      this.config.name = String(newCfg.name || '').trim().slice(0, 48);
    }
    if (newCfg.enabled !== undefined) {
      this.config.enabled = Boolean(newCfg.enabled);
    }
    if (newCfg.host !== undefined) {
      if (nextHost !== this.config.host) connChanged = true;
      this.config.host = nextHost;
    }
    if (newCfg.port !== undefined) {
      if (nextPort !== this.config.port) connChanged = true;
      this.config.port = nextPort;
    }
    if (newCfg.user !== undefined) {
      if (nextUser !== this.config.user) connChanged = true;
      this.config.user = nextUser;
    }
    if (hasNewPassword) {
      if (newCfg.password !== this.config.password) connChanged = true;
      this.config.password = newCfg.password;
    }
    if (newCfg.useTls !== undefined) {
      if (nextUseTls !== this.config.useTls) connChanged = true;
      this.config.useTls = nextUseTls;
    }
    if (newCfg.tlsVerifyMode !== undefined) {
      const mode = String(newCfg.tlsVerifyMode || '').trim().toLowerCase();
      const nextMode = VALID_TLS_MODES.has(mode) ? mode : 'tofu';
      if (nextMode !== this.config.tlsVerifyMode) connChanged = true;
      this.config.tlsVerifyMode = nextMode;
    }
    if (newCfg.resetTlsFingerprint === true) {
      if (this.config.tlsFingerprint) connChanged = true;
      this.config.tlsFingerprint = '';
    } else if (newCfg.tlsFingerprint !== undefined) {
      const nextFp = normalizeFingerprint(String(newCfg.tlsFingerprint || ''));
      if (nextFp !== this.config.tlsFingerprint) connChanged = true;
      this.config.tlsFingerprint = nextFp;
    } else if (hostOrPortChanged && this.config.tlsVerifyMode === 'tofu') {
      this.config.tlsFingerprint = '';
    }
    if (newCfg.tlsCaCert !== undefined) {
      const nextCa = String(newCfg.tlsCaCert || '').trim().slice(0, 16384);
      if (nextCa !== this.config.tlsCaCert) connChanged = true;
      this.config.tlsCaCert = nextCa;
    }
    if (newCfg.includeAnyService !== undefined) {
      this.config.includeAnyService = Boolean(newCfg.includeAnyService);
    }
    if (newCfg.pollIntervalMs !== undefined) {
      this.config.pollIntervalMs = Math.max(2000, Number(newCfg.pollIntervalMs) || 5000);
    }

    if (connChanged) {
      this._closeClient();
      this._pollTick = 0;
      this._lastMediumAt = 0;
      this._lastSlowAt = 0;
      this._seenLogIds.clear();
      this._seenLogOrder = [];
      this._logsSeeded = false;
      this._statusSeeded = false;
      this._prevStatusMap.clear();
      this._metricsHistory = [];
      this._lastMetricsPersistAt = 0;
    }

    if (this.config.enabled === false) {
      this.state.status = 'paused';
      this.stopPolling();
      if (this._onUpdate) this._onUpdate(this.getSnapshot());
    } else if (!this.config.host) {
      this.state.status = 'unconfigured';
      this.stopPolling();
      if (this._onUpdate) this._onUpdate(this.getSnapshot());
    } else {
      this.startPolling();
    }
  }

  async testConnection(overrideCfg = null) {
    let cfg;
    if (overrideCfg) {
      const nextUseTls = overrideCfg.useTls !== undefined ? Boolean(overrideCfg.useTls) : this.config.useTls;
      const nextHost = overrideCfg.host !== undefined ? String(overrideCfg.host).trim() : this.config.host;
      const nextPort = Number(overrideCfg.port ?? this.config.port) || (nextUseTls ? 8729 : 8728);
      const nextUser = overrideCfg.user !== undefined ? (String(overrideCfg.user).trim() || 'admin') : this.config.user;
      const mode = overrideCfg.tlsVerifyMode !== undefined
        ? String(overrideCfg.tlsVerifyMode || '').trim().toLowerCase()
        : this.config.tlsVerifyMode;
      const tlsVerifyMode = VALID_TLS_MODES.has(mode) ? mode : this.config.tlsVerifyMode;
      const tlsCaCert = overrideCfg.tlsCaCert !== undefined
        ? String(overrideCfg.tlsCaCert || '').trim().slice(0, 16384)
        : this.config.tlsCaCert;
      const nextResetFp = overrideCfg.resetTlsFingerprint === true;
      const nextClearedFp = overrideCfg.tlsFingerprint !== undefined && !normalizeFingerprint(String(overrideCfg.tlsFingerprint || '')) && Boolean(this.config.tlsFingerprint);
      const tlsDowngraded =
        (this.config.tlsVerifyMode !== 'insecure' && tlsVerifyMode === 'insecure') ||
        ((this.config.tlsVerifyMode === 'strict' || this.config.tlsVerifyMode === 'pin') && tlsVerifyMode === 'tofu') ||
        tlsCaCert !== this.config.tlsCaCert ||
        nextResetFp ||
        nextClearedFp;
      const hasOverridePwd = typeof overrideCfg.password === 'string' && overrideCfg.password.length > 0;
      const sensitiveChanged =
        nextHost !== this.config.host ||
        nextPort !== this.config.port ||
        nextUser !== this.config.user ||
        (this.config.useTls && !nextUseTls) ||
        tlsDowngraded;

      if (sensitiveChanged && this.config.password && !hasOverridePwd) {
        throw new Error('Por seguridad, debes introducir la contrasena para probar un destino, usuario, certificado CA o modo TLS distinto.');
      }

      const tlsFingerprint = overrideCfg.resetTlsFingerprint === true
        ? ''
        : (overrideCfg.tlsFingerprint !== undefined
            ? normalizeFingerprint(String(overrideCfg.tlsFingerprint || ''))
            : (nextHost !== this.config.host || nextPort !== this.config.port ? '' : this.config.tlsFingerprint));

      cfg = {
        host: nextHost,
        port: nextPort,
        user: nextUser,
        password: hasOverridePwd ? overrideCfg.password : this.config.password,
        useTls: nextUseTls,
        tlsVerifyMode,
        tlsFingerprint,
        tlsCaCert,
      };
    } else {
      cfg = { ...this.config };
    }

    const targetCheck = validateMikroTikTarget(cfg.host, cfg.port);
    if (!targetCheck.valid) {
      throw new Error(targetCheck.error);
    }

    const client = new MikroTikAPI(cfg);
    try {
      await client.connect();
      const [sys, ovpnServer] = await Promise.all([
        client.getSystemResource(),
        client.getOvpnServerConfig().catch(() => null),
      ]);
      return {
        ok: true,
        system: sys,
        ovpnServer: normalizeServerConfig(ovpnServer),
        tlsFingerprint: client.peerFingerprint || null,
      };
    } finally {
      client.close();
    }
  }

  startPolling(initialDelayMs = 0) {
    this.stopPolling();
    if (!this.config.host || this.config.enabled === false) return;
    const startLoop = () => {
      this._startDelayTimer = null;
      if (!this.config.host || this.config.enabled === false) return;
      this.pollOnce();
      this._timer = setInterval(() => this.pollOnce(), this.config.pollIntervalMs);
    };
    const delay = Number(initialDelayMs) || 0;
    if (delay > 0) {
      this._startDelayTimer = setTimeout(startLoop, delay);
    } else {
      startLoop();
    }
  }

  stopPolling() {
    if (this._startDelayTimer) {
      clearTimeout(this._startDelayTimer);
      this._startDelayTimer = null;
    }
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
    this._closeClient();
  }

  async _ensureConnectedClient() {
    if (this._client && this._client.connected) {
      return this._client;
    }
    this._closeClient();
    const targetCheck = validateMikroTikTarget(this.config.host, this.config.port);
    if (!targetCheck.valid) {
      throw new Error(targetCheck.error);
    }
    const client = new MikroTikAPI({
      ...this.config,
      onFingerprintLearned: (fp) => {
        if (fp && fp !== this.config.tlsFingerprint) {
          this.config.tlsFingerprint = fp;
          if (this._onConfigAutoUpdate) {
            Promise.resolve(this._onConfigAutoUpdate(this)).catch(() => {});
          }
        }
      },
    });
    await client.connect();
    this._client = client;
    this._pollTick = 0;
    this._lastMediumAt = 0;
    this._lastSlowAt = 0;
    return client;
  }

  _recordLogId(id) {
    if (!id || this._seenLogIds.has(id)) return;
    this._seenLogIds.add(id);
    this._seenLogOrder.push(id);
    if (this._seenLogOrder.length > 3000) {
      const oldest = this._seenLogOrder.shift();
      if (oldest) this._seenLogIds.delete(oldest);
    }
  }

  _processOvpnLogs(rawLogs, routerIdentity) {
    if (!Array.isArray(rawLogs) || rawLogs.length === 0) return [];
    const logHost = this.config.name || routerIdentity || this.config.host || 'MikroTik';
    const { events, lastActivityByName } = parseOvpnLogs(rawLogs, this.config.id, logHost, new Date());

    // Merge latest log activity into cache map
    for (const [k, act] of lastActivityByName.entries()) {
      const prev = this._logActivityMap.get(k);
      if (!prev) {
        this._logActivityMap.set(k, act);
      } else {
        this._logActivityMap.set(k, {
          name: act.name || prev.name,
          lastConnectedAt: act.lastConnectedAt && (!prev.lastConnectedAt || act.lastConnectedAt > prev.lastConnectedAt)
            ? act.lastConnectedAt
            : prev.lastConnectedAt,
          lastDisconnectedAt: act.lastDisconnectedAt && (!prev.lastDisconnectedAt || act.lastDisconnectedAt > prev.lastDisconnectedAt)
            ? act.lastDisconnectedAt
            : prev.lastDisconnectedAt,
          lastCallerId: act.lastCallerId || prev.lastCallerId,
          lastAddress: act.lastAddress || prev.lastAddress,
          lastReason: act.lastReason || prev.lastReason,
        });
      }
    }

    if (!this._logsSeeded) {
      for (const ev of events.slice(-200)) {
        this._recordLogId(ev.id);
      }
      this._logsSeeded = true;
      return [];
    }

    const newEvents = [];
    for (const ev of events) {
      if (this._seenLogIds.has(ev.id)) continue;
      this._recordLogId(ev.id);
      newEvents.push(ev);
    }
    return newEvents;
  }

  _trackHistoryAndTransitions(connections, nowMs = Date.now()) {
    const nowIso = new Date(nowMs).toISOString();
    const transitionEvents = [];
    const recordsToPersist = [];
    let hasStatusChange = false;

    const routerDisplay = this.config.name || this.state.routerIdentity || this.config.host || this.config.id;

    for (const conn of connections) {
      const prevHist = this._persistedHistory.get(conn.key);
      const prevStatus = this._prevStatusMap.get(conn.key);

      let totalSessions = prevHist ? (prevHist.totalSessions || 0) : 0;
      let onlineSamples = prevHist ? (prevHist.onlineSamples || 0) : 0;
      let totalSamples = prevHist ? (prevHist.totalSamples || 0) : 0;
      const firstSeenAt = prevHist?.firstSeenAt || conn.firstSeenAt || nowIso;

      if (conn.online) {
        if (!prevHist || prevStatus === 'offline' || prevStatus === 'disabled' || (prevStatus === undefined && totalSessions === 0)) {
          totalSessions += 1;
        }
        onlineSamples += 1;
      }
      if (!conn.disabled) {
        totalSamples += 1;
      }

      const lastConnectedAt = conn.lastConnectedAt || prevHist?.lastConnectedAt || null;
      let lastDisconnectedAt = conn.lastDisconnectedAt || prevHist?.lastDisconnectedAt || null;
      const lastSeenAt = conn.online ? nowIso : (conn.lastSeenAt || prevHist?.lastSeenAt || null);

      if (this._statusSeeded && prevStatus && prevStatus !== conn.status) {
        hasStatusChange = true;
        if (conn.status === 'offline' && prevStatus === 'online') {
          lastDisconnectedAt = nowIso;
          const ev = {
            id: `${conn.key}:down:${nowMs}`,
            routerId: this.config.id,
            routerName: routerDisplay,
            connectionKey: conn.key,
            name: conn.name,
            role: conn.role,
            eventType: 'state_down',
            callerId: conn.callerId || '',
            address: conn.remoteAddress || '',
            reason: conn.lastDisconnectReason || 'Desconectado en sondeo API',
            message: `${conn.name} (${conn.roleLabel}) pasó a FUERA DE LÍNEA`,
            timestamp: nowIso,
            source: 'poller',
          };
          transitionEvents.push(ev);
          if (this._onCriticalEvent) {
            this._onCriticalEvent({
              type: 'OVPN-DOWN',
              routerId: this.config.id,
              routerName: routerDisplay,
              connectionName: conn.name,
              role: conn.role,
              callerId: conn.callerId || '',
              timestamp: nowIso,
            });
          }
        } else if (conn.status === 'online' && (prevStatus === 'offline' || prevStatus === 'disabled')) {
          const ev = {
            id: `${conn.key}:up:${nowMs}`,
            routerId: this.config.id,
            routerName: routerDisplay,
            connectionKey: conn.key,
            name: conn.name,
            role: conn.role,
            eventType: 'state_up',
            callerId: conn.callerId || '',
            address: conn.remoteAddress || '',
            reason: '',
            message: `${conn.name} (${conn.roleLabel}) volvió a estar EN LÍNEA`,
            timestamp: nowIso,
            source: 'poller',
          };
          transitionEvents.push(ev);
          if (this._onCriticalEvent) {
            this._onCriticalEvent({
              type: 'OVPN-UP',
              routerId: this.config.id,
              routerName: routerDisplay,
              connectionName: conn.name,
              role: conn.role,
              callerId: conn.callerId || '',
              remoteAddress: conn.remoteAddress || '',
              timestamp: nowIso,
            });
          }
        } else if (conn.status === 'disabled') {
          transitionEvents.push({
            id: `${conn.key}:disabled:${nowMs}`,
            routerId: this.config.id,
            routerName: routerDisplay,
            connectionKey: conn.key,
            name: conn.name,
            role: conn.role,
            eventType: 'state_disabled',
            callerId: conn.callerId || '',
            address: conn.remoteAddress || '',
            reason: '',
            message: `${conn.name} fue deshabilitado en RouterOS`,
            timestamp: nowIso,
            source: 'poller',
          });
        }
      }

      // Enrich connection with updated session counts and availability
      conn.totalSessions = totalSessions;
      conn.availabilityPct = totalSamples > 0
        ? Math.round((onlineSamples / totalSamples) * 1000) / 10
        : (conn.online ? 100 : (conn.disabled ? null : 0));
      conn.firstSeenAt = firstSeenAt;
      if (lastDisconnectedAt) conn.lastDisconnectedAt = lastDisconnectedAt;

      const histRecord = {
        key: conn.key,
        routerId: this.config.id,
        routerName: routerDisplay,
        role: conn.role,
        name: conn.name,
        firstSeenAt,
        lastConnectedAt,
        lastDisconnectedAt,
        lastSeenAt,
        connectedSince: conn.connectedSince || null,
        lastCallerId: conn.callerId || prevHist?.lastCallerId || '',
        lastAddress: conn.remoteAddress || prevHist?.lastAddress || '',
        lastDisconnectReason: conn.lastDisconnectReason || prevHist?.lastDisconnectReason || '',
        lastEncoding: conn.encoding || prevHist?.lastEncoding || '',
        lastStatus: conn.status,
        totalSessions,
        onlineSamples,
        totalSamples,
      };
      this._persistedHistory.set(conn.key, histRecord);
      this._prevStatusMap.set(conn.key, conn.status);
      recordsToPersist.push(histRecord);
    }

    this._statusSeeded = true;
    return { transitionEvents, recordsToPersist, hasStatusChange };
  }

  async pollOnce() {
    if (this._polling || !this.config.host) return;
    this._polling = true;
    try {
      const client = await this._ensureConnectedClient();
      const nowMs = Date.now();
      const runMedium = this._pollTick === 0 || (nowMs - this._lastMediumAt >= 15000);
      const runSlow = this._pollTick === 0 || (nowMs - this._lastSlowAt >= 60000);

      // Fast tier (every poll)
      const [system, rawPppActive, rawInterfaces, rawLogs] = await Promise.all([
        client.getSystemResource().catch(() => null),
        client.getPppActive().catch(() => []),
        client.getInterfaces().catch((err) => {
          console.warn('[MikroTik API] getInterfaces failed:', err?.message || err);
          return [];
        }),
        client.getLogs().catch(() => []),
      ]);

      if (!system && rawInterfaces.length === 0 && !client.connected) {
        throw new Error('Lost connection to RouterOS API');
      }

      // Medium tier (every 15s)
      if (runMedium) {
        const [pppSecrets, ovpnBindings, ovpnClients, ipAddresses] = await Promise.all([
          client.getPppSecrets().catch(() => this._cache.pppSecrets),
          client.getOvpnServerBindings().catch(() => this._cache.ovpnBindings),
          client.getOvpnClients().catch(() => this._cache.ovpnClients),
          client.getIpAddresses().catch(() => this._cache.ipAddresses),
        ]);
        this._cache.pppSecrets = pppSecrets;
        this._cache.ovpnBindings = ovpnBindings;
        this._cache.ovpnClients = ovpnClients;
        this._cache.ipAddresses = ipAddresses;

        // Optional live monitor for up to 12 enabled OVPN client interfaces
        const clientMonitors = new Map();
        const enabledClients = (Array.isArray(ovpnClients) ? ovpnClients : [])
          .filter((c) => c.disabled !== 'true' && c.name)
          .slice(0, 12);
        for (const c of enabledClients) {
          try {
            const mon = await client.monitorOvpnClient(c.name);
            if (mon) clientMonitors.set(c.name, mon);
          } catch (_) {}
        }
        this._cache.clientMonitors = clientMonitors;
        this._lastMediumAt = nowMs;
      }

      // Slow tier (every 60s)
      if (runSlow) {
        const [ovpnServerConfig, pppProfiles, identityArr, health] = await Promise.all([
          client.getOvpnServerConfig().catch(() => this._cache.ovpnServerConfig),
          client.getPppProfiles().catch(() => this._cache.pppProfiles),
          client.command('/system/identity/print').catch(() => []),
          client.getSystemHealth().catch(() => this._cache.health),
        ]);
        this._cache.ovpnServerConfig = ovpnServerConfig;
        this._cache.pppProfiles = pppProfiles;
        if (Array.isArray(identityArr) && identityArr[0]?.name) {
          this._cache.routerIdentity = identityArr[0].name;
        }
        this._cache.health = health;
        this._lastSlowAt = nowMs;
      }

      const routerIdentity = this._cache.routerIdentity || system?.['board-name'] || 'MikroTik';
      const routerDisplayName = this.config.name || routerIdentity || this.config.host || 'MikroTik';

      // Collect traffic rates for up to 24 running OVPN interfaces
      const ovpnClientNames = new Set((Array.isArray(this._cache.ovpnClients) ? this._cache.ovpnClients : []).map((c) => c.name));
      const ovpnBindingNames = new Set((Array.isArray(this._cache.ovpnBindings) ? this._cache.ovpnBindings : []).map((b) => b.name));
      const activeOvpnUsers = new Set(
        (Array.isArray(rawPppActive) ? rawPppActive : [])
          .filter((a) => String(a.service || '').toLowerCase() === 'ovpn' && a.name)
          .map((a) => String(a.name))
      );

      const runningOvpnIfaces = rawInterfaces
        .filter((i) => {
          if (i.running !== 'true' || i.disabled === 'true') return false;
          const type = String(i.type || '').toLowerCase();
          const name = String(i.name || '');
          if (type === 'ovpn-in' || type === 'ovpn-out') return true;
          if (ovpnClientNames.has(name) || ovpnBindingNames.has(name)) return true;
          if (name.startsWith('<ovpn-') && name.endsWith('>')) {
            const inner = name.slice(6, -1);
            return activeOvpnUsers.has(inner);
          }
          return false;
        })
        .slice(0, 24);

      const trafficMap = new Map();
      for (const iface of runningOvpnIfaces) {
        try {
          const t = await client.getInterfaceTraffic(iface.name);
          if (t) trafficMap.set(iface.name, t);
        } catch (_) {}
      }

      const enrichedInterfaces = rawInterfaces.map((iface) => {
        const t = trafficMap.get(iface.name) || {};
        return {
          ...iface,
          rxBps: Number(t['rx-bits-per-second']) || 0,
          txBps: Number(t['tx-bits-per-second']) || 0,
          rxBytes: Number(iface['rx-byte']) || 0,
          txBytes: Number(iface['tx-byte']) || 0,
          linkDowns: Number(iface['link-downs']) || 0,
        };
      });

      const logEvents = this._processOvpnLogs(rawLogs, routerIdentity);

      const ovpnConnections = reconcileOvpnConnections({
        routerId: this.config.id,
        routerName: routerDisplayName,
        secrets: this._cache.pppSecrets,
        pppActive: rawPppActive,
        ovpnBindings: this._cache.ovpnBindings,
        ovpnClients: this._cache.ovpnClients,
        interfaces: enrichedInterfaces,
        ipAddresses: this._cache.ipAddresses,
        clientMonitors: this._cache.clientMonitors,
        logActivityMap: this._logActivityMap,
        persistedHistoryMap: this._persistedHistory,
        includeAnyService: this.config.includeAnyService,
        nowMs,
      });

      const { transitionEvents, recordsToPersist, hasStatusChange } = this._trackHistoryAndTransitions(ovpnConnections, nowMs);
      const ovpnSummary = buildOvpnSummary(ovpnConnections, this._cache.ovpnServerConfig, nowMs);

      const ovpnProfiles = (Array.isArray(this._cache.pppProfiles) ? this._cache.pppProfiles : []).map((p) => ({
        name: String(p.name || ''),
        localAddress: String(p['local-address'] || ''),
        remoteAddress: String(p['remote-address'] || ''),
        rateLimit: String(p['rate-limit'] || ''),
        onlyOne: String(p['only-one'] || 'default'),
        useEncryption: String(p['use-encryption'] || 'default'),
      }));

      const health = (Array.isArray(this._cache.health) ? this._cache.health : []).map((h) => ({
        name: h.name || 'sensor',
        value: h.value || '',
        type: h.type || '',
      }));

      const cpuLoad = system && system['cpu-load'] !== undefined ? Number(system['cpu-load']) || 0 : 0;
      const totalMem = Number(system?.['total-memory']) || 0;
      const freeMem = Number(system?.['free-memory']) || 0;
      const memUsedPct = totalMem > 0 ? Math.round(((totalMem - freeMem) / totalMem) * 1000) / 10 : 0;

      const metricsSample = {
        ts: nowMs,
        online: ovpnSummary.online,
        offline: ovpnSummary.offline,
        disabled: ovpnSummary.disabled,
        total: ovpnSummary.total,
        serverOnline: ovpnSummary.serverUsers.online,
        clientOnline: ovpnSummary.clientTunnels.online,
        totalRxBps: ovpnSummary.totalRxBps,
        totalTxBps: ovpnSummary.totalTxBps,
        cpuLoad,
        memUsedPct,
      };
      this._metricsHistory.push(metricsSample);
      if (this._metricsHistory.length > 360) {
        this._metricsHistory.shift();
      }

      this.state = {
        status: 'connected',
        lastError: null,
        lastUpdated: new Date(nowMs).toISOString(),
        routerIdentity,
        system,
        health,
        ovpnServerConfig: ovpnSummary.serverConfig,
        ovpnProfiles,
        ovpnConnections,
        ovpnSummary,
        recentMetrics: this._metricsHistory.slice(-60),
      };

      const allNewEvents = [...transitionEvents, ...logEvents];
      if (this._onOvpnEvents && allNewEvents.length > 0) {
        this._onOvpnEvents(allNewEvents, { routerId: this.config.id });
      }
      if (this._onOvpnStatePersist && recordsToPersist.length > 0 && (hasStatusChange || nowMs - this._lastHistoryPersistAt >= 30000)) {
        this._lastHistoryPersistAt = nowMs;
        this._onOvpnStatePersist(this.config.id, recordsToPersist);
      }
      if (this._onMetricsSample && (nowMs - this._lastMetricsPersistAt >= 30000)) {
        this._lastMetricsPersistAt = nowMs;
        this._onMetricsSample({ ...metricsSample, routerId: this.config.id });
      }

      this._pollTick += 1;
      if (this._onUpdate) {
        this._onUpdate(this.getSnapshot());
      }
    } catch (err) {
      this._closeClient();
      this.state.status = 'error';
      this.state.lastError = err.message;
      this.state.lastUpdated = new Date().toISOString();
      if (this._onUpdate) {
        this._onUpdate(this.getSnapshot());
      }
    } finally {
      this._polling = false;
    }
  }

  compareOvpn(filters = {}) {
    return filterAndCompareOvpn(this.state.ovpnConnections, filters);
  }

  getSnapshot() {
    return {
      routerId: this.config.id,
      routerName: this.config.name || this.state.routerIdentity || this.config.host || 'MikroTik',
      enabled: this.config.enabled,
      host: this.config.host,
      port: this.config.port,
      useTls: this.config.useTls,
      includeAnyService: this.config.includeAnyService,
      status: this.state.status,
      lastError: this.state.lastError,
      lastUpdated: this.state.lastUpdated,
      routerIdentity: this.state.routerIdentity,
      system: this.state.system,
      health: this.state.health,
      ovpnServerConfig: this.state.ovpnServerConfig,
      ovpnProfiles: this.state.ovpnProfiles,
      ovpnConnections: this.state.ovpnConnections,
      ovpnSummary: this.state.ovpnSummary,
      recentMetrics: this._metricsHistory.slice(-60),
    };
  }
}

const serviceInstance = new MikroTikService();
serviceInstance.MikroTikService = MikroTikService;

module.exports = serviceInstance;
