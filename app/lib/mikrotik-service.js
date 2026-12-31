const MikroTikAPI = require('./mikrotik-api');
const { parseMikroTikApiLog } = require('./parser');
const { validateMikroTikTarget, normalizeFingerprint } = require('./security');
const {
  isPrivateIp,
  splitIpPort,
  parseRouterOsDurationSeconds,
  parseRouterOsRatePair,
  estimatePoolSize,
  isIpInRanges,
  normalizeInterfaceList,
  buildConnectionSummary,
} = require('./mikrotik-parsers');

const VALID_TLS_MODES = new Set(['tofu', 'strict', 'pin', 'insecure']);

class MikroTikService {
  constructor(initialConfig = null) {
    if (initialConfig && typeof initialConfig === 'object') {
      const useTls = initialConfig.useTls !== undefined ? Boolean(initialConfig.useTls) : true;
      const envVerify = VALID_TLS_MODES.has(process.env.MIKROTIK_TLS_VERIFY) ? process.env.MIKROTIK_TLS_VERIFY : 'tofu';
      const tlsVerifyMode = VALID_TLS_MODES.has(initialConfig.tlsVerifyMode) ? initialConfig.tlsVerifyMode : envVerify;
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
        wanInterfaces: initialConfig.wanInterfaces !== undefined
          ? normalizeInterfaceList(initialConfig.wanInterfaces)
          : ['ether1', 'pppoe-out1'],
        monitoredInterfaces: initialConfig.monitoredInterfaces !== undefined
          ? normalizeInterfaceList(initialConfig.monitoredInterfaces)
          : [],
        overviewInterfaces: initialConfig.overviewInterfaces !== undefined
          ? normalizeInterfaceList(initialConfig.overviewInterfaces).slice(0, 50)
          : [],
        pollIntervalMs: Math.max(1000, Number(initialConfig.pollIntervalMs) || 5000),
        enabled: initialConfig.enabled !== false,
      };
    } else {
      const useTls = String(process.env.MIKROTIK_TLS || 'true').toLowerCase() === 'true';
      const envVerify = VALID_TLS_MODES.has(process.env.MIKROTIK_TLS_VERIFY) ? process.env.MIKROTIK_TLS_VERIFY : 'tofu';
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
        wanInterfaces: normalizeInterfaceList(process.env.MIKROTIK_WAN_INTERFACES || 'ether1,pppoe-out1'),
        monitoredInterfaces: normalizeInterfaceList(process.env.MIKROTIK_MONITORED_INTERFACES || ''),
        overviewInterfaces: [],
        pollIntervalMs: Math.max(1000, Number(process.env.MIKROTIK_POLL_MS) || 5000),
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
      status: 'unconfigured', // unconfigured | connected | error
      lastError: null,
      lastUpdated: null,
      routerIdentity: 'MikroTik',
      system: null,
      health: [],
      wanIp: null,
      wanIps: [],
      wanIpHistory: [],
      netwatch: [],
      wireguardPeers: [],
      devices: [],
      blacklist: { total: 0, items: [] },
      interfaces: [],
      interfaceEvents: [],
      connections: [],
      firewallNat: [],
      wirelessClients: [],
      pppActive: [],
      ipsecPeers: [],
      eoipTunnels: [],
      simpleQueues: [],
      routes: [],
      ipPools: [],
      dnsTopDomains: [],
      recentMetrics: [],
      summary: {
        internetBytes: 0,
        internalBytes: 0,
        internetConnections: 0,
        internalConnections: 0,
        totalConnections: 0,
        topTalkers: [],
        topDestinations: [],
        protocols: {},
      },
    };

    this._timer = null;
    this._startDelayTimer = null;
    this._polling = false;
    this._client = null;
    this._pollTick = 0;
    this._lastMediumAt = 0;
    this._lastSlowAt = 0;
    this._lastHealthAt = 0;
    this._realtimeMode = false;
    this._prevIfaceCounters = new Map();
    this._cache = {
      dhcpLeases: [],
      arpTable: [],
      ipAddresses: [],
      netwatch: [],
      wireguardPeers: [],
      health: [],
      addressList: [],
      routerIdentity: null,
      wirelessClients: [],
      pppActive: [],
      simpleQueues: [],
      firewallNat: [],
      ipsecPeers: [],
      eoipTunnels: [],
      routes: [],
      ipPools: [],
      dnsCache: [],
    };
    this._seenLogIds = new Set();
    this._seenLogOrder = [];
    this._logsSeeded = false;
    this._lastWanIp = null;
    this._lastWanIpsByIface = new Map();
    this._onUpdate = null;
    this._onLogs = null;
    this._prevInterfaces = new Map();
    this._prevConnBytes = new Map();
    this._connSeeded = false;
    this._prevNetwatchStatus = new Map();
    this._onTrafficDeltas = null;
    this._onCriticalEvent = null;
    this._metricsHistory = [];
    this._onMetricsSample = null;
    this._onConfigAutoUpdate = null;
    this._lastMetricsPersistAt = 0;
  }

  setOnUpdate(cb) {
    this._onUpdate = cb;
  }

  setOnLogs(cb) {
    this._onLogs = cb;
  }

  setOnTrafficDeltas(cb) {
    this._onTrafficDeltas = cb;
  }

  setOnCriticalEvent(cb) {
    this._onCriticalEvent = typeof cb === 'function' ? cb : null;
  }

  setOnMetricsSample(cb) {
    this._onMetricsSample = cb;
  }

  setOnConfigAutoUpdate(cb) {
    this._onConfigAutoUpdate = cb;
  }

  getMetricsHistory(rangeMs = 15 * 60 * 1000) {
    const cutoff = Date.now() - Math.max(60000, Number(rangeMs) || 15 * 60 * 1000);
    return this._metricsHistory.filter((m) => m.ts >= cutoff);
  }

  getEffectivePollIntervalMs() {
    const base = Math.max(1000, Number(this.config.pollIntervalMs) || 5000);
    return this._realtimeMode ? Math.min(base, 1000) : base;
  }

  isRealtimeMode() {
    return this._realtimeMode;
  }

  setRealtimeMode(enabled) {
    const next = Boolean(enabled);
    if (this._realtimeMode === next) return;
    this._realtimeMode = next;
    if (!this.config.host || this.config.enabled === false) return;
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = setInterval(() => this.pollOnce(), this.getEffectivePollIntervalMs());
      if (next) {
        this.pollOnce();
      }
    }
  }

  _computeDeltaTrafficBps(ifaceName, rxBytes, txBytes, running, disabled, sampleTs) {
    const prev = this._prevIfaceCounters.get(ifaceName);
    if (!prev || !running || disabled) {
      return { rxBps: 0, txBps: 0 };
    }
    const dtSec = (sampleTs - prev.ts) / 1000;
    if (dtSec < 0.2 || dtSec > 60) {
      return { rxBps: 0, txBps: 0 };
    }
    const rxDelta = rxBytes >= prev.rxBytes ? (rxBytes - prev.rxBytes) : 0;
    const txDelta = txBytes >= prev.txBytes ? (txBytes - prev.txBytes) : 0;
    return {
      rxBps: Math.round((rxDelta * 8) / dtSec),
      txBps: Math.round((txDelta * 8) / dtSec),
    };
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
      wanInterfaces: this.config.wanInterfaces,
      monitoredInterfaces: this.config.monitoredInterfaces,
      overviewInterfaces: this.config.overviewInterfaces,
      pollIntervalMs: this.config.pollIntervalMs,
      enabled: this.config.enabled,
    };
  }

  _validateAndResolveConfigPatch(patch = {}, errorMessage) {
    const nextUseTls = patch.useTls !== undefined ? Boolean(patch.useTls) : this.config.useTls;
    const nextHost = patch.host !== undefined ? String(patch.host).trim() : this.config.host;
    const rawPort = patch.port !== undefined ? patch.port : this.config.port;
    const nextPort = Number(rawPort) || (nextUseTls ? 8729 : 8728);
    const nextUser = patch.user !== undefined ? (String(patch.user).trim() || 'admin') : this.config.user;
    const reqVerify = patch.tlsVerifyMode !== undefined
      ? String(patch.tlsVerifyMode || '').trim().toLowerCase()
      : this.config.tlsVerifyMode;
    const nextVerifyMode = VALID_TLS_MODES.has(reqVerify) ? reqVerify : this.config.tlsVerifyMode;
    const nextCaCert = patch.tlsCaCert !== undefined
      ? String(patch.tlsCaCert || '').trim().slice(0, 16384)
      : this.config.tlsCaCert;
    const nextResetFp = patch.resetTlsFingerprint === true;
    const nextClearedFp = patch.tlsFingerprint !== undefined && !normalizeFingerprint(String(patch.tlsFingerprint || '')) && Boolean(this.config.tlsFingerprint);
    const tlsDowngraded =
      (this.config.tlsVerifyMode !== 'insecure' && nextVerifyMode === 'insecure') ||
      ((this.config.tlsVerifyMode === 'strict' || this.config.tlsVerifyMode === 'pin') && nextVerifyMode === 'tofu') ||
      nextCaCert !== this.config.tlsCaCert ||
      nextResetFp ||
      nextClearedFp;
    const hasNewPassword = typeof patch.password === 'string' && patch.password.length > 0;
    const sensitiveChanged =
      nextHost !== this.config.host ||
      nextPort !== this.config.port ||
      nextUser !== this.config.user ||
      (this.config.useTls && !nextUseTls) ||
      tlsDowngraded;

    if (sensitiveChanged && this.config.host && this.config.password && !hasNewPassword) {
      throw new Error(errorMessage);
    }

    return {
      nextUseTls,
      nextHost,
      nextPort,
      nextUser,
      nextVerifyMode,
      nextCaCert,
      hasNewPassword,
    };
  }

  updateConfig(newCfg = {}) {
    const {
      nextUseTls,
      nextHost,
      nextPort,
      nextUser,
      hasNewPassword,
    } = this._validateAndResolveConfigPatch(
      newCfg,
      'Por seguridad, debes introducir de nuevo la contrasena al cambiar host, puerto, usuario, certificado CA o degradar el modo TLS.'
    );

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
    if (newCfg.wanInterfaces !== undefined) {
      this.config.wanInterfaces = normalizeInterfaceList(newCfg.wanInterfaces);
    }
    if (newCfg.monitoredInterfaces !== undefined) {
      this.config.monitoredInterfaces = normalizeInterfaceList(newCfg.monitoredInterfaces);

      const hasFilter = this.config.monitoredInterfaces.length > 0;
      const monitoredSet = new Set(this.config.monitoredInterfaces);
      if (Array.isArray(this.state.interfaces) && this.state.interfaces.length > 0) {
        this.state.interfaces = this.state.interfaces.map((iface) => ({
          ...iface,
          monitored: !hasFilter || monitoredSet.has(iface.name),
        }));
      }
      if (Array.isArray(this.state.interfaceEvents) && hasFilter) {
        this.state.interfaceEvents = this.state.interfaceEvents.filter((ev) => monitoredSet.has(ev.iface));
      }
    }
    if (newCfg.overviewInterfaces !== undefined) {
      this.config.overviewInterfaces = normalizeInterfaceList(newCfg.overviewInterfaces).slice(0, 50);
    }
    if (newCfg.pollIntervalMs !== undefined) {
      this.config.pollIntervalMs = Math.max(1000, Number(newCfg.pollIntervalMs) || 5000);
    }

    if (connChanged) {
      this._closeClient();
      this._pollTick = 0;
      this._lastMediumAt = 0;
      this._lastSlowAt = 0;
      this._lastHealthAt = 0;
      this._prevIfaceCounters.clear();
      this._seenLogIds.clear();
      this._seenLogOrder = [];
      this._logsSeeded = false;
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
    } else if (newCfg.overviewInterfaces !== undefined && !connChanged && this._timer) {
      if (this._onUpdate) this._onUpdate(this.getSnapshot());
    } else {
      this.startPolling();
    }
  }

  async testConnection(overrideCfg = null) {
    let cfg;
    if (overrideCfg) {
      const {
        nextUseTls,
        nextHost,
        nextPort,
        nextUser,
        nextVerifyMode: tlsVerifyMode,
        nextCaCert: tlsCaCert,
        hasNewPassword: hasOverridePwd,
      } = this._validateAndResolveConfigPatch(
        overrideCfg,
        'Por seguridad, debes introducir la contrasena para probar un destino, usuario, certificado CA o modo TLS distinto.'
      );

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
      const sys = await client.getSystemResource();
      return { ok: true, system: sys, tlsFingerprint: client.peerFingerprint || null };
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
      this._timer = setInterval(() => this.pollOnce(), this.getEffectivePollIntervalMs());
    };
    const delay = Number(initialDelayMs) || 0;
    if (delay > 0) {
      this._startDelayTimer = setTimeout(startLoop, delay);
    } else {
      startLoop();
    }
  }

  _extractWanIps(rawAddresses = []) {
    if (!Array.isArray(rawAddresses) || rawAddresses.length === 0) return [];
    const wanSet = new Set(this.config.wanInterfaces || []);
    const primaryList = [];
    const secondaryList = [];
    const seenIps = new Set();

    for (const a of rawAddresses) {
      if (!a || a.disabled === 'true' || a.invalid === 'true') continue;
      const ip = String(a.address || '').split('/')[0].trim();
      if (!ip) continue;
      const iface = String(a.interface || '').trim();
      const isPublic = !isPrivateIp(ip);
      const isWanInterface = Boolean(iface && wanSet.has(iface));
      if (!isPublic && !isWanInterface) continue;
      if (seenIps.has(ip)) continue;
      seenIps.add(ip);

      const item = { ip, interface: iface || 'WAN', isPublic, isWanInterface };
      if (isWanInterface && isPublic) primaryList.push(item);
      else if (isPublic) secondaryList.push(item);
      else secondaryList.push(item);
    }

    // Priorizar IPs publicas en interfaces WAN, luego otras IPs publicas, luego WAN privadas (CGNAT/doble NAT)
    secondaryList.sort((a, b) => (b.isPublic ? 1 : 0) - (a.isPublic ? 1 : 0));
    return [...primaryList, ...secondaryList].slice(0, 16);
  }

  _computeTrafficDeltas(connections, nowMs = Date.now()) {
    const CONN_MEMORY_TTL_MS = 120000;
    const NEW_CONN_BASELINE_CAP_BYTES = 16 * 1024 * 1024;
    const MAX_TRACKED_CONNS = 20000;

    // Agrupar por clave unica (usando .id de RouterOS cuando existe) para evitar colisiones
    // en protocolos sin puerto (GRE, ESP, EoIP, ICMP) o entradas NAT duplicadas.
    const aggregated = new Map();
    for (const c of connections) {
      const idPrefix = c.connId ? `${c.connId}|` : '';
      const key = `${idPrefix}${c.protocol}|${c.srcIp}:${c.srcPort}|${c.dstIp}:${c.dstPort}`;
      const existing = aggregated.get(key);
      if (existing) {
        existing.totalBytes += c.totalBytes || 0;
      } else {
        aggregated.set(key, {
          totalBytes: c.totalBytes || 0,
          srcIp: c.srcIp,
          dstIp: c.dstIp,
          direction: c.direction,
        });
      }
    }

    const deltasByIp = new Map();
    const shouldEmitDeltas = this._connSeeded;

    for (const [key, item] of aggregated.entries()) {
      const prev = this._prevConnBytes.get(key);
      this._prevConnBytes.set(key, { bytes: item.totalBytes, lastSeen: nowMs });

      if (!shouldEmitDeltas) continue;

      let delta = 0;
      if (prev !== undefined) {
        const prevBytes = typeof prev === 'number' ? prev : prev.bytes;
        // Si el contador baja (reinicio/wrap), no sumar el acumulado historico completo
        delta = item.totalBytes >= prevBytes ? (item.totalBytes - prevBytes) : 0;
      } else if (item.totalBytes <= NEW_CONN_BASELINE_CAP_BYTES) {
        // Conexion nueva corta: contabilizar; si ya supera el umbral, tratarla como baseline preexistente
        delta = item.totalBytes;
      }

      const targetIp = isPrivateIp(item.srcIp) ? item.srcIp : (isPrivateIp(item.dstIp) ? item.dstIp : null);
      if (delta > 0 && targetIp) {
        const entry = deltasByIp.get(targetIp) || { ip: targetIp, wanBytes: 0, lanBytes: 0, totalBytes: 0 };
        if (item.direction === 'internet') entry.wanBytes += delta;
        else entry.lanBytes += delta;
        entry.totalBytes += delta;
        deltasByIp.set(targetIp, entry);
      }
    }

    // Purgar conexiones expiradas conservando memoria reciente ante microcortes de poll
    const cutoff = nowMs - CONN_MEMORY_TTL_MS;
    for (const [key, val] of this._prevConnBytes.entries()) {
      const lastSeen = typeof val === 'number' ? 0 : val.lastSeen;
      if (lastSeen < cutoff) {
        this._prevConnBytes.delete(key);
      }
    }
    if (this._prevConnBytes.size > MAX_TRACKED_CONNS) {
      const excess = this._prevConnBytes.size - MAX_TRACKED_CONNS;
      let removed = 0;
      for (const key of this._prevConnBytes.keys()) {
        this._prevConnBytes.delete(key);
        removed += 1;
        if (removed >= excess) break;
      }
    }

    this._connSeeded = true;
    return shouldEmitDeltas ? Array.from(deltasByIp.values()) : [];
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
    this._lastHealthAt = 0;
    this._prevIfaceCounters = new Map();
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

  _tagParsedLog(parsed, logHost) {
    if (!parsed) return null;
    parsed.sourceRouterId = this.config.id;
    parsed.sourceRouterName = logHost;
    parsed.id = `${this.config.id}:${parsed.id}`;
    return parsed;
  }

  _processLogs(rawLogs, routerIdentity) {
    if (!Array.isArray(rawLogs) || rawLogs.length === 0) return;
    const logHost = this.config.name || routerIdentity || this.config.host || 'MikroTik';

    if (!this._logsSeeded) {
      // Registrar TODOS los IDs presentes en el buffer del router para no reemitir logs antiguos en el siguiente poll
      for (const entry of rawLogs) {
        const key = entry['.id'] || `${entry.time || ''}|${entry.topics || ''}|${entry.message || ''}`;
        this._recordLogId(key);
      }
      const seedSlice = rawLogs.slice(-200);
      const parsedSeed = [];
      for (const entry of seedSlice) {
        const parsed = this._tagParsedLog(parseMikroTikApiLog(entry, logHost), logHost);
        if (parsed) parsedSeed.push(parsed);
      }
      this._logsSeeded = true;
      if (this._onLogs && parsedSeed.length > 0) {
        this._onLogs(parsedSeed, { isInitial: true, routerId: this.config.id });
      }
      return;
    }

    // Detect router reboot or buffer wrap (no overlap with previously seen IDs)
    const hasOverlap = rawLogs.some((entry) => {
      const key = entry['.id'] || `${entry.time || ''}|${entry.topics || ''}|${entry.message || ''}`;
      return this._seenLogIds.has(key);
    });

    if (!hasOverlap && this._seenLogIds.size > 0) {
      this._seenLogIds.clear();
      this._seenLogOrder = [];
      for (const entry of rawLogs) {
        const key = entry['.id'] || `${entry.time || ''}|${entry.topics || ''}|${entry.message || ''}`;
        this._recordLogId(key);
      }
      const reseedSlice = rawLogs.slice(-200);
      const parsedReseed = [];
      for (const entry of reseedSlice) {
        const parsed = this._tagParsedLog(parseMikroTikApiLog(entry, logHost), logHost);
        if (parsed) parsedReseed.push(parsed);
      }
      if (this._onLogs && parsedReseed.length > 0) {
        this._onLogs(parsedReseed, { isInitial: true, routerId: this.config.id });
      }
      return;
    }

    const newLogs = [];
    for (const entry of rawLogs) {
      const key = entry['.id'] || `${entry.time || ''}|${entry.topics || ''}|${entry.message || ''}`;
      if (this._seenLogIds.has(key)) continue;
      this._recordLogId(key);
      const parsed = this._tagParsedLog(parseMikroTikApiLog(entry, logHost), logHost);
      if (parsed) newLogs.push(parsed);
    }

    if (this._onLogs && newLogs.length > 0) {
      this._onLogs(newLogs, { isInitial: false, routerId: this.config.id });
    }
  }

  _normalizeWirelessClients(wifiNew, wirelessLegacy) {
    const combined = [
      ...(Array.isArray(wifiNew) ? wifiNew : []),
      ...(Array.isArray(wirelessLegacy) ? wirelessLegacy : []),
    ];
    const seen = new Set();
    const out = [];
    for (const c of combined) {
      const mac = String(c['mac-address'] || '').trim().toUpperCase();
      if (!mac || seen.has(mac)) continue;
      seen.add(mac);
      const rawSig = c.signal || c['signal-strength'] || '';
      const sigMatch = String(rawSig).match(/-?\d+/);
      const signal = sigMatch ? parseInt(sigMatch[0], 10) : null;
      out.push({
        mac,
        interface: String(c.interface || '').trim(),
        ssid: String(c.ssid || '').trim(),
        signal,
        txRate: String(c['tx-rate'] || '').trim(),
        rxRate: String(c['rx-rate'] || '').trim(),
        uptime: String(c.uptime || '').trim(),
        band: String(c.band || '').trim(),
      });
    }
    return out;
  }

  _buildDeviceInventory(rawDhcpLeases, rawArp, connections, wirelessClients = []) {
    const byIp = new Map();
    const wifiByMac = new Map();
    for (const w of Array.isArray(wirelessClients) ? wirelessClients : []) {
      if (w.mac) wifiByMac.set(w.mac.toUpperCase(), w);
    }

    const ensureEntry = (ip) => {
      if (!ip || !isPrivateIp(ip)) return null;
      let dev = byIp.get(ip);
      if (!dev) {
        dev = {
          ip,
          mac: null,
          hostname: null,
          dhcpServer: null,
          dhcpStatus: null,
          dhcpDynamic: null,
          dhcpExpiresAfter: '',
          interface: null,
          active: false,
          comment: '',
          source: 'connection',
          wifi: null,
        };
        byIp.set(ip, dev);
      }
      return dev;
    };

    for (const lease of Array.isArray(rawDhcpLeases) ? rawDhcpLeases : []) {
      if (lease.disabled === 'true') continue;
      const ip = String(lease['active-address'] || lease.address || '').trim();
      const dev = ensureEntry(ip);
      if (!dev) continue;
      const mac = String(lease['active-mac-address'] || lease['mac-address'] || '').trim().toUpperCase();
      if (mac) dev.mac = mac;
      const hostName = String(lease['host-name'] || '').trim();
      if (hostName) dev.hostname = hostName;
      if (lease.server) dev.dhcpServer = String(lease.server).trim();
      if (lease.status) dev.dhcpStatus = String(lease.status).trim();
      if (lease.dynamic !== undefined) dev.dhcpDynamic = lease.dynamic === 'true';
      if (lease['expires-after']) dev.dhcpExpiresAfter = String(lease['expires-after']).trim();
      if (lease.comment && !dev.comment) dev.comment = String(lease.comment).trim();
      if (lease.status === 'bound' || Boolean(lease['active-address'])) {
        dev.active = true;
      }
      dev.source = 'dhcp';
    }

    for (const arp of Array.isArray(rawArp) ? rawArp : []) {
      if (arp.disabled === 'true' || arp.invalid === 'true') continue;
      const ip = String(arp.address || '').trim();
      const dev = ensureEntry(ip);
      if (!dev) continue;
      const mac = String(arp['mac-address'] || '').trim().toUpperCase();
      if (mac && !dev.mac) dev.mac = mac;
      if (arp.interface && !dev.interface) dev.interface = String(arp.interface).trim();
      if (arp.comment && !dev.comment) dev.comment = String(arp.comment).trim();
      if (arp.complete === 'true' || arp.published === 'true') {
        dev.active = true;
      }
      if (dev.source === 'connection') {
        dev.source = 'arp';
      }
    }

    for (const c of Array.isArray(connections) ? connections : []) {
      if (c.srcIp && isPrivateIp(c.srcIp)) {
        const dev = ensureEntry(c.srcIp);
        if (dev) dev.active = true;
      }
      if (c.dstIp && isPrivateIp(c.dstIp)) {
        const dev = ensureEntry(c.dstIp);
        if (dev) dev.active = true;
      }
    }

    for (const dev of byIp.values()) {
      if (dev.mac && wifiByMac.has(dev.mac)) {
        dev.wifi = wifiByMac.get(dev.mac);
      }
    }

    return Array.from(byIp.values());
  }

  _buildFirewallNat(rawRules) {
    return (Array.isArray(rawRules) ? rawRules : [])
      .map((r) => ({
        chain: String(r.chain || ''),
        action: String(r.action || ''),
        protocol: String(r.protocol || ''),
        dstPort: String(r['dst-port'] || ''),
        toAddresses: String(r['to-addresses'] || ''),
        toPorts: String(r['to-ports'] || ''),
        inInterface: String(r['in-interface'] || r['in-interface-list'] || ''),
        comment: String(r.comment || ''),
        packets: Number(r.packets) || 0,
        bytes: Number(r.bytes) || 0,
        disabled: r.disabled === 'true',
        isPortForward: r.chain === 'dstnat' && r.action === 'dst-nat',
      }))
      .slice(0, 80);
  }

  _buildIpPools(rawPools, rawDhcpLeases) {
    const activeIps = new Set();
    for (const lease of Array.isArray(rawDhcpLeases) ? rawDhcpLeases : []) {
      if (lease.disabled === 'true') continue;
      if (lease.status === 'bound' || lease['active-address']) {
        const ip = String(lease['active-address'] || lease.address || '').trim();
        if (ip) activeIps.add(ip);
      }
    }
    return (Array.isArray(rawPools) ? rawPools : []).map((p) => {
      const ranges = String(p.ranges || '');
      const totalIps = estimatePoolSize(ranges);
      let usedIps = 0;
      for (const ip of activeIps) {
        if (isIpInRanges(ip, ranges)) usedIps += 1;
      }
      const usedPct = totalIps > 0 ? Math.min(100, Math.round((usedIps / totalIps) * 100)) : 0;
      return {
        name: String(p.name || 'pool'),
        ranges,
        totalIps,
        usedIps,
        usedPct,
      };
    });
  }

  _buildDnsTopDomains(rawDnsCache) {
    const agg = new Map();
    for (const entry of Array.isArray(rawDnsCache) ? rawDnsCache : []) {
      const name = String(entry.name || '').trim().toLowerCase();
      if (!name) continue;
      const existing = agg.get(name);
      if (existing) {
        existing.count += 1;
      } else {
        agg.set(name, {
          name,
          count: 1,
          type: String(entry.type || 'A'),
          data: String(entry.data || entry.address || ''),
          ttl: String(entry.ttl || ''),
        });
      }
    }
    return Array.from(agg.values())
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
      .slice(0, 40);
  }

  _buildEoipTunnels(rawEoip, interfaces) {
    const ifaceByName = new Map();
    for (const iface of Array.isArray(interfaces) ? interfaces : []) {
      if (iface && iface.name) ifaceByName.set(iface.name, iface);
    }
    return (Array.isArray(rawEoip) ? rawEoip : []).map((t) => {
      const name = String(t.name || '');
      const iface = ifaceByName.get(name) || null;
      const disabled = t.disabled === 'true' || Boolean(iface?.disabled);
      const running = !disabled && (t.running === 'true' || Boolean(iface?.running));
      return {
        name,
        tunnelId: t['tunnel-id'] !== undefined ? Number(t['tunnel-id']) : null,
        remoteAddress: String(t['remote-address'] || ''),
        localAddress: String(t['local-address'] || ''),
        running,
        disabled,
        hasIpsec: Boolean(t['ipsec-secret']),
        keepalive: String(t.keepalive || ''),
        mtu: t.mtu !== undefined ? String(t.mtu) : '',
        actualMtu: t['actual-mtu'] !== undefined ? Number(t['actual-mtu']) || null : null,
        macAddress: String(t['mac-address'] || iface?.macAddress || '').trim().toUpperCase(),
        comment: String(t.comment || iface?.comment || ''),
        rxBps: iface?.rxBps || 0,
        txBps: iface?.txBps || 0,
        rxBytes: iface?.rxBytes || 0,
        txBytes: iface?.txBytes || 0,
        linkDowns: iface?.linkDowns || 0,
      };
    });
  }

  _buildBlacklist(rawAddressList) {
    const items = [];
    let total = 0;
    for (const entry of Array.isArray(rawAddressList) ? rawAddressList : []) {
      if (entry.disabled === 'true') continue;
      const addr = String(entry.address || '').trim();
      if (!addr) continue;
      const baseIp = addr.split('/')[0];
      if (isPrivateIp(baseIp)) continue;
      total += 1;
      if (items.length < 200) {
        items.push({
          list: String(entry.list || 'default'),
          address: addr,
          comment: String(entry.comment || ''),
          timeout: String(entry.timeout || ''),
        });
      }
    }
    return { total, items };
  }

  async pollOnce() {
    if (this._polling || !this.config.host) return;
    this._polling = true;
    try {
      const client = await this._ensureConnectedClient();
      const nowMs = Date.now();
      const runMedium = this._pollTick === 0 || (nowMs - this._lastMediumAt >= 30000);
      const runSlow = this._pollTick === 0 || (nowMs - this._lastSlowAt >= 60000);

      // Fast tier (every tick)
      const [system, rawInterfaces, rawConnections, rawLogs] = await Promise.all([
        client.getSystemResource().catch(() => null),
        client.getInterfaces().catch((err) => {
          console.warn('[MikroTik API] getInterfaces failed:', err?.message || err);
          return [];
        }),
        client.getFirewallConnections().catch(() => []),
        client.getLogs().catch(() => []),
      ]);
      const ifaceSampleTs = Date.now();

      if (!system && rawInterfaces.length === 0 && !client.connected) {
        throw new Error('Lost connection to RouterOS API');
      }

      // Medium tier (every 30s)
      if (runMedium) {
        const [
          dhcpLeases,
          arpTable,
          ipAddresses,
          netwatch,
          wireguardPeers,
          wifiNew,
          wirelessLegacy,
          pppActive,
          simpleQueues,
          eoipTunnels,
        ] = await Promise.all([
          client.getDhcpLeases().catch(() => this._cache.dhcpLeases),
          client.getArpTable().catch(() => this._cache.arpTable),
          client.getIpAddresses().catch(() => this._cache.ipAddresses),
          client.getNetwatch().catch(() => this._cache.netwatch),
          client.getWireguardPeers().catch(() => this._cache.wireguardPeers),
          client.getWifiClients().catch(() => []),
          client.getWirelessClients().catch(() => []),
          client.getPppActive().catch(() => this._cache.pppActive),
          client.getSimpleQueues().catch(() => this._cache.simpleQueues),
          client.getEoipTunnels().catch(() => this._cache.eoipTunnels),
        ]);
        this._cache.dhcpLeases = dhcpLeases;
        this._cache.arpTable = arpTable;
        this._cache.ipAddresses = ipAddresses;
        this._cache.netwatch = netwatch;
        this._cache.wireguardPeers = wireguardPeers;
        this._cache.wirelessClients = this._normalizeWirelessClients(wifiNew, wirelessLegacy);
        this._cache.pppActive = pppActive;
        this._cache.simpleQueues = simpleQueues;
        this._cache.eoipTunnels = eoipTunnels;
        this._lastMediumAt = nowMs;
      }

      // Slow tier (every 60s)
      if (runSlow) {
        const [
          health,
          addressList,
          identityArr,
          firewallNat,
          ipsecPeers,
          routes,
          ipPools,
          dnsCache,
        ] = await Promise.all([
          client.getSystemHealth().catch(() => this._cache.health),
          client.getFirewallAddressList().catch(() => this._cache.addressList),
          client.command('/system/identity/print').catch(() => []),
          client.getFirewallNatRules().catch(() => this._cache.firewallNat),
          client.getIpsecActivePeers().catch(() => this._cache.ipsecPeers),
          client.getIpRoutes().catch(() => this._cache.routes),
          client.getIpPools().catch(() => this._cache.ipPools),
          client.getDnsCache().catch(() => this._cache.dnsCache),
        ]);
        this._cache.health = health;
        this._cache.addressList = addressList;
        if (Array.isArray(identityArr) && identityArr[0]?.name) {
          this._cache.routerIdentity = identityArr[0].name;
        }
        this._cache.firewallNat = firewallNat;
        this._cache.ipsecPeers = ipsecPeers;
        this._cache.routes = routes;
        this._cache.ipPools = ipPools;
        this._cache.dnsCache = dnsCache;
        this._lastSlowAt = nowMs;
        this._lastHealthAt = nowMs;
      }

      if (!runSlow && this._realtimeMode && (nowMs - this._lastHealthAt >= 10000)) {
        this._cache.health = await client.getSystemHealth().catch(() => this._cache.health);
        this._lastHealthAt = nowMs;
      }

      const routerIdentity = this._cache.routerIdentity || system?.['board-name'] || 'MikroTik';
      const rawAddresses = this._cache.ipAddresses;
      const rawNetwatch = this._cache.netwatch;
      const rawHealth = this._cache.health;
      const rawWireguardPeers = this._cache.wireguardPeers;

      const wanIps = this._extractWanIps(rawAddresses);
      const wanIp = wanIps.length > 0 ? wanIps[0].ip : null;

      const nowIso = new Date().toISOString();

      // Track WAN IP changes per interface (avoids false alerts in multi-WAN setups)
      const logHost = this.config.name || routerIdentity || this.config.host || 'MikroTik';
      let wanIpHistory = Array.isArray(this.state.wanIpHistory) ? [...this.state.wanIpHistory] : [];
      const currentByIface = new Map();
      for (const entry of wanIps) {
        const ifaceKey = entry.interface || 'WAN';
        if (!currentByIface.has(ifaceKey)) currentByIface.set(ifaceKey, []);
        currentByIface.get(ifaceKey).push(entry.ip);
      }
      for (const [ifaceKey, ips] of currentByIface.entries()) {
        const prevIp = this._lastWanIpsByIface.get(ifaceKey);
        const primaryForIface = ips[0];
        if (prevIp && primaryForIface && !ips.includes(prevIp)) {
          const changeEv = { oldIp: prevIp, newIp: primaryForIface, interface: ifaceKey, timestamp: nowIso };
          wanIpHistory = [changeEv, ...wanIpHistory].slice(0, 20);
          if (this._onLogs) {
            const synthetic = this._tagParsedLog(parseMikroTikApiLog({
              time: nowIso,
              topics: 'wan,warning',
              message: `WAN-IP-CHANGE: iface=${ifaceKey} old=${prevIp} new=${primaryForIface}`,
            }, logHost), logHost);
            if (synthetic) this._onLogs([synthetic], { isInitial: false, routerId: this.config.id });
          }
          if (this._onCriticalEvent) {
            this._onCriticalEvent({
              type: 'WAN-IP-CHANGE',
              routerId: this.config.id,
              routerName: logHost,
              oldIp: prevIp,
              newIp: primaryForIface,
              interface: ifaceKey,
              timestamp: nowIso,
            });
          }
        }
        if (primaryForIface) {
          this._lastWanIpsByIface.set(ifaceKey, primaryForIface);
        }
      }
      if (wanIp) {
        this._lastWanIp = wanIp;
      }

      // Incremental router logs
      this._processLogs(rawLogs, routerIdentity);

      const netwatch = rawNetwatch.map((n) => ({
        host: n.host || '',
        status: n.status || 'unknown',
        since: n.since || '',
        comment: n.comment || '',
      }));
      for (const nw of netwatch) {
        if (!nw.host) continue;
        const prevStatus = this._prevNetwatchStatus.get(nw.host);
        if (nw.status === 'down' && prevStatus !== 'down' && this._onCriticalEvent) {
          this._onCriticalEvent({
            type: 'NETWATCH-DOWN',
            routerId: this.config.id,
            routerName: logHost,
            host: nw.host,
            comment: nw.comment,
            since: nw.since,
            timestamp: nowIso,
          });
        }
        this._prevNetwatchStatus.set(nw.host, nw.status);
      }

      const health = rawHealth.map((h) => ({
        name: h.name || 'sensor',
        value: h.value || '',
        type: h.type || '',
      }));

      const hasMonitoredFilter = this.config.monitoredInterfaces.length > 0;
      const monitoredSet = new Set(this.config.monitoredInterfaces);
      const overviewSet = new Set(this.config.overviewInterfaces || []);

      const useDeltaTraffic = this._realtimeMode || this.getEffectivePollIntervalMs() < 2000;
      const trafficMap = new Map();
      if (!useDeltaTraffic) {
        // Monitor real-time bps for up to 12 running monitored/overview interfaces
        const runningIfaces = rawInterfaces
          .filter((i) => i.running === 'true' && i.disabled !== 'true' && (!hasMonitoredFilter || monitoredSet.has(i.name) || overviewSet.has(i.name)))
          .slice(0, 12);
        for (const iface of runningIfaces) {
          try {
            const t = await client.getInterfaceTraffic(iface.name);
            if (t) trafficMap.set(iface.name, t);
          } catch (_) {}
        }
      }

      const nextIfaceCounters = new Map();
      const interfaces = rawInterfaces.map((iface) => {
        const rxBytes = Number(iface['rx-byte']) || 0;
        const txBytes = Number(iface['tx-byte']) || 0;
        const running = iface.running === 'true';
        const disabled = iface.disabled === 'true';
        nextIfaceCounters.set(iface.name, { rxBytes, txBytes, ts: ifaceSampleTs });

        let rxBps = 0;
        let txBps = 0;
        if (useDeltaTraffic) {
          const deltaRates = this._computeDeltaTrafficBps(iface.name, rxBytes, txBytes, running, disabled, ifaceSampleTs);
          rxBps = deltaRates.rxBps;
          txBps = deltaRates.txBps;
        } else {
          const t = trafficMap.get(iface.name) || {};
          rxBps = Number(t['rx-bits-per-second']) || 0;
          txBps = Number(t['tx-bits-per-second']) || 0;
        }

        return {
          name: iface.name,
          type: iface.type || '',
          running,
          disabled,
          isWan: this.config.wanInterfaces.includes(iface.name),
          monitored: !hasMonitoredFilter || monitoredSet.has(iface.name),
          rxBytes,
          txBytes,
          rxPackets: Number(iface['rx-packet']) || 0,
          txPackets: Number(iface['tx-packet']) || 0,
          rxBps,
          txBps,
          rxErrors: Number(iface['rx-error']) || 0,
          txErrors: Number(iface['tx-error']) || 0,
          rxDrops: Number(iface['rx-drop']) || 0,
          txDrops: Number(iface['tx-drop']) || 0,
          linkDowns: Number(iface['link-downs']) || 0,
          macAddress: String(iface['mac-address'] || '').trim().toUpperCase(),
          comment: iface.comment || '',
        };
      });
      if (rawInterfaces.length > 0) {
        this._prevIfaceCounters = nextIfaceCounters;
      }

      const connections = rawConnections.map((c) => {
        const src = splitIpPort(c['src-address']);
        const dst = splitIpPort(c['dst-address']);
        const srcPriv = isPrivateIp(src.ip);
        const dstPriv = isPrivateIp(dst.ip);
        const direction = srcPriv && dstPriv ? 'internal' : 'internet';
        const flowDirection = !srcPriv && dstPriv ? 'inbound' : (srcPriv && !dstPriv ? 'outbound' : 'lateral');
        const origBytes = Number(c['orig-bytes']) || 0;
        const replBytes = Number(c['repl-bytes']) || 0;
        return {
          connId: String(c['.id'] || '').trim(),
          protocol: (c.protocol || 'unknown').toLowerCase(),
          srcIp: src.ip,
          srcPort: src.port,
          dstIp: dst.ip,
          dstPort: dst.port,
          direction,
          flowDirection,
          origBytes,
          replBytes,
          totalBytes: origBytes + replBytes,
          origPackets: Number(c['orig-packets']) || 0,
          replPackets: Number(c['repl-packets']) || 0,
          tcpState: c['tcp-state'] || '',
          timeout: c.timeout || '',
        };
      });

      const prevEvents = Array.isArray(this.state.interfaceEvents) ? this.state.interfaceEvents : [];
      const newEvents = [];
      for (const iface of interfaces) {
        if (!iface.monitored) {
          this._prevInterfaces.delete(iface.name);
          continue;
        }
        const prev = this._prevInterfaces.get(iface.name);
        if (prev && prev.running !== iface.running) {
          newEvents.push({
            timestamp: nowIso,
            iface: iface.name,
            isWan: iface.isWan,
            event: iface.running ? 'up' : 'down',
            disabled: iface.disabled,
          });
        }
        this._prevInterfaces.set(iface.name, { running: iface.running, disabled: iface.disabled });
      }
      const interfaceEvents = [...newEvents, ...prevEvents].slice(0, 50);

      const summary = this._buildSummary(connections);

      const wireguardPeers = (Array.isArray(rawWireguardPeers) ? rawWireguardPeers : []).map((p) => {
        const lastHandshake = p['last-handshake'] || '';
        const handshakeSeconds = parseRouterOsDurationSeconds(lastHandshake);
        const disabled = p.disabled === 'true';
        return {
          interface: p.interface || '',
          name: p.name || '',
          comment: p.comment || '',
          allowedAddress: p['allowed-address'] || '',
          endpointAddress: p['current-endpoint-address'] || p['endpoint-address'] || '',
          lastHandshake,
          handshakeSeconds,
          active: handshakeSeconds !== null && handshakeSeconds <= 180 && !disabled,
          rxBytes: Number(p.rx) || 0,
          txBytes: Number(p.tx) || 0,
          disabled,
        };
      });

      const wirelessClients = Array.isArray(this._cache.wirelessClients) ? this._cache.wirelessClients : [];
      const devices = this._buildDeviceInventory(this._cache.dhcpLeases, this._cache.arpTable, connections, wirelessClients);
      const blacklist = this._buildBlacklist(this._cache.addressList);
      const firewallNat = this._buildFirewallNat(this._cache.firewallNat);
      const pppActive = (Array.isArray(this._cache.pppActive) ? this._cache.pppActive : []).map((p) => ({
        name: String(p.name || ''),
        service: String(p.service || ''),
        callerId: String(p['caller-id'] || ''),
        address: String(p.address || ''),
        uptime: String(p.uptime || ''),
        encoding: String(p.encoding || ''),
      }));
      const ipsecPeers = (Array.isArray(this._cache.ipsecPeers) ? this._cache.ipsecPeers : []).map((p) => ({
        remoteAddress: String(p['remote-address'] || ''),
        localAddress: String(p['local-address'] || ''),
        state: String(p.state || ''),
        uptime: String(p.uptime || ''),
        rxBytes: Number(p['rx-bytes']) || 0,
        txBytes: Number(p['tx-bytes']) || 0,
      }));
      const eoipTunnels = this._buildEoipTunnels(this._cache.eoipTunnels, interfaces);
      const simpleQueues = (Array.isArray(this._cache.simpleQueues) ? this._cache.simpleQueues : []).slice(0, 60).map((q) => {
        const maxLimitRaw = String(q['max-limit'] || '0/0');
        const rateRaw = String(q.rate || '0/0');
        const maxParsed = parseRouterOsRatePair(maxLimitRaw);
        const rateParsed = parseRouterOsRatePair(rateRaw);
        return {
          name: String(q.name || ''),
          target: String(q.target || ''),
          maxLimitRaw,
          maxUploadBps: maxParsed.upload,
          maxDownloadBps: maxParsed.download,
          rateRaw,
          uploadBps: rateParsed.upload,
          downloadBps: rateParsed.download,
          bytesRaw: String(q.bytes || ''),
          disabled: q.disabled === 'true',
          comment: String(q.comment || ''),
        };
      });
      const routes = (Array.isArray(this._cache.routes) ? this._cache.routes : [])
        .map((r) => ({
          dstAddress: String(r['dst-address'] || ''),
          gateway: String(r.gateway || ''),
          distance: Number(r.distance) || 0,
          active: r.active === 'true',
          dynamic: r.dynamic === 'true',
          disabled: r.disabled === 'true',
          comment: String(r.comment || ''),
          routingTable: String(r['routing-table'] || 'main'),
        }))
        .sort((a, b) => {
          const aDef = a.dstAddress === '0.0.0.0/0' ? 1 : 0;
          const bDef = b.dstAddress === '0.0.0.0/0' ? 1 : 0;
          if (bDef !== aDef) return bDef - aDef;
          return (b.active - a.active) || (a.distance - b.distance);
        })
        .slice(0, 60);
      const ipPools = this._buildIpPools(this._cache.ipPools, this._cache.dhcpLeases);
      const dnsTopDomains = this._buildDnsTopDomains(this._cache.dnsCache);

      // Record metrics sample in ring buffer & optionally persist
      const cpuLoad = system && system['cpu-load'] !== undefined ? Number(system['cpu-load']) || 0 : 0;
      const totalMem = Number(system?.['total-memory']) || 0;
      const freeMem = Number(system?.['free-memory']) || 0;
      const memUsedPct = totalMem > 0 ? Math.round(((totalMem - freeMem) / totalMem) * 1000) / 10 : 0;
      const totalDisk = Number(system?.['total-hdd-space']) || 0;
      const freeDisk = Number(system?.['free-hdd-space']) || 0;
      const diskUsedPct = totalDisk > 0 ? Math.round(((totalDisk - freeDisk) / totalDisk) * 1000) / 10 : 0;

      const monitoredLiveIfaces = interfaces.filter((i) => i.monitored && !i.disabled);
      const totalRxBps = monitoredLiveIfaces.reduce((acc, i) => acc + (i.rxBps || 0), 0);
      const totalTxBps = monitoredLiveIfaces.reduce((acc, i) => acc + (i.txBps || 0), 0);
      const wanLiveIfaces = interfaces.filter((i) => i.isWan && !i.disabled);
      const wanRxBps = wanLiveIfaces.reduce((acc, i) => acc + (i.rxBps || 0), 0);
      const wanTxBps = wanLiveIfaces.reduce((acc, i) => acc + (i.txBps || 0), 0);
      const ifaceSampleMap = {};
      for (const i of monitoredLiveIfaces.slice(0, 24)) {
        ifaceSampleMap[i.name] = { rxBps: i.rxBps || 0, txBps: i.txBps || 0 };
      }
      const metricsSample = {
        ts: nowMs,
        cpuLoad,
        memUsedPct,
        diskUsedPct,
        totalRxBps,
        totalTxBps,
        wanRxBps,
        wanTxBps,
        activeConns: connections.length,
        interfaces: ifaceSampleMap,
      };
      this._metricsHistory.push(metricsSample);
      if (this._metricsHistory.length > 900) {
        this._metricsHistory.shift();
      }
      if (this._onMetricsSample && (nowMs - this._lastMetricsPersistAt >= 30000)) {
        this._lastMetricsPersistAt = nowMs;
        const archiveNamesSet = new Set([
          ...(this.config.overviewInterfaces || []),
          ...(this.config.wanInterfaces || []),
          ...(this.config.monitoredInterfaces || []),
        ]);
        let archiveCandidates = archiveNamesSet.size > 0
          ? interfaces.filter((i) => !i.disabled && archiveNamesSet.has(i.name))
          : [];
        if (archiveCandidates.length === 0) {
          archiveCandidates = interfaces.filter((i) => !i.disabled);
        }
        const archiveInterfaces = archiveCandidates.slice(0, 16).map((i) => ({
          name: i.name,
          isWan: Boolean(i.isWan),
          running: Boolean(i.running),
          rxBps: i.rxBps || 0,
          txBps: i.txBps || 0,
          rxBytes: i.rxBytes || 0,
          txBytes: i.txBytes || 0,
        }));
        this._onMetricsSample({
          ...metricsSample,
          routerId: this.config.id,
          routerName: logHost,
          wanIp,
          health: health.slice(0, 16),
          devicesCount: devices.length,
          archiveInterfaces,
        });
      }

      this.state = {
        status: 'connected',
        lastError: null,
        lastUpdated: nowIso,
        routerIdentity,
        system,
        health,
        wanIp,
        wanIps,
        wanIpHistory,
        netwatch,
        wireguardPeers,
        devices,
        blacklist,
        interfaces,
        interfaceEvents,
        connections,
        firewallNat,
        wirelessClients,
        pppActive,
        ipsecPeers,
        eoipTunnels,
        simpleQueues,
        routes,
        ipPools,
        dnsTopDomains,
        recentMetrics: this._metricsHistory.slice(-60),
        summary,
      };

      const deltas = this._computeTrafficDeltas(connections, Date.now());
      if (this._onTrafficDeltas && deltas.length > 0) {
        this._onTrafficDeltas(deltas, this.config.id);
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

  _buildSummary(connections) {
    return buildConnectionSummary(connections);
  }

  filterConnections(filters = {}) {
    const direction = typeof filters.direction === 'string' ? filters.direction.trim() : '';
    const srcIp = typeof filters.srcIp === 'string' ? filters.srcIp.trim() : '';
    const dstIp = typeof filters.dstIp === 'string' ? filters.dstIp.trim() : '';
    const protocol = typeof filters.protocol === 'string' ? filters.protocol.trim().toLowerCase() : '';
    const port = typeof filters.port === 'string' || typeof filters.port === 'number' ? String(filters.port).trim() : '';

    const filtered = this.state.connections.filter((c) => {
      if (direction && direction !== 'all' && c.direction !== direction) return false;
      if (protocol && protocol !== 'all' && c.protocol !== protocol) return false;
      if (srcIp && !c.srcIp.includes(srcIp)) return false;
      if (dstIp && !c.dstIp.includes(dstIp)) return false;
      if (port && c.srcPort !== port && c.dstPort !== port) return false;
      return true;
    });

    return {
      connections: filtered.slice(0, 200),
      totalMatched: filtered.length,
      summary: this._buildSummary(filtered),
    };
  }

  getSnapshot() {
    return {
      routerId: this.config.id,
      routerName: this.config.name || this.state.routerIdentity || this.config.host || 'MikroTik',
      enabled: this.config.enabled,
      host: this.config.host,
      port: this.config.port,
      useTls: this.config.useTls,
      status: this.state.status,
      lastError: this.state.lastError,
      lastUpdated: this.state.lastUpdated,
      routerIdentity: this.state.routerIdentity,
      system: this.state.system,
      health: this.state.health,
      wanIp: this.state.wanIp,
      wanIps: Array.isArray(this.state.wanIps) ? this.state.wanIps : [],
      wanIpHistory: this.state.wanIpHistory,
      netwatch: this.state.netwatch,
      wireguardPeers: this.state.wireguardPeers,
      devices: this.state.devices,
      blacklist: this.state.blacklist,
      interfaces: this.state.interfaces,
      interfaceEvents: this.state.interfaceEvents,
      monitoredInterfaces: this.config.monitoredInterfaces,
      overviewInterfaces: this.config.overviewInterfaces,
      summary: this.state.summary,
      connections: this.state.connections.slice(0, 150),
      firewallNat: this.state.firewallNat,
      wirelessClients: this.state.wirelessClients,
      pppActive: this.state.pppActive,
      ipsecPeers: this.state.ipsecPeers,
      eoipTunnels: this.state.eoipTunnels,
      simpleQueues: this.state.simpleQueues,
      routes: this.state.routes,
      ipPools: this.state.ipPools,
      dnsTopDomains: this.state.dnsTopDomains,
      recentMetrics: this._metricsHistory.slice(-60),
    };
  }
}

const serviceInstance = new MikroTikService();
serviceInstance.MikroTikService = MikroTikService;
serviceInstance.buildConnectionSummary = buildConnectionSummary;
serviceInstance.parseRouterOsDurationSeconds = parseRouterOsDurationSeconds;
serviceInstance.parseRouterOsRatePair = parseRouterOsRatePair;
serviceInstance.estimatePoolSize = estimatePoolSize;
serviceInstance.isIpInRanges = isIpInRanges;

module.exports = serviceInstance;
