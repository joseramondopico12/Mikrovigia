const MikroTikAPI = require('./mikrotik-api');
const { isPrivateOrReservedIpv4, parseMikroTikApiLog } = require('./parser');
const { validateMikroTikTarget, normalizeFingerprint } = require('./security');

const VALID_TLS_MODES = new Set(['tofu', 'strict', 'pin', 'insecure']);

function isPrivateIp(ipWithPort) {
  if (!ipWithPort) return false;
  const ip = String(ipWithPort).split(':')[0].split('/')[0].trim();
  if (!ip) return false;
  if (ip === '::1' || ip.startsWith('fe80:')) return true;
  return isPrivateOrReservedIpv4(ip);
}

function splitIpPort(addr) {
  if (!addr) return { ip: '', port: '' };
  const s = String(addr);
  const idx = s.lastIndexOf(':');
  if (idx === -1) return { ip: s, port: '' };
  return { ip: s.slice(0, idx), port: s.slice(idx + 1) };
}

function parseRouterOsDurationSeconds(str) {
  if (!str || typeof str !== 'string') return null;
  const s = str.trim().toLowerCase();
  if (!s || s === 'never' || s === '--') return null;
  const regex = /(\d+(?:\.\d+)?)(w|d|h|m|s)/g;
  let total = 0;
  let matched = false;
  let m;
  while ((m = regex.exec(s)) !== null) {
    matched = true;
    const val = parseFloat(m[1]);
    const unit = m[2];
    if (unit === 'w') total += val * 604800;
    else if (unit === 'd') total += val * 86400;
    else if (unit === 'h') total += val * 3600;
    else if (unit === 'm') total += val * 60;
    else if (unit === 's') total += val;
  }
  if (!matched) {
    const plain = Number(s);
    return Number.isFinite(plain) && plain >= 0 ? Math.round(plain) : null;
  }
  return Math.round(total);
}

function parseRateToken(token) {
  if (!token) return 0;
  const m = String(token).trim().match(/^(\d+(?:\.\d+)?)\s*([kmg]?)$/i);
  if (!m) return 0;
  const num = parseFloat(m[1]);
  const suf = m[2].toLowerCase();
  const mult = suf === 'g' ? 1e9 : suf === 'm' ? 1e6 : suf === 'k' ? 1e3 : 1;
  return Math.round(num * mult);
}

function parseRouterOsRatePair(str) {
  if (!str || typeof str !== 'string') return { upload: 0, download: 0 };
  const parts = str.split('/');
  if (parts.length !== 2) return { upload: 0, download: 0 };
  return {
    upload: parseRateToken(parts[0]),
    download: parseRateToken(parts[1]),
  };
}

function ipv4ToInt(ip) {
  if (typeof ip !== 'string') return null;
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let res = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    res = (res * 256) + n;
  }
  return res;
}

function parseIpv4Ranges(rangesStr) {
  if (!rangesStr || typeof rangesStr !== 'string') return [];
  const out = [];
  for (const rawPart of rangesStr.split(',')) {
    const part = rawPart.trim();
    if (!part || part.includes(':')) continue;
    if (part.includes('-')) {
      const [aStr, bStr] = part.split('-');
      const a = ipv4ToInt(aStr);
      const b = ipv4ToInt(bStr);
      if (a !== null && b !== null && b >= a && (b - a) <= 16777216) {
        out.push([a, b]);
      }
    } else if (part.includes('/')) {
      const [ipStr, prefixStr] = part.split('/');
      const base = ipv4ToInt(ipStr);
      const prefix = Number(prefixStr);
      if (base !== null && Number.isInteger(prefix) && prefix >= 8 && prefix <= 32) {
        const size = Math.pow(2, 32 - prefix);
        const start = Math.floor(base / size) * size;
        out.push([start, start + size - 1]);
      }
    } else {
      const single = ipv4ToInt(part);
      if (single !== null) out.push([single, single]);
    }
  }
  return out;
}

function estimatePoolSize(rangesStr) {
  const parsed = parseIpv4Ranges(rangesStr);
  let total = 0;
  for (const [start, end] of parsed) {
    total += (end - start + 1);
  }
  return total;
}

function isIpInRanges(ip, rangesStr) {
  const ipNum = ipv4ToInt(ip);
  if (ipNum === null) return false;
  const parsed = parseIpv4Ranges(rangesStr);
  return parsed.some(([start, end]) => ipNum >= start && ipNum <= end);
}

function normalizeInterfaceList(val) {
  if (Array.isArray(val)) {
    return val.map((s) => String(s).trim()).filter(Boolean);
  }
  return String(val || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

class MikroTikService {
  constructor(initialConfig = null) {
    if (initialConfig && typeof initialConfig === 'object') {
      const useTls = Boolean(initialConfig.useTls);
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
        pollIntervalMs: Math.max(2000, Number(initialConfig.pollIntervalMs) || 5000),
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
      status: 'unconfigured', // unconfigured | connected | error
      lastError: null,
      lastUpdated: null,
      routerIdentity: 'MikroTik',
      system: null,
      health: [],
      wanIp: null,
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
      routes: [],
      ipPools: [],
      dnsCache: [],
    };
    this._seenLogIds = new Set();
    this._seenLogOrder = [];
    this._logsSeeded = false;
    this._lastWanIp = null;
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
      const seedSlice = rawLogs.slice(-200);
      const parsedSeed = [];
      for (const entry of seedSlice) {
        const key = entry['.id'] || `${entry.time || ''}|${entry.topics || ''}|${entry.message || ''}`;
        this._recordLogId(key);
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
      const reseedSlice = rawLogs.slice(-200);
      const parsedReseed = [];
      for (const entry of reseedSlice) {
        const key = entry['.id'] || `${entry.time || ''}|${entry.topics || ''}|${entry.message || ''}`;
        this._recordLogId(key);
        const parsed = this._tagParsedLog(parseMikroTikApiLog(entry, logHost), logHost);
        if (parsed) parsedReseed.push(parsed);
      }
      if (this._onLogs && parsedReseed.length > 0) {
        this._onLogs(parsedReseed, { isInitial: false, routerId: this.config.id });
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
        ]);
        this._cache.dhcpLeases = dhcpLeases;
        this._cache.arpTable = arpTable;
        this._cache.ipAddresses = ipAddresses;
        this._cache.netwatch = netwatch;
        this._cache.wireguardPeers = wireguardPeers;
        this._cache.wirelessClients = this._normalizeWirelessClients(wifiNew, wirelessLegacy);
        this._cache.pppActive = pppActive;
        this._cache.simpleQueues = simpleQueues;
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
      }

      const routerIdentity = this._cache.routerIdentity || system?.['board-name'] || 'MikroTik';
      const rawAddresses = this._cache.ipAddresses;
      const rawNetwatch = this._cache.netwatch;
      const rawHealth = this._cache.health;
      const rawWireguardPeers = this._cache.wireguardPeers;

      const wanAddr = rawAddresses.find((a) => this.config.wanInterfaces.includes(a.interface) && a.disabled !== 'true')
        || rawAddresses.find((a) => !isPrivateIp((a.address || '').split('/')[0]) && a.disabled !== 'true');
      const wanIp = wanAddr ? (wanAddr.address || '').split('/')[0] : null;

      const nowIso = new Date().toISOString();

      // Track WAN IP changes
      const logHost = this.config.name || routerIdentity || this.config.host || 'MikroTik';
      let wanIpHistory = Array.isArray(this.state.wanIpHistory) ? [...this.state.wanIpHistory] : [];
      if (wanIp && this._lastWanIp && wanIp !== this._lastWanIp) {
        const changeEv = { oldIp: this._lastWanIp, newIp: wanIp, timestamp: nowIso };
        wanIpHistory = [changeEv, ...wanIpHistory].slice(0, 20);
        if (this._onLogs) {
          const synthetic = this._tagParsedLog(parseMikroTikApiLog({
            time: nowIso,
            topics: 'wan,warning',
            message: `WAN-IP-CHANGE: iface=${wanAddr?.interface || 'WAN'} old=${this._lastWanIp} new=${wanIp}`,
          }, logHost), logHost);
          if (synthetic) this._onLogs([synthetic], { isInitial: false, routerId: this.config.id });
        }
        if (this._onCriticalEvent) {
          this._onCriticalEvent({
            type: 'WAN-IP-CHANGE',
            routerId: this.config.id,
            routerName: logHost,
            oldIp: this._lastWanIp,
            newIp: wanIp,
            interface: wanAddr?.interface || 'WAN',
            timestamp: nowIso,
          });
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

      // Monitor real-time bps for up to 12 running monitored interfaces
      const runningIfaces = rawInterfaces
        .filter((i) => i.running === 'true' && i.disabled !== 'true' && (!hasMonitoredFilter || monitoredSet.has(i.name)))
        .slice(0, 12);
      const trafficMap = new Map();
      for (const iface of runningIfaces) {
        try {
          const t = await client.getInterfaceTraffic(iface.name);
          if (t) trafficMap.set(iface.name, t);
        } catch (_) {}
      }

      const interfaces = rawInterfaces.map((iface) => {
        const t = trafficMap.get(iface.name) || {};
        return {
          name: iface.name,
          type: iface.type || '',
          running: iface.running === 'true',
          disabled: iface.disabled === 'true',
          isWan: this.config.wanInterfaces.includes(iface.name),
          monitored: !hasMonitoredFilter || monitoredSet.has(iface.name),
          rxBytes: Number(iface['rx-byte']) || 0,
          txBytes: Number(iface['tx-byte']) || 0,
          rxPackets: Number(iface['rx-packet']) || 0,
          txPackets: Number(iface['tx-packet']) || 0,
          rxBps: Number(t['rx-bits-per-second']) || 0,
          txBps: Number(t['tx-bits-per-second']) || 0,
          rxErrors: Number(iface['rx-error']) || 0,
          txErrors: Number(iface['tx-error']) || 0,
          rxDrops: Number(iface['rx-drop']) || 0,
          txDrops: Number(iface['tx-drop']) || 0,
          linkDowns: Number(iface['link-downs']) || 0,
          macAddress: String(iface['mac-address'] || '').trim().toUpperCase(),
          comment: iface.comment || '',
        };
      });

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
      if (this._metricsHistory.length > 360) {
        this._metricsHistory.shift();
      }
      if (this._onMetricsSample && (nowMs - this._lastMetricsPersistAt >= 30000)) {
        this._lastMetricsPersistAt = nowMs;
        this._onMetricsSample({ ...metricsSample, routerId: this.config.id });
      }

      this.state = {
        status: 'connected',
        lastError: null,
        lastUpdated: nowIso,
        routerIdentity,
        system,
        health,
        wanIp,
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
        simpleQueues,
        routes,
        ipPools,
        dnsTopDomains,
        recentMetrics: this._metricsHistory.slice(-60),
        summary,
      };

      const nextConnBytes = new Map();
      const deltasByIp = new Map();
      const shouldEmitDeltas = this._connSeeded;
      for (const c of connections) {
        const key = `${c.protocol}|${c.srcIp}:${c.srcPort}|${c.dstIp}:${c.dstPort}`;
        nextConnBytes.set(key, c.totalBytes);
        if (!shouldEmitDeltas) continue;
        const prevBytes = this._prevConnBytes.get(key);
        const delta = prevBytes !== undefined && c.totalBytes >= prevBytes
          ? c.totalBytes - prevBytes
          : c.totalBytes;
        const targetIp = isPrivateIp(c.srcIp) ? c.srcIp : (isPrivateIp(c.dstIp) ? c.dstIp : null);
        if (delta > 0 && targetIp) {
          const entry = deltasByIp.get(targetIp) || { ip: targetIp, wanBytes: 0, lanBytes: 0, totalBytes: 0 };
          if (c.direction === 'internet') entry.wanBytes += delta;
          else entry.lanBytes += delta;
          entry.totalBytes += delta;
          deltasByIp.set(targetIp, entry);
        }
      }
      this._prevConnBytes = nextConnBytes;
      this._connSeeded = true;
      if (shouldEmitDeltas && this._onTrafficDeltas && deltasByIp.size > 0) {
        this._onTrafficDeltas(Array.from(deltasByIp.values()), this.config.id);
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
      wanIpHistory: this.state.wanIpHistory,
      netwatch: this.state.netwatch,
      wireguardPeers: this.state.wireguardPeers,
      devices: this.state.devices,
      blacklist: this.state.blacklist,
      interfaces: this.state.interfaces,
      interfaceEvents: this.state.interfaceEvents,
      monitoredInterfaces: this.config.monitoredInterfaces,
      summary: this.state.summary,
      connections: this.state.connections.slice(0, 150),
      firewallNat: this.state.firewallNat,
      wirelessClients: this.state.wirelessClients,
      pppActive: this.state.pppActive,
      ipsecPeers: this.state.ipsecPeers,
      simpleQueues: this.state.simpleQueues,
      routes: this.state.routes,
      ipPools: this.state.ipPools,
      dnsTopDomains: this.state.dnsTopDomains,
      recentMetrics: this._metricsHistory.slice(-60),
    };
  }
}

function buildConnectionSummary(connections) {
  let internetBytes = 0;
  let internalBytes = 0;
  let internetConnections = 0;
  let internalConnections = 0;
  let inboundCount = 0;
  let outboundCount = 0;
  let lateralCount = 0;
  const talkers = new Map();
  const destinations = new Map();
  const protocols = {};

  for (const c of connections) {
    if (c.direction === 'internet') {
      internetBytes += c.totalBytes || 0;
      internetConnections++;
    } else {
      internalBytes += c.totalBytes || 0;
      internalConnections++;
    }

    if (c.flowDirection === 'inbound') inboundCount++;
    else if (c.flowDirection === 'outbound') outboundCount++;
    else lateralCount++;

    protocols[c.protocol] = (protocols[c.protocol] || 0) + (c.totalBytes || 0);

    if (c.srcIp) {
      talkers.set(c.srcIp, (talkers.get(c.srcIp) || 0) + (c.totalBytes || 0));
    }
    if (c.dstIp) {
      destinations.set(c.dstIp, (destinations.get(c.dstIp) || 0) + (c.totalBytes || 0));
    }
  }

  const topTalkers = Array.from(talkers.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([ip, bytes]) => ({ ip, bytes }));

  const topDestinations = Array.from(destinations.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([ip, bytes]) => ({ ip, bytes }));

  return {
    internetBytes,
    internalBytes,
    internetConnections,
    internalConnections,
    inboundCount,
    outboundCount,
    lateralCount,
    totalConnections: connections.length,
    topTalkers,
    topDestinations,
    protocols,
  };
}

const serviceInstance = new MikroTikService();
serviceInstance.MikroTikService = MikroTikService;
serviceInstance.buildConnectionSummary = buildConnectionSummary;
serviceInstance.parseRouterOsDurationSeconds = parseRouterOsDurationSeconds;
serviceInstance.parseRouterOsRatePair = parseRouterOsRatePair;
serviceInstance.estimatePoolSize = estimatePoolSize;
serviceInstance.isIpInRanges = isIpInRanges;

module.exports = serviceInstance;
