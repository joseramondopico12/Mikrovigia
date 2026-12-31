const crypto = require('crypto');
const { MikroTikService, buildConnectionSummary } = require('./mikrotik-service');

function createEmptySnapshot(routerId = 'default', routerName = 'Sin configurar') {
  return {
    routerId,
    routerName,
    enabled: true,
    host: '',
    port: 8729,
    useTls: true,
    status: 'unconfigured',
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
    monitoredInterfaces: [],
    overviewInterfaces: [],
    summary: {
      internetBytes: 0,
      internalBytes: 0,
      internetConnections: 0,
      internalConnections: 0,
      inboundCount: 0,
      outboundCount: 0,
      lateralCount: 0,
      totalConnections: 0,
      topTalkers: [],
      topDestinations: [],
      protocols: {},
    },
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
  };
}

function tagItems(items, routerId, routerName) {
  if (!Array.isArray(items)) return [];
  return items.map((item) => ({
    ...item,
    sourceRouterId: routerId,
    sourceRouterName: routerName,
  }));
}

/**
 * Coordinates multiple MikroTikService instances and builds unified fleet views.
 */
class MikroTikManager {
  constructor() {
    this.services = new Map();
    this._onUpdate = null;
    this._onLogs = null;
    this._onTrafficDeltas = null;
    this._onMetricsSample = null;
    this._onFleetChange = null;
    this._onConfigAutoUpdate = null;
    this._onCriticalEvent = null;
    this._realtimeMode = false;
  }

  isRealtimeMode() {
    return this._realtimeMode;
  }

  setRealtimeMode(enabled) {
    const next = Boolean(enabled);
    this._realtimeMode = next;
    for (const svc of this.services.values()) {
      svc.setRealtimeMode(next);
    }
    return next;
  }

  static generateId() {
    return `r_${crypto.randomBytes(5).toString('hex')}`;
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

  setOnMetricsSample(cb) {
    this._onMetricsSample = cb;
  }

  setOnFleetChange(cb) {
    this._onFleetChange = cb;
  }

  setOnConfigAutoUpdate(cb) {
    this._onConfigAutoUpdate = cb;
  }

  setOnCriticalEvent(cb) {
    this._onCriticalEvent = typeof cb === 'function' ? cb : null;
  }

  _wireServiceCallbacks(svc) {
    svc.setOnUpdate((snap) => {
      if (this._onUpdate) this._onUpdate(snap);
    });
    svc.setOnLogs((logs, meta) => {
      if (this._onLogs) this._onLogs(logs, meta);
    });
    svc.setOnTrafficDeltas((deltas, routerId) => {
      if (this._onTrafficDeltas) this._onTrafficDeltas(deltas, routerId);
    });
    svc.setOnMetricsSample((sample) => {
      if (this._onMetricsSample) this._onMetricsSample(sample);
    });
    svc.setOnConfigAutoUpdate((updatedSvc) => {
      if (this._onConfigAutoUpdate) this._onConfigAutoUpdate(updatedSvc);
    });
    if (typeof svc.setOnCriticalEvent === 'function') {
      svc.setOnCriticalEvent((event) => {
        if (this._onCriticalEvent) this._onCriticalEvent(event);
      });
    }
  }

  loadFromConfigs(docs = [], envFallback = null) {
    this.stopAll();
    this.services.clear();

    if (Array.isArray(docs) && docs.length > 0) {
      docs.forEach((doc, index) => {
        const id = String(doc.id || doc._id || MikroTikManager.generateId()).trim();
        const svc = new MikroTikService({ ...doc, id });
        this._wireServiceCallbacks(svc);
        if (this._realtimeMode) svc.setRealtimeMode(true);
        this.services.set(id, svc);
        if (svc.config.host && svc.config.enabled !== false) {
          svc.startPolling(index * 600);
        } else if (svc.config.enabled === false) {
          svc.state.status = 'paused';
        }
      });
    } else if (envFallback && envFallback.host) {
      const svc = new MikroTikService({ ...envFallback, id: 'default' });
      this._wireServiceCallbacks(svc);
      if (this._realtimeMode) svc.setRealtimeMode(true);
      this.services.set('default', svc);
      if (svc.config.enabled !== false) {
        svc.startPolling(0);
      }
    }

    if (this._onFleetChange) {
      this._onFleetChange(this.listRouters());
    }
  }

  getDefaultRouterId() {
    for (const [id, svc] of this.services.entries()) {
      if (svc.config.enabled !== false) return id;
    }
    const first = this.services.keys().next();
    return !first.done ? first.value : 'default';
  }

  getService(routerId) {
    if (routerId && this.services.has(routerId)) {
      return this.services.get(routerId);
    }
    if (!routerId || routerId === 'default') {
      const defId = this.getDefaultRouterId();
      return this.services.get(defId) || null;
    }
    return null;
  }

  getRouterSummary(svc) {
    if (!svc) return null;
    const cfg = svc.getPublicConfig();
    const state = svc.state || {};
    const sys = state.system || null;
    const displayName = cfg.name || state.routerIdentity || cfg.host || cfg.id;

    const totalMem = Number(sys?.['total-memory']) || 0;
    const freeMem = Number(sys?.['free-memory']) || 0;
    const memUsedBytes = totalMem > 0 ? Math.max(0, totalMem - freeMem) : 0;
    const memUsedPct = totalMem > 0 ? Math.round((memUsedBytes / totalMem) * 100) : null;

    const totalDisk = Number(sys?.['total-hdd-space']) || 0;
    const freeDisk = Number(sys?.['free-hdd-space']) || 0;
    const diskUsedBytes = totalDisk > 0 ? Math.max(0, totalDisk - freeDisk) : 0;
    const diskUsedPct = totalDisk > 0 ? Math.round((diskUsedBytes / totalDisk) * 100) : null;

    const ifaces = Array.isArray(state.interfaces) ? state.interfaces : [];
    const monitoredIfaces = ifaces.filter((i) => i.monitored !== false && !i.disabled);
    const wanIfaces = ifaces.filter((i) => i.isWan && !i.disabled);
    const wanRxBps = wanIfaces.reduce((acc, i) => acc + (i.rxBps || 0), 0);
    const wanTxBps = wanIfaces.reduce((acc, i) => acc + (i.txBps || 0), 0);

    return {
      ...cfg,
      displayName,
      status: cfg.enabled === false ? 'paused' : (state.status || 'unconfigured'),
      lastError: state.lastError || null,
      lastUpdated: state.lastUpdated || null,
      routerIdentity: state.routerIdentity || 'MikroTik',
      boardName: sys?.['board-name'] || null,
      architectureName: sys?.['architecture-name'] || null,
      version: sys?.version || null,
      uptime: sys?.uptime || null,
      cpuLoad: sys && sys['cpu-load'] !== undefined ? Number(sys['cpu-load']) || 0 : null,
      cpuCount: sys?.['cpu-count'] ? Number(sys['cpu-count']) || null : null,
      cpuFrequency: sys?.['cpu-frequency'] ? Number(sys['cpu-frequency']) || null : null,
      memUsedPct,
      memUsedBytes,
      memTotalBytes: totalMem,
      diskUsedPct,
      diskUsedBytes,
      diskTotalBytes: totalDisk,
      wanIp: state.wanIp || null,
      wanIps: Array.isArray(state.wanIps) ? state.wanIps : [],
      wanChangesCount: Array.isArray(state.wanIpHistory) ? state.wanIpHistory.length : 0,
      wanRxBps,
      wanTxBps,
      health: Array.isArray(state.health) ? state.health.slice(0, 12) : [],
      monitoredInterfaces: Array.isArray(cfg.monitoredInterfaces) ? cfg.monitoredInterfaces : [],
      overviewInterfaces: Array.isArray(cfg.overviewInterfaces) ? cfg.overviewInterfaces : [],
      interfaces: ifaces.map((i) => ({
        name: i.name,
        type: i.type || '',
        running: Boolean(i.running),
        disabled: Boolean(i.disabled),
        isWan: Boolean(i.isWan),
        monitored: i.monitored !== false,
        rxBps: i.rxBps || 0,
        txBps: i.txBps || 0,
        rxBytes: i.rxBytes || 0,
        txBytes: i.txBytes || 0,
      })),
      devicesCount: Array.isArray(state.devices) ? state.devices.length : 0,
      activeConns: state.summary?.totalConnections || 0,
      blacklistCount: state.blacklist?.total || 0,
      wireguardCount: Array.isArray(state.wireguardPeers) ? state.wireguardPeers.length : 0,
      interfacesUp: monitoredIfaces.filter((i) => i.running).length,
      interfacesDown: monitoredIfaces.filter((i) => !i.running).length,
    };
  }

  listRouters() {
    return Array.from(this.services.values()).map((svc) => this.getRouterSummary(svc));
  }

  upsertRouter(id, cfg = {}) {
    const cleanId = String(id || '').trim() || MikroTikManager.generateId();
    if (cleanId.toLowerCase() === 'all' || cleanId === '__new__') {
      throw new Error('El identificador de router "all" esta reservado.');
    }
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(cleanId)) {
      throw new Error('Identificador de router invalido.');
    }
    if (this.services.has(cleanId)) {
      const svc = this.services.get(cleanId);
      svc.updateConfig(cfg);
      if (this._onFleetChange) this._onFleetChange(this.listRouters());
      return svc;
    }

    const svc = new MikroTikService({ ...cfg, id: cleanId });
    this._wireServiceCallbacks(svc);
    if (this._realtimeMode) svc.setRealtimeMode(true);
    this.services.set(cleanId, svc);
    if (svc.config.enabled === false) {
      svc.state.status = 'paused';
    } else if (svc.config.host) {
      svc.startPolling(0);
    }
    if (this._onFleetChange) this._onFleetChange(this.listRouters());
    return svc;
  }

  deleteRouter(id) {
    const svc = this.services.get(id);
    if (!svc) return false;
    svc.stopPolling();
    this.services.delete(id);
    if (this._onFleetChange) this._onFleetChange(this.listRouters());
    return true;
  }

  async testConnection(cfg = {}, routerId = null) {
    const existing = routerId ? this.services.get(routerId) : null;
    if (existing) {
      return existing.testConnection(cfg);
    }
    const useTls = cfg.useTls !== undefined ? Boolean(cfg.useTls) : true;
    const tempSvc = new MikroTikService({
      host: cfg.host || '',
      port: Number(cfg.port) || (useTls ? 8729 : 8728),
      user: cfg.user || 'admin',
      password: cfg.password || '',
      useTls,
      tlsVerifyMode: cfg.tlsVerifyMode,
      tlsFingerprint: cfg.resetTlsFingerprint === true ? '' : cfg.tlsFingerprint,
      tlsCaCert: cfg.tlsCaCert,
    });
    return tempSvc.testConnection();
  }

  getSnapshot(routerId) {
    if (routerId === 'all') {
      return this.getFleetSnapshot();
    }
    const svc = this.getService(routerId);
    if (svc) {
      return svc.getSnapshot();
    }
    return createEmptySnapshot(routerId || 'default');
  }

  _aggregateFleetSummary(connections, perServiceSummaries) {
    let internetBytes = 0;
    let internalBytes = 0;
    let internetConnections = 0;
    let internalConnections = 0;
    let inboundCount = 0;
    let outboundCount = 0;
    let lateralCount = 0;
    let totalConnections = 0;
    const protocols = {};
    const talkers = new Map();
    const destinations = new Map();

    for (const s of perServiceSummaries) {
      if (!s) continue;
      internetBytes += s.internetBytes || 0;
      internalBytes += s.internalBytes || 0;
      internetConnections += s.internetConnections || 0;
      internalConnections += s.internalConnections || 0;
      inboundCount += s.inboundCount || 0;
      outboundCount += s.outboundCount || 0;
      lateralCount += s.lateralCount || 0;
      totalConnections += s.totalConnections || 0;
      for (const [proto, bytes] of Object.entries(s.protocols || {})) {
        protocols[proto] = (protocols[proto] || 0) + (bytes || 0);
      }
      for (const t of s.topTalkers || []) {
        talkers.set(t.ip, (talkers.get(t.ip) || 0) + (t.bytes || 0));
      }
      for (const d of s.topDestinations || []) {
        destinations.set(d.ip, (destinations.get(d.ip) || 0) + (d.bytes || 0));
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
      totalConnections: totalConnections || connections.length,
      topTalkers,
      topDestinations,
      protocols,
    };
  }

  _aggregateRecentMetrics(services) {
    const active = services.filter((svc) => Array.isArray(svc._metricsHistory) && svc._metricsHistory.length > 0);
    if (active.length === 0) return [];
    const maxLen = Math.min(60, Math.max(...active.map((svc) => svc._metricsHistory.length)));
    const out = [];
    for (let i = 0; i < maxLen; i++) {
      let cpuSum = 0;
      let memSum = 0;
      let diskSum = 0;
      let rxSum = 0;
      let txSum = 0;
      let wanRxSum = 0;
      let wanTxSum = 0;
      let connsSum = 0;
      let count = 0;
      let latestTs = 0;

      for (const svc of active) {
        const hist = svc._metricsHistory;
        const offset = hist.length - maxLen + i;
        if (offset < 0 || offset >= hist.length) continue;
        const sample = hist[offset];
        cpuSum += sample.cpuLoad || 0;
        memSum += sample.memUsedPct || 0;
        diskSum += sample.diskUsedPct || 0;
        rxSum += sample.totalRxBps || 0;
        txSum += sample.totalTxBps || 0;
        wanRxSum += sample.wanRxBps || 0;
        wanTxSum += sample.wanTxBps || 0;
        connsSum += sample.activeConns || 0;
        if ((sample.ts || 0) > latestTs) latestTs = sample.ts;
        count += 1;
      }

      if (count > 0) {
        out.push({
          ts: latestTs || Date.now(),
          cpuLoad: Math.round(cpuSum / count),
          memUsedPct: Math.round((memSum / count) * 10) / 10,
          diskUsedPct: Math.round((diskSum / count) * 10) / 10,
          totalRxBps: rxSum,
          totalTxBps: txSum,
          wanRxBps: wanRxSum,
          wanTxBps: wanTxSum,
          activeConns: connsSum,
          interfaces: {},
        });
      }
    }
    return out;
  }

  getFleetSnapshot() {
    const services = Array.from(this.services.values());
    if (services.length === 0) {
      return { ...createEmptySnapshot('all', 'Flota (0 routers)'), mode: 'fleet', routers: [] };
    }

    const routers = this.listRouters();
    const onlineCount = routers.filter((r) => r.status === 'connected').length;
    const errorCount = routers.filter((r) => r.status === 'error').length;
    const pausedCount = routers.filter((r) => r.status === 'paused').length;

    let status = 'unconfigured';
    if (onlineCount > 0) status = 'connected';
    else if (errorCount > 0) status = 'error';
    else if (pausedCount === routers.length) status = 'paused';

    const routerIdentity = `Flota (${onlineCount}/${routers.length} online)`;
    let lastUpdated = null;
    let lastError = null;
    let cpuSum = 0;
    let cpuCount = 0;
    let totalMem = 0;
    let freeMem = 0;
    let totalDisk = 0;
    let freeDisk = 0;

    const wanIps = [];
    const wanIpEntries = [];
    const wanIpHistory = [];
    const netwatch = [];
    const wireguardPeers = [];
    const health = [];
    const devices = [];
    const blacklistItems = [];
    let blacklistTotal = 0;
    const interfaces = [];
    const interfaceEvents = [];
    const allConnections = [];
    const firewallNat = [];
    const wirelessClients = [];
    const pppActive = [];
    const ipsecPeers = [];
    const eoipTunnels = [];
    const simpleQueues = [];
    const routes = [];
    const ipPools = [];
    const dnsMap = new Map();
    const summaries = [];

    for (const svc of services) {
      const snap = svc.getSnapshot();
      const rid = snap.routerId;
      const rname = snap.routerName;

      if (snap.lastUpdated && (!lastUpdated || snap.lastUpdated > lastUpdated)) {
        lastUpdated = snap.lastUpdated;
      }
      if (snap.status === 'error' && snap.lastError && !lastError) {
        lastError = `${rname}: ${snap.lastError}`;
      }
      if (snap.system) {
        if (snap.system['cpu-load'] !== undefined) {
          cpuSum += Number(snap.system['cpu-load']) || 0;
          cpuCount += 1;
        }
        totalMem += Number(snap.system['total-memory']) || 0;
        freeMem += Number(snap.system['free-memory']) || 0;
        totalDisk += Number(snap.system['total-hdd-space']) || 0;
        freeDisk += Number(snap.system['free-hdd-space']) || 0;
      }

      if (Array.isArray(snap.wanIps) && snap.wanIps.length > 0) {
        wanIps.push(`${rname}: ${snap.wanIps.map((w) => w.ip).join(', ')}`);
        wanIpEntries.push(...tagItems(snap.wanIps, rid, rname));
      } else if (snap.wanIp) {
        wanIps.push(`${rname}: ${snap.wanIp}`);
      }
      wanIpHistory.push(...tagItems(snap.wanIpHistory, rid, rname));
      netwatch.push(...tagItems(snap.netwatch, rid, rname));
      wireguardPeers.push(...tagItems(snap.wireguardPeers, rid, rname));
      health.push(...tagItems(snap.health, rid, rname).map((h) => ({ ...h, name: `[${rname}] ${h.name}` })));
      devices.push(...tagItems(snap.devices, rid, rname));
      blacklistTotal += snap.blacklist?.total || 0;
      blacklistItems.push(...tagItems(snap.blacklist?.items, rid, rname));
      interfaces.push(...tagItems(snap.interfaces, rid, rname));
      interfaceEvents.push(...tagItems(snap.interfaceEvents, rid, rname));
      allConnections.push(...tagItems(snap.connections, rid, rname));
      firewallNat.push(...tagItems(snap.firewallNat, rid, rname));
      wirelessClients.push(...tagItems(snap.wirelessClients, rid, rname));
      pppActive.push(...tagItems(snap.pppActive, rid, rname));
      ipsecPeers.push(...tagItems(snap.ipsecPeers, rid, rname));
      eoipTunnels.push(...tagItems(snap.eoipTunnels, rid, rname));
      simpleQueues.push(...tagItems(snap.simpleQueues, rid, rname));
      routes.push(...tagItems(snap.routes, rid, rname));
      ipPools.push(...tagItems(snap.ipPools, rid, rname));

      for (const d of snap.dnsTopDomains || []) {
        const existing = dnsMap.get(d.name);
        if (existing) existing.count += d.count || 1;
        else dnsMap.set(d.name, { ...d });
      }
      summaries.push(snap.summary);
    }

    const connections = allConnections
      .sort((a, b) => (b.totalBytes || 0) - (a.totalBytes || 0))
      .slice(0, 200);

    const dnsTopDomains = Array.from(dnsMap.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 40);

    const system = onlineCount > 0 || cpuCount > 0
      ? {
          'cpu-load': cpuCount > 0 ? String(Math.round(cpuSum / cpuCount)) : '0',
          'total-memory': String(totalMem),
          'free-memory': String(freeMem),
          'total-hdd-space': String(totalDisk),
          'free-hdd-space': String(freeDisk),
          'board-name': `${onlineCount}/${routers.length} routers online`,
          version: `${routers.length} equipos`,
          uptime: 'Flota',
          'architecture-name': 'Multi-Router',
        }
      : null;

    return {
      mode: 'fleet',
      routerId: 'all',
      routerName: routerIdentity,
      routers,
      status,
      lastError,
      lastUpdated,
      routerIdentity,
      system,
      health: health.slice(0, 40),
      wanIp: wanIps.length ? wanIps.join(' · ') : null,
      wanIps: wanIpEntries.slice(0, 32),
      wanIpHistory: wanIpHistory.slice(0, 30),
      netwatch,
      wireguardPeers,
      devices,
      blacklist: { total: blacklistTotal, items: blacklistItems.slice(0, 200) },
      interfaces,
      interfaceEvents: interfaceEvents
        .sort((a, b) => String(b.timestamp || '').localeCompare(String(a.timestamp || '')))
        .slice(0, 50),
      monitoredInterfaces: [],
      summary: this._aggregateFleetSummary(allConnections, summaries),
      connections,
      firewallNat: firewallNat.slice(0, 100),
      wirelessClients,
      pppActive,
      ipsecPeers,
      eoipTunnels,
      simpleQueues: simpleQueues.slice(0, 80),
      routes: routes.slice(0, 80),
      ipPools,
      dnsTopDomains,
      recentMetrics: this._aggregateRecentMetrics(services),
    };
  }

  filterConnections(routerId, filters = {}) {
    if (routerId === 'all') {
      const direction = typeof filters.direction === 'string' ? filters.direction.trim() : '';
      const srcIp = typeof filters.srcIp === 'string' ? filters.srcIp.trim() : '';
      const dstIp = typeof filters.dstIp === 'string' ? filters.dstIp.trim() : '';
      const protocol = typeof filters.protocol === 'string' ? filters.protocol.trim().toLowerCase() : '';
      const port = typeof filters.port === 'string' || typeof filters.port === 'number' ? String(filters.port).trim() : '';

      const merged = [];
      for (const svc of this.services.values()) {
        const res = svc.filterConnections({ direction, srcIp, dstIp, protocol, port });
        const rname = svc.config.name || svc.state.routerIdentity || svc.config.id;
        for (const c of res.connections) {
          merged.push({ ...c, sourceRouterId: svc.config.id, sourceRouterName: rname });
        }
      }
      const sorted = merged.sort((a, b) => (b.totalBytes || 0) - (a.totalBytes || 0));
      return {
        connections: sorted.slice(0, 200),
        totalMatched: sorted.length,
        summary: buildConnectionSummary(sorted),
      };
    }

    const svc = this.getService(routerId);
    if (!svc) {
      return { connections: [], totalMatched: 0, summary: createEmptySnapshot().summary };
    }
    return svc.filterConnections(filters);
  }

  getMetricsHistory(routerId, rangeMs = 15 * 60 * 1000) {
    if (routerId === 'all') {
      const cutoff = Date.now() - Math.max(60000, Number(rangeMs) || 15 * 60 * 1000);
      return this._aggregateRecentMetrics(Array.from(this.services.values())).filter((m) => m.ts >= cutoff);
    }
    const svc = this.getService(routerId);
    return svc ? svc.getMetricsHistory(rangeMs) : [];
  }

  async pollNow(routerId = 'all') {
    const cleanId = typeof routerId === 'string' ? routerId.trim() : '';
    if (cleanId && cleanId !== 'all') {
      const svc = this.services.get(cleanId) || (cleanId === 'default' ? this.getService('default') : null);
      if (!svc) {
        return { found: false, polled: 0 };
      }
      if (!svc.config.host || svc.config.enabled === false) {
        return { found: true, polled: 0 };
      }
      await svc.pollOnce();
      return { found: true, polled: 1 };
    }

    const targets = Array.from(this.services.values()).filter((svc) => svc.config.host && svc.config.enabled !== false);
    if (targets.length === 0) {
      return { found: true, polled: 0 };
    }
    await Promise.allSettled(targets.map((svc) => svc.pollOnce()));
    return { found: true, polled: targets.length };
  }

  stopAll() {
    for (const svc of this.services.values()) {
      svc.stopPolling();
    }
  }
}

module.exports = MikroTikManager;
