'use strict';

const crypto = require('crypto');
const { MikroTikService } = require('./mikrotik-service');
const { buildOvpnSummary, filterAndCompareOvpn } = require('./ovpn-parsers');

function createEmptySnapshot(routerId = 'default', routerName = 'Sin configurar') {
  return {
    routerId,
    routerName,
    enabled: true,
    host: '',
    port: 8729,
    useTls: true,
    includeAnyService: true,
    status: 'unconfigured',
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
}

/**
 * Coordinates multiple MikroTikService instances and builds unified OVPN fleet views.
 */
class MikroTikManager {
  constructor() {
    this.services = new Map();
    this._onUpdate = null;
    this._onOvpnEvents = null;
    this._onOvpnStatePersist = null;
    this._onMetricsSample = null;
    this._onFleetChange = null;
    this._onConfigAutoUpdate = null;
    this._onCriticalEvent = null;
  }

  static generateId() {
    return `r_${crypto.randomBytes(5).toString('hex')}`;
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

  setOnFleetChange(cb) {
    this._onFleetChange = typeof cb === 'function' ? cb : null;
  }

  setOnConfigAutoUpdate(cb) {
    this._onConfigAutoUpdate = typeof cb === 'function' ? cb : null;
  }

  setOnCriticalEvent(cb) {
    this._onCriticalEvent = typeof cb === 'function' ? cb : null;
  }

  _wireServiceCallbacks(svc) {
    svc.setOnUpdate((snap) => {
      if (this._onUpdate) this._onUpdate(snap);
    });
    svc.setOnOvpnEvents((events, meta) => {
      if (this._onOvpnEvents) this._onOvpnEvents(events, meta);
    });
    svc.setOnOvpnStatePersist((routerId, records) => {
      if (this._onOvpnStatePersist) this._onOvpnStatePersist(routerId, records);
    });
    svc.setOnMetricsSample((sample) => {
      if (this._onMetricsSample) this._onMetricsSample(sample);
    });
    svc.setOnConfigAutoUpdate((updatedSvc) => {
      if (this._onConfigAutoUpdate) this._onConfigAutoUpdate(updatedSvc);
    });
    svc.setOnCriticalEvent((event) => {
      if (this._onCriticalEvent) this._onCriticalEvent(event);
    });
  }

  loadFromConfigs(docs = [], envFallback = null) {
    this.stopAll();
    this.services.clear();

    if (Array.isArray(docs) && docs.length > 0) {
      docs.forEach((doc, index) => {
        const id = String(doc.id || doc._id || MikroTikManager.generateId()).trim();
        const svc = new MikroTikService({ ...doc, id });
        this._wireServiceCallbacks(svc);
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
      this.services.set('default', svc);
      if (svc.config.enabled !== false) {
        svc.startPolling(0);
      }
    }

    if (this._onFleetChange) {
      this._onFleetChange(this.listRouters());
    }
  }

  hydrateOvpnHistory(docs = []) {
    if (!Array.isArray(docs) || docs.length === 0) return;
    const byRouter = new Map();
    for (const doc of docs) {
      if (!doc) continue;
      const rid = String(doc.routerId || 'default').trim();
      if (!byRouter.has(rid)) byRouter.set(rid, []);
      byRouter.get(rid).push(doc);
    }
    for (const [rid, items] of byRouter.entries()) {
      const svc = this.services.get(rid);
      if (svc && typeof svc.hydrateOvpnHistory === 'function') {
        svc.hydrateOvpnHistory(items);
      }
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
    const ovpnSummary = state.ovpnSummary || buildOvpnSummary([], null);

    const totalMem = Number(sys?.['total-memory']) || 0;
    const freeMem = Number(sys?.['free-memory']) || 0;
    const memUsedPct = totalMem > 0 ? Math.round(((totalMem - freeMem) / totalMem) * 100) : null;

    return {
      ...cfg,
      displayName,
      status: cfg.enabled === false ? 'paused' : (state.status || 'unconfigured'),
      lastError: state.lastError || null,
      lastUpdated: state.lastUpdated || null,
      routerIdentity: state.routerIdentity || 'MikroTik',
      boardName: sys?.['board-name'] || null,
      version: sys?.version || null,
      uptime: sys?.uptime || null,
      cpuLoad: sys && sys['cpu-load'] !== undefined ? Number(sys['cpu-load']) || 0 : null,
      memUsedPct,
      ovpnServerEnabled: Boolean(state.ovpnServerConfig?.enabled),
      ovpnTotal: ovpnSummary.total || 0,
      ovpnOnline: ovpnSummary.online || 0,
      ovpnOffline: ovpnSummary.offline || 0,
      ovpnDisabled: ovpnSummary.disabled || 0,
      ovpnOperationalPct: ovpnSummary.operationalPct || 0,
      ovpnRxBps: ovpnSummary.totalRxBps || 0,
      ovpnTxBps: ovpnSummary.totalTxBps || 0,
    };
  }

  listRouters() {
    return Array.from(this.services.values()).map((svc) => this.getRouterSummary(svc));
  }

  upsertRouter(id, cfg = {}) {
    const cleanId = String(id || '').trim() || MikroTikManager.generateId();
    if (this.services.has(cleanId)) {
      const svc = this.services.get(cleanId);
      svc.updateConfig(cfg);
      if (this._onFleetChange) this._onFleetChange(this.listRouters());
      return svc;
    }

    const svc = new MikroTikService({ ...cfg, id: cleanId });
    this._wireServiceCallbacks(svc);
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
    const useTls = Boolean(cfg.useTls);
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

  _aggregateRecentMetrics(services) {
    const active = services.filter((svc) => Array.isArray(svc._metricsHistory) && svc._metricsHistory.length > 0);
    if (active.length === 0) return [];
    const maxLen = Math.min(60, Math.max(...active.map((svc) => svc._metricsHistory.length)));
    const out = [];
    for (let i = 0; i < maxLen; i++) {
      let onlineSum = 0;
      let offlineSum = 0;
      let disabledSum = 0;
      let totalSum = 0;
      let serverOnlineSum = 0;
      let clientOnlineSum = 0;
      let rxSum = 0;
      let txSum = 0;
      let cpuSum = 0;
      let memSum = 0;
      let count = 0;
      let latestTs = 0;

      for (const svc of active) {
        const hist = svc._metricsHistory;
        const offset = hist.length - maxLen + i;
        if (offset < 0 || offset >= hist.length) continue;
        const sample = hist[offset];
        onlineSum += sample.online || 0;
        offlineSum += sample.offline || 0;
        disabledSum += sample.disabled || 0;
        totalSum += sample.total || 0;
        serverOnlineSum += sample.serverOnline || 0;
        clientOnlineSum += sample.clientOnline || 0;
        rxSum += sample.totalRxBps || 0;
        txSum += sample.totalTxBps || 0;
        cpuSum += sample.cpuLoad || 0;
        memSum += sample.memUsedPct || 0;
        if ((sample.ts || 0) > latestTs) latestTs = sample.ts;
        count += 1;
      }

      if (count > 0) {
        out.push({
          ts: latestTs || Date.now(),
          online: onlineSum,
          offline: offlineSum,
          disabled: disabledSum,
          total: totalSum,
          serverOnline: serverOnlineSum,
          clientOnline: clientOnlineSum,
          totalRxBps: rxSum,
          totalTxBps: txSum,
          cpuLoad: Math.round(cpuSum / count),
          memUsedPct: Math.round((memSum / count) * 10) / 10,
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

    const health = [];
    const ovpnConnections = [];
    const profileMap = new Map();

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
      }

      for (const h of snap.health || []) {
        health.push({ ...h, name: `[${rname}] ${h.name}`, sourceRouterId: rid, sourceRouterName: rname });
      }
      for (const p of snap.ovpnProfiles || []) {
        if (p.name && !profileMap.has(p.name)) profileMap.set(p.name, p);
      }
      for (const c of snap.ovpnConnections || []) {
        ovpnConnections.push(c);
      }
    }

    const system = onlineCount > 0 || cpuCount > 0
      ? {
          'cpu-load': cpuCount > 0 ? String(Math.round(cpuSum / cpuCount)) : '0',
          'total-memory': String(totalMem),
          'free-memory': String(freeMem),
          'board-name': `${onlineCount}/${routers.length} routers online`,
          version: `${routers.length} equipos`,
          uptime: 'Flota',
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
      ovpnServerConfig: null,
      ovpnProfiles: Array.from(profileMap.values()),
      ovpnConnections,
      ovpnSummary: buildOvpnSummary(ovpnConnections, null),
      recentMetrics: this._aggregateRecentMetrics(services),
    };
  }

  compareOvpn(routerId, filters = {}) {
    if (routerId === 'all') {
      const fleet = this.getFleetSnapshot();
      return filterAndCompareOvpn(fleet.ovpnConnections, filters);
    }
    const svc = this.getService(routerId);
    if (!svc) {
      return filterAndCompareOvpn([], filters);
    }
    return svc.compareOvpn(filters);
  }

  getMetricsHistory(routerId, rangeMs = 15 * 60 * 1000) {
    if (routerId === 'all') {
      const cutoff = Date.now() - Math.max(60000, Number(rangeMs) || 15 * 60 * 1000);
      return this._aggregateRecentMetrics(Array.from(this.services.values())).filter((m) => m.ts >= cutoff);
    }
    const svc = this.getService(routerId);
    return svc ? svc.getMetricsHistory(rangeMs) : [];
  }

  stopAll() {
    for (const svc of this.services.values()) {
      svc.stopPolling();
    }
  }
}

module.exports = MikroTikManager;
