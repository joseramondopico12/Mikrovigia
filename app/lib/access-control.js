'use strict';

const crypto = require('crypto');
const { buildOvpnSummary } = require('./ovpn-parsers');

const VISIBILITY_KEYS = [
  'showOvpnIp',
  'showLastConnection',
  'showUptime',
  'showRoleProfile',
  'showIps',
  'showTraffic',
  'showComment',
  'showCharts',
  'showCompareTab',
  'showAuditTab',
  'showEventsTab',
  'allowExportCsv',
];

const VALID_CARD_TITLE_FIELDS = new Set([
  'name',
  'comment',
  'name_comment',
  'profile',
  'interfaceName',
  'router_name',
]);

const DEFAULT_VIEWER_VISIBILITY = Object.freeze({
  showOvpnIp: true,
  showLastConnection: false,
  showUptime: false,
  showRoleProfile: false,
  showIps: false,
  showTraffic: false,
  showComment: false,
  showCharts: false,
  showCompareTab: false,
  showAuditTab: false,
  showEventsTab: false,
  allowExportCsv: false,
});

const FULL_ADMIN_VISIBILITY = Object.freeze({
  showOvpnIp: true,
  showLastConnection: true,
  showUptime: true,
  showRoleProfile: true,
  showIps: true,
  showTraffic: true,
  showComment: true,
  showCharts: true,
  showCompareTab: true,
  showAuditTab: true,
  showEventsTab: true,
  allowExportCsv: true,
});

function parseGroupList(raw) {
  if (Array.isArray(raw)) {
    return raw.map((s) => String(s || '').trim()).filter(Boolean);
  }
  return String(raw || '')
    .split(/[\r\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function normalizeVisibility(raw = {}) {
  const out = { ...DEFAULT_VIEWER_VISIBILITY };
  if (raw && typeof raw === 'object') {
    for (const key of VISIBILITY_KEYS) {
      if (raw[key] !== undefined) {
        out[key] = Boolean(raw[key]);
      }
    }
  }
  return out;
}

function createDefaultAccessConfig(env = process.env) {
  const adEnabled = String(env.AD_ENABLED || 'false').toLowerCase() === 'true';
  const adminGroups = parseGroupList(env.AD_ADMIN_GROUPS || '');
  const viewerGroups = parseGroupList(env.AD_VIEWER_GROUPS || '');

  const rules = viewerGroups.map((grp, idx) => ({
    id: `env_rule_${idx + 1}`,
    name: `Grupo AD ${grp}`,
    enabled: true,
    adGroup: grp,
    domain: '',
    allowedRouters: ['*'],
    connectionFilter: '',
    cardTitleField: 'name',
    visibility: { ...DEFAULT_VIEWER_VISIBILITY },
  }));

  return {
    ad: {
      enabled: adEnabled,
      servers: String(env.AD_URL || '').trim(),
      domain: String(env.AD_DOMAIN || '').trim(),
      baseDn: String(env.AD_BASE_DN || '').trim(),
      bindDn: String(env.AD_BIND_DN || '').trim(),
      bindPassword: String(env.AD_BIND_PASSWORD || ''),
      useStartTls: String(env.AD_USE_STARTTLS || 'false').toLowerCase() === 'true',
      tlsRejectUnauthorized: String(env.AD_TLS_REJECT_UNAUTHORIZED || 'true').toLowerCase() !== 'false',
      tlsCaCert: String(env.AD_TLS_CA_CERT || '').trim().slice(0, 16384),
      resolveNestedGroups: String(env.AD_NESTED_GROUPS || 'true').toLowerCase() !== 'false',
      adminGroups,
    },
    rules,
  };
}

function normalizeGroupName(groupStr) {
  const s = String(groupStr || '').trim();
  if (!s) return { full: '', cn: '' };
  const full = s.toLowerCase();
  const cnMatch = s.match(/^cn=([^,]+)/i);
  const cn = cnMatch ? cnMatch[1].trim().toLowerCase() : full;
  return { full, cn };
}

function matchesAdGroup(userGroups = [], targetGroup = '') {
  const target = normalizeGroupName(targetGroup);
  if (!target.full) return false;
  for (const g of Array.isArray(userGroups) ? userGroups : []) {
    const norm = normalizeGroupName(g);
    if (!norm.full) continue;
    if (norm.full === target.full || norm.cn === target.cn || norm.full === target.cn || norm.cn === target.full) {
      return true;
    }
  }
  return false;
}

function extractDomainFromUpn(upn) {
  const s = String(upn || '').trim();
  const idx = s.lastIndexOf('@');
  if (idx === -1) return '';
  return s.slice(idx + 1).toLowerCase();
}

function resolveAdUserAuthorization(adUser, accessConfig) {
  const cfg = accessConfig || createDefaultAccessConfig();
  const userGroups = Array.isArray(adUser?.groups) ? adUser.groups : [];
  const userDomain = extractDomainFromUpn(adUser?.upn || '') || String(cfg.ad?.domain || '').toLowerCase();

  // 1. Check AD Admin Groups first
  const adminGroups = Array.isArray(cfg.ad?.adminGroups) ? cfg.ad.adminGroups : [];
  for (const admGrp of adminGroups) {
    if (matchesAdGroup(userGroups, admGrp)) {
      return {
        authorized: true,
        role: 'admin',
        allowedRouters: ['*'],
        connectionFilters: [],
        cardTitleField: 'name',
        visibility: { ...FULL_ADMIN_VISIBILITY },
        matchedGroups: userGroups,
        matchedRuleNames: [`AD Admin (${admGrp})`],
      };
    }
  }

  // 2. Evaluate enabled Viewer rules
  const matchedRules = [];
  for (const rule of Array.isArray(cfg.rules) ? cfg.rules : []) {
    if (!rule || rule.enabled === false || !rule.adGroup) continue;
    const ruleDomain = String(rule.domain || '').trim().toLowerCase();
    if (ruleDomain && userDomain && ruleDomain !== userDomain) continue;
    if (matchesAdGroup(userGroups, rule.adGroup)) {
      matchedRules.push(rule);
    }
  }

  if (matchedRules.length === 0) {
    return {
      authorized: false,
      error: 'Tu usuario de Active Directory no pertenece a ningun grupo autorizado.',
    };
  }

  let allowAllRouters = false;
  const routerSet = new Set();
  const visibility = { ...DEFAULT_VIEWER_VISIBILITY };
  let hasUnfilteredRule = false;
  const connectionFilters = [];
  let cardTitleField = 'name';

  for (const r of matchedRules) {
    const routers = Array.isArray(r.allowedRouters) ? r.allowedRouters : [];
    if (routers.includes('*')) {
      allowAllRouters = true;
    } else {
      for (const rid of routers) {
        if (rid) routerSet.add(String(rid));
      }
    }

    const rVis = normalizeVisibility(r.visibility);
    for (const key of VISIBILITY_KEYS) {
      if (rVis[key]) visibility[key] = true;
    }

    const cf = String(r.connectionFilter || '').trim();
    if (!cf) {
      hasUnfilteredRule = true;
    } else {
      connectionFilters.push(cf);
    }

    if (cardTitleField === 'name' && VALID_CARD_TITLE_FIELDS.has(r.cardTitleField) && r.cardTitleField !== 'name') {
      cardTitleField = r.cardTitleField;
    }
  }

  return {
    authorized: true,
    role: 'viewer',
    allowedRouters: allowAllRouters ? ['*'] : Array.from(routerSet),
    connectionFilters: hasUnfilteredRule ? [] : connectionFilters,
    cardTitleField,
    visibility,
    matchedGroups: userGroups,
    matchedRuleNames: matchedRules.map((r) => r.name || r.adGroup),
  };
}

function getEffectiveUserPolicy(user, accessConfig) {
  if (!user) return null;
  if (user.role === 'admin') {
    return {
      ...user,
      role: 'admin',
      allowedRouters: ['*'],
      connectionFilters: [],
      visibility: { ...FULL_ADMIN_VISIBILITY },
    };
  }
  if (user.authSource === 'ad' && Array.isArray(user.matchedGroups) && accessConfig) {
    const resolved = resolveAdUserAuthorization(
      { upn: user.upn || '', groups: user.matchedGroups },
      accessConfig
    );
    if (resolved.authorized) {
      return {
        ...user,
        role: resolved.role,
        allowedRouters: resolved.allowedRouters,
        connectionFilters: resolved.connectionFilters,
        cardTitleField: resolved.cardTitleField || 'name',
        visibility: resolved.visibility,
        matchedRuleNames: resolved.matchedRuleNames,
      };
    }
    return {
      ...user,
      role: 'viewer',
      allowedRouters: [],
      connectionFilters: [],
      cardTitleField: 'name',
      visibility: { ...DEFAULT_VIEWER_VISIBILITY },
      revokedByPolicy: true,
    };
  }
  return {
    ...user,
    allowedRouters: Array.isArray(user.allowedRouters) ? user.allowedRouters : [],
    connectionFilters: Array.isArray(user.connectionFilters) ? user.connectionFilters : [],
    cardTitleField: VALID_CARD_TITLE_FIELDS.has(user.cardTitleField) ? user.cardTitleField : 'name',
    visibility: normalizeVisibility(user.visibility),
  };
}

function isRouterAllowedForUser(user, routerId, accessConfig = null) {
  const eff = getEffectiveUserPolicy(user, accessConfig);
  if (!eff) return false;
  if (eff.role === 'admin') return true;
  if (eff.revokedByPolicy) return false;
  if (Array.isArray(eff.allowedRouters) && eff.allowedRouters.includes('*')) return true;
  if (!routerId || routerId === 'all') return Array.isArray(eff.allowedRouters) && eff.allowedRouters.length > 0;
  return Array.isArray(eff.allowedRouters) && eff.allowedRouters.includes(routerId);
}

function globToRegex(pattern) {
  const escaped = String(pattern || '')
    .trim()
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

function matchesConnectionFilter(connName, filters = []) {
  if (!Array.isArray(filters) || filters.length === 0) return true;
  const name = String(connName || '').trim();
  for (const rawFilter of filters) {
    const tokens = String(rawFilter || '')
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    for (const tok of tokens) {
      if (tok === '*') return true;
      if (tok.includes('*') || tok.includes('?')) {
        if (globToRegex(tok).test(name)) return true;
      } else if (name.toLowerCase().includes(tok.toLowerCase())) {
        return true;
      }
    }
  }
  return false;
}

function resolveCardDisplayLabel(conn, cardTitleField = 'name') {
  if (!conn) return '';
  const name = String(conn.name || '').trim();
  const comment = String(conn.comment || '').trim();
  if (cardTitleField === 'comment') return comment || name;
  if (cardTitleField === 'name_comment') return comment ? `${name} — ${comment}` : name;
  if (cardTitleField === 'profile') return conn.profile ? `${conn.profile} · ${name}` : name;
  if (cardTitleField === 'interfaceName') return String(conn.interfaceName || '').trim() || name;
  if (cardTitleField === 'router_name') return `${conn.routerName || conn.routerId || ''} · ${name}`.replace(/^\s*·\s*/, '');
  return name;
}

function projectConnectionForViewer(conn, visibility = DEFAULT_VIEWER_VISIBILITY, cardTitleField = 'name') {
  if (!conn) return null;
  const vis = normalizeVisibility(visibility);
  const out = {
    key: conn.key,
    routerId: conn.routerId,
    routerName: conn.routerName,
    name: conn.name,
    displayLabel: resolveCardDisplayLabel(conn, cardTitleField),
    status: conn.status,
    online: Boolean(conn.online),
    disabled: Boolean(conn.disabled),
  };

  if (vis.showOvpnIp !== false) {
    out.ovpnIp = conn.role === 'client_tunnel'
      ? String(conn.localAddress || conn.remoteAddress || '').trim()
      : String(conn.remoteAddress || '').trim();
  }

  if (vis.showRoleProfile) {
    out.role = conn.role;
    out.roleLabel = conn.roleLabel;
    out.profile = conn.profile;
    out.service = conn.service;
    out.protocol = conn.protocol;
    out.encoding = conn.encoding;
  }
  if (vis.showIps) {
    out.callerId = conn.callerId || '';
    out.remoteAddress = conn.remoteAddress || '';
    out.localAddress = conn.localAddress || '';
    out.connectTo = conn.connectTo || '';
  }
  if (vis.showUptime) {
    out.uptime = conn.uptime || '';
    out.uptimeSeconds = conn.uptimeSeconds ?? null;
    out.connectedSince = conn.connectedSince || null;
  }
  if (vis.showLastConnection) {
    out.lastConnectedAt = conn.lastConnectedAt || null;
    out.lastDisconnectedAt = conn.lastDisconnectedAt || null;
    out.lastSeenAt = conn.lastSeenAt || null;
    out.lastConnectionSource = conn.lastConnectionSource || 'never';
    out.inactivitySeconds = conn.inactivitySeconds ?? null;
    out.lastDisconnectReason = conn.lastDisconnectReason || '';
    out.totalSessions = conn.totalSessions ?? 0;
    out.availabilityPct = conn.availabilityPct ?? null;
  }
  if (vis.showTraffic) {
    out.rxBps = Number(conn.rxBps) || 0;
    out.txBps = Number(conn.txBps) || 0;
    out.rxBytes = Number(conn.rxBytes) || 0;
    out.txBytes = Number(conn.txBytes) || 0;
  }
  if (vis.showComment) {
    out.comment = conn.comment || '';
  }

  return out;
}

function projectSummaryForViewer(rawConns, visibility) {
  const vis = normalizeVisibility(visibility);
  const base = buildOvpnSummary(rawConns, null);
  const summary = {
    generatedAt: base.generatedAt,
    total: base.total,
    online: base.online,
    offline: base.offline,
    disabled: base.disabled,
    enabledTotal: base.enabledTotal,
    operationalPct: base.operationalPct,
    totalOnlinePct: base.totalOnlinePct,
    serverUsers: vis.showRoleProfile ? base.serverUsers : { total: 0, online: 0, offline: 0, disabled: 0 },
    clientTunnels: vis.showRoleProfile ? base.clientTunnels : { total: 0, online: 0, offline: 0, disabled: 0 },
    totalRxBps: vis.showTraffic ? base.totalRxBps : 0,
    totalTxBps: vis.showTraffic ? base.totalTxBps : 0,
    totalRxBytes: vis.showTraffic ? base.totalRxBytes : 0,
    totalTxBytes: vis.showTraffic ? base.totalTxBytes : 0,
    inactivityBuckets: vis.showLastConnection
      ? base.inactivityBuckets
      : { onlineNow: base.online, under24h: 0, days1to7: 0, days7to30: 0, over30d: 0, never: 0 },
    byProfile: vis.showRoleProfile ? base.byProfile : {},
    byEncoding: vis.showRoleProfile ? base.byEncoding : {},
    highlights: vis.showLastConnection
      ? base.highlights
      : { longestUptime: null, mostRecentDisconnect: null, staleCount: 0, neverConnectedCount: 0 },
    serverConfig: null,
  };
  return summary;
}

function projectSnapshotForUser(snapshot, user, accessConfig = null) {
  if (!snapshot) return snapshot;
  const eff = getEffectiveUserPolicy(user, accessConfig);
  if (!eff) return snapshot;
  if (eff.role === 'admin') return snapshot;

  const vis = eff.visibility;
  const rawConns = Array.isArray(snapshot.ovpnConnections) ? snapshot.ovpnConnections : [];
  const allowedConns = rawConns.filter((c) => (
    isRouterAllowedForUser(eff, c.routerId) &&
    matchesConnectionFilter(c.name, eff.connectionFilters)
  ));

  const projectedConns = allowedConns.map((c) => projectConnectionForViewer(c, vis, eff.cardTitleField || 'name'));
  const summary = projectSummaryForViewer(allowedConns, vis);

  const projectedRouters = Array.isArray(snapshot.routers)
    ? projectRouterListForUser(snapshot.routers, eff, accessConfig)
    : undefined;

  return {
    routerId: snapshot.routerId,
    routerName: snapshot.routerName,
    mode: snapshot.mode,
    ...(projectedRouters ? { routers: projectedRouters } : {}),
    status: snapshot.status,
    lastUpdated: snapshot.lastUpdated,
    cardTitleField: eff.cardTitleField || 'name',
    ovpnConnections: projectedConns,
    ovpnSummary: summary,
    recentMetrics: vis.showCharts
      ? (Array.isArray(snapshot.recentMetrics) ? snapshot.recentMetrics.map((m) => ({
          ts: m.ts,
          online: m.online,
          offline: m.offline,
          disabled: m.disabled,
          total: m.total,
          totalRxBps: vis.showTraffic ? m.totalRxBps : 0,
          totalTxBps: vis.showTraffic ? m.totalTxBps : 0,
        })) : [])
      : [],
  };
}

function projectCompareForUser(compareResult, user, accessConfig = null) {
  if (!compareResult) return compareResult;
  const eff = getEffectiveUserPolicy(user, accessConfig);
  if (!eff || eff.role === 'admin') return compareResult;

  const vis = eff.visibility;
  const filterFn = (c) => (
    isRouterAllowedForUser(eff, c.routerId) &&
    matchesConnectionFilter(c.name, eff.connectionFilters)
  );

  const rawAll = (compareResult.all || []).filter(filterFn);
  const all = rawAll.map((c) => projectConnectionForViewer(c, vis, eff.cardTitleField || 'name'));
  return {
    ...compareResult,
    all,
    online: all.filter((c) => c.status === 'online'),
    offline: all.filter((c) => c.status === 'offline'),
    disabled: all.filter((c) => c.status === 'disabled'),
    totalMatched: all.length,
    summary: projectSummaryForViewer(rawAll, vis),
  };
}

function projectRouterListForUser(routers = [], user, accessConfig = null) {
  const eff = getEffectiveUserPolicy(user, accessConfig);
  if (!eff) return [];
  if (eff.role === 'admin') return routers;

  return (Array.isArray(routers) ? routers : [])
    .filter((r) => isRouterAllowedForUser(eff, r.id))
    .map((r) => ({
      id: r.id,
      displayName: r.displayName,
      status: r.status,
      ovpnTotal: r.ovpnTotal || 0,
      ovpnOnline: r.ovpnOnline || 0,
      ovpnOffline: r.ovpnOffline || 0,
      ovpnDisabled: r.ovpnDisabled || 0,
      ovpnOperationalPct: r.ovpnOperationalPct || 0,
    }));
}

function sanitizeAccessConfigForClient(cfg) {
  const ad = cfg?.ad || {};
  return {
    ad: {
      enabled: Boolean(ad.enabled),
      servers: String(ad.servers || ''),
      domain: String(ad.domain || ''),
      baseDn: String(ad.baseDn || ''),
      bindDn: String(ad.bindDn || ''),
      hasBindPassword: Boolean(ad.bindPassword),
      useStartTls: Boolean(ad.useStartTls),
      tlsRejectUnauthorized: ad.tlsRejectUnauthorized !== false,
      hasTlsCaCert: Boolean(ad.tlsCaCert),
      resolveNestedGroups: ad.resolveNestedGroups !== false,
      adminGroups: Array.isArray(ad.adminGroups) ? ad.adminGroups : [],
    },
    rules: Array.isArray(cfg?.rules) ? cfg.rules : [],
  };
}

function validateAndMergeAccessConfig(currentCfg, incoming = {}) {
  const base = currentCfg || createDefaultAccessConfig();
  const inAd = incoming.ad && typeof incoming.ad === 'object' ? incoming.ad : {};

  const nextAd = {
    enabled: inAd.enabled !== undefined ? Boolean(inAd.enabled) : base.ad.enabled,
    servers: inAd.servers !== undefined ? String(inAd.servers || '').trim().slice(0, 500) : base.ad.servers,
    domain: inAd.domain !== undefined ? String(inAd.domain || '').trim().slice(0, 120) : base.ad.domain,
    baseDn: inAd.baseDn !== undefined ? String(inAd.baseDn || '').trim().slice(0, 300) : base.ad.baseDn,
    bindDn: inAd.bindDn !== undefined ? String(inAd.bindDn || '').trim().slice(0, 300) : base.ad.bindDn,
    bindPassword: (typeof inAd.bindPassword === 'string' && inAd.bindPassword.length > 0)
      ? inAd.bindPassword
      : (inAd.clearBindPassword ? '' : base.ad.bindPassword),
    useStartTls: inAd.useStartTls !== undefined ? Boolean(inAd.useStartTls) : base.ad.useStartTls,
    tlsRejectUnauthorized: inAd.tlsRejectUnauthorized !== undefined
      ? Boolean(inAd.tlsRejectUnauthorized)
      : base.ad.tlsRejectUnauthorized,
    tlsCaCert: inAd.tlsCaCert !== undefined
      ? String(inAd.tlsCaCert || '').trim().slice(0, 16384)
      : base.ad.tlsCaCert,
    resolveNestedGroups: inAd.resolveNestedGroups !== undefined
      ? Boolean(inAd.resolveNestedGroups)
      : base.ad.resolveNestedGroups,
    adminGroups: inAd.adminGroups !== undefined
      ? parseGroupList(inAd.adminGroups).slice(0, 30)
      : base.ad.adminGroups,
  };

  if (nextAd.enabled && !nextAd.servers) {
    throw new Error('Debes indicar al menos un servidor LDAP/LDAPS cuando Active Directory esta activado.');
  }

  let nextRules = Array.isArray(base.rules) ? [...base.rules] : [];
  if (Array.isArray(incoming.rules)) {
    nextRules = incoming.rules.slice(0, 100).map((r, idx) => {
      const adGroup = String(r?.adGroup || '').trim().slice(0, 200);
      if (!adGroup) {
        throw new Error(`La regla #${idx + 1} requiere un grupo de Active Directory.`);
      }
      const allowedRouters = Array.isArray(r?.allowedRouters)
        ? r.allowedRouters.map((x) => String(x || '').trim()).filter(Boolean)
        : ['*'];

      return {
        id: String(r?.id || '').trim() || `rule_${crypto.randomBytes(4).toString('hex')}`,
        name: String(r?.name || adGroup).trim().slice(0, 80),
        enabled: r?.enabled !== false,
        adGroup,
        domain: String(r?.domain || '').trim().slice(0, 120),
        allowedRouters: allowedRouters.length > 0 ? [...new Set(allowedRouters)] : ['*'],
        connectionFilter: String(r?.connectionFilter || '').trim().slice(0, 200),
        cardTitleField: VALID_CARD_TITLE_FIELDS.has(r?.cardTitleField) ? r.cardTitleField : 'name',
        visibility: normalizeVisibility(r?.visibility || {}),
      };
    });
  }

  return { ad: nextAd, rules: nextRules };
}

module.exports = {
  VISIBILITY_KEYS,
  VALID_CARD_TITLE_FIELDS,
  DEFAULT_VIEWER_VISIBILITY,
  FULL_ADMIN_VISIBILITY,
  parseGroupList,
  normalizeVisibility,
  createDefaultAccessConfig,
  normalizeGroupName,
  matchesAdGroup,
  resolveAdUserAuthorization,
  getEffectiveUserPolicy,
  isRouterAllowedForUser,
  matchesConnectionFilter,
  resolveCardDisplayLabel,
  projectConnectionForViewer,
  projectSnapshotForUser,
  projectCompareForUser,
  projectRouterListForUser,
  sanitizeAccessConfigForClient,
  validateAndMergeAccessConfig,
};
