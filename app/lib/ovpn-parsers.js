'use strict';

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

const MONTHS = {
  jan: 0,
  feb: 1,
  mar: 2,
  apr: 3,
  may: 4,
  jun: 5,
  jul: 6,
  aug: 7,
  sep: 8,
  oct: 9,
  nov: 10,
  dec: 11,
};

function buildConnectionKey(routerId, role, name) {
  const rid = String(routerId || 'default').trim() || 'default';
  const r = String(role || 'server_user').trim();
  const n = String(name || '').trim();
  return `${rid}::${r}::${n}`;
}

/**
 * Parse RouterOS timestamps across v6 and v7 formats into ISO-8601.
 * Treats empty, 'never', '--', and epoch-1970 sentinels as null.
 */
function parseRouterOsTimestamp(raw, nowDate = new Date()) {
  if (raw === null || raw === undefined) return null;
  const s = String(raw).trim();
  if (!s) return null;
  const lower = s.toLowerCase();
  if (lower === 'never' || lower === '--' || lower === 'none') return null;

  // Already ISO-8601
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(s)) {
    const dt = new Date(s);
    if (!Number.isFinite(dt.getTime()) || dt.getUTCFullYear() <= 1970) return null;
    return dt.toISOString();
  }

  // RouterOS v7: YYYY-MM-DD HH:MM:SS
  let m = s.match(/^(\d{4})-(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})$/);
  if (m) {
    const year = Number(m[1]);
    const month = Number(m[2]) - 1;
    const day = Number(m[3]);
    const hour = Number(m[4]);
    const min = Number(m[5]);
    const sec = Number(m[6]);
    if (year <= 1970) return null;
    const dt = new Date(year, month, day, hour, min, sec);
    return Number.isFinite(dt.getTime()) ? dt.toISOString() : null;
  }

  // RouterOS v6/v7: mmm/dd/YYYY HH:MM:SS
  m = lower.match(/^([a-z]{3})\/(\d{1,2})\/(\d{4})\s+(\d{2}):(\d{2}):(\d{2})$/);
  if (m && Object.prototype.hasOwnProperty.call(MONTHS, m[1])) {
    const month = MONTHS[m[1]];
    const day = Number(m[2]);
    const year = Number(m[3]);
    const hour = Number(m[4]);
    const min = Number(m[5]);
    const sec = Number(m[6]);
    if (year <= 1970) return null;
    const dt = new Date(year, month, day, hour, min, sec);
    return Number.isFinite(dt.getTime()) ? dt.toISOString() : null;
  }

  // Current-year log format: mmm/dd HH:MM:SS
  m = lower.match(/^([a-z]{3})\/(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$/);
  if (m && Object.prototype.hasOwnProperty.call(MONTHS, m[1])) {
    const month = MONTHS[m[1]];
    const day = Number(m[2]);
    const hour = Number(m[3]);
    const min = Number(m[4]);
    const sec = Number(m[5]);
    const nowRef = nowDate instanceof Date ? nowDate : new Date();
    let year = nowRef.getFullYear();
    let dt = new Date(year, month, day, hour, min, sec);
    // If parsed date is more than 2 days in the future, it belongs to previous year
    if (dt.getTime() - nowRef.getTime() > 2 * 86400 * 1000) {
      year -= 1;
      dt = new Date(year, month, day, hour, min, sec);
    }
    return Number.isFinite(dt.getTime()) ? dt.toISOString() : null;
  }

  // Today-only log format: HH:MM:SS
  m = lower.match(/^(\d{2}):(\d{2}):(\d{2})$/);
  if (m) {
    const hour = Number(m[1]);
    const min = Number(m[2]);
    const sec = Number(m[3]);
    if (hour > 23 || min > 59 || sec > 59) return null;
    const nowRef = nowDate instanceof Date ? nowDate : new Date();
    const dt = new Date(
      nowRef.getFullYear(),
      nowRef.getMonth(),
      nowRef.getDate(),
      hour,
      min,
      sec
    );
    return Number.isFinite(dt.getTime()) ? dt.toISOString() : null;
  }

  return null;
}

function maxIsoTimestamp(...values) {
  let bestMs = -Infinity;
  let bestIso = null;
  for (const val of values) {
    if (!val) continue;
    const ms = Date.parse(val);
    if (Number.isFinite(ms) && ms > bestMs) {
      bestMs = ms;
      bestIso = new Date(ms).toISOString();
    }
  }
  return bestIso;
}

function extractNameFromOvpnLogMessage(msg) {
  if (!msg) return '';
  const text = String(msg).trim();

  // Examples:
  // "<ovpn-user1>: connected"
  // "user1 logged in, 10.8.0.2 from 203.0.113.5"
  // "user1 logged out, 120 4000 5000 ..."
  // "<ovpn-client1>: terminating... - peer disconnected"
  // "ovpn,info: user1: authenticated"
  let m = text.match(/<([^>\s]+)>:\s*(?:connected|disconnected|authenticated|terminating|initializing|waiting)/i);
  if (m) {
    const raw = m[1];
    return raw.startsWith('ovpn-') ? raw.slice(5) : raw;
  }

  m = text.match(/^([^\s,:]+)\s+logged\s+(?:in|out)\b/i);
  if (m) return m[1];

  m = text.match(/^([^\s,:<>]+):\s*(?:connected|disconnected|authenticated|authentication failed|login failure|terminating)/i);
  if (m) {
    const raw = m[1];
    return raw.startsWith('ovpn-') ? raw.slice(5) : raw;
  }

  m = text.match(/\buser(?:name)?[=:\s]+["']?([^\s,"';]+)["']?/i);
  if (m) return m[1];

  return '';
}

/**
 * Parse RouterOS logs for OVPN / PPP connection, disconnection, and auth failure events.
 */
function parseOvpnLogs(rawLogs, routerId = 'default', routerName = 'MikroTik', nowDate = new Date()) {
  const events = [];
  const lastActivityByName = new Map();

  for (const entry of Array.isArray(rawLogs) ? rawLogs : []) {
    const topics = String(entry.topics || '').toLowerCase();
    const message = String(entry.message || '').trim();
    if (!message) continue;

    const msgLower = message.toLowerCase();
    const isOvpnRelevant =
      topics.includes('ovpn') ||
      topics.includes('ppp') ||
      topics.includes('account') ||
      msgLower.includes('ovpn');

    if (!isOvpnRelevant) continue;

    const timestamp = parseRouterOsTimestamp(entry.time, nowDate) || nowDate.toISOString();
    let eventType = 'info';
    if (/logged in|:\s*connected\b|:\s*authenticated\b/i.test(message)) {
      eventType = 'connect';
    } else if (/logged out|:\s*disconnected\b|:\s*terminating/i.test(message)) {
      eventType = 'disconnect';
    } else if (/authentication failed|login failure|bad username|bad password|tls error|peer rejected/i.test(message)) {
      eventType = 'auth_failed';
    } else if (!topics.includes('ovpn') && !msgLower.includes('ovpn')) {
      // Ignore unrelated ppp noise unless it's a recognized connect/disconnect/auth event or explicitly ovpn
      continue;
    }

    const name = extractNameFromOvpnLogMessage(message);
    const ipMatches = message.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    const fromMatch = message.match(/\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})/i);
    const callerId = fromMatch ? fromMatch[1] : (ipMatches.length >= 2 ? ipMatches[1] : '');
    const address = ipMatches.length >= 1 && (!fromMatch || ipMatches[0] !== fromMatch[1]) ? ipMatches[0] : '';

    let reason = '';
    const reasonMatch = message.match(/terminating\.\.\.\s*-\s*(.+)$/i);
    if (reasonMatch) reason = reasonMatch[1].trim();

    const routerLogId = entry['.id'] || `${entry.time || ''}|${topics}|${message.slice(0, 80)}`;
    const ev = {
      id: `${routerId}:log:${routerLogId}`,
      routerLogId: entry['.id'] || null,
      routerId,
      routerName,
      timestamp,
      topics: String(entry.topics || ''),
      eventType,
      name,
      callerId,
      address,
      reason,
      message,
      source: 'router_log',
    };
    events.push(ev);

    if (name) {
      const key = name.toLowerCase();
      const rec = lastActivityByName.get(key) || {
        name,
        lastConnectedAt: null,
        lastDisconnectedAt: null,
        lastCallerId: '',
        lastAddress: '',
        lastReason: '',
      };
      if (eventType === 'connect') {
        rec.lastConnectedAt = maxIsoTimestamp(rec.lastConnectedAt, timestamp);
      } else if (eventType === 'disconnect') {
        rec.lastDisconnectedAt = maxIsoTimestamp(rec.lastDisconnectedAt, timestamp);
        if (reason) rec.lastReason = reason;
      }
      if (callerId) rec.lastCallerId = callerId;
      if (address) rec.lastAddress = address;
      lastActivityByName.set(key, rec);
    }
  }

  return { events, lastActivityByName };
}

function classifyOvpnBindingForSecret(secret, activeSession, binding) {
  const svc = String(secret?.service || '').trim().toLowerCase();
  if (svc === 'ovpn') return true;
  if (activeSession && String(activeSession.service || '').toLowerCase() === 'ovpn') return true;
  if (binding) return true;
  return false;
}

function findMatchingInterface(ifaceByName, candidates = []) {
  for (const name of candidates) {
    if (!name) continue;
    const hit = ifaceByName.get(name);
    if (hit) return hit;
  }
  return null;
}

/**
 * Reconcile all OVPN connections (server users + client tunnels) into a unified comparison list.
 */
function reconcileOvpnConnections({
  routerId = 'default',
  routerName = 'MikroTik',
  secrets = [],
  pppActive = [],
  ovpnBindings = [],
  ovpnClients = [],
  interfaces = [],
  ipAddresses = [],
  clientMonitors = new Map(),
  logActivityMap = new Map(),
  persistedHistoryMap = new Map(),
  includeAnyService = true,
  nowMs = Date.now(),
} = {}) {
  const nowDate = new Date(nowMs);
  const nowIso = nowDate.toISOString();

  const ifaceByName = new Map();
  for (const iface of Array.isArray(interfaces) ? interfaces : []) {
    if (iface && iface.name) ifaceByName.set(String(iface.name), iface);
  }

  const ipByInterface = new Map();
  for (const addr of Array.isArray(ipAddresses) ? ipAddresses : []) {
    if (addr && addr.interface && addr.disabled !== 'true') {
      const cleanIp = String(addr.address || '').split('/')[0].trim();
      if (cleanIp && !ipByInterface.has(addr.interface)) {
        ipByInterface.set(addr.interface, cleanIp);
      }
    }
  }

  // Active OVPN sessions from /ppp/active/print
  const activeOvpnByName = new Map();
  for (const active of Array.isArray(pppActive) ? pppActive : []) {
    const svc = String(active.service || '').trim().toLowerCase();
    if (svc !== 'ovpn') continue;
    const name = String(active.name || '').trim();
    if (!name) continue;
    activeOvpnByName.set(name, active);
  }

  // Static/dynamic server bindings from /interface/ovpn-server/print
  const bindingByUser = new Map();
  const bindingByName = new Map();
  for (const b of Array.isArray(ovpnBindings) ? ovpnBindings : []) {
    const user = String(b.user || '').trim();
    const bName = String(b.name || '').trim();
    if (user && !bindingByUser.has(user)) bindingByUser.set(user, b);
    if (bName && !bindingByName.has(bName)) bindingByName.set(bName, b);
  }

  const connections = [];
  const handledServerUsers = new Set();

  // 1. Server Users from /ppp/secret/print
  for (const secret of Array.isArray(secrets) ? secrets : []) {
    const name = String(secret.name || '').trim();
    if (!name) continue;
    const svc = String(secret.service || 'any').trim().toLowerCase() || 'any';
    const active = activeOvpnByName.get(name) || null;
    const binding = bindingByUser.get(name) || bindingByName.get(`ovpn-${name}`) || null;

    const explicitlyOvpn = classifyOvpnBindingForSecret(secret, active, binding);
    const isAnyEligible = includeAnyService && (svc === 'any' || svc === '');
    if (!explicitlyOvpn && !isAnyEligible) continue;

    handledServerUsers.add(name);
    const key = buildConnectionKey(routerId, 'server_user', name);
    const persisted = persistedHistoryMap instanceof Map ? persistedHistoryMap.get(key) : null;
    const logAct = logActivityMap instanceof Map ? logActivityMap.get(name.toLowerCase()) : null;

    const disabled = secret.disabled === 'true';
    const online = !disabled && Boolean(active);
    const status = disabled ? 'disabled' : (online ? 'online' : 'offline');

    const ifaceCandidates = [
      binding?.name,
      `<ovpn-${name}>`,
      `ovpn-${name}`,
    ];
    const iface = findMatchingInterface(ifaceByName, ifaceCandidates);

    const uptime = active ? String(active.uptime || '') : '';
    const uptimeSeconds = uptime ? parseRouterOsDurationSeconds(uptime) : null;
    const connectedSince = online && uptimeSeconds !== null
      ? new Date(nowMs - uptimeSeconds * 1000).toISOString()
      : (online ? (persisted?.connectedSince || nowIso) : null);

    const secretLastLoggedOut = parseRouterOsTimestamp(secret['last-logged-out'], nowDate);
    const ifaceLastUp = parseRouterOsTimestamp(iface?.['last-link-up-time'], nowDate);
    const ifaceLastDown = parseRouterOsTimestamp(iface?.['last-link-down-time'], nowDate);

    const lastConnectedAt = online
      ? maxIsoTimestamp(connectedSince, ifaceLastUp, logAct?.lastConnectedAt, persisted?.lastConnectedAt, nowIso)
      : maxIsoTimestamp(ifaceLastUp, logAct?.lastConnectedAt, persisted?.lastConnectedAt, secretLastLoggedOut);

    const lastDisconnectedAt = online
      ? maxIsoTimestamp(secretLastLoggedOut, ifaceLastDown, logAct?.lastDisconnectedAt, persisted?.lastDisconnectedAt)
      : maxIsoTimestamp(secretLastLoggedOut, ifaceLastDown, logAct?.lastDisconnectedAt, persisted?.lastDisconnectedAt);

    const lastSeenAt = online
      ? nowIso
      : maxIsoTimestamp(lastConnectedAt, lastDisconnectedAt, persisted?.lastSeenAt);

    let lastConnectionSource = 'never';
    if (online) lastConnectionSource = 'live';
    else if (ifaceLastUp) lastConnectionSource = 'interface';
    else if (logAct?.lastConnectedAt || logAct?.lastDisconnectedAt) lastConnectionSource = 'router_log';
    else if (secretLastLoggedOut) lastConnectionSource = 'secret_logout';
    else if (persisted?.lastSeenAt || persisted?.lastConnectedAt || persisted?.lastDisconnectedAt) lastConnectionSource = 'history_db';

    const lastSeenMs = lastSeenAt ? Date.parse(lastSeenAt) : NaN;
    const inactivitySeconds = online
      ? 0
      : (Number.isFinite(lastSeenMs) ? Math.max(0, Math.round((nowMs - lastSeenMs) / 1000)) : null);

    const callerId = String(active?.['caller-id'] || binding?.['client-address'] || secret['last-caller-id'] || logAct?.lastCallerId || persisted?.lastCallerId || '').trim();
    const remoteAddress = String(active?.address || secret['remote-address'] || logAct?.lastAddress || persisted?.lastAddress || '').trim();
    const localAddress = String(secret['local-address'] || ipByInterface.get(iface?.name || '') || '').trim();
    const lastDisconnectReason = String(secret['last-disconnect-reason'] || logAct?.lastReason || persisted?.lastDisconnectReason || '').trim();

    connections.push({
      key,
      routerId,
      routerName,
      role: 'server_user',
      roleLabel: 'Usuario OVPN (Server)',
      origin: 'ppp_secret',
      name,
      interfaceName: iface?.name || binding?.name || '',
      status,
      online,
      disabled,
      service: svc,
      profile: String(secret.profile || 'default'),
      encoding: String(active?.encoding || persisted?.lastEncoding || ''),
      protocol: 'ovpn',
      mode: 'ip',
      callerId,
      remoteAddress,
      localAddress,
      connectTo: '',
      port: null,
      uptime,
      uptimeSeconds,
      connectedSince,
      lastConnectedAt,
      lastDisconnectedAt,
      lastSeenAt,
      lastConnectionSource,
      inactivitySeconds,
      lastDisconnectReason,
      comment: String(secret.comment || binding?.comment || ''),
      rxBps: Number(iface?.rxBps) || 0,
      txBps: Number(iface?.txBps) || 0,
      rxBytes: Number(iface?.rxBytes ?? iface?.['rx-byte']) || 0,
      txBytes: Number(iface?.txBytes ?? iface?.['tx-byte']) || 0,
      linkDowns: Number(iface?.linkDowns ?? iface?.['link-downs']) || 0,
      totalSessions: Number(persisted?.totalSessions) || (online ? 1 : (lastSeenAt ? 1 : 0)),
      availabilityPct: persisted?.totalSamples > 0
        ? Math.round((persisted.onlineSamples / persisted.totalSamples) * 1000) / 10
        : (online ? 100 : (disabled ? null : 0)),
      firstSeenAt: persisted?.firstSeenAt || lastConnectedAt || nowIso,
    });
  }

  // 2. Active-only OVPN sessions (e.g. RADIUS / User Manager users without local /ppp/secret)
  for (const [name, active] of activeOvpnByName.entries()) {
    if (handledServerUsers.has(name)) continue;
    handledServerUsers.add(name);
    const key = buildConnectionKey(routerId, 'server_user', name);
    const persisted = persistedHistoryMap instanceof Map ? persistedHistoryMap.get(key) : null;
    const logAct = logActivityMap instanceof Map ? logActivityMap.get(name.toLowerCase()) : null;
    const binding = bindingByUser.get(name) || bindingByName.get(`ovpn-${name}`) || null;
    const iface = findMatchingInterface(ifaceByName, [binding?.name, `<ovpn-${name}>`, `ovpn-${name}`]);

    const uptime = String(active.uptime || '');
    const uptimeSeconds = uptime ? parseRouterOsDurationSeconds(uptime) : null;
    const connectedSince = uptimeSeconds !== null
      ? new Date(nowMs - uptimeSeconds * 1000).toISOString()
      : (persisted?.connectedSince || nowIso);

    connections.push({
      key,
      routerId,
      routerName,
      role: 'server_user',
      roleLabel: 'Usuario OVPN (Dinámico/RADIUS)',
      origin: 'dynamic_active',
      name,
      interfaceName: iface?.name || binding?.name || '',
      status: 'online',
      online: true,
      disabled: false,
      service: 'ovpn',
      profile: String(binding?.profile || 'dynamic'),
      encoding: String(active.encoding || ''),
      protocol: 'ovpn',
      mode: 'ip',
      callerId: String(active['caller-id'] || binding?.['client-address'] || '').trim(),
      remoteAddress: String(active.address || '').trim(),
      localAddress: String(ipByInterface.get(iface?.name || '') || '').trim(),
      connectTo: '',
      port: null,
      uptime,
      uptimeSeconds,
      connectedSince,
      lastConnectedAt: maxIsoTimestamp(connectedSince, logAct?.lastConnectedAt, persisted?.lastConnectedAt, nowIso),
      lastDisconnectedAt: maxIsoTimestamp(logAct?.lastDisconnectedAt, persisted?.lastDisconnectedAt),
      lastSeenAt: nowIso,
      lastConnectionSource: 'live',
      inactivitySeconds: 0,
      lastDisconnectReason: String(logAct?.lastReason || persisted?.lastDisconnectReason || ''),
      comment: String(active.comment || binding?.comment || ''),
      rxBps: Number(iface?.rxBps) || 0,
      txBps: Number(iface?.txBps) || 0,
      rxBytes: Number(iface?.rxBytes ?? iface?.['rx-byte']) || 0,
      txBytes: Number(iface?.txBytes ?? iface?.['tx-byte']) || 0,
      linkDowns: Number(iface?.linkDowns ?? iface?.['link-downs']) || 0,
      totalSessions: Number(persisted?.totalSessions) || 1,
      availabilityPct: persisted?.totalSamples > 0
        ? Math.round((persisted.onlineSamples / persisted.totalSamples) * 1000) / 10
        : 100,
      firstSeenAt: persisted?.firstSeenAt || connectedSince || nowIso,
    });
  }

  // 3. Static OVPN Server Bindings (/interface/ovpn-server) without matching secret or active session
  for (const b of Array.isArray(ovpnBindings) ? ovpnBindings : []) {
    const user = String(b.user || '').trim();
    const bName = String(b.name || '').trim();
    if (!bName && !user) continue;
    if (user && handledServerUsers.has(user)) continue;

    const identifier = user || bName;
    const key = buildConnectionKey(routerId, 'server_user', identifier);
    const persisted = persistedHistoryMap instanceof Map ? persistedHistoryMap.get(key) : null;
    const logAct = logActivityMap instanceof Map ? logActivityMap.get(identifier.toLowerCase()) : null;
    const iface = ifaceByName.get(bName) || null;

    const disabled = b.disabled === 'true' || Boolean(iface?.disabled);
    const running = !disabled && (b.running === 'true' || Boolean(iface?.running));
    const status = disabled ? 'disabled' : (running ? 'online' : 'offline');

    const ifaceLastUp = parseRouterOsTimestamp(iface?.['last-link-up-time'], nowDate);
    const ifaceLastDown = parseRouterOsTimestamp(iface?.['last-link-down-time'], nowDate);
    const lastConnectedAt = running
      ? maxIsoTimestamp(ifaceLastUp, logAct?.lastConnectedAt, persisted?.lastConnectedAt, nowIso)
      : maxIsoTimestamp(ifaceLastUp, logAct?.lastConnectedAt, persisted?.lastConnectedAt);
    const lastDisconnectedAt = maxIsoTimestamp(ifaceLastDown, logAct?.lastDisconnectedAt, persisted?.lastDisconnectedAt);
    const lastSeenAt = running ? nowIso : maxIsoTimestamp(lastConnectedAt, lastDisconnectedAt, persisted?.lastSeenAt);

    let lastConnectionSource = 'never';
    if (running) lastConnectionSource = 'live';
    else if (ifaceLastUp) lastConnectionSource = 'interface';
    else if (logAct?.lastConnectedAt || logAct?.lastDisconnectedAt) lastConnectionSource = 'router_log';
    else if (persisted?.lastSeenAt) lastConnectionSource = 'history_db';

    const lastSeenMs = lastSeenAt ? Date.parse(lastSeenAt) : NaN;
    const inactivitySeconds = running
      ? 0
      : (Number.isFinite(lastSeenMs) ? Math.max(0, Math.round((nowMs - lastSeenMs) / 1000)) : null);

    connections.push({
      key,
      routerId,
      routerName,
      role: 'server_user',
      roleLabel: 'Binding OVPN Server',
      origin: 'static_binding',
      name: identifier,
      interfaceName: bName,
      status,
      online: running,
      disabled,
      service: 'ovpn',
      profile: 'static-binding',
      encoding: '',
      protocol: 'ovpn',
      mode: 'ip',
      callerId: String(b['client-address'] || logAct?.lastCallerId || persisted?.lastCallerId || '').trim(),
      remoteAddress: String(logAct?.lastAddress || persisted?.lastAddress || '').trim(),
      localAddress: String(ipByInterface.get(bName) || '').trim(),
      connectTo: '',
      port: null,
      uptime: String(b.uptime || ''),
      uptimeSeconds: b.uptime ? parseRouterOsDurationSeconds(b.uptime) : null,
      connectedSince: running ? (persisted?.connectedSince || nowIso) : null,
      lastConnectedAt,
      lastDisconnectedAt,
      lastSeenAt,
      lastConnectionSource,
      inactivitySeconds,
      lastDisconnectReason: String(logAct?.lastReason || persisted?.lastDisconnectReason || ''),
      comment: String(b.comment || iface?.comment || ''),
      rxBps: Number(iface?.rxBps) || 0,
      txBps: Number(iface?.txBps) || 0,
      rxBytes: Number(iface?.rxBytes ?? iface?.['rx-byte']) || 0,
      txBytes: Number(iface?.txBytes ?? iface?.['tx-byte']) || 0,
      linkDowns: Number(iface?.linkDowns ?? iface?.['link-downs']) || 0,
      totalSessions: Number(persisted?.totalSessions) || (running ? 1 : (lastSeenAt ? 1 : 0)),
      availabilityPct: persisted?.totalSamples > 0
        ? Math.round((persisted.onlineSamples / persisted.totalSamples) * 1000) / 10
        : (running ? 100 : (disabled ? null : 0)),
      firstSeenAt: persisted?.firstSeenAt || lastConnectedAt || nowIso,
    });
  }

  // 4. OVPN Client Interfaces (/interface/ovpn-client/print)
  for (const client of Array.isArray(ovpnClients) ? ovpnClients : []) {
    const name = String(client.name || '').trim();
    if (!name) continue;
    const key = buildConnectionKey(routerId, 'client_tunnel', name);
    const persisted = persistedHistoryMap instanceof Map ? persistedHistoryMap.get(key) : null;
    const logAct = logActivityMap instanceof Map ? logActivityMap.get(name.toLowerCase()) : null;
    const iface = ifaceByName.get(name) || null;
    const mon = clientMonitors instanceof Map ? clientMonitors.get(name) : null;

    const disabled = client.disabled === 'true' || Boolean(iface?.disabled);
    const monStatus = String(mon?.status || '').trim().toLowerCase();
    const online = !disabled && (
      client.running === 'true' ||
      Boolean(iface?.running) ||
      monStatus === 'connected'
    );
    const status = disabled ? 'disabled' : (online ? 'online' : 'offline');

    const uptime = String(mon?.uptime || client.uptime || '');
    const uptimeSeconds = uptime ? parseRouterOsDurationSeconds(uptime) : null;
    const connectedSince = online && uptimeSeconds !== null
      ? new Date(nowMs - uptimeSeconds * 1000).toISOString()
      : (online ? (persisted?.connectedSince || nowIso) : null);

    const ifaceLastUp = parseRouterOsTimestamp(iface?.['last-link-up-time'], nowDate);
    const ifaceLastDown = parseRouterOsTimestamp(iface?.['last-link-down-time'], nowDate);

    const lastConnectedAt = online
      ? maxIsoTimestamp(connectedSince, ifaceLastUp, logAct?.lastConnectedAt, persisted?.lastConnectedAt, nowIso)
      : maxIsoTimestamp(ifaceLastUp, logAct?.lastConnectedAt, persisted?.lastConnectedAt);

    const lastDisconnectedAt = maxIsoTimestamp(ifaceLastDown, logAct?.lastDisconnectedAt, persisted?.lastDisconnectedAt);
    const lastSeenAt = online
      ? nowIso
      : maxIsoTimestamp(lastConnectedAt, lastDisconnectedAt, persisted?.lastSeenAt);

    let lastConnectionSource = 'never';
    if (online) lastConnectionSource = 'live';
    else if (ifaceLastUp) lastConnectionSource = 'interface';
    else if (logAct?.lastConnectedAt || logAct?.lastDisconnectedAt) lastConnectionSource = 'router_log';
    else if (persisted?.lastSeenAt || persisted?.lastConnectedAt || persisted?.lastDisconnectedAt) lastConnectionSource = 'history_db';

    const lastSeenMs = lastSeenAt ? Date.parse(lastSeenAt) : NaN;
    const inactivitySeconds = online
      ? 0
      : (Number.isFinite(lastSeenMs) ? Math.max(0, Math.round((nowMs - lastSeenMs) / 1000)) : null);

    const connectTo = String(client['connect-to'] || '').trim();
    const port = client.port ? Number(client.port) || null : null;
    const localAddress = String(mon?.['local-address'] || ipByInterface.get(name) || '').trim();
    const remoteAddress = String(mon?.['remote-address'] || connectTo || '').trim();
    const encoding = String(mon?.encoding || client.cipher || persisted?.lastEncoding || '').trim();
    const lastDisconnectReason = String(
      (!online && monStatus && monStatus !== 'connected' ? monStatus : '') ||
      logAct?.lastReason ||
      persisted?.lastDisconnectReason ||
      ''
    ).trim();

    connections.push({
      key,
      routerId,
      routerName,
      role: 'client_tunnel',
      roleLabel: 'Túnel OVPN Client',
      origin: 'ovpn_client',
      name,
      interfaceName: name,
      status,
      online,
      disabled,
      service: 'ovpn-client',
      profile: String(client.profile || 'default'),
      encoding,
      protocol: String(client.protocol || 'tcp'),
      mode: String(client.mode || 'ip'),
      callerId: connectTo ? `${connectTo}${port ? `:${port}` : ''}` : '',
      remoteAddress,
      localAddress,
      connectTo,
      port,
      uptime,
      uptimeSeconds,
      connectedSince,
      lastConnectedAt,
      lastDisconnectedAt,
      lastSeenAt,
      lastConnectionSource,
      inactivitySeconds,
      lastDisconnectReason,
      comment: String(client.comment || iface?.comment || ''),
      rxBps: Number(iface?.rxBps) || 0,
      txBps: Number(iface?.txBps) || 0,
      rxBytes: Number(iface?.rxBytes ?? iface?.['rx-byte']) || 0,
      txBytes: Number(iface?.txBytes ?? iface?.['tx-byte']) || 0,
      linkDowns: Number(iface?.linkDowns ?? iface?.['link-downs']) || 0,
      totalSessions: Number(persisted?.totalSessions) || (online ? 1 : (lastSeenAt ? 1 : 0)),
      availabilityPct: persisted?.totalSamples > 0
        ? Math.round((persisted.onlineSamples / persisted.totalSamples) * 1000) / 10
        : (online ? 100 : (disabled ? null : 0)),
      firstSeenAt: persisted?.firstSeenAt || lastConnectedAt || nowIso,
    });
  }

  return connections;
}

function normalizeServerConfig(rawCfg) {
  if (!rawCfg || typeof rawCfg !== 'object') {
    return null;
  }
  return {
    enabled: rawCfg.enabled === 'true',
    port: Number(rawCfg.port) || 1194,
    mode: String(rawCfg.mode || 'ip'),
    protocol: String(rawCfg.protocol || 'tcp'),
    netmask: Number(rawCfg.netmask) || 24,
    defaultProfile: String(rawCfg['default-profile'] || 'default'),
    certificate: String(rawCfg.certificate || 'none'),
    requireClientCertificate: rawCfg['require-client-certificate'] === 'true',
    auth: String(rawCfg.auth || ''),
    cipher: String(rawCfg.cipher || ''),
  };
}

/**
 * Compute KPI totals, online vs offline comparison ratios, inactivity buckets, and audit highlights.
 */
function buildOvpnSummary(connections = [], rawServerConfig = null, nowMs = Date.now()) {
  const list = Array.isArray(connections) ? connections : [];
  let online = 0;
  let offline = 0;
  let disabled = 0;

  const serverUsers = { total: 0, online: 0, offline: 0, disabled: 0 };
  const clientTunnels = { total: 0, online: 0, offline: 0, disabled: 0 };
  const inactivityBuckets = {
    onlineNow: 0,
    under24h: 0,
    days1to7: 0,
    days7to30: 0,
    over30d: 0,
    never: 0,
  };
  const byProfile = {};
  const byEncoding = {};

  let totalRxBps = 0;
  let totalTxBps = 0;
  let totalRxBytes = 0;
  let totalTxBytes = 0;

  let longestUptime = null;
  let mostRecentDisconnect = null;
  let staleCount = 0;
  let neverConnectedCount = 0;

  for (const c of list) {
    if (c.status === 'online') online += 1;
    else if (c.status === 'disabled') disabled += 1;
    else offline += 1;

    const bucket = c.role === 'client_tunnel' ? clientTunnels : serverUsers;
    bucket.total += 1;
    if (c.status === 'online') bucket.online += 1;
    else if (c.status === 'disabled') bucket.disabled += 1;
    else bucket.offline += 1;

    totalRxBps += Number(c.rxBps) || 0;
    totalTxBps += Number(c.txBps) || 0;
    totalRxBytes += Number(c.rxBytes) || 0;
    totalTxBytes += Number(c.txBytes) || 0;

    const prof = c.profile || 'default';
    byProfile[prof] = (byProfile[prof] || 0) + 1;

    if (c.encoding) {
      byEncoding[c.encoding] = (byEncoding[c.encoding] || 0) + 1;
    }

    if (c.online) {
      inactivityBuckets.onlineNow += 1;
      if (
        c.uptimeSeconds !== null &&
        c.uptimeSeconds !== undefined &&
        (!longestUptime || c.uptimeSeconds > longestUptime.uptimeSeconds)
      ) {
        longestUptime = {
          key: c.key,
          name: c.name,
          routerName: c.routerName,
          uptime: c.uptime,
          uptimeSeconds: c.uptimeSeconds,
        };
      }
    } else {
      const inact = c.inactivitySeconds;
      if (inact === null || inact === undefined) {
        inactivityBuckets.never += 1;
        neverConnectedCount += 1;
      } else if (inact <= 86400) {
        inactivityBuckets.under24h += 1;
      } else if (inact <= 7 * 86400) {
        inactivityBuckets.days1to7 += 1;
      } else if (inact <= 30 * 86400) {
        inactivityBuckets.days7to30 += 1;
        staleCount += 1;
      } else {
        inactivityBuckets.over30d += 1;
        staleCount += 1;
      }

      if (c.lastDisconnectedAt || c.lastSeenAt) {
        const refIso = c.lastDisconnectedAt || c.lastSeenAt;
        const refMs = Date.parse(refIso);
        const curMs = mostRecentDisconnect ? Date.parse(mostRecentDisconnect.timestamp) : -Infinity;
        if (Number.isFinite(refMs) && refMs > curMs) {
          mostRecentDisconnect = {
            key: c.key,
            name: c.name,
            routerName: c.routerName,
            timestamp: refIso,
            reason: c.lastDisconnectReason || '',
          };
        }
      }
    }
  }

  const total = list.length;
  const enabledTotal = online + offline;
  const operationalPct = enabledTotal > 0 ? Math.round((online / enabledTotal) * 1000) / 10 : 0;
  const totalOnlinePct = total > 0 ? Math.round((online / total) * 1000) / 10 : 0;

  return {
    generatedAt: new Date(nowMs).toISOString(),
    total,
    online,
    offline,
    disabled,
    enabledTotal,
    operationalPct,
    totalOnlinePct,
    serverUsers,
    clientTunnels,
    totalRxBps,
    totalTxBps,
    totalRxBytes,
    totalTxBytes,
    inactivityBuckets,
    byProfile,
    byEncoding,
    highlights: {
      longestUptime,
      mostRecentDisconnect,
      staleCount,
      neverConnectedCount,
    },
    serverConfig: normalizeServerConfig(rawServerConfig),
  };
}

/**
 * Filter and sort OVPN connections and return Online vs Offline comparison groups.
 */
function filterAndCompareOvpn(connections = [], filters = {}, nowMs = Date.now()) {
  const role = typeof filters.role === 'string' ? filters.role.trim() : 'all';
  const status = typeof filters.status === 'string' ? filters.status.trim() : 'all';
  const inactivity = typeof filters.inactivity === 'string' ? filters.inactivity.trim() : 'all';
  const profile = typeof filters.profile === 'string' ? filters.profile.trim() : '';
  const search = typeof filters.search === 'string' ? filters.search.trim().toLowerCase() : '';
  const sort = typeof filters.sort === 'string' ? filters.sort.trim() : 'status_online';
  const includeAny = filters.includeAny === undefined ? true : String(filters.includeAny) !== 'false';

  const filtered = (Array.isArray(connections) ? connections : []).filter((c) => {
    if (!includeAny && c.role === 'server_user' && (c.service === 'any' || !c.service) && !c.online) {
      return false;
    }
    if (role && role !== 'all' && c.role !== role) return false;
    if (status && status !== 'all' && c.status !== status) return false;
    if (profile && profile !== 'all' && c.profile !== profile) return false;

    if (inactivity && inactivity !== 'all') {
      const s = c.inactivitySeconds;
      if (inactivity === 'online' && !c.online) return false;
      if (inactivity === 'under24h' && (c.online || s === null || s > 86400)) return false;
      if (inactivity === 'days1to7' && (c.online || s === null || s <= 86400 || s > 7 * 86400)) return false;
      if (inactivity === 'over7d' && (c.online || s === null || s <= 7 * 86400)) return false;
      if (inactivity === 'never' && (c.online || s !== null)) return false;
    }

    if (search) {
      const hay = [
        c.name,
        c.routerName,
        c.callerId,
        c.remoteAddress,
        c.localAddress,
        c.connectTo,
        c.profile,
        c.comment,
        c.interfaceName,
      ]
        .join(' ')
        .toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  const statusWeightOnlineFirst = { online: 0, offline: 1, disabled: 2 };
  const statusWeightOfflineFirst = { offline: 0, online: 1, disabled: 2 };

  const sorted = [...filtered].sort((a, b) => {
    if (sort === 'status_offline') {
      const d = (statusWeightOfflineFirst[a.status] ?? 9) - (statusWeightOfflineFirst[b.status] ?? 9);
      if (d !== 0) return d;
    } else if (sort === 'last_seen_desc') {
      const aMs = a.lastSeenAt ? Date.parse(a.lastSeenAt) : -1;
      const bMs = b.lastSeenAt ? Date.parse(b.lastSeenAt) : -1;
      if (bMs !== aMs) return bMs - aMs;
    } else if (sort === 'last_seen_asc') {
      const aMs = a.lastSeenAt ? Date.parse(a.lastSeenAt) : Number.MAX_SAFE_INTEGER;
      const bMs = b.lastSeenAt ? Date.parse(b.lastSeenAt) : Number.MAX_SAFE_INTEGER;
      if (aMs !== bMs) return aMs - bMs;
    } else if (sort === 'uptime_desc') {
      const d = (b.uptimeSeconds ?? -1) - (a.uptimeSeconds ?? -1);
      if (d !== 0) return d;
    } else if (sort === 'traffic_desc') {
      const aT = (a.rxBps || 0) + (a.txBps || 0);
      const bT = (b.rxBps || 0) + (b.txBps || 0);
      if (bT !== aT) return bT - aT;
      const aB = (a.rxBytes || 0) + (a.txBytes || 0);
      const bB = (b.rxBytes || 0) + (b.txBytes || 0);
      if (bB !== aB) return bB - aB;
    } else if (sort === 'name_asc') {
      return String(a.name || '').localeCompare(String(b.name || ''));
    } else {
      // status_online default
      const d = (statusWeightOnlineFirst[a.status] ?? 9) - (statusWeightOnlineFirst[b.status] ?? 9);
      if (d !== 0) return d;
    }
    return String(a.name || '').localeCompare(String(b.name || ''));
  });

  const online = sorted.filter((c) => c.status === 'online');
  const offline = sorted.filter((c) => c.status === 'offline');
  const disabled = sorted.filter((c) => c.status === 'disabled');

  return {
    all: sorted,
    online,
    offline,
    disabled,
    totalMatched: sorted.length,
    summary: buildOvpnSummary(sorted, null, nowMs),
  };
}

/**
 * Format a single CSV cell while neutralizing Excel/LibreOffice formula injection.
 */
function formatCsvCell(val) {
  let str = val === null || val === undefined ? '' : String(val);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

module.exports = {
  buildConnectionKey,
  parseRouterOsDurationSeconds,
  parseRouterOsTimestamp,
  parseOvpnLogs,
  reconcileOvpnConnections,
  normalizeServerConfig,
  buildOvpnSummary,
  filterAndCompareOvpn,
  formatCsvCell,
};
