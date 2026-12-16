// Main frontend entrypoint for MikroVigia OVPN (strict CSP ES Module)

import {
  escapeHtml,
  formatBytes,
  formatBps,
  formatDurationSeconds,
  formatRelativeTime,
  formatDateTime,
  apiFetch,
  showToast,
  applyDynamicWidths,
  eventBus,
} from './utils.js';
import { appState } from './state.js';
import { createDemoOvpnState } from './demo-data.js';
import { updateCharts } from './charts.js';
import { initModals } from './modals.js';

let ws = null;
let wsReconnectTimer = null;
let pollTimer = null;
let audioCtx = null;

function playDisconnectChime() {
  if (!appState.soundAlerts) return;
  try {
    const AudioCtor = globalThis.AudioContext || globalThis.webkitAudioContext;
    if (!AudioCtor) return;
    if (!audioCtx) audioCtx = new AudioCtor();
    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    osc.type = 'triangle';
    osc.frequency.setValueAtTime(520, audioCtx.currentTime);
    osc.frequency.exponentialRampToValueAtTime(280, audioCtx.currentTime + 0.25);
    gain.gain.setValueAtTime(0.08, audioCtx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + 0.28);
    osc.connect(gain);
    gain.connect(audioCtx.destination);
    osc.start();
    osc.stop(audioCtx.currentTime + 0.3);
  } catch (_) {}
}

function setWsStatus(state, text) {
  const el = document.getElementById('connectionStatus');
  if (!el) return;
  const dot = el.querySelector('.status-dot');
  const label = el.querySelector('.status-text');
  if (dot) {
    dot.className = 'status-dot';
    if (state === 'connected') dot.classList.add('connected');
    else if (state === 'error') dot.classList.add('error');
    else dot.classList.add('pulsing');
  }
  if (label) label.textContent = text;
}

function getSourceLabel(src) {
  const map = {
    live: 'Sesión viva',
    interface: 'Interfaz ROS',
    secret_logout: 'PPP Secret',
    router_log: 'Log RouterOS',
    history_db: 'Historial DB',
    never: 'Sin registro',
  };
  return map[src] || src || '--';
}

function getStatusBadgeHtml(conn) {
  if (conn.status === 'online') return '<span class="pill status-online">EN LÍNEA</span>';
  if (conn.status === 'disabled') return '<span class="pill status-disabled">DESHABILITADA</span>';
  return '<span class="pill status-offline">FUERA DE LÍNEA</span>';
}

function getRoleBadgeHtml(conn) {
  if (conn.role === 'client_tunnel') {
    return '<span class="pill role-pill-client">Túnel Client</span>';
  }
  return '<span class="pill role-pill-server">Usuario Server</span>';
}

function filterConnectionsClient(connections, filters) {
  const f = filters || appState.filters;
  const search = String(f.search || '').trim().toLowerCase();
  const filtered = (Array.isArray(connections) ? connections : []).filter((c) => {
    if (!f.includeAny && c.role === 'server_user' && (c.service === 'any' || !c.service) && !c.online) {
      return false;
    }
    if (f.role && f.role !== 'all' && c.role !== f.role) return false;
    if (f.status && f.status !== 'all' && c.status !== f.status) return false;
    if (f.inactivity && f.inactivity !== 'all') {
      const s = c.inactivitySeconds;
      if (f.inactivity === 'online' && !c.online) return false;
      if (f.inactivity === 'under24h' && (c.online || s === null || s > 86400)) return false;
      if (f.inactivity === 'days1to7' && (c.online || s === null || s <= 86400 || s > 7 * 86400)) return false;
      if (f.inactivity === 'over7d' && (c.online || s === null || s <= 7 * 86400)) return false;
      if (f.inactivity === 'never' && (c.online || s !== null)) return false;
    }
    if (search) {
      const hay = `${c.name} ${c.routerName} ${c.callerId} ${c.remoteAddress} ${c.localAddress} ${c.connectTo} ${c.profile} ${c.comment} ${c.interfaceName}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  const sort = f.sort || 'status_online';
  const wOn = { online: 0, offline: 1, disabled: 2 };
  const wOff = { offline: 0, online: 1, disabled: 2 };

  return [...filtered].sort((a, b) => {
    if (sort === 'status_offline') {
      const d = (wOff[a.status] ?? 9) - (wOff[b.status] ?? 9);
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
      const d = ((b.rxBps || 0) + (b.txBps || 0)) - ((a.rxBps || 0) + (a.txBps || 0));
      if (d !== 0) return d;
    } else if (sort === 'name_asc') {
      return String(a.name || '').localeCompare(String(b.name || ''));
    } else {
      const d = (wOn[a.status] ?? 9) - (wOn[b.status] ?? 9);
      if (d !== 0) return d;
    }
    return String(a.name || '').localeCompare(String(b.name || ''));
  });
}

function renderRouterSelector() {
  const sel = document.getElementById('routerSelector');
  const dot = document.getElementById('apiStatusDot');
  const banner = document.getElementById('apiStatusBanner');
  if (!sel) return;

  const routers = appState.routers || [];
  const options = [];
  const onlineCount = routers.filter((r) => r.status === 'connected').length;

  if (routers.length >= 2) {
    options.push(`<option value="all">🌐 Flota (${onlineCount}/${routers.length} online)</option>`);
  }
  if (routers.length === 0) {
    options.push('<option value="default">API: Sin configurar</option>');
  } else {
    for (const r of routers) {
      const icon = r.status === 'connected' ? '🟢' : r.status === 'error' ? '🔴' : r.status === 'paused' ? '⏸️' : '⚪';
      options.push(`<option value="${escapeHtml(r.id)}">${icon} ${escapeHtml(r.displayName)} (${r.ovpnOnline || 0}/${r.ovpnTotal || 0})</option>`);
    }
  }
  sel.innerHTML = options.join('');

  const valid = new Set(Array.from(sel.options).map((o) => o.value));
  if (valid.has(appState.activeRouterId)) {
    sel.value = appState.activeRouterId;
  } else if (routers.length > 0) {
    appState.activeRouterId = appState.defaultRouterId || routers[0].id;
    sel.value = appState.activeRouterId;
  } else {
    appState.activeRouterId = 'default';
    sel.value = 'default';
  }

  if (dot) {
    dot.className = 'api-dot';
    if (sel.value === 'all') {
      if (onlineCount > 0) dot.classList.add('connected');
      else if (routers.some((r) => r.status === 'error')) dot.classList.add('error');
      if (banner) banner.title = `Flota: ${onlineCount}/${routers.length} routers conectados`;
    } else {
      const active = routers.find((r) => r.id === sel.value);
      if (active?.status === 'connected') {
        dot.classList.add('connected');
        if (banner) banner.title = `${active.displayName} · OVPN ${active.ovpnOnline}/${active.ovpnTotal} online`;
      } else if (active?.status === 'error') {
        dot.classList.add('error');
        if (banner) banner.title = active.lastError || 'Error de conexión';
      }
    }
  }

  renderFleetCards();
}

function renderFleetCards() {
  const section = document.getElementById('fleetOverviewSection');
  const grid = document.getElementById('fleetCardsGrid');
  const badge = document.getElementById('fleetSummaryBadge');
  if (!section || !grid) return;

  const routers = appState.routers || [];
  if (routers.length < 2) {
    section.classList.add('hidden');
    return;
  }

  section.classList.remove('hidden');
  const onlineCount = routers.filter((r) => r.status === 'connected').length;
  if (badge) badge.textContent = `${onlineCount}/${routers.length} online`;

  grid.innerHTML = routers.map((r) => {
    const activeCls = appState.activeRouterId === r.id ? ' active' : '';
    const pillCls = r.status === 'connected' ? 'status-online' : (r.status === 'error' ? 'status-offline' : 'status-disabled');
    return `
      <div class="fleet-card${activeCls}" data-select-router="${escapeHtml(r.id)}">
        <div class="fleet-card-top">
          <strong>${escapeHtml(r.displayName)}</strong>
          <span class="pill ${pillCls}">${escapeHtml(r.status)}</span>
        </div>
        <div class="fleet-card-stats">
          <span>OVPN: <strong>${r.ovpnOnline || 0}</strong>/${r.ovpnTotal || 0}</span>
          <span class="mono">${escapeHtml(formatBps((r.ovpnRxBps || 0) + (r.ovpnTxBps || 0)))}</span>
        </div>
      </div>
    `;
  }).join('');
}

function renderOverview() {
  const snap = appState.snapshot;
  if (!snap) return;
  const summary = snap.ovpnSummary || {};
  const conns = Array.isArray(snap.ovpnConnections) ? snap.ovpnConnections : [];

  // Welcome card visibility (admin only)
  const welcomeCard = document.getElementById('welcomeCard');
  if (welcomeCard) {
    const dismissed = localStorage.getItem('mikrovigia_ovpn_welcome_dismissed') === 'true';
    const hasData = snap.status === 'connected' || conns.length > 0 || appState.demoMode;
    if (!isAdminUser() || dismissed || hasData) welcomeCard.classList.add('hidden');
    else welcomeCard.classList.remove('hidden');
  }

  // Tab badges
  const bOn = document.getElementById('tabBadgeOnline');
  const bTot = document.getElementById('tabBadgeTotal');
  const bOff = document.getElementById('tabBadgeOffline');
  const bEv = document.getElementById('tabBadgeEvents');
  if (bOn) bOn.textContent = String(summary.online || 0);
  if (bTot) bTot.textContent = String(summary.total || 0);
  if (bOff) bOff.textContent = String((summary.offline || 0) + (summary.disabled || 0));
  if (bEv) bEv.textContent = String((appState.events || []).length);

  // Server status bar
  const srvId = document.getElementById('srvIdentity');
  const srvEn = document.getElementById('srvEnabled');
  const srvPP = document.getElementById('srvPortProto');
  const srvCA = document.getElementById('srvCertAuth');
  const srvCM = document.getElementById('srvCpuMem');
  const srvLU = document.getElementById('srvLastUpdated');

  if (srvId) srvId.textContent = `${snap.routerName || snap.routerIdentity || '--'}${snap.system?.version ? ` (v${snap.system.version})` : ''}`;
  const srv = snap.ovpnServerConfig;
  if (srvEn) {
    if (!srv) srvEn.textContent = snap.mode === 'fleet' ? 'Vista Flota' : '--';
    else srvEn.innerHTML = srv.enabled
      ? '<span class="text-success">Activo</span>'
      : '<span class="text-danger">Deshabilitado</span>';
  }
  if (srvPP) srvPP.textContent = srv ? `${srv.port} / ${srv.protocol.toUpperCase()} (${srv.mode})` : '--';
  if (srvCA) srvCA.textContent = srv ? `${srv.certificate || 'none'} · ${srv.auth || '--'}` : '--';
  if (srvCM) {
    const cpu = snap.system?.['cpu-load'] !== undefined ? `${snap.system['cpu-load']}%` : '--';
    const totMem = Number(snap.system?.['total-memory']) || 0;
    const freeMem = Number(snap.system?.['free-memory']) || 0;
    const memPct = totMem > 0 ? `${Math.round(((totMem - freeMem) / totMem) * 100)}%` : '--';
    srvCM.textContent = `CPU ${cpu} · RAM ${memPct}`;
  }
  if (srvLU) {
    srvLU.textContent = snap.lastUpdated ? `${formatRelativeTime(snap.lastUpdated)} (${formatDateTime(snap.lastUpdated).split(', ').pop()})` : 'Sin sondeo';
  }

  // KPIs
  const su = summary.serverUsers || { total: 0, online: 0, offline: 0 };
  const ct = summary.clientTunnels || { total: 0, online: 0, offline: 0 };
  const totalEl = document.getElementById('kpiTotal');
  const totalSubEl = document.getElementById('kpiTotalBreakdown');
  const onEl = document.getElementById('kpiOnline');
  const onSubEl = document.getElementById('kpiOperationalPct');
  const offEl = document.getElementById('kpiOffline');
  const offSubEl = document.getElementById('kpiOfflineBreakdown');
  const disEl = document.getElementById('kpiDisabled');
  const trafEl = document.getElementById('kpiTraffic');
  const trafSubEl = document.getElementById('kpiTrafficSplit');
  const staleEl = document.getElementById('kpiStale');
  const neverEl = document.getElementById('kpiNeverCount');

  if (totalEl) totalEl.textContent = String(summary.total || 0);
  if (totalSubEl) totalSubEl.textContent = `${su.total} server · ${ct.total} client`;
  if (onEl) onEl.textContent = String(summary.online || 0);
  if (onSubEl) onSubEl.textContent = `${summary.operationalPct ?? 0}% de habilitadas`;
  if (offEl) offEl.textContent = String(summary.offline || 0);
  if (offSubEl) offSubEl.textContent = `${su.offline} server · ${ct.offline} client`;
  if (disEl) disEl.textContent = String(summary.disabled || 0);
  if (trafEl) trafEl.textContent = formatBps((summary.totalRxBps || 0) + (summary.totalTxBps || 0));
  if (trafSubEl) trafSubEl.textContent = `↓ ${formatBps(summary.totalRxBps || 0)} · ↑ ${formatBps(summary.totalTxBps || 0)}`;
  if (staleEl) staleEl.textContent = String(summary.highlights?.staleCount || 0);
  if (neverEl) neverEl.textContent = `${summary.highlights?.neverConnectedCount || 0} nunca conectadas`;

  // Charts
  const pts = appState.metricsPoints.length > 0 ? appState.metricsPoints : (snap.recentMetrics || []);
  updateCharts(pts, summary);

  // Operational Live Table (Online only)
  const tbody = document.getElementById('operationalTableBody');
  if (!tbody) return;
  const onlineConns = conns
    .filter((c) => c.status === 'online')
    .sort((a, b) => ((b.rxBps || 0) + (b.txBps || 0)) - ((a.rxBps || 0) + (a.txBps || 0)));

  if (onlineConns.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No hay conexiones OpenVPN activas en este momento.</td></tr>';
    return;
  }

  tbody.innerHTML = onlineConns.map((c) => `
    <tr class="clickable-row" data-open-conn="${escapeHtml(c.key)}">
      <td>
        <strong>${escapeHtml(c.name)}</strong>
        ${c.comment ? `<div class="text-muted">${escapeHtml(c.comment)}</div>` : ''}
      </td>
      <td>${getRoleBadgeHtml(c)}</td>
      <td>${escapeHtml(c.routerName)}</td>
      <td class="mono">${escapeHtml(c.callerId || c.connectTo || '--')}</td>
      <td class="mono">${escapeHtml(c.remoteAddress || '--')}</td>
      <td class="mono">${escapeHtml(c.encoding || '--')}</td>
      <td class="mono text-success">${escapeHtml(c.uptime || 'Activo')}</td>
      <td class="mono">↓ ${escapeHtml(formatBps(c.rxBps))} / ↑ ${escapeHtml(formatBps(c.txBps))}</td>
    </tr>
  `).join('');
}

function renderSideBySideDiff(allConnections) {
  const tray = document.getElementById('sideBySideTray');
  const countEl = document.getElementById('selectedCompareCount');
  const wrap = document.getElementById('sideBySideDiffWrap');
  if (!tray || !wrap) return;

  const selectedSet = new Set(appState.selectedCompareKeys);
  const selected = allConnections.filter((c) => selectedSet.has(c.key)).slice(0, 4);

  if (countEl) countEl.textContent = String(selected.length);
  if (selected.length === 0) {
    tray.classList.add('hidden');
    wrap.innerHTML = '';
    return;
  }
  tray.classList.remove('hidden');

  const rows = [
    { label: 'Estado', fn: (c) => getStatusBadgeHtml(c) },
    { label: 'Tipo', fn: (c) => escapeHtml(c.roleLabel) },
    { label: 'Router', fn: (c) => escapeHtml(c.routerName) },
    { label: 'Perfil / Servicio', fn: (c) => `<span class="mono">${escapeHtml(c.profile)} (${escapeHtml(c.service)})</span>` },
    { label: 'IP Cliente / Destino', fn: (c) => `<span class="mono">${escapeHtml(c.callerId || c.connectTo || '--')}</span>` },
    { label: 'IP Túnel Remota', fn: (c) => `<span class="mono">${escapeHtml(c.remoteAddress || '--')}</span>` },
    { label: 'Uptime Actual', fn: (c) => `<span class="mono">${escapeHtml(c.uptime || '--')}</span>` },
    { label: 'Última Conexión', fn: (c) => `${escapeHtml(formatDateTime(c.lastConnectedAt))} <small class="text-muted">(${escapeHtml(formatRelativeTime(c.lastConnectedAt))})</small>` },
    { label: 'Última Desconexión', fn: (c) => escapeHtml(formatDateTime(c.lastDisconnectedAt)) },
    { label: 'Tiempo Inactivo', fn: (c) => c.online ? '<span class="text-success">En línea ahora</span>' : escapeHtml(formatDurationSeconds(c.inactivitySeconds)) },
    { label: 'Motivo Desconexión', fn: (c) => escapeHtml(c.lastDisconnectReason || '--') },
    { label: 'Tráfico Actual', fn: (c) => `<span class="mono">↓ ${escapeHtml(formatBps(c.rxBps))} / ↑ ${escapeHtml(formatBps(c.txBps))}</span>` },
    { label: 'Sesiones / Disponibilidad', fn: (c) => `${c.totalSessions ?? 0} sesiones · ${c.availabilityPct !== null ? `${c.availabilityPct}%` : '--'}` },
  ];

  wrap.innerHTML = `
    <table class="data-table">
      <thead>
        <tr>
          <th>Atributo</th>
          ${selected.map((c) => `<th>${escapeHtml(c.name)}</th>`).join('')}
        </tr>
      </thead>
      <tbody>
        ${rows.map((r) => `
          <tr>
            <td><strong>${escapeHtml(r.label)}</strong></td>
            ${selected.map((c) => `<td>${r.fn(c)}</td>`).join('')}
          </tr>
        `).join('')}
      </tbody>
    </table>
  `;
}

function renderCompareTab() {
  const snap = appState.snapshot;
  if (!snap) return;
  const allConns = Array.isArray(snap.ovpnConnections) ? snap.ovpnConnections : [];
  const filtered = filterConnectionsClient(allConns, appState.filters);

  const online = filtered.filter((c) => c.status === 'online');
  const offlineOrDisabled = filtered.filter((c) => c.status !== 'online');
  const offlineCount = filtered.filter((c) => c.status === 'offline').length;
  const disabledCount = filtered.filter((c) => c.status === 'disabled').length;
  const total = filtered.length || 1;

  const pctOn = Math.round((online.length / total) * 100);
  const pctOff = Math.round((offlineCount / total) * 100);
  const pctDis = Math.max(0, 100 - pctOn - pctOff);

  const chipOn = document.getElementById('cmpChipOnline');
  const chipOff = document.getElementById('cmpChipOffline');
  const chipDis = document.getElementById('cmpChipDisabled');
  if (chipOn) chipOn.textContent = `${online.length} En Línea (${filtered.length ? pctOn : 0}%)`;
  if (chipOff) chipOff.textContent = `${offlineCount} Fuera de Línea (${filtered.length ? pctOff : 0}%)`;
  if (chipDis) chipDis.textContent = `${disabledCount} Deshabilitadas`;

  const segOn = document.getElementById('segBarOnline');
  const segOff = document.getElementById('segBarOffline');
  const segDis = document.getElementById('segBarDisabled');
  if (segOn) segOn.setAttribute('data-pct', String(filtered.length ? pctOn : 0));
  if (segOff) segOff.setAttribute('data-pct', String(filtered.length ? pctOff : 0));
  if (segDis) segDis.setAttribute('data-pct', String(filtered.length ? pctDis : 0));
  applyDynamicWidths(document.getElementById('panel-compare'));

  renderSideBySideDiff(allConns);

  const splitWrap = document.getElementById('compareSplitContainer');
  const tableWrap = document.getElementById('compareTableContainer');
  const btnSplit = document.getElementById('btnViewSplit');
  const btnTable = document.getElementById('btnViewTable');

  if (appState.compareViewMode === 'split') {
    if (splitWrap) splitWrap.classList.remove('hidden');
    if (tableWrap) tableWrap.classList.add('hidden');
    if (btnSplit) btnSplit.classList.add('active');
    if (btnTable) btnTable.classList.remove('active');
  } else {
    if (splitWrap) splitWrap.classList.add('hidden');
    if (tableWrap) tableWrap.classList.remove('hidden');
    if (btnSplit) btnSplit.classList.remove('active');
    if (btnTable) btnTable.classList.add('active');
  }

  const selectedSet = new Set(appState.selectedCompareKeys);
  const renderCard = (c) => {
    const isSel = selectedSet.has(c.key);
    const lastConnTxt = c.online
      ? `Conectado ${formatRelativeTime(c.connectedSince || c.lastConnectedAt)}`
      : `${formatDateTime(c.lastConnectedAt)} (${formatRelativeTime(c.lastConnectedAt)})`;

    return `
      <div class="ovpn-conn-card${isSel ? ' selected-cmp' : ''}">
        <div class="conn-card-top">
          <div class="conn-card-title">
            <button type="button" class="conn-name-btn" data-open-conn="${escapeHtml(c.key)}">${escapeHtml(c.name)}</button>
            ${getRoleBadgeHtml(c)}
            ${getStatusBadgeHtml(c)}
          </div>
          <label class="cmp-check-label">
            <input type="checkbox" data-toggle-compare="${escapeHtml(c.key)}" ${isSel ? 'checked' : ''} />
            <span>Comparar</span>
          </label>
        </div>
        <div class="conn-card-meta">
          <div>Router: <strong>${escapeHtml(c.routerName)}</strong></div>
          <div>Perfil: <strong class="mono">${escapeHtml(c.profile)}</strong></div>
          <div>IP Origen/Dest: <strong class="mono">${escapeHtml(c.callerId || c.connectTo || '--')}</strong></div>
          <div>IP Túnel: <strong class="mono">${escapeHtml(c.remoteAddress || '--')}</strong></div>
          <div>${c.online ? 'Uptime:' : 'Última conexión:'} <strong>${c.online ? escapeHtml(c.uptime || 'Activo') : escapeHtml(lastConnTxt)}</strong></div>
          <div>${c.online ? 'Tráfico:' : 'Inactivo / Motivo:'} <strong>${c.online ? `↓ ${escapeHtml(formatBps(c.rxBps))} / ↑ ${escapeHtml(formatBps(c.txBps))}` : escapeHtml(c.lastDisconnectReason || formatDurationSeconds(c.inactivitySeconds))}</strong></div>
        </div>
        <div class="conn-card-footer">
          <span>Fuente: <span class="src-badge">${escapeHtml(getSourceLabel(c.lastConnectionSource))}</span></span>
          <span>Disp: <strong>${c.availabilityPct !== null ? `${c.availabilityPct}%` : '--'}</strong> (${c.totalSessions ?? 0} ses.)</span>
        </div>
      </div>
    `;
  };

  const splitOnCount = document.getElementById('splitOnlineCount');
  const splitOffCount = document.getElementById('splitOfflineCount');
  const splitOnList = document.getElementById('splitOnlineList');
  const splitOffList = document.getElementById('splitOfflineList');

  if (splitOnCount) splitOnCount.textContent = String(online.length);
  if (splitOffCount) splitOffCount.textContent = String(offlineOrDisabled.length);
  if (splitOnList) {
    splitOnList.innerHTML = online.length > 0
      ? online.map(renderCard).join('')
      : '<div class="empty-inline">Ninguna conexión en línea coincide con los filtros actuales.</div>';
  }
  if (splitOffList) {
    splitOffList.innerHTML = offlineOrDisabled.length > 0
      ? offlineOrDisabled.map(renderCard).join('')
      : '<div class="empty-inline">Todas las conexiones filtradas están en línea.</div>';
  }

  // Unified Table
  const tbody = document.getElementById('compareTableBody');
  if (tbody) {
    if (filtered.length === 0) {
      tbody.innerHTML = '<tr><td colspan="11" class="empty-cell">No hay conexiones que coincidan con los filtros.</td></tr>';
    } else {
      tbody.innerHTML = filtered.map((c) => {
        const isSel = selectedSet.has(c.key);
        return `
          <tr>
            <td><input type="checkbox" data-toggle-compare="${escapeHtml(c.key)}" ${isSel ? 'checked' : ''} aria-label="Seleccionar ${escapeHtml(c.name)}" /></td>
            <td><button type="button" class="conn-name-btn" data-open-conn="${escapeHtml(c.key)}">${escapeHtml(c.name)}</button></td>
            <td>${getRoleBadgeHtml(c)}</td>
            <td>${getStatusBadgeHtml(c)}</td>
            <td class="mono">${escapeHtml(c.profile)}</td>
            <td class="mono">${escapeHtml(c.callerId || c.connectTo || '--')}</td>
            <td class="mono">${escapeHtml(c.remoteAddress || '--')}</td>
            <td class="mono">${c.online ? escapeHtml(c.uptime || 'Activo') : '--'}</td>
            <td>${escapeHtml(formatDateTime(c.lastConnectedAt))} <div class="text-muted">${escapeHtml(formatRelativeTime(c.lastConnectedAt))}</div></td>
            <td class="mono">${c.online ? `↓ ${escapeHtml(formatBps(c.rxBps))} / ↑ ${escapeHtml(formatBps(c.txBps))}` : '--'}</td>
            <td>${c.availabilityPct !== null ? `${c.availabilityPct}%` : '--'}</td>
          </tr>
        `;
      }).join('');
    }
  }
}

function renderAuditTab() {
  const snap = appState.snapshot;
  if (!snap) return;
  const summary = snap.ovpnSummary || {};
  const hl = summary.highlights || {};

  const hlLongestName = document.getElementById('hlLongestName');
  const hlLongestMeta = document.getElementById('hlLongestMeta');
  const hlRecentName = document.getElementById('hlRecentName');
  const hlRecentMeta = document.getElementById('hlRecentMeta');
  const hlStaleCount = document.getElementById('hlStaleCount');
  const hlNeverCount = document.getElementById('hlNeverCount');

  if (hlLongestName) hlLongestName.textContent = hl.longestUptime ? hl.longestUptime.name : '--';
  if (hlLongestMeta) {
    hlLongestMeta.textContent = hl.longestUptime
      ? `${hl.longestUptime.uptime} (${hl.longestUptime.routerName})`
      : 'Sin sesiones activas';
  }
  if (hlRecentName) hlRecentName.textContent = hl.mostRecentDisconnect ? hl.mostRecentDisconnect.name : '--';
  if (hlRecentMeta) {
    hlRecentMeta.textContent = hl.mostRecentDisconnect
      ? `${formatRelativeTime(hl.mostRecentDisconnect.timestamp)} · ${hl.mostRecentDisconnect.reason || 'Desconexión'}`
      : 'Sin desconexiones recientes';
  }
  if (hlStaleCount) hlStaleCount.textContent = `${hl.staleCount || 0} conexiones`;
  if (hlNeverCount) hlNeverCount.textContent = `${hl.neverConnectedCount || 0} conexiones`;

  const auditFilter = document.getElementById('auditFilterSelect')?.value || 'all';
  const conns = Array.isArray(snap.ovpnConnections) ? snap.ovpnConnections : [];
  const filtered = conns
    .filter((c) => {
      if (auditFilter === 'offline') return c.status === 'offline';
      if (auditFilter === 'over7d') return !c.online && c.inactivitySeconds !== null && c.inactivitySeconds > 7 * 86400;
      if (auditFilter === 'never') return !c.online && c.inactivitySeconds === null;
      return true;
    })
    .sort((a, b) => {
      const aMs = a.lastSeenAt ? Date.parse(a.lastSeenAt) : -1;
      const bMs = b.lastSeenAt ? Date.parse(b.lastSeenAt) : -1;
      return bMs - aMs;
    });

  const tbody = document.getElementById('auditTableBody');
  if (!tbody) return;
  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="9" class="empty-cell">No hay registros para el filtro seleccionado.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.map((c) => `
    <tr class="clickable-row" data-open-conn="${escapeHtml(c.key)}">
      <td>
        <strong>${escapeHtml(c.name)}</strong>
        <div class="text-muted">${escapeHtml(c.roleLabel)} · ${escapeHtml(c.routerName)}</div>
      </td>
      <td>${getStatusBadgeHtml(c)}</td>
      <td>
        ${escapeHtml(formatDateTime(c.lastConnectedAt))}
        <div class="text-muted">${escapeHtml(formatRelativeTime(c.lastConnectedAt))}</div>
      </td>
      <td>${escapeHtml(formatDateTime(c.lastDisconnectedAt))}</td>
      <td class="mono">${c.online ? '<span class="text-success">En línea</span>' : escapeHtml(formatDurationSeconds(c.inactivitySeconds))}</td>
      <td><span class="src-badge">${escapeHtml(getSourceLabel(c.lastConnectionSource))}</span></td>
      <td class="mono">${escapeHtml(c.callerId || c.connectTo || '--')}</td>
      <td>${escapeHtml(c.lastDisconnectReason || '--')}</td>
      <td>${c.totalSessions ?? 0} ses. · <strong>${c.availabilityPct !== null ? `${c.availabilityPct}%` : '--'}</strong></td>
    </tr>
  `).join('');
}

function renderEventsTab() {
  const tbody = document.getElementById('eventsTableBody');
  if (!tbody) return;

  const typeFilter = appState.eventFilters.type || 'all';
  const search = String(appState.eventFilters.search || '').trim().toLowerCase();

  const filtered = (appState.events || []).filter((ev) => {
    if (appState.activeRouterId && appState.activeRouterId !== 'all' && appState.activeRouterId !== 'demo') {
      if (ev.routerId && ev.routerId !== appState.activeRouterId) return false;
    }
    if (typeFilter !== 'all' && ev.eventType !== typeFilter) return false;
    if (search) {
      const hay = `${ev.name || ''} ${ev.message || ''} ${ev.callerId || ''} ${ev.address || ''} ${ev.reason || ''}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No hay eventos OVPN que coincidan con el filtro.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.slice(0, 200).map((ev) => `
    <tr>
      <td class="mono">${escapeHtml(formatDateTime(ev.timestamp))}</td>
      <td>${escapeHtml(ev.routerName || ev.routerId || '--')}</td>
      <td><span class="pill ev-pill-${escapeHtml(ev.eventType)}">${escapeHtml(ev.eventType)}</span></td>
      <td><strong>${escapeHtml(ev.name || '--')}</strong></td>
      <td class="mono">${escapeHtml(ev.callerId || ev.address || '--')}</td>
      <td>${escapeHtml(ev.message || ev.reason || '--')}</td>
      <td><span class="src-badge">${escapeHtml(ev.source || 'api')}</span></td>
    </tr>
  `).join('');
}

function resolveCardLabelFrontend(conn, field = 'name') {
  if (!conn) return '';
  if (!field && conn.displayLabel) return conn.displayLabel;
  const name = String(conn.name || '').trim();
  const comment = String(conn.comment || '').trim();
  if (field === 'comment') return comment || name;
  if (field === 'name_comment') return comment ? `${name} — ${comment}` : name;
  if (field === 'profile') return conn.profile ? `${conn.profile} · ${name}` : name;
  if (field === 'interfaceName') return String(conn.interfaceName || '').trim() || name;
  if (field === 'router_name') return `${conn.routerName || conn.routerId || ''} · ${name}`.replace(/^\s*·\s*/, '');
  return conn.displayLabel || name;
}

function isAdminUser() {
  return appState.currentUser?.role === 'admin';
}

function getUserVisibility() {
  if (appState.viewerPreviewMode && isAdminUser()) {
    return { showOvpnIp: true };
  }
  return appState.currentUser?.visibility || {};
}

function isStatusOnlyViewer() {
  if (appState.viewerPreviewMode && isAdminUser()) return true;
  if (isAdminUser()) return false;
  const vis = getUserVisibility();
  return !vis.showCharts && !vis.showCompareTab && !vis.showAuditTab && !vis.showEventsTab;
}

function applyRbacUi() {
  const user = appState.currentUser;
  const admin = isAdminUser();
  const vis = getUserVisibility();
  const statusOnly = isStatusOnlyViewer();

  const badge = document.getElementById('currentUserBadge');
  const nameEl = document.getElementById('currentUserName');
  const rolePill = document.getElementById('currentUserRolePill');
  if (badge && user) {
    badge.classList.remove('hidden');
    if (nameEl) nameEl.textContent = user.displayName || user.username || '--';
    if (rolePill) {
      rolePill.textContent = admin ? 'Admin' : 'Solo Lectura';
      rolePill.className = `pill ${admin ? 'pill-admin' : 'pill-viewer'}`;
    }
  } else if (badge) {
    badge.classList.add('hidden');
  }

  document.querySelectorAll('.admin-only').forEach((el) => {
    el.classList.toggle('hidden', !admin);
  });
  document.getElementById('btnManageRouters')?.classList.toggle('hidden', !admin);
  document.getElementById('btnQuickGuide')?.classList.toggle('hidden', !admin);
  document.getElementById('btnFleetAddRouter')?.classList.toggle('hidden', !admin);

  const canCsv = admin || Boolean(vis.allowExportCsv);
  document.getElementById('btnExportCsv')?.classList.toggle('hidden', !canCsv);
  document.getElementById('btnExportCsvMenu')?.classList.toggle('hidden', !canCsv);

  const previewBanner = document.getElementById('viewerPreviewBanner');
  if (previewBanner) {
    previewBanner.classList.toggle('hidden', !(admin && appState.viewerPreviewMode));
  }

  const tabsBar = document.getElementById('mainTabsBar');
  const viewerSec = document.getElementById('viewerStatusSection');
  const panels = document.querySelectorAll('.tab-panel');

  if (statusOnly) {
    tabsBar?.classList.add('hidden');
    panels.forEach((p) => p.classList.remove('active'));
    viewerSec?.classList.remove('hidden');
  } else {
    viewerSec?.classList.add('hidden');
    tabsBar?.classList.remove('hidden');

    const tabPerms = {
      overview: true,
      compare: admin || Boolean(vis.showCompareTab),
      audit: admin || Boolean(vis.showAuditTab),
      events: admin || Boolean(vis.showEventsTab),
    };
    document.querySelectorAll('.main-tab').forEach((btn) => {
      const t = btn.getAttribute('data-tab');
      btn.classList.toggle('hidden', !tabPerms[t]);
    });
    if (!tabPerms[appState.activeTab]) {
      switchTab('overview');
    } else {
      switchTab(appState.activeTab);
    }

    document.getElementById('ovpnServerStatusBar')?.classList.toggle('hidden', !admin);
    document.querySelector('#panel-overview .charts-grid')?.classList.toggle('hidden', !admin && !vis.showCharts);
    document.getElementById('btnGoToCompare')?.classList.toggle('hidden', !tabPerms.compare);
  }
}

function renderViewerStatusSection() {
  const sec = document.getElementById('viewerStatusSection');
  if (!sec || sec.classList.contains('hidden')) return;
  const snap = appState.snapshot;
  if (!snap) return;

  const vis = getUserVisibility();
  const conns = Array.isArray(snap.ovpnConnections) ? snap.ovpnConnections : [];
  const summary = snap.ovpnSummary || {};

  const kTot = document.getElementById('viewerKpiTotal');
  const kOn = document.getElementById('viewerKpiOnline');
  const kOff = document.getElementById('viewerKpiOffline');
  const kDis = document.getElementById('viewerKpiDisabled');
  if (kTot) kTot.textContent = String(summary.total ?? conns.length);
  if (kOn) kOn.textContent = String(summary.online ?? conns.filter((c) => c.status === 'online').length);
  if (kOff) kOff.textContent = String(summary.offline ?? conns.filter((c) => c.status === 'offline').length);
  if (kDis) kDis.textContent = String(summary.disabled ?? conns.filter((c) => c.status === 'disabled').length);

  const rulesTxt = (appState.currentUser?.matchedRuleNames || []).join(', ');
  const subEl = document.getElementById('viewerPolicySubtitle');
  if (subEl) {
    if (appState.viewerPreviewMode && isAdminUser()) {
      subEl.textContent = 'Vista previa de solo visualización (tarjetas de estado + IP OVPN asignada)';
    } else {
      subEl.textContent = rulesTxt
        ? `Acceso concedido por: ${rulesTxt}`
        : 'Vista de estado asignada por tu grupo de Active Directory';
    }
  }

  const activeField = (appState.viewerPreviewMode && isAdminUser())
    ? (appState.viewerPreviewField || 'name')
    : (snap.cardTitleField || appState.currentUser?.cardTitleField || 'name');

  const getConnTitle = (c) => {
    if (appState.viewerPreviewMode && isAdminUser()) {
      return resolveCardLabelFrontend(c, activeField);
    }
    return c.displayLabel || resolveCardLabelFrontend(c, activeField);
  };
  const getConnOvpnIp = (c) => {
    if (c.ovpnIp !== undefined) return c.ovpnIp;
    return c.role === 'client_tunnel'
      ? (c.localAddress || c.remoteAddress || '')
      : (c.remoteAddress || '');
  };

  const search = String(appState.viewerFilters.search || '').trim().toLowerCase();
  const stFilter = appState.viewerFilters.status || 'all';
  const filtered = conns.filter((c) => {
    if (stFilter !== 'all' && c.status !== stFilter) return false;
    if (search) {
      const title = getConnTitle(c);
      const ip = getConnOvpnIp(c);
      const hay = `${title} ${c.name || ''} ${c.routerName || ''} ${ip}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  const cardsGrid = document.getElementById('viewerCardsGrid');
  const tableWrap = document.getElementById('viewerTableWrap');
  const btnCards = document.getElementById('btnViewerCards');
  const btnTable = document.getElementById('btnViewerTable');
  const isCardsMode = appState.viewerDisplayMode !== 'table';

  if (cardsGrid) cardsGrid.classList.toggle('hidden', !isCardsMode);
  if (tableWrap) tableWrap.classList.toggle('hidden', isCardsMode);
  if (btnCards) btnCards.classList.toggle('active', isCardsMode);
  if (btnTable) btnTable.classList.toggle('active', !isCardsMode);

  const canDetail = Boolean(vis.showLastConnection || vis.showEventsTab);

  if (cardsGrid && isCardsMode) {
    if (filtered.length === 0) {
      cardsGrid.innerHTML = '<div class="empty-inline">No hay conexiones para mostrar.</div>';
    } else {
      cardsGrid.innerHTML = filtered.map((c) => {
        const cardCls = c.status === 'online'
          ? 'viewer-card-online'
          : (c.status === 'disabled' ? 'viewer-card-disabled' : 'viewer-card-offline');
        const statusText = c.status === 'online'
          ? 'En Línea'
          : (c.status === 'disabled' ? 'Deshabilitada' : 'Desconectado');
        const title = getConnTitle(c);
        const ovpnIp = getConnOvpnIp(c);
        const showIpLine = vis.showOvpnIp !== false;

        const extras = [];
        if (vis.showRoleProfile && (c.roleLabel || c.profile)) {
          extras.push(`${c.roleLabel || ''} · ${c.profile || ''}`);
        }
        if (vis.showUptime && c.online && c.uptime) {
          extras.push(`Uptime: ${c.uptime}`);
        }
        if (vis.showLastConnection && !c.online) {
          extras.push(`Última conexión: ${formatRelativeTime(c.lastConnectedAt)}`);
        }
        if (vis.showTraffic && c.online) {
          extras.push(`↓ ${formatBps(c.rxBps)} · ↑ ${formatBps(c.txBps)}`);
        }
        if (vis.showIps && (c.callerId || c.connectTo)) {
          extras.push(`Origen: ${c.callerId || c.connectTo}`);
        }
        if (vis.showComment && c.comment && activeField !== 'comment' && activeField !== 'name_comment') {
          extras.push(c.comment);
        }

        return `
          <div class="viewer-ovpn-card ${cardCls}${canDetail ? ' clickable-row' : ''}"${canDetail ? ` data-open-conn="${escapeHtml(c.key)}"` : ''}>
            <div class="viewer-card-status">
              <span class="viewer-status-label"><span class="viewer-status-dot"></span>${escapeHtml(statusText)}</span>
              <span>${escapeHtml(c.routerName || '')}</span>
            </div>
            <div class="viewer-card-title">${escapeHtml(title)}</div>
            ${showIpLine ? `<div class="viewer-card-ip mono">IP OVPN: ${escapeHtml(ovpnIp || 'Sin asignar')}</div>` : ''}
            ${extras.length > 0 ? `<div class="viewer-card-extras">${extras.map((line) => `<span>${escapeHtml(line)}</span>`).join('')}</div>` : ''}
          </div>
        `;
      }).join('');
    }
  }

  const thead = document.getElementById('viewerTableHead');
  const tbody = document.getElementById('viewerTableBody');
  if (!thead || !tbody) return;

  const cols = [
    { label: 'Conexión', render: (c) => `<strong>${escapeHtml(getConnTitle(c))}</strong>` },
    { label: 'Router', render: (c) => escapeHtml(c.routerName || '--') },
    { label: 'Estado', render: (c) => getStatusBadgeHtml(c) },
  ];
  if (vis.showOvpnIp !== false) {
    cols.push({ label: 'IP OVPN Asignada', render: (c) => `<span class="mono">${escapeHtml(getConnOvpnIp(c) || '--')}</span>` });
  }
  if (vis.showRoleProfile) {
    cols.push({ label: 'Tipo / Perfil', render: (c) => `${getRoleBadgeHtml(c)} <span class="mono">${escapeHtml(c.profile || '')}</span>` });
  }
  if (vis.showIps) {
    cols.push({ label: 'IP Origen / Destino', render: (c) => `<span class="mono">${escapeHtml(c.callerId || c.connectTo || '--')}</span>` });
  }
  if (vis.showUptime) {
    cols.push({ label: 'Uptime', render: (c) => `<span class="mono">${c.online ? escapeHtml(c.uptime || 'Activo') : '--'}</span>` });
  }
  if (vis.showLastConnection) {
    cols.push({ label: 'Última Conexión', render: (c) => `${escapeHtml(formatDateTime(c.lastConnectedAt))} <div class="text-muted">${escapeHtml(formatRelativeTime(c.lastConnectedAt))}</div>` });
  }
  if (vis.showTraffic) {
    cols.push({ label: 'Tráfico RX / TX', render: (c) => (c.online ? `<span class="mono">↓ ${escapeHtml(formatBps(c.rxBps))} / ↑ ${escapeHtml(formatBps(c.txBps))}</span>` : '--') });
  }
  if (vis.showComment) {
    cols.push({ label: 'Comentario', render: (c) => escapeHtml(c.comment || '--') });
  }

  thead.innerHTML = `<tr>${cols.map((col) => `<th>${escapeHtml(col.label)}</th>`).join('')}</tr>`;
  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="${cols.length}" class="empty-cell">No hay conexiones para mostrar.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map((c) => `
    <tr${canDetail ? ` class="clickable-row" data-open-conn="${escapeHtml(c.key)}"` : ''}>
      ${cols.map((col) => `<td>${col.render(c)}</td>`).join('')}
    </tr>
  `).join('');
}

function renderAllViews() {
  applyRbacUi();
  renderRouterSelector();
  if (isStatusOnlyViewer()) {
    renderViewerStatusSection();
    return;
  }
  renderOverview();
  renderCompareTab();
  renderAuditTab();
  renderEventsTab();
}

async function fetchInitialData() {
  if (appState.demoMode) return;
  try {
    const admin = isAdminUser();
    const vis = getUserVisibility();
    const canEvents = admin || Boolean(vis.showEventsTab);
    const canCharts = admin || Boolean(vis.showCharts);

    const [routersRes, snapRes, evRes, metricsRes] = await Promise.all([
      apiFetch('/api/mikrotik/routers'),
      apiFetch(`/api/ovpn/snapshot?routerId=${encodeURIComponent(appState.activeRouterId)}`),
      canEvents
        ? apiFetch(`/api/ovpn/events?routerId=${encodeURIComponent(appState.activeRouterId)}&limit=150`)
        : Promise.resolve(null),
      canCharts
        ? apiFetch(`/api/ovpn/metrics-history?routerId=${encodeURIComponent(appState.activeRouterId)}&range=${encodeURIComponent(appState.metricsRange)}`)
        : Promise.resolve(null),
    ]);

    if (routersRes.ok) {
      const rData = await routersRes.json();
      appState.routers = rData.routers || [];
      appState.defaultRouterId = rData.defaultRouterId || 'default';
    }
    if (snapRes.ok) {
      appState.snapshot = await snapRes.json();
    }
    if (evRes && evRes.ok) {
      const eData = await evRes.json();
      appState.events = eData.events || [];
    } else if (!canEvents) {
      appState.events = [];
    }
    if (metricsRes && metricsRes.ok) {
      const mData = await metricsRes.json();
      appState.metricsPoints = mData.points || [];
    } else if (!canCharts) {
      appState.metricsPoints = [];
    }
    renderAllViews();
  } catch (err) {
    console.error('[App] Error cargando datos:', err);
  }
}

async function refreshSnapshotOnly() {
  if (appState.demoMode) return;
  try {
    const canCharts = isAdminUser() || Boolean(getUserVisibility().showCharts);
    const [snapRes, metricsRes] = await Promise.all([
      apiFetch(`/api/ovpn/snapshot?routerId=${encodeURIComponent(appState.activeRouterId)}`),
      canCharts
        ? apiFetch(`/api/ovpn/metrics-history?routerId=${encodeURIComponent(appState.activeRouterId)}&range=${encodeURIComponent(appState.metricsRange)}`)
        : Promise.resolve(null),
    ]);
    if (snapRes.ok) appState.snapshot = await snapRes.json();
    if (metricsRes && metricsRes.ok) {
      const mData = await metricsRes.json();
      appState.metricsPoints = mData.points || [];
    }
    renderAllViews();
  } catch (_) {}
}

function restartPollingTimer() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(refreshSnapshotOnly, appState.refreshIntervalMs);
}

function connectWebSocket() {
  if (appState.demoMode) return;
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;

  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  setWsStatus('connecting', 'Conectando WS...');
  ws = new WebSocket(`${proto}//${location.host}/ws/ovpn`);

  ws.onopen = () => {
    setWsStatus('connected', 'Tiempo Real (WS)');
  };

  ws.onmessage = (event) => {
    if (appState.demoMode) return;
    try {
      const msg = JSON.parse(event.data);
      if (msg.type === 'auth_error') {
        eventBus.emit('auth:unauthorized');
        return;
      }
      if (msg.type === 'access_policy_updated') {
        fetch('/api/auth/me', { credentials: 'same-origin' })
          .then(async (r) => {
            if (!r.ok) {
              eventBus.emit('auth:unauthorized');
              return;
            }
            const me = await r.json();
            if (me?.user) appState.currentUser = me.user;
            applyRbacUi();
            await fetchInitialData();
          })
          .catch(() => {});
        return;
      }
      if (msg.type === 'mikrotik_fleet') {
        appState.routers = msg.routers || [];
        if (msg.defaultRouterId) appState.defaultRouterId = msg.defaultRouterId;
        renderRouterSelector();
        return;
      }
      if (msg.type === 'ovpn_update') {
        if (appState.activeRouterId === 'all') {
          refreshSnapshotOnly();
        } else if (msg.routerId === appState.activeRouterId || (!appState.activeRouterId && msg.routerId === appState.defaultRouterId)) {
          appState.snapshot = msg.data;
          if (Array.isArray(msg.data?.recentMetrics) && appState.metricsRange === '15m') {
            appState.metricsPoints = msg.data.recentMetrics;
          }
          renderAllViews();
        }
        return;
      }
      if (msg.type === 'ovpn_events' && Array.isArray(msg.events)) {
        for (const ev of msg.events) {
          appState.events.unshift(ev);
          if (ev.eventType === 'state_down') {
            playDisconnectChime();
            showToast(`OVPN desconectada: ${ev.name} (${ev.routerName || ''})`, 'warning');
          }
        }
        if (appState.events.length > 500) appState.events.length = 500;
        renderEventsTab();
        const bEv = document.getElementById('tabBadgeEvents');
        if (bEv) bEv.textContent = String(appState.events.length);
      }
    } catch (_) {}
  };

  ws.onclose = () => {
    setWsStatus('error', 'Reconectando...');
    if (wsReconnectTimer) clearTimeout(wsReconnectTimer);
    wsReconnectTimer = setTimeout(connectWebSocket, 3000);
  };

  ws.onerror = () => {
    setWsStatus('error', 'Error WS');
  };
}

function toggleDemoMode(forceState = null) {
  const next = forceState !== null ? Boolean(forceState) : !appState.demoMode;
  appState.demoMode = next;
  const banner = document.getElementById('demoBanner');

  if (next) {
    if (ws) {
      try { ws.close(); } catch (_) {}
      ws = null;
    }
    const demo = createDemoOvpnState();
    appState.routers = demo.routers;
    appState.defaultRouterId = 'demo';
    appState.activeRouterId = 'demo';
    appState.snapshot = demo.snapshot;
    appState.events = demo.events;
    appState.metricsPoints = demo.snapshot.recentMetrics;
    if (banner) banner.classList.remove('hidden');
    setWsStatus('connected', 'Modo Demo');
    showToast('Modo Demo OVPN activado.', 'info');
    renderAllViews();
  } else {
    if (banner) banner.classList.add('hidden');
    appState.activeRouterId = localStorage.getItem('mikrovigia_ovpn_active_router') || 'default';
    connectWebSocket();
    fetchInitialData();
  }
}

function exportCurrentCsv() {
  if (appState.demoMode) {
    showToast('Exportación CSV disponible cuando estés conectado a un router real.', 'warning');
    return;
  }
  const f = appState.filters;
  const params = new URLSearchParams({
    routerId: appState.activeRouterId || 'default',
    role: f.role || 'all',
    status: f.status || 'all',
    inactivity: f.inactivity || 'all',
    search: f.search || '',
    sort: f.sort || 'status_online',
  });
  globalThis.location.href = `/api/ovpn/export.csv?${params.toString()}`;
}

function switchTab(tabName) {
  appState.activeTab = tabName;
  document.querySelectorAll('.main-tab').forEach((btn) => {
    const active = btn.getAttribute('data-tab') === tabName;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.getAttribute('data-tab-panel') === tabName);
  });
}

function setupUiHandlers(modals) {
  // Tabs
  document.getElementById('mainTabsBar')?.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-tab]');
    if (!btn) return;
    switchTab(btn.getAttribute('data-tab'));
  });

  document.getElementById('btnGoToCompare')?.addEventListener('click', () => switchTab('compare'));

  // Router switcher & fleet cards
  document.getElementById('routerSelector')?.addEventListener('change', async (e) => {
    appState.activeRouterId = e.target.value;
    localStorage.setItem('mikrovigia_ovpn_active_router', appState.activeRouterId);
    await fetchInitialData();
  });

  document.getElementById('fleetCardsGrid')?.addEventListener('click', async (e) => {
    const card = e.target.closest('[data-select-router]');
    if (!card) return;
    appState.activeRouterId = card.getAttribute('data-select-router');
    localStorage.setItem('mikrovigia_ovpn_active_router', appState.activeRouterId);
    await fetchInitialData();
  });

  // Refresh interval
  const refreshSel = document.getElementById('refreshIntervalSelect');
  if (refreshSel) {
    refreshSel.value = String(appState.refreshIntervalMs);
    refreshSel.addEventListener('change', () => {
      appState.refreshIntervalMs = Math.max(2000, Number(refreshSel.value) || 5000);
      localStorage.setItem('mikrovigia_ovpn_refresh_ms', String(appState.refreshIntervalMs));
      restartPollingTimer();
    });
  }

  // Dropdown menu
  const btnMenu = document.getElementById('btnMenuToggle');
  const menu = document.getElementById('dropdownMenu');
  if (btnMenu && menu) {
    btnMenu.addEventListener('click', (e) => {
      e.stopPropagation();
      menu.classList.toggle('open');
    });
    document.addEventListener('click', () => menu.classList.remove('open'));
  }

  // Modal triggers
  document.getElementById('btnAccessConfigOpen')?.addEventListener('click', () => modals.openAccessModal());
  document.getElementById('btnManageRouters')?.addEventListener('click', () => modals.openRouterModal());
  document.getElementById('btnApiConfigOpen')?.addEventListener('click', () => modals.openRouterModal());
  document.getElementById('btnFleetAddRouter')?.addEventListener('click', () => modals.openRouterModal(''));
  document.getElementById('btnWelcomeConfigApi')?.addEventListener('click', () => modals.openRouterModal());

  // Viewer Status-Only filter & display controls
  document.getElementById('viewerSearchInput')?.addEventListener('input', (e) => {
    appState.viewerFilters.search = e.target.value;
    renderViewerStatusSection();
  });
  document.getElementById('viewerStatusFilter')?.addEventListener('change', (e) => {
    appState.viewerFilters.status = e.target.value;
    renderViewerStatusSection();
  });
  document.getElementById('btnViewerCards')?.addEventListener('click', () => {
    appState.viewerDisplayMode = 'cards';
    renderViewerStatusSection();
  });
  document.getElementById('btnViewerTable')?.addEventListener('click', () => {
    appState.viewerDisplayMode = 'table';
    renderViewerStatusSection();
  });
  document.getElementById('btnPreviewViewerMenu')?.addEventListener('click', () => {
    appState.viewerPreviewMode = !appState.viewerPreviewMode;
    renderAllViews();
  });
  document.getElementById('btnExitViewerPreview')?.addEventListener('click', () => {
    appState.viewerPreviewMode = false;
    renderAllViews();
  });
  document.getElementById('previewFieldSelect')?.addEventListener('change', (e) => {
    appState.viewerPreviewField = e.target.value || 'name';
    renderViewerStatusSection();
  });

  document.getElementById('btnQuickGuide')?.addEventListener('click', () => modals.openGuideModal());
  document.getElementById('btnGuide')?.addEventListener('click', () => modals.openGuideModal());
  document.getElementById('btnWelcomeGuide')?.addEventListener('click', () => modals.openGuideModal());
  document.getElementById('btnTokensOpen')?.addEventListener('click', () => modals.openTokensModal());

  // Welcome dismiss & demo
  document.getElementById('btnDismissWelcome')?.addEventListener('click', () => {
    localStorage.setItem('mikrovigia_ovpn_welcome_dismissed', 'true');
    document.getElementById('welcomeCard')?.classList.add('hidden');
  });
  document.getElementById('btnWelcomeDemo')?.addEventListener('click', () => toggleDemoMode(true));
  document.getElementById('btnLoadDemoMenu')?.addEventListener('click', () => toggleDemoMode());
  document.getElementById('btnExitDemo')?.addEventListener('click', () => toggleDemoMode(false));

  // CSV Export & Fullscreen & Sound alerts
  document.getElementById('btnExportCsv')?.addEventListener('click', exportCurrentCsv);
  document.getElementById('btnExportCsvMenu')?.addEventListener('click', exportCurrentCsv);

  document.getElementById('btnSocMode')?.addEventListener('click', () => {
    if (!document.fullscreenElement) document.documentElement.requestFullscreen?.().catch(() => {});
    else document.exitFullscreen?.().catch(() => {});
  });

  const btnSound = document.getElementById('btnToggleAlerts');
  const updateSoundLabel = () => {
    if (btnSound) btnSound.textContent = appState.soundAlerts ? '🔔 Silenciar Alertas' : '🔕 Alertas de Desconexión';
  };
  updateSoundLabel();
  btnSound?.addEventListener('click', () => {
    appState.soundAlerts = !appState.soundAlerts;
    localStorage.setItem('mikrovigia_ovpn_sound', String(appState.soundAlerts));
    updateSoundLabel();
    showToast(appState.soundAlerts ? 'Alertas sonoras activadas.' : 'Alertas sonoras silenciadas.', 'info');
  });

  // Logout
  const doLogout = async (all) => {
    try {
      await apiFetch(`/api/logout${all ? '?all=true' : ''}`, { method: 'POST' });
    } catch (_) {}
    globalThis.location.reload();
  };
  document.getElementById('btnLogout')?.addEventListener('click', () => doLogout(false));
  document.getElementById('btnLogoutAll')?.addEventListener('click', () => doLogout(true));

  // Chart range selector
  document.getElementById('metricsRangePills')?.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-range]');
    if (!btn) return;
    appState.metricsRange = btn.getAttribute('data-range') || '15m';
    document.querySelectorAll('#metricsRangePills .range-pill').forEach((p) => {
      p.classList.toggle('active', p === btn);
    });
    if (!appState.demoMode) {
      const res = await apiFetch(`/api/ovpn/metrics-history?routerId=${encodeURIComponent(appState.activeRouterId)}&range=${encodeURIComponent(appState.metricsRange)}`);
      if (res.ok) {
        const d = await res.json();
        appState.metricsPoints = d.points || [];
        updateCharts(appState.metricsPoints, appState.snapshot?.ovpnSummary);
      }
    }
  });

  // Compare filters
  const bindFilter = (id, key, isCheckbox = false) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener(isCheckbox ? 'change' : 'input', () => {
      appState.filters[key] = isCheckbox ? el.checked : el.value;
      renderCompareTab();
    });
  };
  bindFilter('filterSearch', 'search');
  bindFilter('filterRole', 'role');
  bindFilter('filterStatus', 'status');
  bindFilter('filterInactivity', 'inactivity');
  bindFilter('filterSort', 'sort');
  bindFilter('filterIncludeAny', 'includeAny', true);

  document.getElementById('btnViewSplit')?.addEventListener('click', () => {
    appState.compareViewMode = 'split';
    renderCompareTab();
  });
  document.getElementById('btnViewTable')?.addEventListener('click', () => {
    appState.compareViewMode = 'table';
    renderCompareTab();
  });
  document.getElementById('btnClearCompareSelection')?.addEventListener('click', () => {
    appState.selectedCompareKeys = [];
    renderCompareTab();
  });

  // Delegated handlers for opening connection detail or toggling comparison checkbox
  document.addEventListener('click', (e) => {
    const openTarget = e.target.closest('[data-open-conn]');
    if (openTarget) {
      const key = openTarget.getAttribute('data-open-conn');
      const conn = (appState.snapshot?.ovpnConnections || []).find((c) => c.key === key);
      if (conn) modals.openConnectionDetail(conn, appState.events);
    }
  });

  document.addEventListener('change', (e) => {
    const chk = e.target.closest('input[data-toggle-compare]');
    if (!chk) return;
    const key = chk.getAttribute('data-toggle-compare');
    if (chk.checked) {
      if (appState.selectedCompareKeys.length >= 4) {
        chk.checked = false;
        showToast('Máximo 4 conexiones en el comparador directo.', 'warning');
        return;
      }
      if (!appState.selectedCompareKeys.includes(key)) {
        appState.selectedCompareKeys.push(key);
      }
    } else {
      appState.selectedCompareKeys = appState.selectedCompareKeys.filter((k) => k !== key);
    }
    renderCompareTab();
  });

  // Audit & Event filters
  document.getElementById('auditFilterSelect')?.addEventListener('change', renderAuditTab);
  document.getElementById('eventSearchInput')?.addEventListener('input', (e) => {
    appState.eventFilters.search = e.target.value;
    renderEventsTab();
  });
  document.getElementById('eventTypeFilter')?.addEventListener('change', (e) => {
    appState.eventFilters.type = e.target.value;
    renderEventsTab();
  });
  document.getElementById('btnRefreshEvents')?.addEventListener('click', async () => {
    if (appState.demoMode) return;
    const res = await apiFetch(`/api/ovpn/events?routerId=${encodeURIComponent(appState.activeRouterId)}&limit=150`);
    if (res.ok) {
      const d = await res.json();
      appState.events = d.events || [];
      renderEventsTab();
    }
  });
}

async function bootstrapApp() {
  const loginModal = document.getElementById('loginModal');
  const mainApp = document.getElementById('mainApp');
  const loginForm = document.getElementById('loginForm');
  const loginUser = document.getElementById('loginUsername');
  const loginPwd = document.getElementById('loginPassword');
  const loginErr = document.getElementById('loginError');
  const loginAdHint = document.getElementById('loginAdHint');

  const showLogin = () => {
    if (pollTimer) clearInterval(pollTimer);
    if (ws) {
      try { ws.close(); } catch (_) {}
      ws = null;
    }
    appState.currentUser = null;
    if (mainApp) mainApp.classList.add('hidden');
    if (loginModal) loginModal.classList.add('active');
  };

  eventBus.on('auth:unauthorized', showLogin);

  // Load public AD status hint for login modal
  fetch('/api/auth/info', { credentials: 'same-origin' })
    .then((r) => (r.ok ? r.json() : null))
    .then((info) => {
      if (info?.adEnabled && loginAdHint) {
        loginAdHint.textContent = info.domain
          ? `Active Directory habilitado (${info.domain}) · Inicia sesion con tu usuario de dominio o admin`
          : 'Active Directory habilitado · Inicia sesion con tu usuario de dominio o admin';
        loginAdHint.classList.remove('hidden');
        if (loginUser && loginUser.value === 'admin') {
          loginUser.value = '';
        }
      }
    })
    .catch(() => {});

  const modals = initModals({
    getRouters: () => appState.routers,
    getActiveRouterId: () => appState.activeRouterId,
    isDemoMode: () => appState.demoMode,
    onRoutersChanged: async (data) => {
      if (data?.routers) appState.routers = data.routers;
      if (data?.defaultRouterId) appState.defaultRouterId = data.defaultRouterId;
      await fetchInitialData();
    },
  });

  setupUiHandlers(modals);

  const startAuthenticatedSession = async (userObj = null) => {
    if (userObj) appState.currentUser = userObj;
    if (loginModal) loginModal.classList.remove('active');
    if (mainApp) mainApp.classList.remove('hidden');
    applyRbacUi();
    await fetchInitialData();
    connectWebSocket();
    restartPollingTimer();
  };

  if (loginForm) {
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (loginErr) loginErr.textContent = '';
      try {
        const res = await fetch('/api/login', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: loginUser?.value.trim() || 'admin',
            password: loginPwd?.value || '',
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) {
          throw new Error(data.error || 'Usuario o contraseña incorrectos.');
        }
        if (loginPwd) loginPwd.value = '';
        await startAuthenticatedSession(data.user || null);
      } catch (err) {
        if (loginErr) loginErr.textContent = err.message;
      }
    });
  }

  try {
    const meRes = await fetch('/api/auth/me', { credentials: 'same-origin' });
    if (meRes.ok) {
      const meData = await meRes.json();
      await startAuthenticatedSession(meData.user || null);
    } else {
      showLogin();
    }
  } catch (_) {
    showLogin();
  }
}

document.addEventListener('DOMContentLoaded', bootstrapApp);
