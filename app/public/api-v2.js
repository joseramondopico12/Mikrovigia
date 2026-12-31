import {
  escapeHtml,
  formatBytes,
  formatBps,
  apiFetch as baseApiFetch,
  showToast,
  copyToClipboard,
  showConfirmModal,
  applyDynamicWidths,
  eventBus,
} from './utils.js';
import { sharedState, bridge } from './state.js';
import { reapplyTableSort } from './ui-enhancements.js';

export function initApiV2() {

  function formatCompactMemPair(usedBytes, totalBytes) {
    const total = Number(totalBytes) || 0;
    if (total <= 0) return '--';
    const used = Math.max(0, Number(usedBytes) || 0);
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const pickUnit = (val) => {
      if (val < 1024) return { v: val, u: 'B' };
      let n = val / 1024;
      let idx = 1;
      while (n >= 1024 && idx < units.length - 1) {
        n /= 1024;
        idx++;
      }
      return { v: n, u: units[idx] };
    };
    const fmt = (n) => {
      const rounded = n >= 100 ? Math.round(n) : Math.round(n * 10) / 10;
      return String(rounded).replace(/\.0$/, '');
    };
    const t = pickUnit(total);
    const u = pickUnit(used);
    if (t.u === u.u || used === 0) {
      const divisor = t.u === 'B' ? 1 : Math.pow(1024, units.indexOf(t.u));
      return `${fmt(used / divisor)} / ${fmt(t.v)} ${t.u}`;
    }
    return `${fmt(u.v)} ${u.u} / ${fmt(t.v)} ${t.u}`;
  }

  let lastSnapshot = null;
  let lastAllInterfaces = [];
  let currentMonitoredInterfaces = [];
  let lastWsSnapshotAt = 0;
  let lastDeviceTrafficFetchAt = 0;
  let routersList = [];
  let defaultRouterId = 'default';
  let activeRouterId = localStorage.getItem('mikrovigia_active_router') || '';
  let lastFleetRefreshAt = 0;
  let lastUiSnapshotRenderAt = 0;
  let pendingSnapshot = null;
  const lastRouterMergeAt = new Map();
  let fleetSearchQuery = '';
  let fleetStatusFilter = 'all';
  let fleetTagFilter = '';
  let fleetModalRouterId = null;
  let editingTagRouterId = null;
  let pinnedRouters = new Set();
  const fleetSparkHistory = new Map();
  const prevRouterAlertState = new Map();
  let routerTagsMap = {};
  try {
    const rawPinned = JSON.parse(localStorage.getItem('mikrovigia_fleet_pinned_routers') || '[]');
    if (Array.isArray(rawPinned)) pinnedRouters = new Set(rawPinned.map(String));
  } catch (_) {}
  try {
    const rawTags = JSON.parse(localStorage.getItem('mikrovigia_router_tags_v1') || '{}');
    if (rawTags && typeof rawTags === 'object' && !Array.isArray(rawTags)) routerTagsMap = rawTags;
  } catch (_) {}

  function savePinnedRouters() {
    try {
      localStorage.setItem('mikrovigia_fleet_pinned_routers', JSON.stringify(Array.from(pinnedRouters)));
    } catch (_) {}
  }

  function saveRouterTags() {
    try {
      localStorage.setItem('mikrovigia_router_tags_v1', JSON.stringify(routerTagsMap));
    } catch (_) {}
  }

  function getRouterTags(routerId) {
    const list = routerTagsMap[routerId];
    return Array.isArray(list) ? list : [];
  }

  function addRouterTag(routerId, rawTag) {
    const clean = String(rawTag || '').trim().slice(0, 22);
    if (!routerId || !clean) return;
    const current = getRouterTags(routerId);
    if (!current.some((t) => t.toLowerCase() === clean.toLowerCase())) {
      routerTagsMap[routerId] = [...current, clean].slice(0, 5);
      saveRouterTags();
    }
  }

  function removeRouterTag(routerId, tagToRemove) {
    const current = getRouterTags(routerId);
    routerTagsMap[routerId] = current.filter((t) => t !== tagToRemove);
    if (routerTagsMap[routerId].length === 0) delete routerTagsMap[routerId];
    if (fleetTagFilter && !Object.values(routerTagsMap).some((arr) => arr.includes(fleetTagFilter))) {
      fleetTagFilter = '';
    }
    saveRouterTags();
  }

  function recordFleetSparkSample(router) {
    if (!router || !router.id) return;
    let entry = fleetSparkHistory.get(router.id);
    if (!entry) {
      entry = { cpu: [], wan: [] };
      fleetSparkHistory.set(router.id, entry);
    }
    if (router.cpuLoad !== null && router.cpuLoad !== undefined && Number.isFinite(Number(router.cpuLoad))) {
      entry.cpu.push(Math.max(0, Math.min(100, Number(router.cpuLoad))));
      if (entry.cpu.length > 24) entry.cpu.shift();
    }
    const wanTotal = (Number(router.wanRxBps) || 0) + (Number(router.wanTxBps) || 0);
    entry.wan.push(Math.max(0, wanTotal));
    if (entry.wan.length > 24) entry.wan.shift();
  }

  function buildMiniSparkSvg(values, lineClass, areaClass, fixedMax = null) {
    const pts = Array.isArray(values) && values.length > 0 ? values : [0];
    const w = 120;
    const h = 26;
    const pad = 2;
    const maxVal = fixedMax !== null ? Math.max(1, fixedMax) : Math.max(1, ...pts);
    const coords = pts.length === 1
      ? [[0, h - pad - ((pts[0] / maxVal) * (h - pad * 2))], [w, h - pad - ((pts[0] / maxVal) * (h - pad * 2))]]
      : pts.map((v, idx) => {
          const x = (idx / (pts.length - 1)) * w;
          const y = h - pad - ((Math.max(0, v) / maxVal) * (h - pad * 2));
          return [Number(x.toFixed(1)), Number(y.toFixed(1))];
        });
    const linePoints = coords.map((c) => `${c[0]},${c[1]}`).join(' ');
    const areaPoints = `0,${h} ${linePoints} ${w},${h}`;
    return `<svg class="noc-spark-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
      <polygon class="${areaClass}" points="${areaPoints}"></polygon>
      <polyline class="${lineClass}" points="${linePoints}"></polyline>
    </svg>`;
  }

  function formatFreshnessInfo(lastUpdated) {
    if (!lastUpdated) return { label: 'sin datos', cls: 'is-stale' };
    const ts = new Date(lastUpdated).getTime();
    if (Number.isNaN(ts)) return { label: '--', cls: 'is-aging' };
    const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (diffSec < 30) return { label: `hace ${diffSec}s`, cls: 'is-fresh' };
    if (diffSec < 120) return { label: diffSec < 60 ? `hace ${diffSec}s` : `hace ${Math.floor(diffSec / 60)}m`, cls: 'is-aging' };
    const mins = Math.floor(diffSec / 60);
    return { label: mins < 60 ? `hace ${mins}m` : `hace ${Math.floor(mins / 60)}h`, cls: 'is-stale' };
  }

  function checkRouterAlertsTransition(router, snap = null) {
    if (!router || !router.id) return;
    const prev = prevRouterAlertState.get(router.id);
    const nextNetwatchDown = snap && Array.isArray(snap.netwatch)
      ? snap.netwatch.filter((n) => String(n.status || '').toLowerCase() === 'down').map((n) => n.host || n.comment || 'host')
      : (prev ? prev.netwatchDown : []);

    if (prev) {
      if (router.status === 'error' && prev.status !== 'error') {
        eventBus.emit('alert:push', {
          category: 'routerDown',
          title: `Router sin conexión: ${router.displayName || router.id}`,
          message: router.lastError || 'Error de comunicación con la API de RouterOS.',
          severity: 'critical',
          routerId: router.id,
          routerName: router.displayName || router.id,
          tab: 'fleet',
          dedupeKey: `router-err:${router.id}`,
        });
      } else if (router.status === 'connected' && prev.status === 'error') {
        eventBus.emit('alert:push', {
          category: 'routerUp',
          title: `Router recuperado: ${router.displayName || router.id}`,
          message: 'La conexión API con el router se ha restablecido.',
          severity: 'success',
          routerId: router.id,
          routerName: router.displayName || router.id,
          tab: 'fleet',
          dedupeKey: `router-ok:${router.id}`,
        });
      }

      const prevByIface = prev.wanIpsByIface || {};
      const nextList = Array.isArray(router.wanIps) ? router.wanIps : [];
      if (nextList.length > 0) {
        const grouped = new Map();
        for (const w of nextList) {
          const ik = w.interface || 'WAN';
          if (!grouped.has(ik)) grouped.set(ik, []);
          grouped.get(ik).push(w.ip);
        }
        for (const [ik, ips] of grouped.entries()) {
          const oldIp = prevByIface[ik];
          if (oldIp && ips[0] && !ips.includes(oldIp)) {
            eventBus.emit('alert:push', {
              category: 'wanChange',
              title: `Cambio de IP WAN (${ik})`,
              message: `${oldIp} → ${ips[0]}`,
              severity: 'warning',
              routerId: router.id,
              routerName: router.displayName || router.id,
              tab: 'overview',
              dedupeKey: `wan-change:${router.id}:${ik}:${ips[0]}`,
            });
          }
        }
      } else if (prev.wanIp && router.wanIp && prev.wanIp !== router.wanIp) {
        eventBus.emit('alert:push', {
          category: 'wanChange',
          title: `Cambio de IP WAN`,
          message: `${prev.wanIp} → ${router.wanIp}`,
          severity: 'warning',
          routerId: router.id,
          routerName: router.displayName || router.id,
          tab: 'overview',
          dedupeKey: `wan-change:${router.id}:${router.wanIp}`,
        });
      }

      for (const host of nextNetwatchDown) {
        if (!prev.netwatchDown.includes(host)) {
          eventBus.emit('alert:push', {
            category: 'netwatchDown',
            title: `Netwatch caído: ${host}`,
            message: `La sonda Netwatch ${host} ha pasado a estado DOWN.`,
            severity: 'critical',
            routerId: router.id,
            routerName: router.displayName || router.id,
            tab: 'overview',
            dedupeKey: `nw-down:${router.id}:${host}`,
          });
        }
      }
    }

    const nextWanIpsByIface = {};
    if (Array.isArray(router.wanIps)) {
      for (const w of router.wanIps) {
        const ik = w.interface || 'WAN';
        if (!nextWanIpsByIface[ik] && w.ip) nextWanIpsByIface[ik] = w.ip;
      }
    }
    prevRouterAlertState.set(router.id, {
      status: router.status,
      wanIp: router.wanIp || null,
      wanIpsByIface: nextWanIpsByIface,
      netwatchDown: nextNetwatchDown,
    });
  }

  function renderFleetTagsFilterBar() {
    const bar = document.getElementById('fleetTagsFilterBar');
    if (!bar) return;
    const allTags = new Set();
    for (const r of routersList) {
      for (const t of getRouterTags(r.id)) allTags.add(t);
    }
    if (allTags.size === 0) {
      bar.innerHTML = '';
      return;
    }
    const sortedTags = Array.from(allTags).sort((a, b) => a.localeCompare(b, 'es'));
    bar.innerHTML = `
      <span class="fleet-tags-label">🏷️ Sedes:</span>
      <button type="button" class="chip ${fleetTagFilter === '' ? 'active' : ''}" data-fleet-tag="">Todas</button>
      ${sortedTags.map((t) => `<button type="button" class="chip ${fleetTagFilter === t ? 'active' : ''}" data-fleet-tag="${escapeHtml(t)}">${escapeHtml(t)}</button>`).join('')}
    `;
  }

  function levelClassForPct(pct) {
    const val = Number(pct);
    if (!Number.isFinite(val)) return 'level-ok';
    if (val >= 85) return 'level-crit';
    if (val >= 65) return 'level-warn';
    return 'level-ok';
  }

  function resolveCardInterfaces(router) {
    const allIfaces = Array.isArray(router?.interfaces) ? router.interfaces : [];
    const selectedNames = Array.isArray(router?.overviewInterfaces) && router.overviewInterfaces.length > 0
      ? router.overviewInterfaces
      : (Array.isArray(router?.monitoredInterfaces) ? router.monitoredInterfaces : []);
    if (selectedNames.length > 0) {
      const byName = new Map(allIfaces.map((i) => [i.name, i]));
      const chosen = [];
      for (const name of selectedNames) {
        if (byName.has(name)) {
          chosen.push(byName.get(name));
        } else {
          chosen.push({
            name,
            type: '',
            running: false,
            disabled: false,
            isWan: false,
            rxBps: 0,
            txBps: 0,
            rxBytes: 0,
            txBytes: 0,
          });
        }
      }
      return chosen;
    }

    const enabled = allIfaces.filter((i) => !i.disabled);
    const monitored = enabled.filter((i) => i.monitored !== false);
    const pool = monitored.length > 0 ? monitored : enabled;
    return [...pool]
      .sort((a, b) => {
        const wanDiff = (b.isWan ? 1 : 0) - (a.isWan ? 1 : 0);
        if (wanDiff !== 0) return wanDiff;
        const runDiff = (b.running ? 1 : 0) - (a.running ? 1 : 0);
        if (runDiff !== 0) return runDiff;
        return ((b.rxBps || 0) + (b.txBps || 0)) - ((a.rxBps || 0) + (a.txBps || 0));
      })
      .slice(0, 4);
  }

  function renderFleetOverviewTab() {
    const onlineCount = routersList.filter((r) => r.status === 'connected').length;
    const errorCount = routersList.filter((r) => r.status === 'error').length;
    const totalWanBps = routersList.reduce((acc, r) => acc + (r.wanRxBps || 0) + (r.wanTxBps || 0), 0);

    const tabBadgeFleet = document.getElementById('tabBadgeFleet');
    if (tabBadgeFleet) tabBadgeFleet.textContent = `${onlineCount}/${routersList.length}`;
    const elTotal = document.getElementById('fleetStatTotal');
    const elOnline = document.getElementById('fleetStatOnline');
    const elError = document.getElementById('fleetStatError');
    const elWanBps = document.getElementById('fleetStatWanBps');
    if (elTotal) elTotal.textContent = String(routersList.length);
    if (elOnline) elOnline.textContent = String(onlineCount);
    if (elError) elError.textContent = String(errorCount);
    if (elWanBps) elWanBps.textContent = formatBps(totalWanBps);

    const grid = document.getElementById('fleetDashboardGrid');
    if (!grid) return;

    if (routersList.length === 0) {
      grid.innerHTML = `
        <div class="empty-card">
          <h4>No hay routers configurados</h4>
          <p>Pulsa en <strong>+ Añadir Router</strong> para empezar a supervisar tu flota MikroTik en tiempo real.</p>
        </div>
      `;
      return;
    }

    const q = fleetSearchQuery.trim().toLowerCase();
    renderFleetTagsFilterBar();
    const filtered = routersList.filter((r) => {
      if (fleetStatusFilter === 'online' && r.status !== 'connected') return false;
      if (fleetStatusFilter === 'error' && r.status !== 'error') return false;
      if (fleetStatusFilter === 'paused' && r.status !== 'paused') return false;
      if (fleetStatusFilter === 'pinned' && !pinnedRouters.has(r.id)) return false;
      if (fleetTagFilter && !getRouterTags(r.id).includes(fleetTagFilter)) return false;
      if (q) {
        const tagsStr = getRouterTags(r.id).join(' ');
        const wanIpsStr = Array.isArray(r.wanIps) ? r.wanIps.map((w) => `${w.ip} ${w.interface || ''}`).join(' ') : '';
        const hay = `${r.displayName || ''} ${r.name || ''} ${r.host || ''} ${r.wanIp || ''} ${wanIpsStr} ${r.boardName || ''} ${r.version || ''} ${tagsStr}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      grid.innerHTML = `
        <div class="empty-card">
          <h4>Ningún router coincide con el filtro</h4>
          <p>Prueba a limpiar la búsqueda o cambiar el filtro de estado.</p>
        </div>
      `;
      return;
    }

    const sorted = [...filtered].sort((a, b) => {
      const pinDiff = (pinnedRouters.has(b.id) ? 1 : 0) - (pinnedRouters.has(a.id) ? 1 : 0);
      if (pinDiff !== 0) return pinDiff;
      const statusRank = (s) => (s === 'connected' ? 0 : s === 'error' ? 1 : s === 'paused' ? 2 : 3);
      const rDiff = statusRank(a.status) - statusRank(b.status);
      if (rDiff !== 0) return rDiff;
      return String(a.displayName || '').localeCompare(String(b.displayName || ''));
    });

    grid.innerHTML = sorted.map((r) => {
      const isPinned = pinnedRouters.has(r.id);
      const dotClass = r.status === 'connected' ? 'connected' : r.status === 'error' ? 'error' : '';
      const statusClass = r.status === 'error' ? 'is-error' : r.status === 'paused' ? 'is-paused' : '';
      const statusLabel = r.status === 'connected'
        ? 'ONLINE'
        : r.status === 'error'
          ? 'ERROR'
          : r.status === 'paused'
            ? 'PAUSADO'
            : 'SIN CONFIG.';
      const statusPillClass = r.status === 'connected' ? 'up' : r.status === 'error' ? 'down' : 'unknown';

      const cpuVal = r.cpuLoad !== null && r.cpuLoad !== undefined ? Math.max(0, Math.min(100, Math.round(r.cpuLoad))) : null;
      const memVal = r.memUsedPct !== null && r.memUsedPct !== undefined ? Math.max(0, Math.min(100, Math.round(r.memUsedPct))) : null;
      const diskVal = r.diskUsedPct !== null && r.diskUsedPct !== undefined ? Math.max(0, Math.min(100, Math.round(r.diskUsedPct))) : null;
      const memSub = r.memTotalBytes > 0 ? formatCompactMemPair(r.memUsedBytes || 0, r.memTotalBytes) : '--';
      const diskSub = r.diskTotalBytes > 0 ? formatCompactMemPair(r.diskUsedBytes || 0, r.diskTotalBytes) : '--';

      const sensors = Array.isArray(r.health) ? r.health : [];
      const sensorsHtml = sensors.length
        ? sensors.map((h) => {
            const numVal = parseFloat(h.value);
            const isTemp = /temp/i.test(String(h.name || '')) || String(h.type || '').toUpperCase() === 'C';
            const warnCls = isTemp && Number.isFinite(numVal) && numVal >= 70 ? 'is-warn' : '';
            return `<span class="noc-sensor-pill ${warnCls}">
              <span class="noc-sensor-name">${escapeHtml(h.name || 'sensor')}</span>
              <strong class="mono">${escapeHtml(h.value || '--')}${h.type ? ' ' + escapeHtml(h.type) : ''}</strong>
            </span>`;
          }).join('')
        : '<span class="muted mv-text-xs">Sin sensores disponibles</span>';

      const chosenIfaces = resolveCardInterfaces(r);
      const maxIfaceBps = Math.max(1, ...chosenIfaces.map((i) => (i.rxBps || 0) + (i.txBps || 0)));
      const hasCustomIfaces = Array.isArray(r.overviewInterfaces) && r.overviewInterfaces.length > 0;
      const ifacesHtml = chosenIfaces.length
        ? chosenIfaces.map((i) => {
            const totalBps = (i.rxBps || 0) + (i.txBps || 0);
            const barPct = totalBps > 0 ? Math.max(4, Math.min(100, Math.round((totalBps / maxIfaceBps) * 100))) : 0;
            const linkDot = i.disabled ? '⏸️' : i.running ? '🟢' : '🔴';
            const stateCls = i.disabled ? ' is-dimmed' : (!i.running ? ' is-down' : '');
            const wanTag = i.isWan ? '<span class="tab-badge">WAN</span>' : '';
            return `
              <div class="noc-iface-row${stateCls}" title="${escapeHtml(i.name)} · ↓ ${formatBps(i.rxBps || 0)} · ↑ ${formatBps(i.txBps || 0)} · Rx ${formatBytes(i.rxBytes || 0)} / Tx ${formatBytes(i.txBytes || 0)}">
                <div class="noc-iface-head">
                  <span class="noc-iface-name">${linkDot} <strong>${escapeHtml(i.name)}</strong></span>
                  ${wanTag}
                </div>
                <div class="noc-iface-rates mono">↓ ${formatBps(i.rxBps || 0)} · ↑ ${formatBps(i.txBps || 0)}</div>
                <div class="noc-iface-bar-track">
                  <div class="noc-iface-bar-fill ${i.running ? 'is-ok' : 'is-err'}" data-pct="${barPct}"></div>
                </div>
                <div class="noc-iface-totals mono">
                  <span>Rx ${formatBytes(i.rxBytes || 0)}</span>
                  <span>Tx ${formatBytes(i.txBytes || 0)}</span>
                </div>
              </div>
            `;
          }).join('')
        : '<div class="muted mv-text-xs">Sin interfaces reportadas todavía</div>';

      const wanIpList = Array.isArray(r.wanIps) && r.wanIps.length > 0
        ? r.wanIps
        : (r.wanIp ? [{ ip: r.wanIp, interface: 'WAN' }] : []);
      const hasMultiWan = wanIpList.length > 1;
      const wanIpStr = wanIpList[0]?.ip || 'Sin detectar';
      const canCopyWan = wanIpList.length === 1;
      const wanIpsHtml = hasMultiWan
        ? `<div class="noc-wan-chips">${wanIpList.map((w) => `
            <button type="button" class="noc-wan-chip mono" data-copy-wan="${escapeHtml(w.ip)}" title="Clic para copiar ${escapeHtml(w.ip)} (${escapeHtml(w.interface || 'WAN')})">
              <span class="noc-wan-chip-iface">${escapeHtml(w.interface || 'WAN')}</span>
              <strong>${escapeHtml(w.ip)}</strong>
              <span aria-hidden="true">📋</span>
            </button>
          `).join('')}</div>`
        : `<strong class="mono noc-wan-ip">${escapeHtml(wanIpStr)}</strong>`;
      const freshness = formatFreshnessInfo(r.lastUpdated);
      const rTags = getRouterTags(r.id);
      const sparkEntry = fleetSparkHistory.get(r.id) || { cpu: cpuVal !== null ? [cpuVal] : [0], wan: [(r.wanRxBps || 0) + (r.wanTxBps || 0)] };
      const wanTotalNow = (r.wanRxBps || 0) + (r.wanTxBps || 0);
      const tagsHtml = `
        <div class="noc-tags-row">
          ${rTags.map((t) => `<span class="noc-tag-chip">${escapeHtml(t)}<button type="button" class="noc-tag-remove" data-remove-tag-router="${escapeHtml(r.id)}" data-remove-tag="${escapeHtml(t)}" title="Quitar etiqueta" aria-label="Quitar etiqueta ${escapeHtml(t)}">&times;</button></span>`).join('')}
          ${editingTagRouterId === r.id
            ? `<form class="noc-tag-inline-form" data-tag-form-router="${escapeHtml(r.id)}"><input type="text" class="noc-tag-inline-input" maxlength="22" placeholder="Sede / etiqueta..." aria-label="Nueva etiqueta" /></form>`
            : `<button type="button" class="noc-tag-add-btn" data-add-tag-router="${escapeHtml(r.id)}" title="Añadir sede o etiqueta">+ Etiqueta</button>`
          }
        </div>
      `;

      return `
        <article class="noc-router-card ${statusClass}" data-noc-router-id="${escapeHtml(r.id)}">
          <div class="noc-card-header">
            <div class="noc-card-title-wrap">
              <div class="noc-card-title-row">
                <span class="api-dot ${dotClass}"></span>
                <h3 class="noc-card-title" title="${escapeHtml(r.displayName)}">${escapeHtml(r.displayName)}</h3>
                <span class="tel-status-pill ${statusPillClass}">${statusLabel}</span>
              </div>
              <div class="noc-card-meta mono">
                <span>${escapeHtml(r.boardName || r.host || '--')}</span>
                ${r.version ? `<span>· RouterOS ${escapeHtml(r.version)}</span>` : ''}
                ${r.uptime ? `<span>· Up ${escapeHtml(r.uptime)}</span>` : ''}
              </div>
              ${tagsHtml}
            </div>
            <div class="noc-card-actions">
              <button type="button" class="btn-ip-action" data-open-history="${escapeHtml(r.id)}" title="Ver histórico completo (6 meses)" aria-label="Ver histórico de ${escapeHtml(r.displayName)}">📈</button>
              <button type="button" class="btn-ip-action noc-pin-btn ${isPinned ? 'is-pinned' : ''}" data-pin-router="${escapeHtml(r.id)}" title="${isPinned ? 'Desfijar router' : 'Fijar router arriba'}" aria-label="Fijar router ${escapeHtml(r.displayName)}">${isPinned ? '⭐' : '☆'}</button>
              <button type="button" class="btn-ip-action" data-fleet-ifaces="${escapeHtml(r.id)}" title="Elegir interfaces a mostrar" aria-label="Elegir interfaces de ${escapeHtml(r.displayName)}">🔌</button>
              <button type="button" class="btn-ip-action" data-edit-router="${escapeHtml(r.id)}" title="Configurar router" aria-label="Configurar ${escapeHtml(r.displayName)}">⚙️</button>
            </div>
          </div>

          ${r.status === 'error' && r.lastError ? `<div class="noc-error-banner">⚠️ ${escapeHtml(r.lastError)}</div>` : ''}

          <div class="noc-wan-sensors-grid">
            <div class="noc-wan-bar">
              <div class="noc-wan-info">
                <span class="noc-block-label">${hasMultiWan ? `IPs WAN Públicas (${wanIpList.length})` : 'IP WAN Pública'}</span>
                ${wanIpsHtml}
              </div>
              <div class="noc-wan-actions">
                ${canCopyWan ? `<button type="button" class="btn btn-sm btn-secondary" data-copy-wan="${escapeHtml(wanIpStr)}" title="Copiar IP WAN">📋 Copiar</button>` : ''}
                <button type="button" class="btn btn-sm btn-primary" data-open-router="${escapeHtml(r.id)}">Abrir detalle →</button>
              </div>
            </div>

            <div class="noc-sensors-section">
              <div class="noc-section-head">
                <span class="noc-block-label">🌡️ Sensores</span>
                <span class="noc-freshness-pill ${freshness.cls} mono" data-freshness-ts="${escapeHtml(r.lastUpdated || '')}">${escapeHtml(freshness.label)}</span>
              </div>
              <div class="noc-sensors-list">${sensorsHtml}</div>
            </div>
          </div>

          <div class="noc-metrics-band">
            <div class="noc-resources-grid">
              <div class="noc-res-tile">
                <div class="noc-res-top">
                  <span>CPU</span>
                  <strong class="mono">${cpuVal !== null ? `${cpuVal}%` : '--'}</strong>
                </div>
                <div class="health-bar-track"><div class="health-bar-fill ${levelClassForPct(cpuVal)} ${cpuVal > 0 ? 'has-value' : ''}" data-pct="${cpuVal ?? 0}"></div></div>
                <span class="noc-res-sub mono">${r.cpuCount ? `${r.cpuCount} cores` : (r.architectureName || '--')}</span>
              </div>
              <div class="noc-res-tile">
                <div class="noc-res-top">
                  <span>RAM</span>
                  <strong class="mono">${memVal !== null ? `${memVal}%` : '--'}</strong>
                </div>
                <div class="health-bar-track"><div class="health-bar-fill ${levelClassForPct(memVal)} ${memVal > 0 ? 'has-value' : ''}" data-pct="${memVal ?? 0}"></div></div>
                <span class="noc-res-sub mono">${escapeHtml(memSub)}</span>
              </div>
              <div class="noc-res-tile">
                <div class="noc-res-top">
                  <span>Disco</span>
                  <strong class="mono">${diskVal !== null ? `${diskVal}%` : '--'}</strong>
                </div>
                <div class="health-bar-track"><div class="health-bar-fill ${levelClassForPct(diskVal)} ${diskVal > 0 ? 'has-value' : ''}" data-pct="${diskVal ?? 0}"></div></div>
                <span class="noc-res-sub mono">${escapeHtml(diskSub)}</span>
              </div>
            </div>

            <div class="noc-sparklines-row">
              <div class="noc-spark-tile">
                <div class="noc-spark-head">
                  <span>Tendencia CPU</span>
                  <strong class="mono">${cpuVal !== null ? `${cpuVal}%` : '--'}</strong>
                </div>
                ${buildMiniSparkSvg(sparkEntry.cpu, 'noc-spark-line-cpu', 'noc-spark-area-cpu', 100)}
              </div>
              <div class="noc-spark-tile">
                <div class="noc-spark-head">
                  <span>Tendencia WAN</span>
                  <strong class="mono">${formatBps(wanTotalNow)}</strong>
                </div>
                ${buildMiniSparkSvg(sparkEntry.wan, 'noc-spark-line-wan', 'noc-spark-area-wan')}
              </div>
            </div>
          </div>

          <div class="noc-ifaces-section">
            <div class="noc-section-head">
              <span class="noc-block-label">🔌 Interfaces (${hasCustomIfaces ? `${chosenIfaces.length} seleccionadas` : 'auto'})</span>
              <button type="button" class="tel-link-btn" data-fleet-ifaces="${escapeHtml(r.id)}">Elegir</button>
            </div>
            <div class="noc-ifaces-list">${ifacesHtml}</div>
          </div>
        </article>
      `;
    }).join('');

    applyDynamicWidths(grid);
  }

  function mergeSnapshotIntoRouterList(snap) {
    if (!snap || !snap.routerId) return;
    const idx = routersList.findIndex((r) => r.id === snap.routerId);
    if (idx === -1) return;
    const sys = snap.system || {};
    const totalMem = Number(sys['total-memory']) || 0;
    const freeMem = Number(sys['free-memory']) || 0;
    const memUsedBytes = totalMem > 0 ? Math.max(0, totalMem - freeMem) : (routersList[idx].memUsedBytes || 0);
    const totalDisk = Number(sys['total-hdd-space']) || 0;
    const freeDisk = Number(sys['free-hdd-space']) || 0;
    const diskUsedBytes = totalDisk > 0 ? Math.max(0, totalDisk - freeDisk) : (routersList[idx].diskUsedBytes || 0);
    const wanIfs = (snap.interfaces || []).filter((i) => i.isWan && !i.disabled);
    const hasIfaces = Array.isArray(snap.interfaces);

    routersList[idx] = {
      ...routersList[idx],
      status: snap.status,
      lastError: snap.lastError || null,
      lastUpdated: snap.lastUpdated || null,
      routerIdentity: snap.routerIdentity || routersList[idx].routerIdentity,
      displayName: snap.routerName || routersList[idx].displayName,
      boardName: sys['board-name'] || routersList[idx].boardName,
      architectureName: sys['architecture-name'] || routersList[idx].architectureName,
      version: sys.version || routersList[idx].version,
      uptime: sys.uptime || routersList[idx].uptime,
      cpuLoad: sys['cpu-load'] !== undefined ? Number(sys['cpu-load']) || 0 : routersList[idx].cpuLoad,
      cpuCount: sys['cpu-count'] ? Number(sys['cpu-count']) || routersList[idx].cpuCount : routersList[idx].cpuCount,
      memUsedPct: totalMem > 0 ? Math.round((memUsedBytes / totalMem) * 100) : routersList[idx].memUsedPct,
      memUsedBytes,
      memTotalBytes: totalMem || routersList[idx].memTotalBytes || 0,
      diskUsedPct: totalDisk > 0 ? Math.round((diskUsedBytes / totalDisk) * 100) : routersList[idx].diskUsedPct,
      diskUsedBytes,
      diskTotalBytes: totalDisk || routersList[idx].diskTotalBytes || 0,
      wanIp: snap.wanIp !== undefined ? snap.wanIp : routersList[idx].wanIp,
      wanIps: Array.isArray(snap.wanIps) ? snap.wanIps : (routersList[idx].wanIps || []),
      wanRxBps: hasIfaces ? wanIfs.reduce((a, i) => a + (i.rxBps || 0), 0) : routersList[idx].wanRxBps,
      wanTxBps: hasIfaces ? wanIfs.reduce((a, i) => a + (i.txBps || 0), 0) : routersList[idx].wanTxBps,
      health: Array.isArray(snap.health) ? snap.health : (routersList[idx].health || []),
      overviewInterfaces: Array.isArray(snap.overviewInterfaces) ? snap.overviewInterfaces : (routersList[idx].overviewInterfaces || []),
      interfaces: hasIfaces ? snap.interfaces : (routersList[idx].interfaces || []),
      devicesCount: Array.isArray(snap.devices) ? snap.devices.length : routersList[idx].devicesCount,
    };
    sharedState.routersList = routersList;
    recordFleetSparkSample(routersList[idx]);
    checkRouterAlertsTransition(routersList[idx], snap);
    renderRouterSelector();
    renderFleetCards();
    renderFleetOverviewTab();
  }

  function getActiveRouterId() {
    if (activeRouterId) return activeRouterId;
    return defaultRouterId || 'default';
  }

  function renderRouterSelector() {
    const sel = document.getElementById('routerSelector');
    const dot = document.getElementById('apiStatusDot');
    const banner = document.getElementById('apiStatusBanner');
    if (!sel) return;

    const options = [];
    const onlineCount = routersList.filter((r) => r.status === 'connected').length;
    if (routersList.length >= 2) {
      options.push(`<option value="all">🌐 Flota (${onlineCount}/${routersList.length} online)</option>`);
    }
    if (routersList.length === 0) {
      options.push('<option value="default">API: Sin configurar</option>');
    } else {
      for (const r of routersList) {
        const icon = r.status === 'connected' ? '🟢' : r.status === 'error' ? '🔴' : r.status === 'paused' ? '⏸️' : '⚪';
        const suffix = r.boardName ? ` · ${r.boardName}` : (r.host ? ` · ${r.host}` : '');
        options.push(`<option value="${escapeHtml(r.id)}">${icon} ${escapeHtml(r.displayName)}${escapeHtml(suffix)}</option>`);
      }
    }
    sel.innerHTML = options.join('');

    const cur = getActiveRouterId();
    const validValues = new Set(Array.from(sel.options).map((o) => o.value));
    if (validValues.has(cur)) {
      sel.value = cur;
    } else if (routersList.length > 0) {
      activeRouterId = defaultRouterId || routersList[0].id;
      sel.value = activeRouterId;
    } else {
      sel.value = 'default';
    }

    if (dot) {
      dot.className = 'api-dot';
      if (sel.value === 'all') {
        if (onlineCount > 0) dot.classList.add('connected');
        else if (routersList.some((r) => r.status === 'error')) dot.classList.add('error');
        if (banner) banner.title = `Flota: ${onlineCount} de ${routersList.length} routers conectados`;
      } else {
        const activeRouter = routersList.find((r) => r.id === sel.value);
        if (activeRouter?.status === 'connected') {
          dot.classList.add('connected');
          if (banner) banner.title = `${activeRouter.displayName} · RouterOS ${activeRouter.version || ''} · CPU ${activeRouter.cpuLoad ?? 0}%`;
        } else if (activeRouter?.status === 'error') {
          dot.classList.add('error');
          if (banner) banner.title = activeRouter.lastError || 'Error de conexión';
        } else if (banner) {
          banner.title = 'Configura o gestiona tus routers MikroTik';
        }
      }
    }

    const ifaceBtn = document.getElementById('btnToggleIfaceSelector');
    if (ifaceBtn) {
      const isFleet = sel.value === 'all';
      ifaceBtn.disabled = isFleet;
      ifaceBtn.title = isFleet ? 'Selecciona un router concreto para configurar sus interfaces monitorizadas' : '';
    }
  }

  function renderFleetCards() {
    const section = document.getElementById('fleetOverviewSection');
    const grid = document.getElementById('fleetCardsGrid');
    const badge = document.getElementById('fleetSummaryBadge');
    if (!section || !grid) return;

    if (routersList.length < 2) {
      section.classList.add('hidden');
      return;
    }
    section.classList.remove('hidden');

    const onlineCount = routersList.filter((r) => r.status === 'connected').length;
    if (badge) badge.textContent = `${onlineCount}/${routersList.length} online`;

    const cur = getActiveRouterId();
    grid.innerHTML = routersList.map((r) => {
      const statusClass = r.status === 'error' ? 'is-error' : r.status === 'paused' ? 'is-paused' : '';
      const activeClass = cur === r.id ? 'active' : '';
      const dotClass = r.status === 'connected' ? 'connected' : r.status === 'error' ? 'error' : '';
      const wanBps = (r.wanRxBps || 0) + (r.wanTxBps || 0);
      return `
        <article class="fleet-card ${activeClass} ${statusClass}" data-router-id="${escapeHtml(r.id)}">
          <div class="fleet-card-top">
            <div class="fleet-card-name">
              <span class="api-dot ${dotClass}"></span>
              <span title="${escapeHtml(r.displayName)}">${escapeHtml(r.displayName)}</span>
            </div>
            <button type="button" class="fleet-card-edit-btn" data-edit-router="${escapeHtml(r.id)}" title="Editar ${escapeHtml(r.displayName)}">⚙️</button>
          </div>
          <div class="fleet-card-sub">
            <span>${escapeHtml(r.boardName || r.host || '--')}</span>
            <span class="mono" title="${escapeHtml(Array.isArray(r.wanIps) && r.wanIps.length > 0 ? r.wanIps.map((w) => `${w.interface || 'WAN'}: ${w.ip}`).join(' · ') : (r.wanIp || ''))}">${escapeHtml(
              Array.isArray(r.wanIps) && r.wanIps.length > 1
                ? `${r.wanIps[0].ip} (+${r.wanIps.length - 1})`
                : (r.wanIp || (r.status === 'paused' ? 'Pausado' : r.status === 'error' ? 'Error' : '--'))
            )}</span>
          </div>
          <div class="fleet-card-metrics">
            <div class="fleet-metric-box">
              <span>CPU / RAM</span>
              <strong class="mono">${r.cpuLoad !== null ? `${r.cpuLoad}%` : '--'} · ${r.memUsedPct !== null ? `${r.memUsedPct}%` : '--'}</strong>
            </div>
            <div class="fleet-metric-box">
              <span>Tráfico WAN</span>
              <strong class="mono">${formatBps(wanBps)}</strong>
            </div>
            <div class="fleet-metric-box">
              <span>Equipos</span>
              <strong class="mono">${r.devicesCount || 0}</strong>
            </div>
          </div>
        </article>
      `;
    }).join('');
  }

  function formatDestLabel(ip) {
    const clean = String(ip || '').trim();
    if (!clean) return '--';
    if (typeof bridge.resolveDeviceInfo === 'function') {
      const info = bridge.resolveDeviceInfo(clean);
      if (info && info.isLocal) {
        return info.isAliased || info.displayName !== clean
          ? `${info.iconEmoji} ${escapeHtml(info.displayName)} <span class="muted mono mv-text-xs">(${escapeHtml(clean)})</span>`
          : `${info.iconEmoji} ${escapeHtml(clean)}`;
      }
    }
    const geo = typeof bridge.getGeoIpCached === 'function' ? bridge.getGeoIpCached(clean) : null;
    if (geo && !geo.pending && geo.emoji) {
      return `${geo.emoji} ${escapeHtml(clean)}${geo.country && geo.country !== 'UNK' ? ` <span class="muted mv-text-xs">(${escapeHtml(geo.country)})</span>` : ''}`;
    }
    if (typeof bridge.resolveGeoIp === 'function' && clean.includes('.')) {
      bridge.resolveGeoIp(clean).catch(() => {});
    }
    return escapeHtml(clean);
  }

  async function apiFetch(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    const res = await baseApiFetch(url, { ...options, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function renderSnapshot(snap) {
    if (!snap) return;
    sharedState.mikrotikSnapshot = snap;

    if (snap.mode === 'fleet' && Array.isArray(snap.routers)) {
      routersList = snap.routers;
      sharedState.routersList = routersList;
      renderRouterSelector();
      renderFleetCards();
      renderFleetOverviewTab();
    } else if (snap.routerId) {
      mergeSnapshotIntoRouterList(snap);
    }

    const s = snap.summary || {};
    const tabBadgeTraffic = document.getElementById('tabBadgeTraffic');
    if (tabBadgeTraffic) tabBadgeTraffic.textContent = String(s.totalConnections || 0);

    const elInet = document.getElementById('apiKpiInternetBytes');
    const elInetC = document.getElementById('apiKpiInternetConns');
    const elInt = document.getElementById('apiKpiInternalBytes');
    const elIntC = document.getElementById('apiKpiInternalConns');
    const elTot = document.getElementById('apiKpiTotalConns');
    const elUpd = document.getElementById('apiKpiLastUpdated');

    if (elInet) elInet.textContent = formatBytes(s.internetBytes);
    if (elInetC) elInetC.textContent = `${s.internetConnections || 0} conexiones activas`;
    if (elInt) elInt.textContent = formatBytes(s.internalBytes);
    if (elIntC) elIntC.textContent = `${s.internalConnections || 0} conexiones activas`;
    if (elTot) elTot.textContent = String(s.totalConnections || 0);
    if (elUpd) elUpd.textContent = snap.lastUpdated ? `Actualizado: ${new Date(snap.lastUpdated).toLocaleTimeString()}` : 'Sin datos';

    const nowTs = Date.now();
    if (bridge.loadDeviceTraffic && (nowTs - lastDeviceTrafficFetchAt >= 10000)) {
      lastDeviceTrafficFetchAt = nowTs;
      bridge.loadDeviceTraffic();
    }

    const destEl = document.getElementById('apiTopDestinations');
    if (destEl) {
      destEl.innerHTML = (s.topDestinations || []).length
        ? s.topDestinations.map((d) => `<div class="api-list-item"><span>${formatDestLabel(d.ip)}</span><strong>${formatBytes(d.bytes)}</strong></div>`).join('')
        : '<div class="muted">Sin datos de destino</div>';
    }

    const ifBody = document.getElementById('apiInterfacesBody');
    if (ifBody) {
      lastSnapshot = snap;
      if (Array.isArray(snap.monitoredInterfaces)) {
        currentMonitoredInterfaces = snap.monitoredInterfaces;
      }
      const ifaces = snap.interfaces || [];
      lastAllInterfaces = ifaces;

      const hasFilter = currentMonitoredInterfaces.length > 0;
      const monitoredSet = new Set(currentMonitoredInterfaces);
      const monitoredIfaces = ifaces.filter((i) =>
        i.monitored !== undefined ? i.monitored : (!hasFilter || monitoredSet.has(i.name))
      );

      const filterSummaryEl = document.getElementById('apiIfaceFilterSummary');
      if (filterSummaryEl) {
        filterSummaryEl.textContent = hasFilter
          ? `Monitorizando ${monitoredIfaces.length} de ${ifaces.length} interfaces`
          : `Monitorizando todas (${ifaces.length} interfaces · sin filtro)`;
      }

      const activeIfaces = monitoredIfaces.filter((i) => !i.disabled && i.running);
      const downIfaces = monitoredIfaces.filter((i) => !i.disabled && !i.running);
      const downWanCount = downIfaces.filter((i) => i.isWan).length;
      const totalRxBps = monitoredIfaces.reduce((acc, i) => acc + (i.rxBps || 0), 0);
      const totalTxBps = monitoredIfaces.reduce((acc, i) => acc + (i.txBps || 0), 0);

      const elUp = document.getElementById('apiIfaceCountUp');
      const elTotIf = document.getElementById('apiIfaceCountTotal');
      const elDown = document.getElementById('apiIfaceCountDown');
      const elDownWan = document.getElementById('apiIfaceDownWan');
      const elTotBps = document.getElementById('apiIfaceTotalBps');
      const elTotBpsSub = document.getElementById('apiIfaceTotalBpsSub');

      if (elUp) elUp.textContent = String(activeIfaces.length);
      if (elTotIf) {
        elTotIf.textContent = hasFilter
          ? `${monitoredIfaces.length} monitorizadas (${ifaces.length} totales)`
          : `${ifaces.length} totales`;
      }
      if (elDown) {
        elDown.textContent = String(downIfaces.length);
        elDown.classList.toggle('is-alert', downIfaces.length > 0);
      }
      if (elDownWan) elDownWan.textContent = `${downWanCount} WAN afectadas`;
      if (elTotBps) elTotBps.textContent = formatBps(totalRxBps + totalTxBps);
      if (elTotBpsSub) elTotBpsSub.textContent = `Rx ${formatBps(totalRxBps)} · Tx ${formatBps(totalTxBps)}`;

      const barsEl = document.getElementById('apiIfaceTrafficBars');
      if (barsEl) {
        const sorted = [...monitoredIfaces]
          .filter((i) => !i.disabled)
          .sort((a, b) => (b.rxBps + b.txBps) - (a.rxBps + a.txBps))
          .slice(0, 6);
        const maxBps = Math.max(1, ...sorted.map((i) => (i.rxBps || 0) + (i.txBps || 0)));
        barsEl.innerHTML = sorted.length
          ? sorted
              .map((i) => {
                const total = (i.rxBps || 0) + (i.txBps || 0);
                const pct = Math.min(100, Math.round((total / maxBps) * 100));
                return `<div class="mv-mb-8">
                  <div class="api-list-item mv-mb-4">
                    <span><strong>${escapeHtml(i.name)}</strong> ${i.isWan ? '<span class="tab-badge">WAN</span>' : ''} ${i.running ? '' : '🔴'}</span>
                    <strong>${formatBps(total)}</strong>
                  </div>
                  <div class="prog-track">
                    <div class="prog-fill ${i.running ? 'is-ok' : 'is-err'}" data-pct="${pct}"></div>
                  </div>
                </div>`;
              })
              .join('')
          : '<div class="muted">Sin interfaces activas monitorizadas</div>';
        applyDynamicWidths(barsEl);
      }

      const eventsEl = document.getElementById('apiIfaceEventsList');
      if (eventsEl) {
        const evs = (snap.interfaceEvents || []).filter((ev) => !hasFilter || monitoredSet.has(ev.iface));
        eventsEl.innerHTML = evs.length
          ? evs
              .slice(0, 10)
              .map((ev) => {
                const time = ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '--:--:--';
                const badge = ev.event === 'down' ? '🔴 Caída' : '🟢 Recuperada';
                return `<div class="api-list-item">
                  <span>${badge} · <strong>${escapeHtml(ev.iface)}</strong> ${ev.isWan ? '<span class="tab-badge">WAN</span>' : ''}</span>
                  <span class="muted">${escapeHtml(time)}</span>
                </div>`;
              })
              .join('')
          : '<div class="muted">Sin cambios de estado registrados</div>';
      }

      const showUnmonitored = Boolean(document.getElementById('chkShowUnmonitoredIfaces')?.checked);
      const tableIfaces = showUnmonitored ? ifaces : monitoredIfaces;

      const isFleetView = getActiveRouterId() === 'all';
      ifBody.innerHTML = tableIfaces.length
        ? tableIfaces
            .map((i) => {
              const isMonitored = i.monitored !== undefined ? i.monitored : (!hasFilter || monitoredSet.has(i.name));
              const rowClass = !isMonitored ? ' class="is-dimmed"' : '';
              const unmonBadge = !isMonitored ? ' <span class="muted mv-text-xs">(No monitorizada)</span>' : '';
              const routerBadge = isFleetView && i.sourceRouterName ? `<span class="router-chip">${escapeHtml(i.sourceRouterName)}</span>` : '';
              const errs = (i.rxErrors || 0) + (i.txErrors || 0);
              const drops = (i.rxDrops || 0) + (i.txDrops || 0);
              const downs = i.linkDowns || 0;
              return `<tr${rowClass}>
                <td><strong>${escapeHtml(i.name)}</strong> ${i.isWan ? '<span class="tab-badge">WAN</span>' : ''}${routerBadge}${unmonBadge}</td>
                <td>${escapeHtml(i.type)}</td>
                <td>${i.disabled ? 'Deshabilitada' : i.running ? '🟢 Activa' : '🔴 Caída / Inactiva'}</td>
                <td>${formatBps(i.rxBps)}</td>
                <td>${formatBps(i.txBps)}</td>
                <td>${formatBytes(i.rxBytes)}</td>
                <td>${formatBytes(i.txBytes)}</td>
                <td class="${errs > 0 ? 'metric-alert-cell' : 'muted'}">${i.rxErrors || 0} / ${i.txErrors || 0}</td>
                <td class="${drops > 0 ? 'metric-alert-cell' : 'muted'}">${drops}</td>
                <td class="${downs > 0 ? 'metric-warn-cell' : 'muted'}">${downs}</td>
              </tr>`;
            })
            .join('')
        : '<tr><td colspan="10" class="muted">Sin interfaces disponibles</td></tr>';
      reapplyTableSort(ifBody);
    }

    // Salud y Parametros del Router
    const sys = snap.system || {};
    const elCpu = document.getElementById('apiRouterCpu');
    const elCpuSub = document.getElementById('apiRouterCpuSub');
    const elCpuTile = document.getElementById('apiRouterCpuTile');
    const elMem = document.getElementById('apiRouterMem');
    const elMemSub = document.getElementById('apiRouterMemSub');
    const elMemTile = document.getElementById('apiRouterMemTile');
    const elDisk = document.getElementById('apiRouterDisk');
    const elDiskSub = document.getElementById('apiRouterDiskSub');
    const elDiskTile = document.getElementById('apiRouterDiskTile');
    const elUp = document.getElementById('apiRouterUptime');
    const elVer = document.getElementById('apiRouterVersion');
    const elArch = document.getElementById('apiRouterArch');
    const elBoard = document.getElementById('apiRouterBoard');
    const elWanIp = document.getElementById('apiRouterWanIp');

    const elWanBadge = document.getElementById('apiRouterWanBadge');
    const elWanChanges = document.getElementById('apiRouterWanChanges');
    const elWgBadge = document.getElementById('apiRouterWireguardBadge');
    const elBlBadge = document.getElementById('apiRouterBlacklistBadge');

    const hasCpu = sys['cpu-load'] !== undefined;
    const cpuPct = hasCpu ? (Number(sys['cpu-load']) || 0) : null;
    if (elCpu) elCpu.textContent = cpuPct !== null ? `${cpuPct}%` : '--';
    if (elCpuSub) {
      const cores = sys['cpu-count'] ? Number(sys['cpu-count']) : 0;
      const freq = sys['cpu-frequency'] ? Number(sys['cpu-frequency']) : 0;
      if (cores && freq) {
        elCpuSub.textContent = `${cores}× ${freq} MHz`;
      } else if (cores) {
        elCpuSub.textContent = `${cores} núcleos`;
      } else {
        elCpuSub.textContent = hasCpu ? 'Carga actual' : '--';
      }
    }
    if (elCpuTile) {
      elCpuTile.title = hasCpu
        ? `Carga CPU: ${cpuPct}%${sys.cpu ? ` · ${sys.cpu}` : ''}`
        : 'Sin datos de CPU';
    }

    const totalMem = Number(sys['total-memory']) || 0;
    const freeMem = sys['free-memory'] !== undefined ? Math.max(0, Number(sys['free-memory']) || 0) : null;
    if (totalMem > 0 && freeMem !== null) {
      const usedMem = Math.max(0, totalMem - freeMem);
      const memUsedPct = Math.max(0, Math.min(100, Math.round((usedMem / totalMem) * 100)));
      if (elMem) elMem.textContent = `${memUsedPct}%`;
      if (elMemSub) elMemSub.textContent = formatCompactMemPair(usedMem, totalMem);
      if (elMemTile) {
        elMemTile.title = `Usada: ${formatBytes(usedMem)} · Libre: ${formatBytes(freeMem)} · Total: ${formatBytes(totalMem)}`;
      }
    } else {
      if (elMem) elMem.textContent = '--';
      if (elMemSub) elMemSub.textContent = '--';
      if (elMemTile) elMemTile.title = '';
    }

    const totalDisk = Number(sys['total-hdd-space']) || 0;
    const freeDisk = sys['free-hdd-space'] !== undefined ? Math.max(0, Number(sys['free-hdd-space']) || 0) : null;
    if (totalDisk > 0 && freeDisk !== null) {
      const usedDisk = Math.max(0, totalDisk - freeDisk);
      const diskUsedPct = Math.max(0, Math.min(100, Math.round((usedDisk / totalDisk) * 100)));
      if (elDisk) elDisk.textContent = `${diskUsedPct}%`;
      if (elDiskSub) elDiskSub.textContent = formatCompactMemPair(usedDisk, totalDisk);
      if (elDiskTile) {
        elDiskTile.title = `Usado: ${formatBytes(usedDisk)} · Libre: ${formatBytes(freeDisk)} · Total: ${formatBytes(totalDisk)}`;
      }
    } else {
      if (elDisk) elDisk.textContent = '--';
      if (elDiskSub) elDiskSub.textContent = '--';
      if (elDiskTile) elDiskTile.title = '';
    }

    if (elUp) elUp.textContent = sys.uptime || '--';
    if (elVer) elVer.textContent = sys.version ? `RouterOS ${sys.version}` : '--';
    if (elArch) elArch.textContent = sys['architecture-name'] || '--';
    if (elBoard) elBoard.textContent = sys['board-name'] || '--';
    if (elWanIp) {
      const snapWanList = Array.isArray(snap.wanIps) ? snap.wanIps : [];
      if (snap.mode === 'fleet' && snapWanList.length > 0) {
        const byRouter = new Map();
        for (const w of snapWanList) {
          const rLabel = w.sourceRouterName || w.sourceRouterId || 'Router';
          if (!byRouter.has(rLabel)) byRouter.set(rLabel, []);
          byRouter.get(rLabel).push(w);
        }
        elWanIp.innerHTML = `<div class="wan-fleet-groups">${Array.from(byRouter.entries()).map(([rLabel, ips]) => `
          <div class="wan-fleet-group">
            <span class="wan-fleet-router">${escapeHtml(rLabel)}</span>
            <div class="wan-multi-list">${ips.map((w) => `
              <button type="button" class="noc-wan-chip mono" data-copy-wan-inline="${escapeHtml(w.ip)}" title="Clic para copiar ${escapeHtml(w.ip)} (${escapeHtml(w.interface || 'WAN')})">
                <span class="noc-wan-chip-iface">${escapeHtml(w.interface || 'WAN')}</span>
                <strong>${escapeHtml(w.ip)}</strong>
              </button>
            `).join('')}</div>
          </div>
        `).join('')}</div>`;
        elWanIp.querySelectorAll('[data-copy-wan-inline]').forEach((btn) => {
          btn.addEventListener('click', () => {
            copyToClipboard(btn.getAttribute('data-copy-wan-inline'), 'IP WAN copiada al portapapeles.');
          });
        });
      } else if (snapWanList.length > 1) {
        elWanIp.innerHTML = `<div class="wan-multi-list">${snapWanList.map((w) => `
          <button type="button" class="noc-wan-chip mono" data-copy-wan-inline="${escapeHtml(w.ip)}" title="Clic para copiar ${escapeHtml(w.ip)}">
            <span class="noc-wan-chip-iface">${escapeHtml(w.interface || 'WAN')}</span>
            <strong>${escapeHtml(w.ip)}</strong>
          </button>
        `).join('')}</div>`;
        elWanIp.querySelectorAll('[data-copy-wan-inline]').forEach((btn) => {
          btn.addEventListener('click', () => {
            copyToClipboard(btn.getAttribute('data-copy-wan-inline'), 'IP WAN copiada al portapapeles.');
          });
        });
      } else {
        elWanIp.textContent = snap.wanIp || 'Sin detectar';
      }
    }
    if (elWanBadge) {
      elWanBadge.textContent = snap.status === 'connected' ? 'ONLINE' : 'API';
      elWanBadge.className = `tel-status-pill ${snap.status === 'connected' ? 'up' : snap.status === 'error' ? 'down' : 'unknown'}`;
    }
    if (elWanChanges) {
      const changesCount = Array.isArray(snap.wanIpHistory) ? snap.wanIpHistory.length : 0;
      elWanChanges.textContent = `${changesCount} cambios`;
    }
    if (elWgBadge) {
      const wgCount = Array.isArray(snap.wireguardPeers) ? snap.wireguardPeers.length : 0;
      elWgBadge.textContent = `WG: ${wgCount} peers`;
    }
    if (elBlBadge) {
      const blTotal = snap.blacklist?.total || 0;
      elBlBadge.textContent = `BL: ${blTotal} IPs`;
    }

    const nwEl = document.getElementById('apiRouterNetwatch');
    if (nwEl) {
      const nw = snap.netwatch || [];
      nwEl.innerHTML = nw.length
        ? nw.map((n) => `<div class="api-list-item"><span>${escapeHtml(n.host)} ${n.comment ? `(${escapeHtml(n.comment)})` : ''}</span><strong>${n.status === 'up' ? '🟢 UP' : n.status === 'down' ? '🔴 DOWN' : escapeHtml(n.status)}</strong></div>`).join('')
        : '<div class="muted">Sin sondas Netwatch configuradas</div>';
    }

    const senEl = document.getElementById('apiRouterSensors');
    if (senEl) {
      const sen = snap.health || [];
      senEl.innerHTML = sen.length
        ? sen.map((h) => `<div class="api-list-item"><span>${escapeHtml(h.name)}</span><strong>${escapeHtml(h.value)} ${escapeHtml(h.type)}</strong></div>`).join('')
        : '<div class="muted">Sin sensores disponibles</div>';
    }

    if (bridge.onDevicesDataUpdated) {
      bridge.onDevicesDataUpdated();
    }
    if (bridge.onVisualizationsUpdate) {
      bridge.onVisualizationsUpdate(snap);
    }
  }

  function formatUptime(sec) {
    const s = Number(sec) || 0;
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h ${m}m`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m`;
  }

  const localVmSparkHistory = { cpu: [], ram: [] };

  function renderVmMetrics(vm) {
    if (!vm) return;
    const elCpu = document.getElementById('vmCpuUsage');
    const elCpuBar = document.getElementById('vmCpuBar');
    const elCpuMeta = document.getElementById('vmCpuMeta');
    const elRam = document.getElementById('vmRamUsage');
    const elRamBar = document.getElementById('vmRamBar');
    const elRamMeta = document.getElementById('vmRamMeta');
    const elDisk = document.getElementById('vmDiskUsage');
    const elDiskBar = document.getElementById('vmDiskBar');
    const elDiskMeta = document.getElementById('vmDiskMeta');
    const elUp = document.getElementById('vmUptime');
    const elHost = document.getElementById('vmHostMeta');

    const cpuPct = Math.max(0, Math.min(100, Number(vm.cpuUsagePercent) || 0));
    const ramPct = Math.max(0, Math.min(100, Number(vm.memory?.usedPercent) || 0));
    const diskPct = Math.max(0, Math.min(100, Number(vm.disk?.usedPercent) || 0));

    if (elCpu) elCpu.textContent = `${cpuPct}%`;
    if (elCpuBar) {
      elCpuBar.className = `health-bar-fill ${levelClassForPct(cpuPct)} ${cpuPct > 0 ? 'has-value' : ''}`;
      elCpuBar.setAttribute('data-pct', String(Math.round(cpuPct)));
    }
    if (elCpuMeta) elCpuMeta.textContent = `${vm.cpuCount || 0} núcleos · Load: ${(vm.loadAvg || []).join(', ')}`;

    if (elRam) elRam.textContent = `${ramPct}%`;
    if (elRamBar) {
      elRamBar.className = `health-bar-fill ${levelClassForPct(ramPct)} ${ramPct > 0 ? 'has-value' : ''}`;
      elRamBar.setAttribute('data-pct', String(Math.round(ramPct)));
    }
    if (elRamMeta) elRamMeta.textContent = `${formatBytes(vm.memory?.usedBytes)} / ${formatBytes(vm.memory?.totalBytes)}`;

    if (elDisk) elDisk.textContent = `${diskPct}%`;
    if (elDiskBar) {
      elDiskBar.className = `health-bar-fill ${levelClassForPct(diskPct)} ${diskPct > 0 ? 'has-value' : ''}`;
      elDiskBar.setAttribute('data-pct', String(Math.round(diskPct)));
    }
    if (elDiskMeta) elDiskMeta.textContent = `${formatBytes(vm.disk?.usedBytes)} / ${formatBytes(vm.disk?.totalBytes)}`;

    if (elUp) elUp.textContent = formatUptime(vm.uptimeSeconds);
    if (elHost) elHost.textContent = `${vm.hostname || ''} · ${vm.platform || ''}`;

    const vmCard = document.getElementById('vmStatusCard');
    if (vmCard) applyDynamicWidths(vmCard);

    // Sparklines en vivo CPU y RAM del servidor
    localVmSparkHistory.cpu.push(cpuPct);
    if (localVmSparkHistory.cpu.length > 30) localVmSparkHistory.cpu.shift();
    localVmSparkHistory.ram.push(ramPct);
    if (localVmSparkHistory.ram.length > 30) localVmSparkHistory.ram.shift();

    const sparkCpuNow = document.getElementById('vmSparkCpuNow');
    const sparkCpuWrap = document.getElementById('vmSparkCpuWrap');
    const sparkRamNow = document.getElementById('vmSparkRamNow');
    const sparkRamWrap = document.getElementById('vmSparkRamWrap');
    if (sparkCpuNow) sparkCpuNow.textContent = `${cpuPct}%`;
    if (sparkCpuWrap) sparkCpuWrap.innerHTML = buildMiniSparkSvg(localVmSparkHistory.cpu, 'noc-spark-line-cpu', 'noc-spark-area-cpu', 100);
    if (sparkRamNow) sparkRamNow.textContent = `${ramPct}%`;
    if (sparkRamWrap) sparkRamWrap.innerHTML = buildMiniSparkSvg(localVmSparkHistory.ram, 'noc-spark-line-wan', 'noc-spark-area-wan', 100);
  }

  function renderLocalHealth(health) {
    if (!health) return;
    const elOverall = document.getElementById('localHealthOverall');
    const elMongo = document.getElementById('localHealthMongo');
    const elMongoBadge = document.getElementById('localHealthMongoBadge');
    const elMongoSub = document.getElementById('localHealthMongoSub');
    const elPollers = document.getElementById('localHealthPollers');
    const elPollersBadge = document.getElementById('localHealthPollersBadge');
    const elPollersSub = document.getElementById('localHealthPollersSub');
    const elInteg = document.getElementById('localHealthIntegrations');
    const elIntegSub = document.getElementById('localHealthIntegrationsSub');
    const elProcUp = document.getElementById('localHealthProcessUptime');
    const elProcVer = document.getElementById('localHealthVersion');
    const elProcMeta = document.getElementById('localHealthProcessMeta');
    const btnTestWh = document.getElementById('btnLocalTestWebhook');

    if (elOverall) {
      const ok = health.status === 'ok';
      elOverall.textContent = ok ? 'SALUDABLE' : 'DEGRADADO';
      elOverall.className = `tel-status-pill ${ok ? 'up' : 'down'}`;
    }

    const mongoOk = Boolean(health.mongo?.connected);
    if (elMongoBadge) {
      elMongoBadge.textContent = mongoOk ? 'ONLINE' : 'OFFLINE';
      elMongoBadge.className = `tel-status-pill ${mongoOk ? 'up' : 'down'}`;
    }
    if (elMongo) {
      const stats = health.mongo?.stats;
      elMongo.textContent = mongoOk
        ? (stats ? formatBytes(stats.storageSizeBytes || stats.dataSizeBytes || 0) : 'Conectado')
        : 'Sin conexión';
    }
    if (elMongoSub) {
      const stats = health.mongo?.stats;
      if (mongoOk && stats) {
        const parts = [];
        if (stats.logsCount !== null && stats.logsCount !== undefined) parts.push(`${stats.logsCount.toLocaleString()} logs`);
        if (stats.archiveCount !== null && stats.archiveCount !== undefined) parts.push(`${stats.archiveCount.toLocaleString()} bloques hist.`);
        parts.push('TTL 90d');
        elMongoSub.textContent = parts.join(' · ');
      } else {
        elMongoSub.textContent = mongoOk ? 'Retención logs: 90 días' : (health.mongo?.error || 'Revisa MONGO_URL');
      }
    }

    if (health.pollers) {
      const allUp = health.pollers.enabled === 0 || (health.pollers.connected >= health.pollers.enabled && health.pollers.error === 0);
      if (elPollersBadge) {
        elPollersBadge.textContent = allUp ? 'OK' : `${health.pollers.error} ERR`;
        elPollersBadge.className = `tel-status-pill ${allUp ? 'up' : 'down'}`;
      }
      if (elPollers) elPollers.textContent = `${health.pollers.connected || 0} / ${health.pollers.total || 0}`;
      if (elPollersSub) elPollersSub.textContent = `${health.pollers.enabled || 0} activos · ${health.pollers.error || 0} con error`;
    }

    if (elInteg) {
      const whOn = Boolean(health.webhooks?.enabled);
      const aiOn = Boolean(health.ai?.enabled);
      elInteg.innerHTML = `
        <span class="tel-status-pill ${whOn ? 'up' : 'unknown'}">Webhook ${whOn ? 'ON' : 'OFF'}</span>
        <span class="tel-status-pill ${aiOn ? 'up' : 'unknown'}">IA ${aiOn ? 'ON' : 'OFF'}</span>
      `;
    }
    if (btnTestWh) {
      btnTestWh.classList.toggle('hidden', !health.webhooks?.enabled);
    }
    if (elIntegSub) {
      const sched = health.ai?.schedule && health.ai.schedule !== 'off' ? `Informes IA: ${health.ai.schedule}` : 'Informes IA manuales';
      const sig = health.webhooks?.secretConfigured ? ' · Firma HMAC activa' : '';
      elIntegSub.textContent = `${sched}${sig}`;
    }

    if (elProcUp) elProcUp.textContent = formatUptime(health.uptimeSec);
    if (elProcVer) elProcVer.textContent = health.appVersion ? `v${health.appVersion}` : 'v--';
    if (elProcMeta && health.process) {
      const rss = formatBytes(health.process.rssBytes || 0);
      const ws = Number(health.process.wsClients) || 0;
      elProcMeta.textContent = `${health.process.nodeVersion || 'Node'} · RAM ${rss} · ${ws} WS`;
    }
  }

  async function refreshLocalSystemMetrics() {
    const [vm, health] = await Promise.all([
      apiFetch('/api/vm/metrics').catch(() => null),
      apiFetch('/api/health/deep').catch(() => null),
    ]);
    renderVmMetrics(vm);
    renderLocalHealth(health);
  }
  bridge.refreshLocalSystem = refreshLocalSystemMetrics;

  async function loadRouters() {
    try {
      const data = await apiFetch('/api/mikrotik/routers');
      routersList = Array.isArray(data.routers) ? data.routers : [];
      defaultRouterId = data.defaultRouterId || (routersList[0]?.id) || 'default';

      if (activeRouterId === 'all' && routersList.length < 2) {
        activeRouterId = defaultRouterId;
      } else if (activeRouterId && activeRouterId !== 'all' && !routersList.some((r) => r.id === activeRouterId)) {
        activeRouterId = defaultRouterId;
      } else if (!activeRouterId) {
        activeRouterId = defaultRouterId;
      }
      renderRouterSelector();
      renderFleetCards();
      renderFleetOverviewTab();
    } catch (err) {
      showToast(`Error cargando routers: ${err.message}`, 'error');
    }
  }

  async function refreshSnapshot() {
    try {
      const rid = getActiveRouterId();
      const [snap, vm, health] = await Promise.all([
        apiFetch(`/api/mikrotik/snapshot?routerId=${encodeURIComponent(rid)}`),
        apiFetch('/api/vm/metrics').catch(() => null),
        apiFetch('/api/health/deep').catch(() => null),
      ]);
      renderSnapshot(snap);
      renderVmMetrics(vm);
      renderLocalHealth(health);
    } catch (err) {
      showToast(`Error actualizando snapshot: ${err.message}`, 'error');
    }
  }

  function setActiveRouterId(nextId) {
    const clean = String(nextId || '').trim() || defaultRouterId || 'default';
    activeRouterId = clean;
    sharedState.activeRouterId = clean;
    localStorage.setItem('mikrovigia_active_router', activeRouterId);
    renderRouterSelector();
    renderFleetCards();
    const healthPanel = document.getElementById('apiRouterHealthPanel');
    if (healthPanel) healthPanel.classList.add('is-loading-router');
    Promise.resolve(refreshSnapshot()).finally(() => {
      if (healthPanel) healthPanel.classList.remove('is-loading-router');
    });
    if (typeof bridge.loadDeviceTraffic === 'function') bridge.loadDeviceTraffic();
    if (typeof bridge.refreshMetricsHistory === 'function') bridge.refreshMetricsHistory(true);
    if (typeof bridge.onActiveRouterChanged === 'function') bridge.onActiveRouterChanged(activeRouterId);
  }

  bridge.getActiveRouterId = getActiveRouterId;
  bridge.setActiveRouterId = setActiveRouterId;
  bridge.getRoutersList = () => routersList;
  bridge.renderFleetOverviewTab = renderFleetOverviewTab;
  bridge.onMikroTikFleet = (routers, defId) => {
    if (Array.isArray(routers)) {
      routersList = routers;
      sharedState.routersList = routers;
      routersList.forEach((r) => {
        recordFleetSparkSample(r);
        checkRouterAlertsTransition(r);
      });
    }
    if (defId) defaultRouterId = defId;
    if (activeRouterId === 'all' && routersList.length < 2) {
      activeRouterId = defaultRouterId;
    } else if (activeRouterId && activeRouterId !== 'all' && !routersList.some((r) => r.id === activeRouterId)) {
      activeRouterId = defaultRouterId;
    }
    sharedState.activeRouterId = activeRouterId;
    renderRouterSelector();
    renderFleetCards();
    renderFleetOverviewTab();
  };

  function initApiV2Inner() {
    // Subtabs
    document.querySelectorAll('.api-subtab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.api-subtab').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.api-subpanel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        const target = document.getElementById(`subpanel-${btn.getAttribute('data-subtab')}`);
        if (target) target.classList.add('active');
      });
    });

    // Refresh
    document.getElementById('btnApiRefresh')?.addEventListener('click', refreshSnapshot);

    // Config Modal (Multi-Router Manager)
    const modal = document.getElementById('apiConfigModal');
    const feedback = document.getElementById('apiConfigFeedback');
    const cfgTlsEl = document.getElementById('cfgTls');
    const cfgPortEl = document.getElementById('cfgPort');
    const cfgTlsWarningEl = document.getElementById('cfgTlsWarning');
    const cfgTlsVerifyModeEl = document.getElementById('cfgTlsVerifyMode');
    const cfgTlsFingerprintEl = document.getElementById('cfgTlsFingerprint');
    const cfgTlsCaCertEl = document.getElementById('cfgTlsCaCert');
    const cfgTlsCaStatusEl = document.getElementById('cfgTlsCaStatus');
    const btnResetTlsFingerprint = document.getElementById('btnResetTlsFingerprint');
    const cfgHelpSnippet = document.getElementById('cfgHelpSnippet');
    const routersManagerList = document.getElementById('routersManagerList');
    const routerFormTitle = document.getElementById('routerFormTitle');
    const btnDeleteRouter = document.getElementById('btnApiDeleteRouter');
    let resetTlsFingerprintPending = false;

    function updateTlsUiState() {
      const useTls = cfgTlsEl?.value === 'true';
      if (cfgTlsWarningEl) {
        cfgTlsWarningEl.classList.toggle('hidden', useTls);
      }
      if (cfgTlsVerifyModeEl) cfgTlsVerifyModeEl.disabled = !useTls;
      if (cfgTlsFingerprintEl) cfgTlsFingerprintEl.disabled = !useTls;
      if (cfgTlsCaCertEl) cfgTlsCaCertEl.disabled = !useTls;
      if (btnResetTlsFingerprint) btnResetTlsFingerprint.disabled = !useTls;
    }

    function updateApiConfigHelp() {
      if (!cfgHelpSnippet) return;
      const rawHost = window.location.hostname || '';
      const serverIp = (!rawHost || rawHost === 'localhost' || rawHost === '127.0.0.1') ? 'IP_SERVIDOR' : rawHost;
      const useTls = cfgTlsEl?.value === 'true';
      if (useTls) {
        cfgHelpSnippet.textContent = `# 1. Crear y firmar CA local (si no tienes una)
/certificate add name=mikrovigia-ca common-name=mikrovigia-ca days-valid=3650 key-usage=key-cert-sign,crl-sign
/certificate sign mikrovigia-ca

# 2. Crear certificado de servidor para API-SSL (cambia IP_DEL_ROUTER)
/certificate add name=mikrovigia-api common-name=mikrotik-api subject-alt-name=IP:IP_DEL_ROUTER days-valid=3650 key-usage=tls-server
/certificate sign mikrovigia-api ca=mikrovigia-ca

# 3. Habilitar API-SSL TLS 1.2+ y usuario restringido por IP
/ip service enable api-ssl
/ip service set api-ssl port=8729 certificate=mikrovigia-api tls-version=only-1.2 address=${serverIp}/32
/user group add name=mikrovigia policy=read,api
/user add name=mikrovigia group=mikrovigia address=${serverIp}/32 password="TU_PASSWORD"`;
      } else {
        cfgHelpSnippet.textContent = `/ip service enable api
/ip service set api port=8728 address=${serverIp}/32
/user group add name=mikrovigia policy=read,api
/user add name=mikrovigia group=mikrovigia address=${serverIp}/32 password="TU_PASSWORD"`;
      }
      updateTlsUiState();
    }

    cfgTlsEl?.addEventListener('change', () => {
      if (cfgPortEl) {
        const curPort = String(cfgPortEl.value || '').trim();
        if (cfgTlsEl.value === 'true' && (curPort === '' || curPort === '8728')) {
          cfgPortEl.value = '8729';
        } else if (cfgTlsEl.value === 'false' && (curPort === '' || curPort === '8729')) {
          cfgPortEl.value = '8728';
        }
      }
      updateApiConfigHelp();
    });

    btnResetTlsFingerprint?.addEventListener('click', () => {
      resetTlsFingerprintPending = true;
      if (cfgTlsFingerprintEl) cfgTlsFingerprintEl.value = '';
      if (feedback) feedback.textContent = 'Huella TLS marcada para resetear al probar o guardar.';
    });

    function renderRoutersManagerList(selectedId) {
      if (!routersManagerList) return;
      if (!routersList.length) {
        routersManagerList.innerHTML = '<div class="muted mv-text-md">Sin routers configurados. Crea el primero.</div>';
        return;
      }
      routersManagerList.innerHTML = routersList.map((r) => {
        const icon = r.status === 'connected' ? '🟢' : r.status === 'error' ? '🔴' : r.status === 'paused' ? '⏸️' : '⚪';
        const isActive = selectedId && selectedId === r.id ? 'active' : '';
        const noPassBadge = !r.hasPassword ? '<div class="router-no-pass-badge">🔑 Sin contraseña</div>' : '';
        return `
          <button type="button" class="router-list-item ${isActive}" data-manager-router-id="${escapeHtml(r.id)}">
            <div class="router-list-item-top">
              <span>${icon}</span>
              <span>${escapeHtml(r.displayName)}</span>
            </div>
            <div class="router-list-item-sub mono">${escapeHtml(r.host || '--')}:${r.port || 8728}${r.useTls ? ' (TLS)' : ''}</div>
            ${noPassBadge}
          </button>
        `;
      }).join('');
    }

    async function populateRouterForm(targetId) {
      const cfgRouterIdEl = document.getElementById('cfgRouterId');
      const isNew = !targetId || targetId === '__new__';
      resetTlsFingerprintPending = false;
      renderRoutersManagerList(isNew ? '' : targetId);
      if (feedback) feedback.textContent = '';

      if (isNew) {
        if (cfgRouterIdEl) cfgRouterIdEl.value = '';
        if (routerFormTitle) routerFormTitle.textContent = 'Añadir nuevo router MikroTik';
        document.getElementById('cfgName').value = '';
        document.getElementById('cfgHost').value = '';
        document.getElementById('cfgPort').value = 8729;
        document.getElementById('cfgTls').value = 'true';
        if (cfgTlsVerifyModeEl) cfgTlsVerifyModeEl.value = 'tofu';
        if (cfgTlsFingerprintEl) cfgTlsFingerprintEl.value = '';
        if (cfgTlsCaCertEl) cfgTlsCaCertEl.value = '';
        if (cfgTlsCaStatusEl) cfgTlsCaStatusEl.textContent = 'Sin certificado CA personalizado';
        document.getElementById('cfgUser').value = 'mikrovigia';
        document.getElementById('cfgPassword').value = '';
        document.getElementById('cfgWan').value = 'ether1,pppoe-out1';
        document.getElementById('cfgPollInterval').value = 5;
        document.getElementById('cfgEnabled').value = 'true';
        btnDeleteRouter?.classList.add('hidden');
        updateApiConfigHelp();
        return;
      }

      try {
        const cfg = await apiFetch(`/api/mikrotik/config?routerId=${encodeURIComponent(targetId)}`);
        if (cfgRouterIdEl) cfgRouterIdEl.value = cfg.id || targetId;
        if (routerFormTitle) routerFormTitle.textContent = `Editar router: ${cfg.name || cfg.host || targetId}`;
        document.getElementById('cfgName').value = cfg.name || '';
        document.getElementById('cfgHost').value = cfg.host || '';
        document.getElementById('cfgPort').value = cfg.port || (cfg.useTls ? 8729 : 8728);
        document.getElementById('cfgTls').value = String(Boolean(cfg.useTls));
        if (cfgTlsVerifyModeEl) cfgTlsVerifyModeEl.value = cfg.tlsVerifyMode || 'tofu';
        if (cfgTlsFingerprintEl) cfgTlsFingerprintEl.value = cfg.tlsFingerprint || '';
        if (cfgTlsCaCertEl) cfgTlsCaCertEl.value = '';
        if (cfgTlsCaStatusEl) {
          cfgTlsCaStatusEl.textContent = cfg.hasCaCert
            ? 'Certificado CA guardado en servidor (pega uno nuevo para reemplazarlo)'
            : 'Sin certificado CA personalizado';
        }
        document.getElementById('cfgUser').value = cfg.user || 'mikrovigia';
        document.getElementById('cfgPassword').value = '';
        document.getElementById('cfgWan').value = (cfg.wanInterfaces || []).join(',');
        document.getElementById('cfgPollInterval').value = Math.max(1, Math.round((cfg.pollIntervalMs || 5000) / 1000));
        document.getElementById('cfgEnabled').value = String(cfg.enabled !== false);
        if (routersList.some((r) => r.id === (cfg.id || targetId))) {
          btnDeleteRouter?.classList.remove('hidden');
        } else {
          btnDeleteRouter?.classList.add('hidden');
        }
      } catch (err) {
        showToast(`Error cargando configuracion del router: ${err.message}`, 'error');
      }
      updateApiConfigHelp();
    }

    async function openApiConfigModal(editRouterId = null) {
      await loadRouters();
      let target = editRouterId;
      if (!target) {
        const cur = getActiveRouterId();
        if (cur && cur !== 'all' && routersList.some((r) => r.id === cur)) {
          target = cur;
        } else if (routersList.length > 0) {
          target = routersList[0].id;
        } else {
          target = '__new__';
        }
      }
      await populateRouterForm(target);
      modal?.classList.add('active');
    }

    document.getElementById('routerSelector')?.addEventListener('change', (e) => {
      setActiveRouterId(e.target.value);
    });

    document.getElementById('fleetCardsGrid')?.addEventListener('click', (e) => {
      const editBtn = e.target.closest('.fleet-card-edit-btn[data-edit-router]');
      if (editBtn) {
        e.stopPropagation();
        openApiConfigModal(editBtn.getAttribute('data-edit-router'));
        return;
      }
      const card = e.target.closest('.fleet-card[data-router-id]');
      if (card) {
        setActiveRouterId(card.getAttribute('data-router-id'));
      }
    });

    routersManagerList?.addEventListener('click', (e) => {
      const item = e.target.closest('.router-list-item[data-manager-router-id]');
      if (item) {
        populateRouterForm(item.getAttribute('data-manager-router-id'));
      }
    });

    const fleetIfacesModal = document.getElementById('fleetInterfacesModal');
    const fleetIfacesModalTitle = document.getElementById('fleetIfacesModalTitle');
    const fleetIfacesChecklist = document.getElementById('fleetIfacesChecklist');
    const fleetIfacesFeedback = document.getElementById('fleetIfacesFeedback');
    const fleetIfacesSearch = document.getElementById('fleetIfacesSearch');
    const fleetIfacesCount = document.getElementById('fleetIfacesCount');

    function updateFleetIfacesCount() {
      if (!fleetIfacesCount || !fleetIfacesChecklist) return;
      const allChks = fleetIfacesChecklist.querySelectorAll('.fleet-iface-chk');
      const checkedCount = fleetIfacesChecklist.querySelectorAll('.fleet-iface-chk:checked').length;
      const visibleCount = fleetIfacesChecklist.querySelectorAll('.iface-chk-pill:not(.hidden)').length;
      if (allChks.length === 0) {
        fleetIfacesCount.textContent = 'Sin interfaces';
      } else if (visibleCount < allChks.length) {
        fleetIfacesCount.textContent = `${checkedCount} seleccionadas · mostrando ${visibleCount} de ${allChks.length}`;
      } else {
        fleetIfacesCount.textContent = `${checkedCount} seleccionadas · ${allChks.length} interfaces`;
      }
    }

    function filterFleetIfacesChecklist() {
      if (!fleetIfacesChecklist) return;
      const q = (fleetIfacesSearch?.value || '').trim().toLowerCase();
      fleetIfacesChecklist.querySelectorAll('.iface-chk-pill').forEach((pill) => {
        const hay = (pill.getAttribute('data-iface-search') || pill.textContent || '').toLowerCase();
        pill.classList.toggle('hidden', Boolean(q) && !hay.includes(q));
      });
      updateFleetIfacesCount();
    }

    function openFleetInterfacesModal(routerId) {
      const router = routersList.find((r) => r.id === routerId);
      if (!router || !fleetIfacesModal || !fleetIfacesChecklist) return;
      fleetModalRouterId = routerId;
      if (fleetIfacesModalTitle) {
        fleetIfacesModalTitle.textContent = `🔌 Interfaces en Vista General — ${router.displayName || routerId}`;
      }
      if (fleetIfacesFeedback) fleetIfacesFeedback.textContent = '';
      if (fleetIfacesSearch) fleetIfacesSearch.value = '';

      const ifaces = Array.isArray(router.interfaces) ? router.interfaces : [];
      const activeSelected = Array.isArray(router.overviewInterfaces) && router.overviewInterfaces.length > 0
        ? router.overviewInterfaces
        : (Array.isArray(router.monitoredInterfaces) ? router.monitoredInterfaces : []);
      const selectedSet = new Set(activeSelected);
      if (ifaces.length === 0) {
        fleetIfacesChecklist.innerHTML = '<div class="muted">Este router aún no ha reportado interfaces. Espera al siguiente ciclo de polling.</div>';
      } else {
        fleetIfacesChecklist.innerHTML = ifaces.map((i) => {
          const checked = selectedSet.has(i.name) ? 'checked' : '';
          const statusIcon = i.disabled ? '⏸️' : i.running ? '🟢' : '🔴';
          const wanBadge = i.isWan ? ' <span class="tab-badge">WAN</span>' : '';
          const searchMeta = `${i.name || ''} ${i.type || ''} ${i.isWan ? 'wan' : ''} ${i.running ? 'activa running' : 'inactiva'}`;
          return `<label class="iface-chk-pill" data-iface-search="${escapeHtml(searchMeta)}">
            <input type="checkbox" class="fleet-iface-chk" value="${escapeHtml(i.name)}" ${checked} />
            <span class="iface-chk-label">${statusIcon} <strong>${escapeHtml(i.name)}</strong>${wanBadge} <span class="muted">(${escapeHtml(i.type || 'iface')})</span></span>
          </label>`;
        }).join('');
      }
      fleetIfacesChecklist.scrollTop = 0;
      updateFleetIfacesCount();
      fleetIfacesModal.classList.add('active');
    }

    fleetIfacesSearch?.addEventListener('input', filterFleetIfacesChecklist);
    fleetIfacesChecklist?.addEventListener('change', (e) => {
      if (e.target.closest('.fleet-iface-chk')) updateFleetIfacesCount();
    });

    document.getElementById('btnCloseFleetIfacesModal')?.addEventListener('click', () => fleetIfacesModal?.classList.remove('active'));
    document.getElementById('btnCancelFleetIfaces')?.addEventListener('click', () => fleetIfacesModal?.classList.remove('active'));
    fleetIfacesModal?.addEventListener('click', (e) => {
      if (e.target === fleetIfacesModal) fleetIfacesModal.classList.remove('active');
    });

    document.getElementById('btnFleetIfacesWan')?.addEventListener('click', () => {
      const router = routersList.find((r) => r.id === fleetModalRouterId);
      const wanSet = new Set((router?.interfaces || []).filter((i) => i.isWan).map((i) => i.name));
      document.querySelectorAll('.fleet-iface-chk').forEach((chk) => {
        chk.checked = wanSet.has(chk.value);
      });
      updateFleetIfacesCount();
    });

    document.getElementById('btnFleetIfacesRunning')?.addEventListener('click', () => {
      const router = routersList.find((r) => r.id === fleetModalRouterId);
      const runSet = new Set((router?.interfaces || []).filter((i) => !i.disabled && i.running).map((i) => i.name));
      document.querySelectorAll('.fleet-iface-chk').forEach((chk) => {
        chk.checked = runSet.has(chk.value);
      });
      updateFleetIfacesCount();
    });

    document.getElementById('btnFleetIfacesAuto')?.addEventListener('click', () => {
      document.querySelectorAll('.fleet-iface-chk').forEach((chk) => {
        chk.checked = false;
      });
      updateFleetIfacesCount();
    });

    document.getElementById('btnSaveFleetIfaces')?.addEventListener('click', async () => {
      if (!fleetModalRouterId) return;
      const selected = Array.from(document.querySelectorAll('.fleet-iface-chk:checked')).map((chk) => chk.value);
      if (fleetIfacesFeedback) fleetIfacesFeedback.textContent = 'Guardando selección...';
      try {
        await apiFetch('/api/mikrotik/config', {
          method: 'POST',
          body: JSON.stringify({
            routerId: fleetModalRouterId,
            overviewInterfaces: selected,
            monitoredInterfaces: selected,
          }),
        });
        const idx = routersList.findIndex((r) => r.id === fleetModalRouterId);
        if (idx !== -1) {
          routersList[idx] = {
            ...routersList[idx],
            overviewInterfaces: selected,
            monitoredInterfaces: selected,
          };
        }
        if (fleetModalRouterId === getActiveRouterId()) {
          currentMonitoredInterfaces = selected;
          refreshSnapshot();
        }
        renderFleetOverviewTab();
        fleetIfacesModal?.classList.remove('active');
        showToast(
          selected.length
            ? `Guardadas ${selected.length} interfaz(ces) en Vista General y Tráfico.`
            : 'Interfaces en modo automático (todas) en Vista General y Tráfico.',
          'success'
        );
      } catch (err) {
        if (fleetIfacesFeedback) fleetIfacesFeedback.textContent = `❌ Error: ${err.message}`;
      }
    });

    document.getElementById('fleetSearchInput')?.addEventListener('input', (e) => {
      fleetSearchQuery = e.target.value;
      renderFleetOverviewTab();
    });

    document.getElementById('fleetFilterChips')?.addEventListener('click', (e) => {
      const btn = e.target.closest('.chip[data-fleet-filter]');
      if (!btn) return;
      document.querySelectorAll('#fleetFilterChips .chip').forEach((c) => c.classList.remove('active'));
      btn.classList.add('active');
      fleetStatusFilter = btn.getAttribute('data-fleet-filter') || 'all';
      renderFleetOverviewTab();
    });

    document.getElementById('fleetTagsFilterBar')?.addEventListener('click', (e) => {
      const btn = e.target.closest('.chip[data-fleet-tag]');
      if (!btn) return;
      fleetTagFilter = btn.getAttribute('data-fleet-tag') || '';
      renderFleetOverviewTab();
    });

    // Actualizar pills de frescura ("hace Xs") cada 5 segundos cuando Vista General está visible
    setInterval(() => {
      const fleetPanel = document.getElementById('panel-fleet');
      if (!fleetPanel || !fleetPanel.classList.contains('active')) return;
      fleetPanel.querySelectorAll('.noc-freshness-pill[data-freshness-ts]').forEach((el) => {
        const ts = el.getAttribute('data-freshness-ts');
        const info = formatFreshnessInfo(ts);
        el.textContent = info.label;
        el.classList.remove('is-fresh', 'is-aging', 'is-stale');
        el.classList.add(info.cls);
      });
    }, 5000);

    document.getElementById('btnFleetTabRefresh')?.addEventListener('click', () => {
      loadRouters().then(refreshSnapshot);
    });
    document.getElementById('btnLocalSystemRefresh')?.addEventListener('click', () => {
      refreshLocalSystemMetrics();
    });
    document.getElementById('btnLocalSystemExport')?.addEventListener('click', () => {
      exportConfigJson();
    });
    document.getElementById('btnLocalSystemHistory')?.addEventListener('click', () => {
      if (typeof bridge.openHistoryModal === 'function') bridge.openHistoryModal('all');
    });
    document.getElementById('btnLocalTestWebhook')?.addEventListener('click', async () => {
      try {
        await apiFetch('/api/webhooks/test', { method: 'POST' });
        showToast('Webhook de prueba enviado correctamente.', 'success');
      } catch (err) {
        showToast(`Error enviando webhook: ${err.message}`, 'error');
      }
    });
    document.getElementById('btnFleetTabAddRouter')?.addEventListener('click', () => openApiConfigModal('__new__'));

    document.getElementById('fleetDashboardGrid')?.addEventListener('submit', (e) => {
      const form = e.target.closest('.noc-tag-inline-form[data-tag-form-router]');
      if (!form) return;
      e.preventDefault();
      const rid = form.getAttribute('data-tag-form-router');
      const input = form.querySelector('.noc-tag-inline-input');
      if (rid && input && input.value.trim()) {
        addRouterTag(rid, input.value);
      }
      editingTagRouterId = null;
      renderFleetOverviewTab();
    });

    document.getElementById('fleetDashboardGrid')?.addEventListener('click', (e) => {
      const removeTagBtn = e.target.closest('[data-remove-tag-router]');
      if (removeTagBtn) {
        const rid = removeTagBtn.getAttribute('data-remove-tag-router');
        const tag = removeTagBtn.getAttribute('data-remove-tag');
        if (rid && tag) {
          removeRouterTag(rid, tag);
          renderFleetOverviewTab();
        }
        return;
      }

      const addTagBtn = e.target.closest('[data-add-tag-router]');
      if (addTagBtn) {
        editingTagRouterId = addTagBtn.getAttribute('data-add-tag-router');
        renderFleetOverviewTab();
        const inp = document.querySelector(`.noc-tag-inline-form[data-tag-form-router="${editingTagRouterId}"] .noc-tag-inline-input`);
        if (inp) {
          inp.focus();
          inp.addEventListener('blur', () => {
            if (inp.value.trim()) addRouterTag(editingTagRouterId, inp.value);
            editingTagRouterId = null;
            renderFleetOverviewTab();
          }, { once: true });
        }
        return;
      }

      const pinBtn = e.target.closest('[data-pin-router]');
      if (pinBtn) {
        const rid = pinBtn.getAttribute('data-pin-router');
        if (rid) {
          if (pinnedRouters.has(rid)) pinnedRouters.delete(rid);
          else pinnedRouters.add(rid);
          savePinnedRouters();
          renderFleetOverviewTab();
        }
        return;
      }

      const copyWanBtn = e.target.closest('[data-copy-wan]');
      if (copyWanBtn) {
        copyToClipboard(copyWanBtn.getAttribute('data-copy-wan'), 'IP WAN copiada al portapapeles.');
        return;
      }

      const ifacesBtn = e.target.closest('[data-fleet-ifaces]');
      if (ifacesBtn) {
        openFleetInterfacesModal(ifacesBtn.getAttribute('data-fleet-ifaces'));
        return;
      }

      const editBtn = e.target.closest('[data-edit-router]');
      if (editBtn) {
        openApiConfigModal(editBtn.getAttribute('data-edit-router'));
        return;
      }

      const openHistoryBtn = e.target.closest('[data-open-history]');
      if (openHistoryBtn) {
        const rid = openHistoryBtn.getAttribute('data-open-history');
        if (rid && typeof bridge.openHistoryModal === 'function') {
          bridge.openHistoryModal(rid);
        }
        return;
      }

      const openBtn = e.target.closest('[data-open-router]');
      if (openBtn) {
        const rid = openBtn.getAttribute('data-open-router');
        if (rid) {
          setActiveRouterId(rid);
          if (typeof bridge.switchTab === 'function') {
            bridge.switchTab('overview');
          }
        }
      }
    });

    document.getElementById('btnManageRouters')?.addEventListener('click', () => openApiConfigModal());
    document.getElementById('btnApiConfigOpen')?.addEventListener('click', () => openApiConfigModal());
    document.getElementById('btnWelcomeConfigApi')?.addEventListener('click', () => openApiConfigModal());
    document.getElementById('btnFleetAddRouter')?.addEventListener('click', () => openApiConfigModal('__new__'));
    document.getElementById('btnNewRouter')?.addEventListener('click', () => populateRouterForm('__new__'));

    async function exportConfigJson() {
      try {
        const res = await apiFetch('/api/mikrotik/config/export');
        const cfg = res.config || {};
        const exportObj = {
          ...cfg,
          ui: {
            routerTags: routerTagsMap,
            pinnedRouters: Array.from(pinnedRouters),
            ...(typeof bridge.getNocConfig === 'function' ? { nocConfig: bridge.getNocConfig() } : {}),
            ...(typeof bridge.getAlertsConfig === 'function' ? { alertsConfig: bridge.getAlertsConfig() } : {}),
          },
        };
        const jsonStr = JSON.stringify(exportObj, null, 2);
        const blob = new Blob([jsonStr], { type: 'application/json;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `mikrovigia-config-${new Date().toISOString().split('T')[0]}.json`;
        a.click();
        URL.revokeObjectURL(url);
        const count = Array.isArray(cfg.routers) ? cfg.routers.length : 0;
        showToast(`Configuración exportada (${count} router${count === 1 ? '' : 's'}, sin contraseñas ni huella TLS).`, 'success');
      } catch (err) {
        showToast(`Error exportando configuración: ${err.message}`, 'error');
      }
    }

    const configImportFileInput = document.getElementById('configImportFileInput');
    function triggerImportConfig() {
      if (!configImportFileInput) return;
      configImportFileInput.value = '';
      configImportFileInput.click();
    }

    document.getElementById('btnExportConfig')?.addEventListener('click', exportConfigJson);
    document.getElementById('btnRoutersExportConfig')?.addEventListener('click', exportConfigJson);
    document.getElementById('btnImportConfig')?.addEventListener('click', triggerImportConfig);
    document.getElementById('btnRoutersImportConfig')?.addEventListener('click', triggerImportConfig);

    configImportFileInput?.addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      try {
        const text = await file.text();
        const parsed = JSON.parse(text);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('El archivo no contiene un objeto JSON válido.');
        }
        const routersCount = Array.isArray(parsed.routers) ? parsed.routers.length : 0;
        const hasSettings = Boolean(parsed.settings && typeof parsed.settings === 'object');
        if (routersCount === 0 && !hasSettings) {
          throw new Error('El archivo no contiene routers ni ajustes para importar.');
        }

        const ok = await showConfirmModal({
          title: 'Importar configuración de MikroVigia',
          message: `Se importarán ${routersCount} router(s)${hasSettings ? ' y los ajustes generales (ubicación y alias)' : ''}. Los routers nuevos se crearán en estado pausado hasta que introduzcas su contraseña; la huella TLS se aprenderá al conectar.`,
          confirmLabel: 'Importar',
          danger: false,
        });
        if (!ok) return;

        const res = await apiFetch('/api/mikrotik/config/import', {
          method: 'POST',
          body: JSON.stringify({ config: parsed, pauseImported: true }),
        });

        // Restaurar etiquetas y routers fijados si venian en el backup
        if (parsed.ui && typeof parsed.ui === 'object') {
          if (parsed.ui.routerTags && typeof parsed.ui.routerTags === 'object' && !Array.isArray(parsed.ui.routerTags)) {
            for (const [rid, tags] of Object.entries(parsed.ui.routerTags)) {
              if (rid === '__proto__' || rid === 'constructor' || rid === 'prototype') continue;
              if (Array.isArray(tags)) {
                tags.forEach((t) => addRouterTag(rid, t));
              }
            }
          }
          if (Array.isArray(parsed.ui.pinnedRouters)) {
            parsed.ui.pinnedRouters.forEach((rid) => {
              if (typeof rid === 'string' && rid.trim()) pinnedRouters.add(rid.trim());
            });
            savePinnedRouters();
          }
          if (parsed.ui.nocConfig && typeof parsed.ui.nocConfig === 'object' && typeof bridge.setNocConfig === 'function') {
            bridge.setNocConfig(parsed.ui.nocConfig);
          }
          if (parsed.ui.alertsConfig && typeof parsed.ui.alertsConfig === 'object' && typeof bridge.setAlertsConfig === 'function') {
            bridge.setAlertsConfig(parsed.ui.alertsConfig);
          }
        }

        await loadRouters();
        if (typeof bridge.reloadSettings === 'function') {
          await bridge.reloadSettings();
        }
        refreshSnapshot();

        const created = res.imported?.created || 0;
        const updated = res.imported?.updated || 0;
        showToast(
          `Configuración importada: ${created} nuevo(s), ${updated} actualizado(s). Introduce la contraseña en cada router y actívalo.`,
          'success'
        );

        if (modal?.classList.contains('active') && routersList.length > 0) {
          await populateRouterForm(routersList[0].id);
        } else if (created > 0) {
          await openApiConfigModal(routersList[0]?.id || null);
        }
      } catch (err) {
        showToast(`Error importando configuración: ${err.message}`, 'error');
      } finally {
        if (configImportFileInput) configImportFileInput.value = '';
      }
    });

    document.getElementById('btnApiConfigClose')?.addEventListener('click', () => modal?.classList.remove('active'));
    document.getElementById('btnApiConfigCloseIcon')?.addEventListener('click', () => modal?.classList.remove('active'));
    modal?.addEventListener('click', (e) => {
      if (e.target === modal) modal.classList.remove('active');
    });

    document.getElementById('btnApiTest')?.addEventListener('click', async () => {
      if (feedback) feedback.textContent = 'Probando conexión...';
      try {
        const rid = document.getElementById('cfgRouterId')?.value || '';
        const caVal = cfgTlsCaCertEl?.value.trim() || '';
        const payload = {
          host: document.getElementById('cfgHost').value,
          port: Number(document.getElementById('cfgPort').value),
          useTls: document.getElementById('cfgTls').value === 'true',
          tlsVerifyMode: cfgTlsVerifyModeEl?.value || 'tofu',
          tlsFingerprint: cfgTlsFingerprintEl?.value || '',
          ...(caVal ? { tlsCaCert: caVal } : {}),
          resetTlsFingerprint: resetTlsFingerprintPending,
          user: document.getElementById('cfgUser').value,
          password: document.getElementById('cfgPassword').value,
        };
        const url = rid ? `/api/mikrotik/routers/${encodeURIComponent(rid)}/test` : '/api/mikrotik/test';
        const res = await apiFetch(url, { method: 'POST', body: JSON.stringify(payload) });
        if (res.tlsFingerprint && cfgTlsFingerprintEl && !cfgTlsFingerprintEl.value) {
          cfgTlsFingerprintEl.value = res.tlsFingerprint;
        }
        const fpNote = res.tlsFingerprint ? ` · TLS SHA-256: ${res.tlsFingerprint.slice(0, 17)}...` : '';
        if (feedback) feedback.textContent = `✅ Conectado a ${res.system?.['board-name'] || 'MikroTik'} (RouterOS ${res.system?.version || ''})${fpNote}`;
      } catch (err) {
        if (feedback) feedback.textContent = `❌ Error: ${err.message}`;
      }
    });

    btnDeleteRouter?.addEventListener('click', async () => {
      const rid = document.getElementById('cfgRouterId')?.value || '';
      if (!rid) return;
      const label = document.getElementById('cfgName')?.value || document.getElementById('cfgHost')?.value || rid;
      const ok = await showConfirmModal({
        title: 'Eliminar router MikroTik',
        message: `¿Eliminar el router "${label}" de MikroVigia?`,
        confirmLabel: 'Eliminar',
        danger: true,
      });
      if (!ok) return;
      try {
        await apiFetch(`/api/mikrotik/routers/${encodeURIComponent(rid)}`, { method: 'DELETE' });
        await loadRouters();
        if (routersList.length > 0) {
          await populateRouterForm(routersList[0].id);
        } else {
          await populateRouterForm('__new__');
        }
        refreshSnapshot();
      } catch (err) {
        if (feedback) feedback.textContent = `❌ Error eliminando: ${err.message}`;
      }
    });

    document.getElementById('apiConfigForm')?.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const rid = document.getElementById('cfgRouterId')?.value || '';
        const caVal = cfgTlsCaCertEl?.value.trim() || '';
        const payload = {
          name: document.getElementById('cfgName').value,
          host: document.getElementById('cfgHost').value,
          port: Number(document.getElementById('cfgPort').value),
          useTls: document.getElementById('cfgTls').value === 'true',
          tlsVerifyMode: cfgTlsVerifyModeEl?.value || 'tofu',
          tlsFingerprint: cfgTlsFingerprintEl?.value || '',
          ...(caVal ? { tlsCaCert: caVal } : {}),
          resetTlsFingerprint: resetTlsFingerprintPending,
          user: document.getElementById('cfgUser').value,
          password: document.getElementById('cfgPassword').value,
          wanInterfaces: document.getElementById('cfgWan').value,
          pollIntervalMs: Math.max(1, Number(document.getElementById('cfgPollInterval').value) || 5) * 1000,
          enabled: document.getElementById('cfgEnabled').value === 'true',
        };
        if (rid) {
          await apiFetch(`/api/mikrotik/routers/${encodeURIComponent(rid)}`, { method: 'PUT', body: JSON.stringify(payload) });
          activeRouterId = rid;
        } else {
          const res = await apiFetch('/api/mikrotik/routers', { method: 'POST', body: JSON.stringify(payload) });
          if (res?.router?.id) activeRouterId = res.router.id;
        }
        resetTlsFingerprintPending = false;
        localStorage.setItem('mikrovigia_active_router', activeRouterId);
        await loadRouters();
        modal?.classList.remove('active');
        setTimeout(() => {
          refreshSnapshot();
          if (typeof bridge.onActiveRouterChanged === 'function') bridge.onActiveRouterChanged(activeRouterId);
        }, 600);
      } catch (err) {
        if (feedback) feedback.textContent = `❌ Error guardando: ${err.message}`;
      }
    });

    // Selector de Interfaces Activas
    function renderIfaceSelectorGrid() {
      const grid = document.getElementById('ifaceSelectorGrid');
      const feedbackEl = document.getElementById('ifaceSelectorFeedback');
      if (feedbackEl) feedbackEl.textContent = '';
      if (!grid) return;
      if (!lastAllInterfaces.length) {
        grid.innerHTML = '<div class="muted">Esperando interfaces del router...</div>';
        return;
      }
      const selectedSet = new Set(currentMonitoredInterfaces);
      grid.innerHTML = lastAllInterfaces
        .map((i) => {
          const checked = selectedSet.has(i.name) ? 'checked' : '';
          const statusIcon = i.disabled ? '⏸️' : i.running ? '🟢' : '🔴';
          const wanBadge = i.isWan ? ' <span class="tab-badge">WAN</span>' : '';
          const searchMeta = `${i.name || ''} ${i.type || ''} ${i.isWan ? 'wan' : ''} ${i.running ? 'activa running' : 'inactiva'}`;
          return `<label class="iface-chk-pill" data-iface-search="${escapeHtml(searchMeta)}">
            <input type="checkbox" class="iface-monitor-chk" value="${escapeHtml(i.name)}" ${checked} />
            <span class="iface-chk-label">${statusIcon} <strong>${escapeHtml(i.name)}</strong>${wanBadge} <span class="muted">(${escapeHtml(i.type)})</span></span>
          </label>`;
        })
        .join('');
      const ifaceSearchInput = document.getElementById('ifaceSelectorSearch');
      if (ifaceSearchInput) ifaceSearchInput.value = '';
    }

    document.getElementById('ifaceSelectorSearch')?.addEventListener('input', (e) => {
      const q = (e.target.value || '').trim().toLowerCase();
      document.querySelectorAll('#ifaceSelectorGrid .iface-chk-pill').forEach((pill) => {
        const hay = (pill.getAttribute('data-iface-search') || pill.textContent || '').toLowerCase();
        pill.classList.toggle('hidden', Boolean(q) && !hay.includes(q));
      });
    });

    document.getElementById('btnToggleIfaceSelector')?.addEventListener('click', () => {
      const panel = document.getElementById('ifaceSelectorPanel');
      if (!panel) return;
      const isOpening = panel.classList.contains('hidden');
      panel.classList.toggle('hidden');
      if (isOpening) renderIfaceSelectorGrid();
    });

    document.getElementById('btnIfaceSelectRunning')?.addEventListener('click', () => {
      const runningSet = new Set(lastAllInterfaces.filter((i) => !i.disabled && i.running).map((i) => i.name));
      document.querySelectorAll('.iface-monitor-chk').forEach((chk) => {
        chk.checked = runningSet.has(chk.value);
      });
    });

    document.getElementById('btnIfaceSelectAll')?.addEventListener('click', () => {
      document.querySelectorAll('.iface-monitor-chk').forEach((chk) => {
        chk.checked = true;
      });
    });

    document.getElementById('btnIfaceSelectNone')?.addEventListener('click', () => {
      document.querySelectorAll('.iface-monitor-chk').forEach((chk) => {
        chk.checked = false;
      });
    });

    document.getElementById('btnIfaceSaveSelection')?.addEventListener('click', async () => {
      const feedbackEl = document.getElementById('ifaceSelectorFeedback');
      const rid = getActiveRouterId();
      if (!rid || rid === 'all') {
        if (feedbackEl) feedbackEl.textContent = '⚠️ Selecciona un router específico para guardar interfaces.';
        return;
      }
      const selected = Array.from(document.querySelectorAll('.iface-monitor-chk:checked')).map((chk) => chk.value);
      if (feedbackEl) feedbackEl.textContent = 'Guardando selección...';
      try {
        await apiFetch('/api/mikrotik/config', {
          method: 'POST',
          body: JSON.stringify({
            routerId: rid,
            monitoredInterfaces: selected,
            overviewInterfaces: selected,
          }),
        });
        currentMonitoredInterfaces = selected;
        const idx = routersList.findIndex((r) => r.id === rid);
        if (idx !== -1) {
          routersList[idx] = {
            ...routersList[idx],
            monitoredInterfaces: selected,
            overviewInterfaces: selected,
          };
          renderFleetOverviewTab();
        }
        if (feedbackEl) {
          feedbackEl.textContent = selected.length
            ? `✅ Guardado: ${selected.length} interfaz(ces) sincronizadas en Tráfico y Vista General.`
            : '✅ Guardado: sin filtro (todas las interfaces en Tráfico y Vista General).';
        }
        await refreshSnapshot();
        setTimeout(() => {
          document.getElementById('ifaceSelectorPanel')?.classList.add('hidden');
        }, 700);
      } catch (err) {
        if (feedbackEl) feedbackEl.textContent = `❌ Error: ${err.message}`;
      }
    });

    document.getElementById('chkShowUnmonitoredIfaces')?.addEventListener('change', () => {
      if (lastSnapshot) renderSnapshot(lastSnapshot);
    });

    bridge.onMikroTikUpdate = (snap) => {
      if (!snap) return;
      const cur = getActiveRouterId();
      const rawInterval = Number(sharedState.refreshIntervalMs);
      const uiInterval = Number.isFinite(rawInterval) ? rawInterval : 5000;
      const now = Date.now();

      if (cur === 'all') {
        if (uiInterval <= 5000 || lastUiSnapshotRenderAt === 0 || now - lastUiSnapshotRenderAt >= uiInterval) {
          lastUiSnapshotRenderAt = now;
          mergeSnapshotIntoRouterList(snap);
        }
        const fleetMinMs = uiInterval === 0 ? 1000 : Math.max(3000, uiInterval);
        if (now - lastFleetRefreshAt >= fleetMinMs) {
          lastFleetRefreshAt = now;
          lastWsSnapshotAt = now;
          refreshSnapshot();
        }
        return;
      }

      if (!snap.routerId || snap.routerId === cur) {
        lastWsSnapshotAt = now;
        if (uiInterval <= 5000 || lastUiSnapshotRenderAt === 0 || now - lastUiSnapshotRenderAt >= uiInterval) {
          lastUiSnapshotRenderAt = now;
          pendingSnapshot = null;
          renderSnapshot(snap);
        } else {
          pendingSnapshot = snap;
        }
      } else {
        const prevPeerAt = lastRouterMergeAt.get(snap.routerId) || 0;
        if (uiInterval <= 5000 || prevPeerAt === 0 || now - prevPeerAt >= uiInterval) {
          // Actualizar tarjeta de flota y Vista General sin pisar el snapshot activo
          lastRouterMergeAt.set(snap.routerId, now);
          mergeSnapshotIntoRouterList(snap);
        }
      }
    };

    bridge.onRefreshIntervalChanged = () => {
      lastUiSnapshotRenderAt = 0;
      lastFleetRefreshAt = 0;
      lastRouterMergeAt.clear();
      if (pendingSnapshot) {
        const snap = pendingSnapshot;
        pendingSnapshot = null;
        renderSnapshot(snap);
      } else if (lastSnapshot) {
        renderSnapshot(lastSnapshot);
      }
      renderFleetOverviewTab();
    };
    let apiV2Started = false;
    let apiV2Timer = null;

    bridge.refreshApiSnapshot = async () => {
      lastUiSnapshotRenderAt = 0;
      lastFleetRefreshAt = 0;
      lastRouterMergeAt.clear();
      pendingSnapshot = null;
      await loadRouters();
      await refreshSnapshot();
      if (typeof bridge.loadDeviceTraffic === 'function') {
        await bridge.loadDeviceTraffic();
      }
      if (typeof bridge.refreshMetricsHistory === 'function') {
        await bridge.refreshMetricsHistory(true);
      }
    };

    bridge.startApiV2 = () => {
      loadRouters().then(refreshSnapshot);
      if (typeof bridge.loadDeviceTraffic === 'function') {
        bridge.loadDeviceTraffic();
      }
      if (!apiV2Started) {
        apiV2Started = true;
        apiV2Timer = setInterval(() => {
          refreshLocalSystemMetrics().catch(() => {});
          if (Date.now() - lastWsSnapshotAt > 25000) {
            refreshSnapshot();
          }
        }, 30000);
      }
    };

    bridge.stopApiV2 = () => {
      apiV2Started = false;
      if (apiV2Timer) {
        clearInterval(apiV2Timer);
        apiV2Timer = null;
      }
      lastSnapshot = null;
      lastAllInterfaces = [];
      currentMonitoredInterfaces = [];
      routersList = [];
      lastWsSnapshotAt = 0;
      lastDeviceTrafficFetchAt = 0;
      lastFleetRefreshAt = 0;
      lastUiSnapshotRenderAt = 0;
      pendingSnapshot = null;
      lastRouterMergeAt.clear();
      sharedState.mikrotikSnapshot = null;
      sharedState.routersList = [];
      sharedState.deviceTrafficMap.clear();
    };
  }

  initApiV2Inner();

  // === Consumo acumulado por equipo (24h / Total Historico en MongoDB) ===
  let currentRange = '24h';
  const btn24h = document.getElementById('btnTraffic24h');
  const btnTotal = document.getElementById('btnTrafficTotal');
  const btnReset = document.getElementById('btnTrafficReset');
  const winEl = document.getElementById('apiDeviceTrafficWindow');
  const listEl = document.getElementById('apiTopTalkers');

  async function loadDeviceTraffic() {
    if (!listEl) return;
    try {
      const rid = typeof bridge.getActiveRouterId === 'function' ? bridge.getActiveRouterId() : 'default';
      const res = await baseApiFetch(`/api/mikrotik/device-traffic?range=${currentRange}&routerId=${encodeURIComponent(rid)}`);
      if (!res.ok) {
        if (res.status !== 401) {
          listEl.innerHTML = `<div class="muted">Sin datos disponibles (HTTP ${res.status}).</div>`;
        }
        return;
      }
      const data = await res.json();
      if (!data.success) {
        listEl.innerHTML = `<div class="muted">${escapeHtml(data.error || 'Error al cargar consumo.')}</div>`;
        return;
      }

      if (winEl) {
        if (currentRange === '24h' && data.windowStart) {
          winEl.textContent = `Últimas 24h (desde ${new Date(data.windowStart).toLocaleString()})`;
        } else {
          winEl.textContent = 'Total histórico acumulado';
        }
      }

      const devices = data.devices || [];
      sharedState.deviceTrafficMap = new Map(devices.map((d) => [d.ip, d]));
      if (bridge.onDevicesDataUpdated) {
        bridge.onDevicesDataUpdated();
      }

      if (!devices.length) {
        listEl.innerHTML = '<div class="muted">Sin consumo registrado todavía</div>';
        return;
      }

      listEl.innerHTML = devices.slice(0, 20).map((d) => {
        const info = typeof bridge.resolveDeviceInfo === 'function' ? bridge.resolveDeviceInfo(d.ip) : null;
        const label = info && (info.isAliased || info.displayName !== d.ip)
          ? `${info.iconEmoji} <strong>${escapeHtml(info.displayName)}</strong> <span class="muted mono mv-text-xs">(${escapeHtml(d.ip)})</span>`
          : `${info ? info.iconEmoji + ' ' : ''}<strong>${escapeHtml(d.ip)}</strong>`;
        const routerBadge = rid === 'all' && d.routerName ? `<span class="router-chip">${escapeHtml(d.routerName)}</span>` : '';
        return `
        <div class="api-list-item api-talker-row mv-cursor-pointer" data-talker-ip="${escapeHtml(d.ip)}" title="Clic para abrir ficha del equipo">
          <div>
            <div>${label}${routerBadge}</div>
            <div class="muted mv-text-xs">WAN: ${formatBytes(d.wanBytes)} · LAN: ${formatBytes(d.lanBytes)}</div>
          </div>
          <strong>${formatBytes(d.bytes)}</strong>
        </div>
      `;
      }).join('');

      listEl.querySelectorAll('.api-talker-row[data-talker-ip]').forEach((row) => {
        row.addEventListener('click', () => {
          const ip = row.getAttribute('data-talker-ip');
          if (ip && typeof bridge.openDeviceByIp === 'function') {
            bridge.openDeviceByIp(ip);
          }
        });
      });
    } catch (err) {
      showToast(`Error cargando consumo por equipo: ${err.message}`, 'error');
    }
  }

  if (btn24h && btnTotal) {
    btn24h.addEventListener('click', () => {
      currentRange = '24h';
      btn24h.classList.add('active');
      btnTotal.classList.remove('active');
      loadDeviceTraffic();
    });
    btnTotal.addEventListener('click', () => {
      currentRange = 'total';
      btnTotal.classList.add('active');
      btn24h.classList.remove('active');
      loadDeviceTraffic();
    });
  }

  if (btnReset) {
    btnReset.addEventListener('click', async () => {
      const scope = currentRange === 'total' ? 'all' : '24h';
      const msg = scope === 'all'
        ? '¿Vaciar TODOS los contadores históricos y de 24h?'
        : '¿Reiniciar los contadores de las últimas 24h? (El total histórico se conservará)';
      const ok = await showConfirmModal({
        title: 'Reiniciar contadores de tráfico',
        message: msg,
        confirmLabel: 'Reiniciar',
        danger: true,
      });
      if (!ok) return;
      try {
        const rid = typeof bridge.getActiveRouterId === 'function' ? bridge.getActiveRouterId() : 'default';
        const res = await baseApiFetch('/api/mikrotik/device-traffic/reset', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ scope, routerId: rid }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        showToast('Contadores reiniciados.', 'success');
        loadDeviceTraffic();
      } catch (err) {
        showToast(`Error reiniciando contadores: ${err.message}`, 'error');
      }
    });
  }

  bridge.loadDeviceTraffic = loadDeviceTraffic;
}
