// UI Enhancements v3.2.1: Theme Switcher, Navbar Alert Center, NOC/TV Mode, Sortable Tables

import { escapeHtml, eventBus, showToast } from './utils.js';
import { bridge } from './state.js';

const THEME_STORAGE_KEY = 'mikrovigia_theme';
const ALERTS_STORAGE_KEY = 'mikrovigia_alerts_history_v1';
const MAX_ALERTS = 60;

const THEMES = [
  { id: 'dark', icon: '🌙', label: 'Oscuro' },
  { id: 'light', icon: '☀️', label: 'Claro' },
  { id: 'high-contrast', icon: '◐', label: 'Alto contraste' },
];

const NOC_ROTATE_TABS = [
  { id: 'fleet', label: 'Vista General (Flota)' },
  { id: 'overview', label: 'Resumen & Radar' },
  { id: 'traffic', label: 'Tráfico & Interfaces' },
];

// =========================================================================
// 1. SELECTOR DE TEMA (OSCURO / CLARO / ALTO CONTRASTE)
// =========================================================================
function applyTheme(themeId, notify = false) {
  const valid = THEMES.find((t) => t.id === themeId) || THEMES[0];
  if (valid.id === 'dark') {
    document.documentElement.removeAttribute('data-theme');
  } else {
    document.documentElement.setAttribute('data-theme', valid.id);
  }
  try {
    localStorage.setItem(THEME_STORAGE_KEY, valid.id);
  } catch (_) {}

  const btnCycle = document.getElementById('btnThemeCycle');
  if (btnCycle) {
    btnCycle.textContent = valid.icon;
    btnCycle.title = `Tema actual: ${valid.label} (clic para cambiar)`;
  }
  const btnMenu = document.getElementById('btnThemeMenu');
  if (btnMenu) {
    btnMenu.textContent = `🎨 Tema: ${valid.label}`;
  }

  if (typeof Chart !== 'undefined' && Chart.defaults) {
    if (valid.id === 'light') {
      Chart.defaults.color = '#334155';
      Chart.defaults.borderColor = 'rgba(15, 23, 42, 0.1)';
    } else if (valid.id === 'high-contrast') {
      Chart.defaults.color = '#ffffff';
      Chart.defaults.borderColor = 'rgba(255, 255, 255, 0.28)';
    } else {
      Chart.defaults.color = '#9ca3af';
      Chart.defaults.borderColor = 'rgba(255, 255, 255, 0.08)';
    }
  }

  eventBus.emit('ui:theme-changed', valid.id);
  if (notify) {
    showToast(`Tema cambiado a ${valid.label}.`, 'info', 2200);
  }
  return valid.id;
}

function initThemeSwitcher() {
  let currentTheme = 'dark';
  try {
    currentTheme = localStorage.getItem(THEME_STORAGE_KEY) || 'dark';
  } catch (_) {}
  currentTheme = applyTheme(currentTheme, false);

  const cycleTheme = () => {
    const idx = THEMES.findIndex((t) => t.id === currentTheme);
    const next = THEMES[(idx + 1) % THEMES.length];
    currentTheme = applyTheme(next.id, true);
  };

  document.getElementById('btnThemeCycle')?.addEventListener('click', cycleTheme);
  document.getElementById('btnThemeMenu')?.addEventListener('click', cycleTheme);
}

// =========================================================================
// 2. CENTRO DE ALERTAS EN CABECERA
// =========================================================================
function formatShortAgo(ts) {
  const diffSec = Math.max(0, Math.floor((Date.now() - (Number(ts) || Date.now())) / 1000));
  if (diffSec < 10) return 'ahora';
  if (diffSec < 60) return `hace ${diffSec}s`;
  const min = Math.floor(diffSec / 60);
  if (min < 60) return `hace ${min}m`;
  const hrs = Math.floor(min / 60);
  if (hrs < 24) return `hace ${hrs}h`;
  return `hace ${Math.floor(hrs / 24)}d`;
}

function severityIcon(severity) {
  if (severity === 'critical') return '🚨';
  if (severity === 'warning') return '⚠️';
  if (severity === 'success') return '✅';
  return 'ℹ️';
}

function initAlertCenter() {
  const wrap = document.getElementById('alertsCenterWrap');
  const btnBell = document.getElementById('btnAlertsBell');
  const badge = document.getElementById('alertsUnreadBadge');
  const popover = document.getElementById('alertsPopover');
  const listEl = document.getElementById('alertsList');
  const metaEl = document.getElementById('alertsTotalMeta');
  const filterRow = document.getElementById('alertsFilterRow');
  const btnMarkRead = document.getElementById('btnAlertsMarkRead');
  const btnClear = document.getElementById('btnAlertsClear');

  if (!wrap || !btnBell || !popover || !listEl) return;

  let alerts = [];
  let activeFilter = 'all';

  try {
    const raw = JSON.parse(localStorage.getItem(ALERTS_STORAGE_KEY) || '[]');
    if (Array.isArray(raw)) alerts = raw.slice(0, MAX_ALERTS);
  } catch (_) {}

  function persist() {
    try {
      localStorage.setItem(ALERTS_STORAGE_KEY, JSON.stringify(alerts.slice(0, MAX_ALERTS)));
    } catch (_) {}
  }

  function render() {
    const unreadCount = alerts.filter((a) => !a.read).length;
    if (badge) {
      badge.textContent = unreadCount > 99 ? '99+' : String(unreadCount);
      badge.classList.toggle('hidden', unreadCount === 0);
    }
    btnBell.classList.toggle('has-unread', unreadCount > 0);
    if (metaEl) {
      metaEl.textContent = `${alerts.length} recientes · ${unreadCount} sin leer`;
    }

    let visible = alerts;
    if (activeFilter === 'unread') visible = alerts.filter((a) => !a.read);
    else if (activeFilter === 'critical') visible = alerts.filter((a) => a.severity === 'critical' || a.severity === 'warning');

    if (visible.length === 0) {
      listEl.innerHTML = `<div class="alerts-empty">${
        alerts.length === 0
          ? 'Sin alertas recientes. Aquí verás caídas de interfaz, cambios de IP WAN, Netwatch y propuestas IA.'
          : 'No hay alertas que coincidan con este filtro.'
      }</div>`;
      return;
    }

    listEl.innerHTML = visible.map((a) => `
      <button type="button" class="alert-item sev-${escapeHtml(a.severity || 'info')} ${a.read ? '' : 'is-unread'}" data-alert-id="${escapeHtml(a.id)}">
        <span class="alert-item-icon" aria-hidden="true">${severityIcon(a.severity)}</span>
        <div class="alert-item-body">
          <div class="alert-item-top">
            <span class="alert-item-title">${escapeHtml(a.title || 'Evento')}</span>
            <span class="alert-item-time">${escapeHtml(formatShortAgo(a.ts))}</span>
          </div>
          <div class="alert-item-msg">${escapeHtml(a.message || '')}</div>
          <div class="alert-item-meta">
            ${a.routerName ? `<span>🛰️ ${escapeHtml(a.routerName)}</span>` : ''}
            ${a.tab ? `<span>→ Ir a origen</span>` : ''}
          </div>
        </div>
      </button>
    `).join('');
  }

  function pushAlert(payload) {
    if (!payload || !payload.title) return;
    const now = Date.now();
    const dedupeKey = payload.dedupeKey || `${payload.title}|${payload.routerId || ''}|${payload.message || ''}`;
    const existing = alerts.find((a) => a.dedupeKey === dedupeKey && (now - a.ts) < 30000);
    if (existing) {
      existing.ts = now;
      existing.read = false;
      persist();
      render();
      return;
    }

    alerts.unshift({
      id: `al_${now}_${Math.random().toString(36).slice(2, 7)}`,
      dedupeKey,
      title: String(payload.title).slice(0, 80),
      message: String(payload.message || '').slice(0, 200),
      severity: ['critical', 'warning', 'success', 'info'].includes(payload.severity) ? payload.severity : 'info',
      routerId: payload.routerId || null,
      routerName: payload.routerName || null,
      tab: payload.tab || null,
      subtab: payload.subtab || null,
      ts: payload.ts || now,
      read: false,
    });
    if (alerts.length > MAX_ALERTS) alerts = alerts.slice(0, MAX_ALERTS);
    persist();
    render();
  }

  eventBus.on('alert:push', pushAlert);

  btnBell.addEventListener('click', (e) => {
    e.stopPropagation();
    const isOpen = popover.classList.toggle('active');
    btnBell.setAttribute('aria-expanded', String(isOpen));
    if (isOpen) render();
  });

  document.addEventListener('click', (e) => {
    if (!wrap.contains(e.target)) {
      popover.classList.remove('active');
      btnBell.setAttribute('aria-expanded', 'false');
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && popover.classList.contains('active')) {
      popover.classList.remove('active');
      btnBell.setAttribute('aria-expanded', 'false');
    }
  });

  filterRow?.addEventListener('click', (e) => {
    const btn = e.target.closest('.chip[data-alert-filter]');
    if (!btn) return;
    filterRow.querySelectorAll('.chip').forEach((c) => c.classList.remove('active'));
    btn.classList.add('active');
    activeFilter = btn.getAttribute('data-alert-filter') || 'all';
    render();
  });

  btnMarkRead?.addEventListener('click', () => {
    alerts.forEach((a) => { a.read = true; });
    persist();
    render();
  });

  btnClear?.addEventListener('click', () => {
    alerts = [];
    persist();
    render();
  });

  listEl.addEventListener('click', (e) => {
    const item = e.target.closest('.alert-item[data-alert-id]');
    if (!item) return;
    const id = item.getAttribute('data-alert-id');
    const found = alerts.find((a) => a.id === id);
    if (!found) return;
    found.read = true;
    persist();
    render();

    popover.classList.remove('active');
    btnBell.setAttribute('aria-expanded', 'false');

    if (found.routerId && typeof bridge.setActiveRouterId === 'function') {
      bridge.setActiveRouterId(found.routerId);
    }
    if (found.tab && typeof bridge.switchTab === 'function') {
      bridge.switchTab(found.tab);
    }
    if (found.subtab) {
      const subBtn = document.querySelector(`[data-subtab="${found.subtab}"], [data-ai-subtab="${found.subtab}"]`);
      if (subBtn) subBtn.click();
    }
  });

  // Refrescar tiempos relativos cada 30s si el popover está abierto
  setInterval(() => {
    if (popover.classList.contains('active')) render();
  }, 30000);

  render();
}

// =========================================================================
// 3. MODO NOC / TV CON ROTACION AUTOMATICA
// =========================================================================
function initNocMode() {
  const bar = document.getElementById('nocFloatingBar');
  const tabLabel = document.getElementById('nocBarCurrentTab');
  const rotateSelect = document.getElementById('nocRotateSelect');
  const btnPause = document.getElementById('btnNocTogglePause');
  const btnFs = document.getElementById('btnNocFullscreen');
  const btnExit = document.getElementById('btnNocExit');
  const btnSocMode = document.getElementById('btnSocMode');
  const btnFleetNoc = document.getElementById('btnFleetTabNoc');

  if (!bar) return;

  let nocActive = false;
  let nocPaused = false;
  let rotateTimer = null;
  let rotateIdx = 0;

  function clearRotate() {
    if (rotateTimer) {
      clearInterval(rotateTimer);
      rotateTimer = null;
    }
  }

  function updateTabIndicator(tabId) {
    const found = NOC_ROTATE_TABS.find((t) => t.id === tabId);
    if (tabLabel) {
      tabLabel.textContent = found ? found.label : String(tabId || 'Panel');
    }
  }

  function scheduleRotate() {
    clearRotate();
    if (!nocActive || nocPaused) return;
    const sec = parseInt(rotateSelect?.value || '0', 10);
    if (!sec || sec <= 0) return;
    rotateTimer = setInterval(() => {
      if (!nocActive || nocPaused) return;
      rotateIdx = (rotateIdx + 1) % NOC_ROTATE_TABS.length;
      const target = NOC_ROTATE_TABS[rotateIdx];
      if (typeof bridge.switchTab === 'function') {
        bridge.switchTab(target.id);
      }
      updateTabIndicator(target.id);
    }, sec * 1000);
  }

  function enterNocMode() {
    nocActive = true;
    nocPaused = false;
    document.body.classList.add('noc-mode');
    bar.classList.remove('hidden');
    if (btnPause) btnPause.textContent = '⏸ Pausar';

    rotateIdx = 0;
    if (typeof bridge.switchTab === 'function') {
      bridge.switchTab('fleet');
    }
    updateTabIndicator('fleet');
    scheduleRotate();
    showToast('Modo NOC / TV activado. Pulsa Esc para salir.', 'info', 3000);
  }

  function exitNocMode() {
    if (!nocActive) return;
    nocActive = false;
    clearRotate();
    document.body.classList.remove('noc-mode');
    bar.classList.add('hidden');
    if (document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    }
  }

  function toggleNocMode() {
    if (nocActive) exitNocMode();
    else enterNocMode();
  }

  btnSocMode?.addEventListener('click', toggleNocMode);
  btnFleetNoc?.addEventListener('click', enterNocMode);
  btnExit?.addEventListener('click', exitNocMode);

  rotateSelect?.addEventListener('change', () => {
    scheduleRotate();
  });

  btnPause?.addEventListener('click', () => {
    nocPaused = !nocPaused;
    btnPause.textContent = nocPaused ? '▶ Reanudar' : '⏸ Pausar';
    if (nocPaused) clearRotate();
    else scheduleRotate();
  });

  btnFs?.addEventListener('click', () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => {});
    } else {
      document.exitFullscreen().catch(() => {});
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && nocActive) {
      exitNocMode();
    }
  });
}

// =========================================================================
// 4. ORDENACION GENERICA DE TABLAS POR CABECERA
// =========================================================================
const BYTE_UNITS = { b: 1, kb: 1e3, mb: 1e6, gb: 1e9, tb: 1e12, kib: 1024, mib: 1048576, gib: 1073741824 };
const BPS_UNITS = { bps: 1, kbps: 1e3, mbps: 1e6, gbps: 1e9 };

function parseSortValue(raw) {
  const text = String(raw || '').trim();
  if (!text || text === '--' || text === '-') return { kind: 'num', val: -Infinity };

  // IPv4 (possibly with :port or /cidr)
  const ipMatch = text.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/);
  if (ipMatch) {
    const n = ((Number(ipMatch[1]) * 256 + Number(ipMatch[2])) * 256 + Number(ipMatch[3])) * 256 + Number(ipMatch[4]);
    return { kind: 'num', val: n };
  }

  // Bitrate (bps / Kbps / Mbps / Gbps)
  const bpsMatch = text.match(/(-?\d+(?:[.,]\d+)?)\s*(bps|kbps|mbps|gbps)\b/i);
  if (bpsMatch) {
    const num = parseFloat(bpsMatch[1].replace(',', '.'));
    const mult = BPS_UNITS[bpsMatch[2].toLowerCase()] || 1;
    return { kind: 'num', val: num * mult };
  }

  // Bytes (B / KB / MB / GB / TB)
  const byteMatch = text.match(/(-?\d+(?:[.,]\d+)?)\s*(b|kb|mb|gb|tb|kib|mib|gib)\b/i);
  if (byteMatch) {
    const num = parseFloat(byteMatch[1].replace(',', '.'));
    const mult = BYTE_UNITS[byteMatch[2].toLowerCase()] || 1;
    return { kind: 'num', val: num * mult };
  }

  // dBm or percentage or plain leading number
  const numMatch = text.match(/^[^\d-]*(-?\d+(?:[.,]\d+)?)\s*(dbm|%|ms|s)?\b/i);
  if (numMatch && !/[a-z]{3,}/i.test(text.replace(/dbm/i, ''))) {
    return { kind: 'num', val: parseFloat(numMatch[1].replace(',', '.')) };
  }

  return { kind: 'str', val: text.toLowerCase() };
}

function sortTableBody(table, colIdx, dir) {
  const tbody = table.tBodies[0];
  if (!tbody) return;
  const rows = Array.from(tbody.rows);
  if (rows.length <= 1) return;
  // Skip empty placeholder rows (single cell spanning columns)
  if (rows.length === 1 && rows[0].cells.length === 1 && rows[0].cells[0].colSpan > 1) return;

  const mult = dir === 'desc' ? -1 : 1;
  rows.sort((a, b) => {
    const cellA = a.cells[colIdx];
    const cellB = b.cells[colIdx];
    const rawA = cellA?.getAttribute('data-sort-val') ?? cellA?.textContent ?? '';
    const rawB = cellB?.getAttribute('data-sort-val') ?? cellB?.textContent ?? '';
    const pa = parseSortValue(rawA);
    const pb = parseSortValue(rawB);
    if (pa.kind === 'num' && pb.kind === 'num') {
      if (pa.val === pb.val) return 0;
      return (pa.val - pb.val) * mult;
    }
    return String(pa.val).localeCompare(String(pb.val), 'es', { numeric: true }) * mult;
  });

  for (const row of rows) {
    tbody.appendChild(row);
  }
}

export function attachSortableTable(table) {
  if (!table || table.dataset.sortableReady === '1') return;
  const thead = table.tHead;
  if (!thead || !thead.rows[0]) return;
  table.dataset.sortableReady = '1';

  const ths = Array.from(thead.rows[0].cells);
  ths.forEach((th, idx) => {
    th.classList.add('is-sortable');
    th.setAttribute('aria-sort', 'none');
    if (!th.querySelector('.sort-indicator')) {
      const ind = document.createElement('span');
      ind.className = 'sort-indicator';
      ind.setAttribute('aria-hidden', 'true');
      ind.textContent = '⇅';
      th.appendChild(ind);
    }

    th.addEventListener('click', () => {
      const prevCol = parseInt(table.dataset.sortCol ?? '-1', 10);
      const prevDir = table.dataset.sortDir || 'asc';
      const nextDir = prevCol === idx && prevDir === 'asc' ? 'desc' : 'asc';
      table.dataset.sortCol = String(idx);
      table.dataset.sortDir = nextDir;

      ths.forEach((other, j) => {
        const isMe = j === idx;
        other.classList.toggle('is-sorted', isMe);
        other.setAttribute('aria-sort', isMe ? (nextDir === 'asc' ? 'ascending' : 'descending') : 'none');
        const span = other.querySelector('.sort-indicator');
        if (span) span.textContent = isMe ? (nextDir === 'asc' ? '▲' : '▼') : '⇅';
      });

      sortTableBody(table, idx, nextDir);
    });
  });
}

export function reapplyTableSort(tbodyOrTable) {
  const table = tbodyOrTable?.tagName === 'TABLE' ? tbodyOrTable : tbodyOrTable?.closest?.('table');
  if (!table) return;
  const col = parseInt(table.dataset.sortCol ?? '-1', 10);
  const dir = table.dataset.sortDir;
  if (col >= 0 && (dir === 'asc' || dir === 'desc')) {
    sortTableBody(table, col, dir);
  }
}

function initSortableTables() {
  document.querySelectorAll('table.sortable-table').forEach((tbl) => {
    attachSortableTable(tbl);
  });
}

export function initUiEnhancements() {
  initThemeSwitcher();
  initAlertCenter();
  initNocMode();
  initSortableTables();
}
