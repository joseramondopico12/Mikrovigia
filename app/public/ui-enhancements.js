// UI Enhancements v3.2.1: Theme Switcher, Navbar Alert Center, NOC/TV Mode, Sortable Tables

import { escapeHtml, eventBus, showToast } from './utils.js';
import { bridge } from './state.js';

const THEME_STORAGE_KEY = 'mikrovigia_theme';
const ALERTS_STORAGE_KEY = 'mikrovigia_alerts_history_v1';
const ALERTS_DISMISSED_STORAGE_KEY = 'mikrovigia_alerts_dismissed_v1';
const ALERTS_CONFIG_STORAGE_KEY = 'mikrovigia_alerts_config_v1';
const NOC_CONFIG_STORAGE_KEY = 'mikrovigia_noc_config_v1';
const MAX_ALERTS = 60;
const ALERTS_TTL_MS = 24 * 60 * 60 * 1000;

const VALID_ALERT_SOUNDS = new Set(['beep', 'double', 'chime', 'radar', 'siren']);
const DEFAULT_ALERT_EVENTS = {
  routerDown: true,
  routerUp: false,
  netwatchDown: true,
  wanChange: true,
  criticalLog: true,
  aiProposal: true,
};

const THEMES = [
  { id: 'dark', icon: '🌙', label: 'Oscuro' },
  { id: 'light', icon: '☀️', label: 'Claro' },
];

const NOC_ALL_TABS = [
  { id: 'fleet', label: '🛰️ Vista General (Flota)', defaultEnabled: true, defaultSeconds: 20, isFleetOnly: true },
  { id: 'overview', label: '🌐 Resumen & Radar', defaultEnabled: true, defaultSeconds: 15 },
  { id: 'traffic', label: '📡 Tráfico & Interfaces', defaultEnabled: true, defaultSeconds: 15 },
  { id: 'devices', label: '💻 Equipos de la Red', defaultEnabled: false, defaultSeconds: 15 },
  { id: 'logs', label: '📜 Logs', defaultEnabled: false, defaultSeconds: 12 },
  { id: 'ai', label: '🤖 Informes IA', defaultEnabled: false, defaultSeconds: 15 },
  { id: 'local-system', label: '🖥️ Sistema Local', defaultEnabled: false, defaultSeconds: 15, isFleetOnly: true },
];

const NOC_ROUTER_MODE_HELP = {
  all: 'Muestra la vista agregada de toda la flota en cada pantalla.',
  single: 'Mantiene siempre el router seleccionado en todas las pantallas individuales.',
  cycle: 'Recorre cada router de la flota uno por uno por todas las pantallas activas, indicando cuál se está analizando.',
};

// =========================================================================
// 1. SELECTOR DE TEMA (OSCURO / CLARO)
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

function createDefaultAlertsConfig() {
  return {
    enabled: false,
    desktopNotifications: false,
    sound: 'beep',
    volume: 50,
    events: { ...DEFAULT_ALERT_EVENTS },
  };
}

function normalizeAlertsConfig(raw) {
  const def = createDefaultAlertsConfig();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return def;
  const sound = VALID_ALERT_SOUNDS.has(raw.sound) ? raw.sound : def.sound;
  const rawVol = parseInt(raw.volume, 10);
  const volume = Number.isFinite(rawVol) ? Math.max(10, Math.min(100, rawVol)) : def.volume;
  const events = { ...DEFAULT_ALERT_EVENTS };
  if (raw.events && typeof raw.events === 'object' && !Array.isArray(raw.events)) {
    for (const key of Object.keys(DEFAULT_ALERT_EVENTS)) {
      if (raw.events[key] !== undefined) {
        events[key] = Boolean(raw.events[key]);
      }
    }
  }
  return {
    enabled: Boolean(raw.enabled),
    desktopNotifications: Boolean(raw.desktopNotifications),
    sound,
    volume,
    events,
  };
}

function loadAlertsConfig() {
  try {
    const raw = JSON.parse(localStorage.getItem(ALERTS_CONFIG_STORAGE_KEY) || 'null');
    return normalizeAlertsConfig(raw);
  } catch (_) {
    return createDefaultAlertsConfig();
  }
}

function saveAlertsConfig(cfg) {
  try {
    localStorage.setItem(ALERTS_CONFIG_STORAGE_KEY, JSON.stringify(cfg));
  } catch (_) {}
}

let sharedAudioCtx = null;
function playAlertSound(soundType = 'beep', volumePct = 50) {
  try {
    const Ctx = window.AudioContext || window.webkitAudioContext;
    if (!Ctx) return;
    if (!sharedAudioCtx) sharedAudioCtx = new Ctx();
    if (sharedAudioCtx.state === 'suspended') {
      sharedAudioCtx.resume().catch(() => {});
    }
    const ctx = sharedAudioCtx;
    const now = ctx.currentTime;
    const gainLevel = Math.max(0.01, Math.min(0.35, (Number(volumePct) || 50) / 100 * 0.28));

    const playTone = (freq, startOffset, duration, type = 'sine', endFreq = null) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freq, now + startOffset);
      if (endFreq !== null) {
        osc.frequency.exponentialRampToValueAtTime(endFreq, now + startOffset + duration);
      }
      gain.gain.setValueAtTime(0.0001, now + startOffset);
      gain.gain.linearRampToValueAtTime(gainLevel, now + startOffset + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + startOffset + duration);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + startOffset);
      osc.stop(now + startOffset + duration + 0.02);
    };

    if (soundType === 'double') {
      playTone(1046, 0, 0.1, 'sine');
      playTone(1046, 0.15, 0.12, 'sine');
    } else if (soundType === 'chime') {
      playTone(523.25, 0, 0.18, 'triangle');
      playTone(659.25, 0.1, 0.22, 'triangle');
      playTone(783.99, 0.2, 0.3, 'triangle');
    } else if (soundType === 'radar') {
      playTone(620, 0, 0.28, 'sine', 1020);
    } else if (soundType === 'siren') {
      playTone(880, 0, 0.14, 'triangle');
      playTone(620, 0.14, 0.14, 'triangle');
      playTone(880, 0.28, 0.16, 'triangle');
    } else {
      playTone(880, 0, 0.18, 'sine');
    }
  } catch (_) {}
}

function inferAlertCategory(payload) {
  if (payload?.category && Object.prototype.hasOwnProperty.call(DEFAULT_ALERT_EVENTS, payload.category)) {
    return payload.category;
  }
  const dk = String(payload?.dedupeKey || '');
  if (dk.startsWith('router-err:')) return 'routerDown';
  if (dk.startsWith('router-ok:')) return 'routerUp';
  if (dk.startsWith('nw-down:')) return 'netwatchDown';
  if (dk.startsWith('wan-change:')) return 'wanChange';
  if (dk.startsWith('ai-prop:')) return 'aiProposal';
  if (dk.startsWith('log-crit:')) return 'criticalLog';
  return 'criticalLog';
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
  const btnPopoverConfig = document.getElementById('btnAlertsPopoverConfig');
  const btnToggleAlerts = document.getElementById('btnToggleAlerts');

  // Modal de configuracion de alertas y sonidos
  const alertsConfigModal = document.getElementById('alertsConfigModal');
  const btnCloseAlertsCfg = document.getElementById('btnCloseAlertsConfig');
  const btnCancelAlertsCfg = document.getElementById('btnCancelAlertsConfig');
  const btnSaveAlertsCfg = document.getElementById('btnSaveAlertsConfig');
  const cfgEnabledEl = document.getElementById('alertsCfgEnabled');
  const cfgDesktopEl = document.getElementById('alertsCfgDesktop');
  const cfgDesktopHintEl = document.getElementById('alertsCfgDesktopHint');
  const cfgSoundEl = document.getElementById('alertsCfgSound');
  const cfgVolumeEl = document.getElementById('alertsCfgVolume');
  const cfgVolumeValueEl = document.getElementById('alertsCfgVolumeValue');
  const btnTestSound = document.getElementById('btnTestAlertSound');
  const cfgEventsListEl = document.getElementById('alertsCfgEventsList');

  if (!wrap || !btnBell || !popover || !listEl) return;

  let alertsConfig = loadAlertsConfig();

  function updateAlertsMenuLabel() {
    if (!btnToggleAlerts) return;
    const isOn = alertsConfig.enabled || alertsConfig.desktopNotifications;
    btnToggleAlerts.textContent = isOn ? '🔔 Alertas y Sonidos (Activas)' : '🔕 Alertas y Sonidos (Off)';
  }

  updateAlertsMenuLabel();

  bridge.getAlertsConfig = () => normalizeAlertsConfig(alertsConfig);
  bridge.setAlertsConfig = (raw) => {
    alertsConfig = normalizeAlertsConfig(raw);
    saveAlertsConfig(alertsConfig);
    updateAlertsMenuLabel();
  };

  function updateDesktopHint() {
    if (!cfgDesktopHintEl) return;
    if (typeof window.Notification === 'undefined') {
      cfgDesktopHintEl.textContent = 'Tu navegador no soporta notificaciones de escritorio.';
      if (cfgDesktopEl) {
        cfgDesktopEl.checked = false;
        cfgDesktopEl.disabled = true;
      }
      return;
    }
    const perm = window.Notification.permission;
    if (perm === 'denied') {
      cfgDesktopHintEl.textContent = 'Permiso bloqueado en el navegador. Habilítalo desde el candado de la barra de direcciones.';
    } else if (perm === 'granted') {
      cfgDesktopHintEl.textContent = 'Permiso concedido. Recibirás avisos aunque la pestaña esté en segundo plano.';
    } else {
      cfgDesktopHintEl.textContent = 'Al activar esta opción el navegador te pedirá permiso para mostrar avisos.';
    }
  }

  function openAlertsConfigModal() {
    if (!alertsConfigModal) return;
    popover.classList.remove('active');
    btnBell.setAttribute('aria-expanded', 'false');
    if (cfgEnabledEl) cfgEnabledEl.checked = alertsConfig.enabled;
    if (cfgDesktopEl) cfgDesktopEl.checked = alertsConfig.desktopNotifications;
    if (cfgSoundEl) cfgSoundEl.value = alertsConfig.sound;
    if (cfgVolumeEl) cfgVolumeEl.value = String(alertsConfig.volume);
    if (cfgVolumeValueEl) cfgVolumeValueEl.textContent = `${alertsConfig.volume}%`;
    cfgEventsListEl?.querySelectorAll('.alerts-event-chk').forEach((chk) => {
      const cat = chk.getAttribute('data-alert-cat');
      chk.checked = Boolean(alertsConfig.events[cat]);
    });
    updateDesktopHint();
    alertsConfigModal.classList.add('active');
  }

  function closeAlertsConfigModal() {
    alertsConfigModal?.classList.remove('active');
  }

  btnToggleAlerts?.addEventListener('click', openAlertsConfigModal);
  btnPopoverConfig?.addEventListener('click', openAlertsConfigModal);
  btnCloseAlertsCfg?.addEventListener('click', closeAlertsConfigModal);
  btnCancelAlertsCfg?.addEventListener('click', closeAlertsConfigModal);
  alertsConfigModal?.addEventListener('click', (e) => {
    if (e.target === alertsConfigModal) closeAlertsConfigModal();
  });

  cfgVolumeEl?.addEventListener('input', () => {
    if (cfgVolumeValueEl) cfgVolumeValueEl.textContent = `${cfgVolumeEl.value}%`;
  });

  btnTestSound?.addEventListener('click', () => {
    const sound = cfgSoundEl?.value || alertsConfig.sound;
    const vol = parseInt(cfgVolumeEl?.value || String(alertsConfig.volume), 10);
    playAlertSound(sound, vol);
  });

  cfgDesktopEl?.addEventListener('change', async () => {
    if (!cfgDesktopEl.checked) return;
    if (typeof window.Notification === 'undefined') {
      cfgDesktopEl.checked = false;
      updateDesktopHint();
      return;
    }
    if (window.Notification.permission === 'default') {
      try {
        const res = await window.Notification.requestPermission();
        if (res !== 'granted') {
          cfgDesktopEl.checked = false;
          showToast('Permiso de notificaciones de escritorio no concedido.', 'warning');
        }
      } catch (_) {
        cfgDesktopEl.checked = false;
      }
      updateDesktopHint();
    } else if (window.Notification.permission === 'denied') {
      cfgDesktopEl.checked = false;
      updateDesktopHint();
      showToast('Las notificaciones están bloqueadas en la configuración del navegador.', 'warning');
    }
  });

  btnSaveAlertsCfg?.addEventListener('click', () => {
    const nextEvents = { ...DEFAULT_ALERT_EVENTS };
    cfgEventsListEl?.querySelectorAll('.alerts-event-chk').forEach((chk) => {
      const cat = chk.getAttribute('data-alert-cat');
      if (cat && Object.prototype.hasOwnProperty.call(nextEvents, cat)) {
        nextEvents[cat] = chk.checked;
      }
    });
    alertsConfig = normalizeAlertsConfig({
      enabled: Boolean(cfgEnabledEl?.checked),
      desktopNotifications: Boolean(cfgDesktopEl?.checked),
      sound: cfgSoundEl?.value || 'beep',
      volume: parseInt(cfgVolumeEl?.value || '50', 10),
      events: nextEvents,
    });
    saveAlertsConfig(alertsConfig);
    updateAlertsMenuLabel();
    closeAlertsConfigModal();
    if (alertsConfig.enabled) {
      playAlertSound(alertsConfig.sound, alertsConfig.volume);
    }
    showToast('Configuración de alertas y sonidos guardada.', 'success', 2400);
  });

  function notifyForAlert(alertItem, category) {
    if (!alertsConfig.events[category]) return;
    if (alertsConfig.enabled) {
      playAlertSound(alertsConfig.sound, alertsConfig.volume);
    }
    if (
      alertsConfig.desktopNotifications &&
      typeof window.Notification !== 'undefined' &&
      window.Notification.permission === 'granted'
    ) {
      try {
        const titlePrefix = alertItem.routerName ? `[${alertItem.routerName}] ` : '';
        new window.Notification(`${titlePrefix}${alertItem.title}`, {
          body: alertItem.message || '',
          tag: alertItem.dedupeKey || alertItem.id,
        });
      } catch (_) {}
    }
  }

  let alerts = [];
  let dismissedKeys = {};
  let activeFilter = 'all';

  try {
    const raw = JSON.parse(localStorage.getItem(ALERTS_STORAGE_KEY) || '[]');
    if (Array.isArray(raw)) alerts = raw.slice(0, MAX_ALERTS);
  } catch (_) {}
  try {
    const rawDismissed = JSON.parse(localStorage.getItem(ALERTS_DISMISSED_STORAGE_KEY) || '{}');
    if (rawDismissed && typeof rawDismissed === 'object' && !Array.isArray(rawDismissed)) {
      dismissedKeys = rawDismissed;
    }
  } catch (_) {}

  function persist() {
    try {
      localStorage.setItem(ALERTS_STORAGE_KEY, JSON.stringify(alerts.slice(0, MAX_ALERTS)));
      localStorage.setItem(ALERTS_DISMISSED_STORAGE_KEY, JSON.stringify(dismissedKeys));
    } catch (_) {}
  }

  function pruneExpiredAlerts() {
    const cutoff = Date.now() - ALERTS_TTL_MS;
    let changed = false;
    const nextAlerts = alerts.filter((a) => (Number(a.ts) || 0) >= cutoff);
    if (nextAlerts.length !== alerts.length) {
      alerts = nextAlerts;
      changed = true;
    }
    for (const [k, ts] of Object.entries(dismissedKeys)) {
      if ((Number(ts) || 0) < cutoff) {
        delete dismissedKeys[k];
        changed = true;
      }
    }
    if (changed) persist();
  }

  pruneExpiredAlerts();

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
    pruneExpiredAlerts();
    const now = Date.now();
    const dedupeKey = payload.dedupeKey || `${payload.title}|${payload.routerId || ''}|${payload.message || ''}`;
    if (dismissedKeys[dedupeKey] && (now - dismissedKeys[dedupeKey]) < ALERTS_TTL_MS) {
      return;
    }
    const existing = alerts.find((a) => a.dedupeKey === dedupeKey && (now - a.ts) < 5 * 60 * 1000);
    if (existing) {
      existing.ts = now;
      persist();
      render();
      return;
    }

    const alertItem = {
      id: `al_${now}_${Math.random().toString(36).slice(2, 7)}`,
      dedupeKey,
      category: inferAlertCategory(payload),
      title: String(payload.title).slice(0, 80),
      message: String(payload.message || '').slice(0, 200),
      severity: ['critical', 'warning', 'success', 'info'].includes(payload.severity) ? payload.severity : 'info',
      routerId: payload.routerId || null,
      routerName: payload.routerName || null,
      tab: payload.tab || null,
      subtab: payload.subtab || null,
      ts: payload.ts || now,
      read: false,
    };
    alerts.unshift(alertItem);
    if (alerts.length > MAX_ALERTS) alerts = alerts.slice(0, MAX_ALERTS);
    persist();
    render();
    notifyForAlert(alertItem, alertItem.category);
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
    const now = Date.now();
    alerts.forEach((a) => {
      if (a.dedupeKey) dismissedKeys[a.dedupeKey] = now;
    });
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

  // Refrescar tiempos relativos y expirar alertas >24h cada 30s
  setInterval(() => {
    pruneExpiredAlerts();
    if (popover.classList.contains('active')) render();
  }, 30000);

  render();
}

// =========================================================================
// 3. MODO NOC / TV CON ROTACION CONFIGURABLE Y CICLO POR ROUTER
// =========================================================================
function createDefaultNocConfig() {
  return {
    enabledRotation: true,
    routerMode: 'all',
    selectedRouterId: '',
    tabs: NOC_ALL_TABS.map((t) => ({
      id: t.id,
      enabled: Boolean(t.defaultEnabled),
      seconds: t.defaultSeconds,
    })),
  };
}

function normalizeNocConfig(raw) {
  const def = createDefaultNocConfig();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return def;

  const validTabIds = new Set(NOC_ALL_TABS.map((t) => t.id));
  const routerMode = raw.routerMode === 'single' || raw.routerMode === 'cycle' || raw.routerMode === 'all'
    ? raw.routerMode
    : def.routerMode;
  const enabledRotation = raw.enabledRotation !== undefined ? Boolean(raw.enabledRotation) : true;
  const selectedRouterId = typeof raw.selectedRouterId === 'string' ? raw.selectedRouterId.trim().slice(0, 64) : '';

  const seen = new Set();
  const tabs = [];
  if (Array.isArray(raw.tabs)) {
    for (const item of raw.tabs) {
      if (!item || typeof item !== 'object') continue;
      const id = String(item.id || '').trim();
      if (!validTabIds.has(id) || seen.has(id)) continue;
      seen.add(id);
      const meta = NOC_ALL_TABS.find((t) => t.id === id);
      const sec = parseInt(item.seconds, 10);
      tabs.push({
        id,
        enabled: Boolean(item.enabled),
        seconds: Number.isFinite(sec) ? Math.max(5, Math.min(600, sec)) : (meta?.defaultSeconds || 15),
      });
    }
  }
  for (const meta of NOC_ALL_TABS) {
    if (!seen.has(meta.id)) {
      tabs.push({ id: meta.id, enabled: Boolean(meta.defaultEnabled), seconds: meta.defaultSeconds });
    }
  }
  if (!tabs.some((t) => t.enabled)) {
    tabs[0].enabled = true;
  }

  return { enabledRotation, routerMode, selectedRouterId, tabs };
}

function loadNocConfig() {
  try {
    const raw = JSON.parse(localStorage.getItem(NOC_CONFIG_STORAGE_KEY) || 'null');
    return normalizeNocConfig(raw);
  } catch (_) {
    return createDefaultNocConfig();
  }
}

function saveNocConfig(cfg) {
  try {
    localStorage.setItem(NOC_CONFIG_STORAGE_KEY, JSON.stringify(cfg));
  } catch (_) {}
}

function initNocMode() {
  const bar = document.getElementById('nocFloatingBar');
  const topBanner = document.getElementById('nocTopBanner');
  const topRouterBadge = document.getElementById('nocTopRouterBadge');
  const topScreenLabel = document.getElementById('nocTopScreenLabel');
  const topCountdown = document.getElementById('nocTopCountdown');

  const barRouterLabel = document.getElementById('nocBarRouterLabel');
  const barTabLabel = document.getElementById('nocBarCurrentTab');
  const barCountdown = document.getElementById('nocBarCountdown');
  const btnPrevStep = document.getElementById('btnNocPrevStep');
  const btnNextStep = document.getElementById('btnNocNextStep');
  const btnPause = document.getElementById('btnNocTogglePause');
  const btnOpenConfigFromBar = document.getElementById('btnNocOpenConfig');
  const btnFs = document.getElementById('btnNocFullscreen');
  const btnExit = document.getElementById('btnNocExit');
  const btnSocMode = document.getElementById('btnSocMode');
  const btnFleetNoc = document.getElementById('btnFleetTabNoc');
  const btnNocConfigOpen = document.getElementById('btnNocConfigOpen');

  // Modal de configuracion NOC
  const configModal = document.getElementById('nocConfigModal');
  const btnCloseConfig = document.getElementById('btnCloseNocConfig');
  const btnCancelConfig = document.getElementById('btnCancelNocConfig');
  const btnSaveConfig = document.getElementById('btnSaveNocConfig');
  const btnSaveAndStart = document.getElementById('btnSaveAndStartNoc');
  const cfgRouterModeEl = document.getElementById('nocCfgRouterMode');
  const cfgRouterModeHelpEl = document.getElementById('nocCfgRouterModeHelp');
  const cfgSingleRouterWrap = document.getElementById('nocCfgSingleRouterWrap');
  const cfgSingleRouterEl = document.getElementById('nocCfgSingleRouter');
  const cfgRotationEnabledEl = document.getElementById('nocCfgRotationEnabled');
  const cfgScreensListEl = document.getElementById('nocCfgScreensList');

  if (!bar) return;

  let nocConfig = loadNocConfig();
  let draftConfig = normalizeNocConfig(nocConfig);
  let nocActive = false;
  let nocPaused = false;
  let tickTimer = null;
  let playlist = [];
  let stepIdx = 0;
  let remainingSec = 0;
  let previousRouterId = null;

  bridge.getNocConfig = () => normalizeNocConfig(nocConfig);
  bridge.setNocConfig = (raw) => {
    nocConfig = normalizeNocConfig(raw);
    saveNocConfig(nocConfig);
    if (nocActive) {
      playlist = buildPlaylist(nocConfig);
      stepIdx = 0;
      applyStep(0);
    }
  };

  function getTabMeta(tabId) {
    return NOC_ALL_TABS.find((t) => t.id === tabId) || { id: tabId, label: String(tabId || 'Panel') };
  }

  function buildPlaylist(cfg) {
    const enabledTabs = cfg.tabs.filter((t) => t.enabled);
    const tabsToUse = enabledTabs.length > 0 ? enabledTabs : [cfg.tabs[0]];
    const routers = typeof bridge.getRoutersList === 'function' ? (bridge.getRoutersList() || []) : [];

    if (cfg.routerMode === 'cycle' && routers.length > 0) {
      const isGlobalTab = (tabId) => Boolean(getTabMeta(tabId).isFleetOnly);
      const globalLabel = (tabId) => (tabId === 'local-system' ? 'Servidor MikroVigia' : `Toda la flota (${routers.length} equipos)`);
      const perRouterTabs = tabsToUse.filter((t) => !isGlobalTab(t.id));
      const steps = [];
      let insertedPerRouter = false;

      for (const t of tabsToUse) {
        if (isGlobalTab(t.id)) {
          steps.push({
            tabId: t.id,
            seconds: t.seconds,
            routerId: null,
            scopeType: 'fleet',
            routerLabel: globalLabel(t.id),
          });
        } else if (!insertedPerRouter) {
          insertedPerRouter = true;
          routers.forEach((r, idx) => {
            const name = r.displayName || r.name || r.host || r.id;
            perRouterTabs.forEach((rt) => {
              steps.push({
                tabId: rt.id,
                seconds: rt.seconds,
                routerId: r.id,
                scopeType: 'cycle',
                routerLabel: name,
                routerHost: r.host || '',
                routerStatus: r.status || '',
                routerPos: idx + 1,
                routerTotal: routers.length,
              });
            });
          });
        }
      }

      return steps.length > 0
        ? steps
        : [{ tabId: 'fleet', seconds: 15, routerId: null, scopeType: 'fleet', routerLabel: 'Toda la flota' }];
    }

    if (cfg.routerMode === 'single') {
      const target = routers.find((r) => r.id === cfg.selectedRouterId) || routers[0] || null;
      const targetName = target ? (target.displayName || target.name || target.host || target.id) : 'Router activo';
      return tabsToUse.map((t) => {
        if (t.id === 'fleet') {
          return {
            tabId: 'fleet',
            seconds: t.seconds,
            routerId: null,
            scopeType: 'fleet',
            routerLabel: 'Toda la flota',
          };
        }
        return {
          tabId: t.id,
          seconds: t.seconds,
          routerId: target?.id || null,
          scopeType: 'single',
          routerLabel: targetName,
          routerHost: target?.host || '',
          routerStatus: target?.status || '',
        };
      });
    }

    // Modo 'all' (flota agregada)
    const fleetRouterId = routers.length >= 2 ? 'all' : (routers[0]?.id || null);
    const fleetLabel = routers.length >= 2
      ? `Toda la flota (${routers.length})`
      : (routers[0]?.displayName || routers[0]?.host || 'Router activo');
    return tabsToUse.map((t) => ({
      tabId: t.id,
      seconds: t.seconds,
      routerId: t.id === 'fleet' ? null : fleetRouterId,
      scopeType: 'fleet',
      routerLabel: fleetLabel,
    }));
  }

  function clearTick() {
    if (tickTimer) {
      clearInterval(tickTimer);
      tickTimer = null;
    }
  }

  function updateCountdownUi() {
    let text = 'Sin rotación';
    if (nocConfig.enabledRotation && playlist.length > 1) {
      text = nocPaused ? `⏸ ${remainingSec}s` : `⏱ ${remainingSec}s`;
    }
    if (topCountdown) topCountdown.textContent = text;
    if (barCountdown) barCountdown.textContent = text;
  }

  function updateStepIndicators(step) {
    const meta = getTabMeta(step.tabId);
    const statusDot = step.routerStatus === 'connected'
      ? '🟢'
      : step.routerStatus === 'error'
        ? '🔴'
        : step.routerStatus === 'paused'
          ? '⏸️'
          : '🖥️';

    let topText = `🌐 ${step.routerLabel}`;
    let barText = `🌐 ${step.routerLabel}`;
    let isFleet = true;

    if (step.scopeType === 'cycle') {
      isFleet = false;
      const pos = step.routerPos && step.routerTotal ? ` (${step.routerPos}/${step.routerTotal})` : '';
      const hostSuffix = step.routerHost ? ` · ${step.routerHost}` : '';
      topText = `🔍 Analizando: ${statusDot} ${step.routerLabel}${pos}${hostSuffix}`;
      barText = `🔍 ${step.routerLabel}${pos}`;
    } else if (step.scopeType === 'single') {
      isFleet = false;
      const hostSuffix = step.routerHost ? ` · ${step.routerHost}` : '';
      topText = `${statusDot} Equipo: ${step.routerLabel}${hostSuffix}`;
      barText = `${statusDot} ${step.routerLabel}`;
    }

    if (topRouterBadge) {
      topRouterBadge.textContent = topText;
      topRouterBadge.classList.toggle('is-fleet', isFleet);
    }
    if (topScreenLabel) {
      const stepSuffix = playlist.length > 1 ? ` · Paso ${stepIdx + 1}/${playlist.length}` : '';
      topScreenLabel.textContent = `${meta.label}${stepSuffix}`;
    }
    if (barRouterLabel) barRouterLabel.textContent = barText;
    if (barTabLabel) barTabLabel.textContent = meta.label;
    updateCountdownUi();
  }

  function applyStep(idx) {
    if (!playlist.length) return;
    stepIdx = ((idx % playlist.length) + playlist.length) % playlist.length;
    const step = playlist[stepIdx];

    if (step.routerId && typeof bridge.setActiveRouterId === 'function') {
      const curRouter = typeof bridge.getActiveRouterId === 'function' ? bridge.getActiveRouterId() : '';
      if (curRouter !== step.routerId) {
        bridge.setActiveRouterId(step.routerId);
      }
    }
    if (typeof bridge.switchTab === 'function') {
      bridge.switchTab(step.tabId);
    }

    remainingSec = step.seconds;
    updateStepIndicators(step);
  }

  function startTicker() {
    clearTick();
    if (!nocActive || nocPaused || !nocConfig.enabledRotation || playlist.length <= 1) {
      updateCountdownUi();
      return;
    }
    updateCountdownUi();
    tickTimer = setInterval(() => {
      if (!nocActive || nocPaused) return;
      remainingSec -= 1;
      if (remainingSec <= 0) {
        const nextIdx = stepIdx + 1;
        if (nextIdx >= playlist.length) {
          playlist = buildPlaylist(nocConfig);
          applyStep(0);
        } else {
          applyStep(nextIdx);
        }
      } else {
        updateCountdownUi();
      }
    }, 1000);
  }

  function enterNocMode() {
    if (!nocActive && typeof bridge.getActiveRouterId === 'function') {
      previousRouterId = bridge.getActiveRouterId();
    }
    nocActive = true;
    nocPaused = false;
    document.body.classList.add('noc-mode');
    bar.classList.remove('hidden');
    topBanner?.classList.remove('hidden');
    if (btnPause) btnPause.textContent = '⏸ Pausar';

    playlist = buildPlaylist(nocConfig);
    stepIdx = 0;
    applyStep(0);
    startTicker();
    showToast('Modo NOC / TV activado. Pulsa Esc para salir.', 'info', 3000);
  }

  function exitNocMode() {
    if (!nocActive) return;
    nocActive = false;
    clearTick();
    document.body.classList.remove('noc-mode');
    bar.classList.add('hidden');
    topBanner?.classList.add('hidden');
    if (previousRouterId && typeof bridge.setActiveRouterId === 'function') {
      const cur = typeof bridge.getActiveRouterId === 'function' ? bridge.getActiveRouterId() : '';
      if (cur !== previousRouterId) {
        bridge.setActiveRouterId(previousRouterId);
      }
    }
    previousRouterId = null;
    if (document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    }
  }

  function toggleNocMode() {
    if (nocActive) exitNocMode();
    else enterNocMode();
  }

  // --- UI del Modal de Configuracion NOC ---
  function renderSingleRouterOptions() {
    if (!cfgSingleRouterEl) return;
    const routers = typeof bridge.getRoutersList === 'function' ? (bridge.getRoutersList() || []) : [];
    if (routers.length === 0) {
      cfgSingleRouterEl.innerHTML = '<option value="">Sin routers configurados</option>';
      return;
    }
    const desired = draftConfig.selectedRouterId && routers.some((r) => r.id === draftConfig.selectedRouterId)
      ? draftConfig.selectedRouterId
      : routers[0].id;
    draftConfig.selectedRouterId = desired;
    cfgSingleRouterEl.innerHTML = routers.map((r) => {
      const label = `${r.displayName || r.name || r.id}${r.host ? ` (${r.host})` : ''}`;
      return `<option value="${escapeHtml(r.id)}" ${r.id === desired ? 'selected' : ''}>${escapeHtml(label)}</option>`;
    }).join('');
  }

  function updateRouterModeVisibility() {
    const mode = cfgRouterModeEl?.value || 'all';
    draftConfig.routerMode = mode;
    if (cfgRouterModeHelpEl) {
      cfgRouterModeHelpEl.textContent = NOC_ROUTER_MODE_HELP[mode] || NOC_ROUTER_MODE_HELP.all;
    }
    if (cfgSingleRouterWrap) {
      cfgSingleRouterWrap.classList.toggle('hidden', mode !== 'single');
    }
  }

  function renderNocScreensList() {
    if (!cfgScreensListEl) return;
    cfgScreensListEl.innerHTML = draftConfig.tabs.map((item, idx) => {
      const meta = getTabMeta(item.id);
      const isFirst = idx === 0;
      const isLast = idx === draftConfig.tabs.length - 1;
      return `
        <div class="noc-cfg-screen-row ${item.enabled ? '' : 'is-disabled'}" data-noc-tab-idx="${idx}">
          <label class="noc-cfg-screen-left">
            <input type="checkbox" class="noc-cfg-tab-chk" data-noc-tab-idx="${idx}" ${item.enabled ? 'checked' : ''} />
            <span class="noc-cfg-screen-label">${escapeHtml(meta.label)}</span>
          </label>
          <div class="noc-cfg-screen-right">
            <input type="number" class="form-input noc-cfg-sec-input" data-noc-sec-idx="${idx}" min="5" max="600" value="${item.seconds}" aria-label="Segundos para ${escapeHtml(meta.label)}" />
            <span class="noc-cfg-sec-unit">seg</span>
            <button type="button" class="btn btn-secondary btn-sm noc-cfg-move-btn" data-noc-move="up" data-noc-tab-idx="${idx}" title="Subir orden" aria-label="Subir" ${isFirst ? 'disabled' : ''}>↑</button>
            <button type="button" class="btn btn-secondary btn-sm noc-cfg-move-btn" data-noc-move="down" data-noc-tab-idx="${idx}" title="Bajar orden" aria-label="Bajar" ${isLast ? 'disabled' : ''}>↓</button>
          </div>
        </div>
      `;
    }).join('');
  }

  function openNocConfigModal() {
    if (!configModal) return;
    draftConfig = normalizeNocConfig(JSON.parse(JSON.stringify(nocConfig)));
    if (cfgRouterModeEl) cfgRouterModeEl.value = draftConfig.routerMode;
    if (cfgRotationEnabledEl) cfgRotationEnabledEl.checked = draftConfig.enabledRotation;
    renderSingleRouterOptions();
    updateRouterModeVisibility();
    renderNocScreensList();
    configModal.classList.add('active');
  }

  function closeNocConfigModal() {
    configModal?.classList.remove('active');
  }

  function commitNocConfig(startAfterSave = false) {
    if (!draftConfig.tabs.some((t) => t.enabled)) {
      showToast('Debes activar al menos una pantalla para el Modo NOC.', 'warning');
      return;
    }
    draftConfig.enabledRotation = Boolean(cfgRotationEnabledEl?.checked);
    draftConfig.routerMode = cfgRouterModeEl?.value || 'all';
    if (draftConfig.routerMode === 'single' && cfgSingleRouterEl) {
      draftConfig.selectedRouterId = cfgSingleRouterEl.value || '';
    }
    nocConfig = normalizeNocConfig(draftConfig);
    saveNocConfig(nocConfig);
    closeNocConfigModal();

    if (startAfterSave) {
      if (nocActive) {
        playlist = buildPlaylist(nocConfig);
        stepIdx = 0;
        nocPaused = false;
        if (btnPause) btnPause.textContent = '⏸ Pausar';
        applyStep(0);
        startTicker();
        showToast('Configuración de Modo NOC actualizada.', 'success', 2400);
      } else {
        enterNocMode();
      }
    } else if (nocActive) {
      playlist = buildPlaylist(nocConfig);
      stepIdx = 0;
      applyStep(0);
      startTicker();
      showToast('Configuración de Modo NOC aplicada.', 'success', 2400);
    } else {
      showToast('Configuración de Modo NOC guardada.', 'success', 2400);
    }
  }

  cfgRouterModeEl?.addEventListener('change', updateRouterModeVisibility);
  cfgSingleRouterEl?.addEventListener('change', () => {
    draftConfig.selectedRouterId = cfgSingleRouterEl.value || '';
  });

  cfgScreensListEl?.addEventListener('change', (e) => {
    const chk = e.target.closest('.noc-cfg-tab-chk');
    if (chk) {
      const idx = parseInt(chk.getAttribute('data-noc-tab-idx'), 10);
      if (draftConfig.tabs[idx]) {
        draftConfig.tabs[idx].enabled = chk.checked;
        chk.closest('.noc-cfg-screen-row')?.classList.toggle('is-disabled', !chk.checked);
      }
      return;
    }
    const secInput = e.target.closest('.noc-cfg-sec-input');
    if (secInput) {
      const idx = parseInt(secInput.getAttribute('data-noc-sec-idx'), 10);
      const val = Math.max(5, Math.min(600, parseInt(secInput.value, 10) || 15));
      secInput.value = String(val);
      if (draftConfig.tabs[idx]) {
        draftConfig.tabs[idx].seconds = val;
      }
    }
  });

  cfgScreensListEl?.addEventListener('click', (e) => {
    const btn = e.target.closest('.noc-cfg-move-btn');
    if (!btn) return;
    const idx = parseInt(btn.getAttribute('data-noc-tab-idx'), 10);
    const dir = btn.getAttribute('data-noc-move');
    const targetIdx = dir === 'up' ? idx - 1 : idx + 1;
    if (targetIdx < 0 || targetIdx >= draftConfig.tabs.length) return;
    const tmp = draftConfig.tabs[idx];
    draftConfig.tabs[idx] = draftConfig.tabs[targetIdx];
    draftConfig.tabs[targetIdx] = tmp;
    renderNocScreensList();
  });

  btnNocConfigOpen?.addEventListener('click', openNocConfigModal);
  btnOpenConfigFromBar?.addEventListener('click', openNocConfigModal);
  btnCloseConfig?.addEventListener('click', closeNocConfigModal);
  btnCancelConfig?.addEventListener('click', closeNocConfigModal);
  configModal?.addEventListener('click', (e) => {
    if (e.target === configModal) closeNocConfigModal();
  });
  btnSaveConfig?.addEventListener('click', () => commitNocConfig(false));
  btnSaveAndStart?.addEventListener('click', () => commitNocConfig(true));

  btnSocMode?.addEventListener('click', toggleNocMode);
  btnFleetNoc?.addEventListener('click', enterNocMode);
  btnExit?.addEventListener('click', exitNocMode);

  btnPrevStep?.addEventListener('click', () => {
    if (!nocActive || !playlist.length) return;
    applyStep(stepIdx - 1);
    startTicker();
  });

  btnNextStep?.addEventListener('click', () => {
    if (!nocActive || !playlist.length) return;
    applyStep(stepIdx + 1);
    startTicker();
  });

  btnPause?.addEventListener('click', () => {
    nocPaused = !nocPaused;
    btnPause.textContent = nocPaused ? '▶ Reanudar' : '⏸ Pausar';
    if (nocPaused) {
      clearTick();
      updateCountdownUi();
    } else {
      startTicker();
    }
  });

  btnFs?.addEventListener('click', () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => {});
    } else {
      document.exitFullscreen().catch(() => {});
    }
  });

  document.addEventListener('keydown', (e) => {
    const anyModalOpen = Boolean(document.querySelector('.modal-overlay.active'));
    if (e.key === 'Escape' && nocActive && !anyModalOpen) {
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
