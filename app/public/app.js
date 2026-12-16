import {
  escapeHtml as escapeHtmlSafe,
  isPrivateIp,
  isValidIpv4OrCidr,
  apiFetch,
  showToast,
  eventBus,
} from './utils.js';
import { sharedState, bridge } from './state.js';
import { lookupMacVendor } from './oui-vendors.js';
import { initApiV2 } from './api-v2.js';
import { initVisualizations } from './visualizations.js';

document.addEventListener('DOMContentLoaded', () => {
  // =========================================================================
  // ESTADO GLOBAL
  // =========================================================================
  let logsStore = [];
  const seenLogIds = new Set();

  function isLogInActiveScope(log) {
    if (!log) return false;
    const rid = bridge.getActiveRouterId ? bridge.getActiveRouterId() : 'all';
    if (!rid || rid === 'all') return true;
    if (log.sourceRouterId) return log.sourceRouterId === rid;
    const routers = bridge.getRoutersList ? bridge.getRoutersList() : [];
    const defId = routers.find((r) => r.enabled !== false)?.id || routers[0]?.id || 'default';
    return rid === defId || rid === 'default';
  }

  function getScopedLogs() {
    const rid = bridge.getActiveRouterId ? bridge.getActiveRouterId() : 'all';
    if (!rid || rid === 'all') return logsStore;
    return logsStore.filter(isLogInActiveScope);
  }
  let isStreamPaused = false;
  let activeTab = localStorage.getItem('mikrovigia_active_tab') || 'overview';
  let activeFilter = 'all';
  let activeTimeRange = 'all';
  let searchQuery = '';
  let deviceSearchQuery = '';
  let deviceFilterChip = 'all';
  let deviceSortBy = 'traffic';
  let logsDisplayLimit = 400;
  let currentIpScope = 'all';
  let isAuthenticated = false;
  let ws = null;
  let worldMap = null;
  let homeMarker = null;
  let activityChartInstance = null;
  let portsChartInstance = null;
  let protocolsChartInstance = null;

  const mapMarkers = {};
  const activeAttackArcs = {};
  const geoIpCache = {};
  const geoIpInFlight = new Map();
  const ALLOWED_REFRESH_INTERVALS = [5000, 300000, 600000, 1800000];
  let refreshIntervalMs = parseInt(localStorage.getItem('mikrovigia_refresh_interval_ms') || '5000', 10);
  if (!ALLOWED_REFRESH_INTERVALS.includes(refreshIntervalMs)) {
    refreshIntervalMs = 5000;
  }
  let refreshTimer = null;
  function scheduleRefresh() {
    if (!refreshTimer) {
      refreshTimer = setTimeout(() => {
        refreshTimer = null;
        refreshAllViews(true);
      }, refreshIntervalMs);
    }
  }
  const refreshIntervalSelect = document.getElementById('refreshIntervalSelect');
  if (refreshIntervalSelect) {
    refreshIntervalSelect.value = String(refreshIntervalMs);
    refreshIntervalSelect.addEventListener('change', (e) => {
      const nextVal = parseInt(e.target.value, 10);
      refreshIntervalMs = ALLOWED_REFRESH_INTERVALS.includes(nextVal) ? nextVal : 5000;
      localStorage.setItem('mikrovigia_refresh_interval_ms', String(refreshIntervalMs));
      if (refreshTimer) {
        clearTimeout(refreshTimer);
        refreshTimer = null;
      }
      refreshAllViews(true);
    });
  }
  let radarArcTtlMinutes = parseInt(localStorage.getItem('mikrovigia_radar_arc_ttl') || '10', 10) || 10;
  let welcomeDismissed = localStorage.getItem('mikrovigia_welcome_dismissed') === '1';

  let appSettings = {
    enableRotation: true,
    rotationTime: '23:59',
    homeCoords: { lat: 40.4168, lng: -3.7038, label: 'Mi Router' },
    portAliases: {
      '22': 'SSH', '23': 'Telnet', '53': 'DNS', '80': 'HTTP', '123': 'NTP',
      '443': 'HTTPS', '445': 'SMB', '3389': 'RDP', '8080': 'HTTP Alt',
      '8291': 'WinBox', '51820': 'WireGuard'
    },
    deviceAliases: {}
  };

  const DEVICE_ICONS = {
    pc: { emoji: '💻', label: 'Ordenador / Portatil' },
    phone: { emoji: '📱', label: 'Movil / Tablet' },
    tv: { emoji: '📺', label: 'Smart TV / Media' },
    camera: { emoji: '📷', label: 'Camara Seguridad' },
    iot: { emoji: '💡', label: 'Dispositivo IoT' },
    router: { emoji: '🌐', label: 'Router / AP' },
    server: { emoji: '🖥️', label: 'Servidor / NAS' },
    console: { emoji: '🎮', label: 'Consola' },
    printer: { emoji: '🖨️', label: 'Impresora' },
    generic: { emoji: '🔌', label: 'Equipo de Red' }
  };

  const PORT_EXPLANATIONS = {
    '22': 'Puerto SSH (acceso remoto por consola). Es uno de los puertos mas escaneados desde Internet de forma automatizada.',
    '23': 'Puerto Telnet (acceso remoto antiguo sin cifrar). Los bots lo buscan constantemente; bloquearlo es lo correcto.',
    '53': 'Puerto DNS (resolucion de nombres de dominio). Trafico normal cuando salen tus equipos; sospechoso si viene desde fuera.',
    '80': 'Puerto HTTP (navegacion web sin cifrar).',
    '443': 'Puerto HTTPS (navegacion web cifrada habitual).',
    '445': 'Puerto SMB (carpetas compartidas en red local). Nunca deberia estar expuesto a Internet ni accesible desde redes IoT.',
    '3389': 'Puerto RDP (Escritorio Remoto de Windows). Objetivo frecuente de intentos de fuerza bruta.',
    '8291': 'Puerto WinBox de MikroTik. Conviene permitirlo solo desde tu red local de confianza, nunca desde Internet.',
    '51820': 'Puerto habitual de VPN WireGuard.'
  };

  // =========================================================================
  // ELEMENTOS DEL DOM
  // =========================================================================
  const loginModal = document.getElementById('loginModal');
  const mainApp = document.getElementById('mainApp');
  const loginForm = document.getElementById('loginForm');
  const loginPassword = document.getElementById('loginPassword');
  const loginError = document.getElementById('loginError');

  const connectionStatus = document.getElementById('connectionStatus');
  const mainTabsBar = document.getElementById('mainTabsBar');
  const welcomeCard = document.getElementById('welcomeCard');
  const btnDismissWelcome = document.getElementById('btnDismissWelcome');
  const btnWelcomeGuide = document.getElementById('btnWelcomeGuide');
  const btnWelcomeDemo = document.getElementById('btnWelcomeDemo');
  const btnQuickGuide = document.getElementById('btnQuickGuide');
  const btnLoadDemoMenu = document.getElementById('btnLoadDemoMenu');

  const logsTbody = document.getElementById('logsTbody');
  const searchInput = document.getElementById('searchInput');
  const timeRangeSelect = document.getElementById('timeRangeSelect');
  const filterBadges = document.getElementById('filterBadges');
  const btnToggleStream = document.getElementById('btnToggleStream');
  const topAttackersBody = document.getElementById('topAttackersBody');
  const ipScopeTabs = document.getElementById('ipScopeTabs');

  const devicesGrid = document.getElementById('devicesGrid');
  const deviceSearchInput = document.getElementById('deviceSearchInput');

  const sidePanel = document.getElementById('sidePanel');
  const sidePanelOverlay = document.getElementById('sidePanelOverlay');
  const sidePanelTitle = document.getElementById('sidePanelTitle');
  const sidePanelBody = document.getElementById('sidePanelBody');
  const btnCloseSidePanel = document.getElementById('btnCloseSidePanel');

  const btnMenuToggle = document.getElementById('btnMenuToggle');
  const dropdownMenu = document.getElementById('dropdownMenu');
  const btnGuide = document.getElementById('btnGuide');
  const btnSettings = document.getElementById('btnSettings');
  const btnAlias = document.getElementById('btnAlias');
  const btnHistory = document.getElementById('btnHistory');
  const btnExportCsv = document.getElementById('btnExportCsv');
  const btnSocMode = document.getElementById('btnSocMode');
  const btnToggleAlerts = document.getElementById('btnToggleAlerts');
  const btnClearLogs = document.getElementById('btnClearLogs');
  const btnLogout = document.getElementById('btnLogout');
  const btnLogoutAll = document.getElementById('btnLogoutAll');
  const btnTokensOpen = document.getElementById('btnTokensOpen');
  const tokensModal = document.getElementById('tokensModal');

  function getFlagEmoji(countryCode) {
    if (!countryCode || countryCode.length !== 2) return '🌍';
    return countryCode.toUpperCase().replace(/./g, c => String.fromCodePoint(127397 + c.charCodeAt(0)));
  }

  function formatTimestamp(ts) {
    if (!ts) return '--';
    const d = new Date(ts);
    if (isNaN(d.getTime())) return escapeHtmlSafe(String(ts).slice(0, 19));
    return d.toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function formatRelativeTime(ms) {
    if (!ms) return '--';
    const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
    if (diffSec < 60) return `hace ${diffSec}s`;
    const mins = Math.floor(diffSec / 60);
    if (mins < 60) return `hace ${mins}m`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `hace ${hrs}h`;
    return `hace ${Math.floor(hrs / 24)}d`;
  }

  function getServiceName(port) {
    if (!port) return 'Sin puerto';
    const pStr = String(port);
    const alias = appSettings.portAliases && appSettings.portAliases[pStr];
    return alias ? `${alias} (${pStr})` : `Puerto ${pStr}`;
  }

  function getHomeCoordsArray() {
    const h = appSettings.homeCoords || {};
    const lat = Number.isFinite(Number(h.lat)) ? Number(h.lat) : 40.4168;
    const lng = Number.isFinite(Number(h.lng)) ? Number(h.lng) : -3.7038;
    return [lat, lng];
  }

  function lookupDeviceAlias(key, routerIdOverride = null) {
    if (!key) return null;
    const rid = routerIdOverride || (bridge.getActiveRouterId ? bridge.getActiveRouterId() : 'default');
    const aliases = appSettings.deviceAliases || {};
    if (rid && rid !== 'all' && aliases[`${rid}::${key}`]) {
      return aliases[`${rid}::${key}`];
    }
    return aliases[key] || null;
  }

  function resolveDeviceInfo(ip, macOverride) {
    const cleanIp = String(ip || '').trim();
    const snapDevices = Array.isArray(sharedState.mikrotikSnapshot?.devices) ? sharedState.mikrotikSnapshot.devices : [];
    const apiDev = cleanIp ? snapDevices.find(d => d.ip === cleanIp) : null;
    const mac = String(macOverride || apiDev?.mac || '').trim().toUpperCase() || null;
    const rid = apiDev?.sourceRouterId || (bridge.getActiveRouterId ? bridge.getActiveRouterId() : 'default');
    const aliasEntry = (mac && lookupDeviceAlias(mac, rid)) || (cleanIp && lookupDeviceAlias(cleanIp, rid)) || null;
    const vendorInfo = lookupMacVendor(mac);
    const iconKey = aliasEntry?.icon && DEVICE_ICONS[aliasEntry.icon]
      ? aliasEntry.icon
      : (cleanIp.endsWith('.1') ? 'router' : (vendorInfo.suggestedIcon && DEVICE_ICONS[vendorInfo.suggestedIcon] ? vendorInfo.suggestedIcon : 'generic'));
    const displayName = aliasEntry?.name || apiDev?.hostname || cleanIp || mac || 'Desconocido';
    return {
      displayName,
      iconKey,
      iconEmoji: DEVICE_ICONS[iconKey]?.emoji || '🔌',
      vendor: vendorInfo.vendor || null,
      aliasKey: mac || cleanIp,
      isAliased: Boolean(aliasEntry?.name),
      isLocal: isPrivateIp(cleanIp),
    };
  }

  bridge.resolveDeviceInfo = resolveDeviceInfo;
  bridge.openSidePanelHtml = (title, html, onMount) => {
    sidePanelTitle.textContent = title || 'Detalles';
    sidePanelBody.innerHTML = html || '';
    if (typeof onMount === 'function') onMount(sidePanelBody);
    sidePanel.classList.add('active');
    sidePanelOverlay.classList.add('active');
  };
  bridge.openDeviceByIp = (ip) => {
    const dev = buildDevicesInventory().find(d => d.ip === ip);
    if (dev) openDeviceSidePanel(dev);
  };
  bridge.filterLogsByText = (query) => {
    if (searchInput) {
      searchInput.value = String(query || '');
      searchQuery = searchInput.value;
      logsDisplayLimit = 400;
      switchTab('logs');
    }
  };
  bridge.getGeoIpCached = (ip) => geoIpCache[ip] || null;
  bridge.resolveGeoIp = (ip) => resolveGeoIP(ip);

  // =========================================================================
  // LOGIN / LOGOUT
  // =========================================================================
  function showLoginScreen() {
    if (ws) {
      ws.close();
      ws = null;
    }
    if (typeof bridge.stopApiV2 === 'function') {
      bridge.stopApiV2();
    }
    isAuthenticated = false;
    if (mainApp) {
      mainApp.classList.add('hidden');
      mainApp.style.display = 'none';
    }
    if (loginModal) loginModal.classList.add('active');
  }
  bridge.showLoginScreen = showLoginScreen;
  eventBus.on('auth:unauthorized', showLoginScreen);

  async function verifyStoredSession() {
    try {
      const res = await apiFetch('/api/auth/me');
      if (res.ok) {
        isAuthenticated = true;
        unlockApp();
      }
    } catch (e) {}
  }

  async function doLogin(password) {
    loginError.textContent = '';
    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        isAuthenticated = true;
        loginPassword.value = '';
        unlockApp();
      } else {
        loginError.textContent = data.error || 'Contrasena incorrecta.';
      }
    } catch (e) {
      loginError.textContent = 'No se pudo conectar con el servidor.';
    }
  }

  async function doLogout(allSessions = false) {
    try {
      await apiFetch('/api/logout', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ allSessions: Boolean(allSessions) }),
      });
    } catch (e) {}
    if (ws) {
      ws.close();
      ws = null;
    }
    if (typeof bridge.stopApiV2 === 'function') {
      bridge.stopApiV2();
    }
    isAuthenticated = false;
    mainApp.classList.add('hidden');
    mainApp.style.display = 'none';
    loginModal.classList.add('active');
  }

  loginForm.addEventListener('submit', (e) => {
    e.preventDefault();
    doLogin(loginPassword.value);
  });

  if (btnLogout) btnLogout.addEventListener('click', () => doLogout(false));
  if (btnLogoutAll) {
    btnLogoutAll.addEventListener('click', () => {
      if (confirm('¿Cerrar todas las sesiones activas en todos los navegadores?')) {
        doLogout(true);
      }
    });
  }

  async function unlockApp() {
    loginModal.classList.remove('active');
    mainApp.classList.remove('hidden');
    mainApp.style.display = 'flex';
    await loadSettings();
    initWorldMap();
    switchTab(activeTab);
    await fetchInitialLogs();
    if (typeof bridge.startApiV2 === 'function') {
      bridge.startApiV2();
    } else if (bridge.refreshApiSnapshot) {
      bridge.refreshApiSnapshot();
    }
    connectWebSocket();
  }

  verifyStoredSession();

  // =========================================================================
  // NAVEGACION POR 4 PESTANAS UNIFICADAS
  // =========================================================================
  function switchTab(tabName) {
    const mapped = (tabName === 'flows' || tabName === 'api-traffic') ? 'traffic' : tabName;
    const valid = ['overview', 'devices', 'traffic', 'logs'];
    activeTab = valid.includes(mapped) ? mapped : 'overview';
    localStorage.setItem('mikrovigia_active_tab', activeTab);

    mainTabsBar.querySelectorAll('.main-tab').forEach(btn => {
      const isActive = btn.getAttribute('data-tab') === activeTab;
      btn.classList.toggle('active', isActive);
      btn.setAttribute('aria-selected', String(isActive));
    });

    document.querySelectorAll('.tab-panel').forEach(panel => {
      panel.classList.toggle('active', panel.getAttribute('data-tab-panel') === activeTab);
    });

    if (activeTab === 'overview' && worldMap) {
      setTimeout(() => worldMap.invalidateSize(), 120);
    } else if (activeTab === 'devices') {
      renderDevicesTab();
    } else if (activeTab === 'traffic') {
      renderFlowsTab();
    } else if (activeTab === 'logs') {
      updateLogsCharts();
      renderLogs();
    }
  }

  mainTabsBar.addEventListener('click', (e) => {
    const btn = e.target.closest('.main-tab');
    if (btn) switchTab(btn.getAttribute('data-tab'));
  });

  // =========================================================================
  // AJUSTES Y CARGA INICIAL
  // =========================================================================
  async function loadSettings() {
    try {
      const res = await apiFetch('/api/settings');
      const data = await res.json();
      if (data.success && data.settings) {
        appSettings = { ...appSettings, ...data.settings };
      }
    } catch (e) {}
  }

  function normalizeLog(raw) {
    if (!raw) return null;
    const dt = new Date(raw.timestamp);
    raw.timeMs = !isNaN(dt.getTime()) ? dt.getTime() : Date.now();
    if (raw.flow) {
      raw.atkSrcIp = raw.flow.srcIp;
      raw.atkDestIp = raw.flow.dstIp;
      raw.atkDestPort = raw.flow.dstPort ? `:${raw.flow.dstPort}` : '';
      raw.atkIsExternal = !isPrivateIp(raw.flow.srcIp);
    }
    return raw;
  }

  async function fetchInitialLogs() {
    try {
      const res = await apiFetch('/api/logs?limit=10000');
      const data = await res.json();
      if (data.success && Array.isArray(data.logs)) {
        logsStore = data.logs.map(normalizeLog).filter(Boolean)
          .sort((a, b) => (b.timeMs || 0) - (a.timeMs || 0));
        seenLogIds.clear();
        for (const l of logsStore) {
          if (l.id) seenLogIds.add(l.id);
        }
        refreshAllViews(false);
      }
    } catch (e) {
      console.error('Error cargando logs iniciales:', e);
    }
  }

  function connectWebSocket() {
    if (ws) ws.close();
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    ws = new WebSocket(`${proto}//${window.location.host}/ws/logs`);

    ws.onopen = () => {
      updateConnectionBadge(true, 'En Vivo (WS)');
    };

    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === 'mikrotik_fleet') {
          if (bridge.onMikroTikFleet) bridge.onMikroTikFleet(msg.routers, msg.defaultRouterId);
          return;
        }
        if (msg.type === 'mikrotik_update') {
          if (bridge.onMikroTikUpdate) bridge.onMikroTikUpdate(msg.data);
          return;
        }
        if (msg.type === 'sys_clear_panel') {
          const clearedRid = msg.routerId || 'all';
          if (clearedRid === 'all') {
            logsStore = [];
            seenLogIds.clear();
            clearRadarMarkers();
          } else {
            logsStore = logsStore.filter((l) => (l.sourceRouterId || 'default') !== clearedRid);
            seenLogIds.clear();
            for (const l of logsStore) {
              if (l.id) seenLogIds.add(l.id);
            }
          }
          refreshAllViews(false);
          return;
        }
        if (msg.type === 'auth_error') {
          doLogout();
          return;
        }
        if (isStreamPaused) return;
        const log = normalizeLog(msg);
        if (!log) return;
        if (seenLogIds.has(log.id)) return;
        seenLogIds.add(log.id);
        log._isLiveEvent = true;
        logsStore.unshift(log);
        if (logsStore.length > 10000) {
          const removed = logsStore.pop();
          if (removed) seenLogIds.delete(removed.id);
        }

        if (!isLogInActiveScope(log)) return;

        if (log.severity === 'critical') {
          if (alertsEnabled) playAlertBeep();
        }

        if (log.atkSrcIp && log.atkIsExternal && log.flow?.action === 'drop') {
          plotIpOnMap(log.atkSrcIp, log.severity === 'critical' ? 'critical' : 'warning', { drawArc: true, eventTimeMs: log.timeMs });
        }
        scheduleRefresh();
      } catch (e) {}
    };

    ws.onclose = () => {
      updateConnectionBadge(false, 'Reconectando...');
      if (isAuthenticated) setTimeout(connectWebSocket, 3500);
    };
  }

  function updateConnectionBadge(online, text) {
    const dot = connectionStatus.querySelector('.status-dot');
    const lbl = connectionStatus.querySelector('.status-text');
    dot.classList.toggle('offline', !online);
    dot.classList.toggle('pulsing', online);
    lbl.textContent = text;
  }

  // =========================================================================
  // RADAR MUNDIAL (LEAFLET) + GEOIP
  // =========================================================================
  function initWorldMap() {
    if (worldMap || typeof L === 'undefined') return;
    const home = getHomeCoordsArray();
    worldMap = L.map('worldMap', { zoomControl: true, worldCopyJump: true }).setView([25, 0], 2);
    L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
      attribution: '&copy; OpenStreetMap contributors',
      maxZoom: 18
    }).addTo(worldMap);
    placeHomeMarker(home);
  }

  function placeHomeMarker(coords) {
    if (!worldMap) return;
    if (homeMarker) worldMap.removeLayer(homeMarker);
    const label = escapeHtmlSafe(appSettings.homeCoords?.label || 'Mi Router');
    homeMarker = L.circleMarker(coords, {
      radius: 7,
      color: '#00f2fe',
      fillColor: '#00f2fe',
      fillOpacity: 0.9,
      weight: 2
    }).addTo(worldMap).bindPopup(`<strong>🏠 ${label}</strong>`);
  }

  function clearRadarMarkers() {
    Object.keys(mapMarkers).forEach(ip => {
      if (worldMap) worldMap.removeLayer(mapMarkers[ip]);
      delete mapMarkers[ip];
    });
    Object.keys(activeAttackArcs).forEach(ip => removeAttackArc(ip));
    updateRadarCountriesBar();
    updateRadarThreatCounter();
  }

  function removeAttackArc(ip) {
    const entry = activeAttackArcs[ip];
    if (!entry) return;
    if (entry.timer) clearTimeout(entry.timer);
    if (worldMap && entry.layers) {
      entry.layers.forEach(layer => {
        try { worldMap.removeLayer(layer); } catch (e) {}
      });
    }
    delete activeAttackArcs[ip];
  }

  function buildCurvedArc(fromCoords, toCoords, steps = 28) {
    const [lat1, lng1] = fromCoords;
    const [lat2, lng2] = toCoords;
    const midLat = (lat1 + lat2) / 2;
    const midLng = (lng1 + lng2) / 2;
    const dLat = lat2 - lat1;
    const dLng = lng2 - lng1;
    const dist = Math.sqrt(dLat * dLat + dLng * dLng) || 1;
    const curvature = Math.min(Math.max(dist * 0.22, 2.5), 22);
    const ctrlLat = Math.max(-80, Math.min(82, midLat + (Math.abs(dLng) / dist) * curvature));
    const ctrlLng = midLng - (dLat / dist) * (curvature * 0.35);

    const points = [];
    for (let i = 0; i <= steps; i++) {
      const t = i / steps;
      const inv = 1 - t;
      points.push([
        inv * inv * lat1 + 2 * inv * t * ctrlLat + t * t * lat2,
        inv * inv * lng1 + 2 * inv * t * ctrlLng + t * t * lng2
      ]);
    }
    return points;
  }

  function showActiveAttackArc(ip, fromCoords, isCrit, remainingMs) {
    if (!worldMap || !fromCoords) return;
    const ttlMs = typeof remainingMs === 'number' ? remainingMs : radarArcTtlMinutes * 60 * 1000;
    if (ttlMs <= 0) return;

    if (activeAttackArcs[ip]) {
      clearTimeout(activeAttackArcs[ip].timer);
      activeAttackArcs[ip].timer = setTimeout(() => removeAttackArc(ip), ttlMs);
      return;
    }

    const arcPoints = buildCurvedArc(fromCoords, getHomeCoordsArray(), 36);
    const baseArc = L.polyline(arcPoints, {
      color: isCrit ? '#ff4d6d' : '#f06478',
      weight: isCrit ? 2.0 : 1.6,
      opacity: isCrit ? 0.48 : 0.38,
      lineCap: 'round',
      interactive: false,
      className: 'attack-arc-base'
    }).addTo(worldMap);

    const pulseArc = L.polyline(arcPoints, {
      color: isCrit ? '#ff6b81' : '#fb7185',
      weight: isCrit ? 3.4 : 2.8,
      opacity: 0.95,
      lineCap: 'round',
      interactive: false,
      className: isCrit ? 'attack-arc-crit' : 'attack-arc-line'
    }).addTo(worldMap);

    if (pulseArc._path) {
      pulseArc._path.setAttribute('pathLength', '100');
    }

    activeAttackArcs[ip] = {
      layers: [baseArc, pulseArc],
      timer: setTimeout(() => removeAttackArc(ip), ttlMs)
    };
  }

  function refreshRecentRadarArcs() {
    Object.keys(activeAttackArcs).forEach(ip => removeAttackArc(ip));
    const ttlMs = radarArcTtlMinutes * 60 * 1000;
    const now = Date.now();
    const seen = new Set();
    for (const logObj of getScopedLogs()) {
      if (!logObj.atkSrcIp || !logObj.atkIsExternal) continue;
      if (seen.has(logObj.atkSrcIp)) continue;
      const age = now - (logObj.timeMs || 0);
      if (age >= 0 && age < ttlMs) {
        seen.add(logObj.atkSrcIp);
        plotIpOnMap(logObj.atkSrcIp, logObj.severity === 'critical' ? 'critical' : 'warning', {
          drawArc: true,
          remainingMs: ttlMs - age
        });
      }
    }
  }

  function focusIpOnRadar(ip) {
    if (!worldMap || !ip) return;
    const marker = mapMarkers[ip];
    if (marker) {
      worldMap.setView(marker.getLatLng(), 5, { animate: true });
      marker.openPopup();
    }
  }

  async function resolveGeoIP(ip) {
    if (geoIpCache[ip] && !geoIpCache[ip].pending) return geoIpCache[ip];
    if (geoIpInFlight.has(ip)) return geoIpInFlight.get(ip);
    if (isPrivateIp(ip)) {
      geoIpCache[ip] = { country: 'LAN', country_name: 'Red Local', emoji: '🏠', private: true };
      return geoIpCache[ip];
    }
    geoIpCache[ip] = { pending: true, emoji: '⏳', country: '...' };
    const promise = (async () => {
      try {
        const res = await apiFetch(`/api/geoip/${encodeURIComponent(ip)}`);
        const data = await res.json();
        if (data.success) {
          geoIpCache[ip] = {
            ...data,
            emoji: data.private ? '🏠' : getFlagEmoji(data.country)
          };
        } else {
          geoIpCache[ip] = { country: 'UNK', country_name: 'Desconocido', emoji: '🌍' };
        }
      } catch (e) {
        geoIpCache[ip] = { country: 'UNK', country_name: 'Desconocido', emoji: '🌍' };
      } finally {
        geoIpInFlight.delete(ip);
      }
      return geoIpCache[ip];
    })();
    geoIpInFlight.set(ip, promise);
    return promise;
  }

  async function plotIpOnMap(ip, level, opts = {}) {
    if (!worldMap || isPrivateIp(ip)) return;
    const geo = await resolveGeoIP(ip);
    if (!geo || geo.latitude == null || geo.longitude == null) return;

    const coords = [geo.latitude, geo.longitude];
    const isCrit = level === 'critical';
    if (!mapMarkers[ip]) {
      const marker = L.circleMarker(coords, {
        radius: isCrit ? 7 : 5,
        color: isCrit ? '#ff4d6d' : '#f59e0b',
        fillColor: isCrit ? '#ff4d6d' : '#f59e0b',
        fillOpacity: 0.85,
        weight: 2
      }).addTo(worldMap);
      marker.bindPopup(
        `<strong>${escapeHtmlSafe(ip)}</strong><br/>${geo.emoji} ${escapeHtmlSafe(geo.country_name || geo.country)} ${geo.city ? '· ' + escapeHtmlSafe(geo.city) : ''}<br/><small>${escapeHtmlSafe(geo.org || '')}</small>`
      );
      mapMarkers[ip] = marker;
      updateRadarThreatCounter();
      updateRadarCountriesBar();
    }

    if (opts.drawArc) {
      showActiveAttackArc(ip, coords, isCrit, opts.remainingMs);
    }
  }

  function updateRadarThreatCounter() {
    const el = document.getElementById('radarThreatCount');
    if (!el) return;
    const count = Object.keys(mapMarkers).length;
    el.textContent = `${count} ${count === 1 ? 'IP externa' : 'IPs externas'}`;
  }

  function updateRadarCountriesBar() {
    const bar = document.getElementById('radarTopCountries');
    if (!bar) return;
    const counts = {};
    Object.keys(mapMarkers).forEach(ip => {
      const geo = geoIpCache[ip];
      if (!geo || !geo.country || geo.country === 'LAN' || geo.country === 'UNK') return;
      if (!counts[geo.country]) counts[geo.country] = { code: geo.country, name: geo.country_name || geo.country, count: 0 };
      counts[geo.country].count++;
    });
    const top = Object.values(counts).sort((a, b) => b.count - a.count).slice(0, 6);
    if (!top.length) {
      bar.innerHTML = '<span class="radar-countries-label">Top Paises:</span><span class="radar-countries-empty">Esperando trafico externo...</span>';
      return;
    }
    bar.innerHTML = '<span class="radar-countries-label">Top Paises:</span>' + top.map(c =>
      `<span class="country-pill" title="${escapeHtmlSafe(c.name)}">${getFlagEmoji(c.code)} ${escapeHtmlSafe(c.code)} (${c.count})</span>`
    ).join('');
  }

  const radarArcTtlSelect = document.getElementById('radarArcTtl');
  if (radarArcTtlSelect) {
    radarArcTtlSelect.value = String(radarArcTtlMinutes);
    radarArcTtlSelect.addEventListener('change', (e) => {
      radarArcTtlMinutes = parseInt(e.target.value, 10) || 10;
      localStorage.setItem('mikrovigia_radar_arc_ttl', String(radarArcTtlMinutes));
      refreshRecentRadarArcs();
    });
  }

  const btnResetRadar = document.getElementById('btnResetRadar');
  if (btnResetRadar) {
    btnResetRadar.addEventListener('click', () => {
      if (worldMap) worldMap.setView([25, 0], 2);
    });
  }

  // =========================================================================
  // INVENTARIO DE EQUIPOS UNIFICADO (API DHCP/ARP/CONEXIONES + LOGS)
  // =========================================================================
  function formatBytesShort(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
    return `${(n / 1073741824).toFixed(2)} GB`;
  }

  function buildDevicesInventory() {
    const map = new Map(); // key: IP -> device object
    const now = Date.now();
    const dayMs = 24 * 60 * 60 * 1000;

    function ensureDevice(ip) {
      if (!ip || !isPrivateIp(ip) || ip === '127.0.0.1' || ip === '0.0.0.0') return null;
      if (!map.has(ip)) {
        map.set(ip, {
          ip,
          mac: null,
          hostname: null,
          dhcpServer: null,
          dhcpDynamic: null,
          dhcpExpiresAfter: '',
          interface: null,
          source: 'log',
          active: false,
          wifi: null,
          bytes24h: 0,
          bytesTotal: 0,
          wanBytes24h: 0,
          lanBytes24h: 0,
          firstSeen: now,
          lastSeen: 0,
          events: 0,
          blocks: 0,
          services: {},
          destinations: new Set(),
          logs: []
        });
      }
      return map.get(ip);
    }

    // 1. Equipos descubiertos por la API de MikroTik (DHCP + ARP + Conexiones)
    const snap = sharedState.mikrotikSnapshot;
    if (snap && Array.isArray(snap.devices)) {
      for (const apiDev of snap.devices) {
        const dev = ensureDevice(apiDev.ip);
        if (!dev) continue;
        if (apiDev.mac) dev.mac = apiDev.mac;
        if (apiDev.hostname) dev.hostname = apiDev.hostname;
        if (apiDev.dhcpServer) dev.dhcpServer = apiDev.dhcpServer;
        if (apiDev.dhcpDynamic !== undefined && apiDev.dhcpDynamic !== null) dev.dhcpDynamic = apiDev.dhcpDynamic;
        if (apiDev.dhcpExpiresAfter) dev.dhcpExpiresAfter = apiDev.dhcpExpiresAfter;
        if (apiDev.interface) dev.interface = apiDev.interface;
        if (apiDev.source) dev.source = apiDev.source;
        if (apiDev.sourceRouterName) dev.sourceRouterName = apiDev.sourceRouterName;
        if (apiDev.wifi) dev.wifi = apiDev.wifi;
        if (apiDev.active) {
          dev.active = true;
          dev.lastSeen = Math.max(dev.lastSeen, now);
        }
      }
    }

    // 2. Conexiones activas de la API (destinos y servicios por equipo)
    if (snap && Array.isArray(snap.connections)) {
      for (const c of snap.connections) {
        if (c.srcIp && isPrivateIp(c.srcIp)) {
          const dev = ensureDevice(c.srcIp);
          if (dev) {
            dev.active = true;
            dev.lastSeen = Math.max(dev.lastSeen, now);
            if (c.dstPort) dev.services[String(c.dstPort)] = (dev.services[String(c.dstPort)] || 0) + 1;
            if (c.dstIp) dev.destinations.add(c.dstIp);
          }
        }
      }
    }

    // 3. Consumo acumulado por IP desde MongoDB
    const trafficMap = sharedState.deviceTrafficMap;
    if (trafficMap instanceof Map) {
      for (const [ip, t] of trafficMap.entries()) {
        const dev = ensureDevice(ip);
        if (!dev) continue;
        dev.bytes24h = t.bytes24h ?? t.bytes ?? 0;
        dev.bytesTotal = t.bytesTotal ?? t.bytes ?? 0;
        dev.wanBytes24h = t.wanBytes || 0;
        dev.lanBytes24h = t.lanBytes || 0;
        if (t.lastSeen) {
          const ts = new Date(t.lastSeen).getTime();
          if (Number.isFinite(ts)) dev.lastSeen = Math.max(dev.lastSeen, ts);
        }
      }
    }

    // 4. Enriquecer con eventos de /log/print (bloqueos firewall, DHCP, etc.)
    for (const log of getScopedLogs()) {
      const t = log.timeMs || now;

      if (log.dhcp && log.dhcp.ip) {
        const dev = ensureDevice(log.dhcp.ip);
        if (dev) {
          if (log.dhcp.mac && !dev.mac) dev.mac = log.dhcp.mac;
          if (log.dhcp.hostname && !dev.hostname) dev.hostname = log.dhcp.hostname;
          if (log.dhcp.server && !dev.dhcpServer) dev.dhcpServer = log.dhcp.server;
          dev.firstSeen = Math.min(dev.firstSeen, t);
          dev.lastSeen = Math.max(dev.lastSeen, t);
          dev.events++;
          if (dev.logs.length < 25) dev.logs.push(log);
        }
      }

      if (log.flow) {
        const { srcIp, dstIp, dstPort, action } = log.flow;
        if (isPrivateIp(srcIp)) {
          const dev = ensureDevice(srcIp);
          if (dev) {
            dev.firstSeen = Math.min(dev.firstSeen, t);
            dev.lastSeen = Math.max(dev.lastSeen, t);
            dev.events++;
            if (action === 'drop' || action === 'alert') dev.blocks++;
            if (dstPort) dev.services[String(dstPort)] = (dev.services[String(dstPort)] || 0) + 1;
            if (dstIp) dev.destinations.add(dstIp);
            if (dev.logs.length < 25) dev.logs.push(log);
          }
        }
        if (isPrivateIp(dstIp) && dstIp !== srcIp) {
          const dev = ensureDevice(dstIp);
          if (dev) {
            dev.firstSeen = Math.min(dev.firstSeen, t);
            dev.lastSeen = Math.max(dev.lastSeen, t);
            dev.events++;
            if (action === 'drop' || action === 'alert') dev.blocks++;
            if (dstPort) dev.services[String(dstPort)] = (dev.services[String(dstPort)] || 0) + 1;
            if (dev.logs.length < 25) dev.logs.push(log);
          }
        }
      }
    }

    const devices = Array.from(map.values()).map(dev => {
      const rid = dev.sourceRouterId || (bridge.getActiveRouterId ? bridge.getActiveRouterId() : 'default');
      const aliasEntry = (dev.mac && lookupDeviceAlias(dev.mac, rid)) || lookupDeviceAlias(dev.ip, rid) || null;
      const vendorInfo = typeof window.lookupMacVendor === 'function' ? window.lookupMacVendor(dev.mac) : { vendor: null, suggestedIcon: null };
      const iconKey = aliasEntry?.icon && DEVICE_ICONS[aliasEntry.icon]
        ? aliasEntry.icon
        : (dev.ip.endsWith('.1') ? 'router' : (vendorInfo.suggestedIcon && DEVICE_ICONS[vendorInfo.suggestedIcon] ? vendorInfo.suggestedIcon : 'generic'));
      const displayName = aliasEntry?.name || dev.hostname || dev.ip;
      return {
        ...dev,
        vendor: vendorInfo.vendor || null,
        aliasKey: dev.mac || dev.ip,
        displayName,
        iconKey,
        iconEmoji: DEVICE_ICONS[iconKey].emoji,
        isNew: (now - dev.firstSeen) < dayMs
      };
    });

    return devices.sort((a, b) => (b.active - a.active) || (b.bytes24h - a.bytes24h) || (b.lastSeen - a.lastSeen));
  }

  function ipToComparable(ip) {
    return String(ip || '').split('.').reduce((acc, part) => (acc * 256) + (parseInt(part, 10) || 0), 0);
  }

  function renderDevicesTab() {
    const devices = buildDevicesInventory();
    const q = deviceSearchQuery.trim().toLowerCase();
    let filtered = q
      ? devices.filter(d => `${d.displayName} ${d.ip} ${d.mac || ''} ${d.hostname || ''} ${d.vendor || ''}`.toLowerCase().includes(q))
      : [...devices];

    if (deviceFilterChip === 'online') filtered = filtered.filter(d => d.active);
    else if (deviceFilterChip === 'blocked') filtered = filtered.filter(d => d.blocks > 0);
    else if (deviceFilterChip === 'dhcp') filtered = filtered.filter(d => d.source === 'dhcp' || Boolean(d.dhcpServer));
    else if (deviceFilterChip === 'arp') filtered = filtered.filter(d => d.source === 'arp');
    else if (deviceFilterChip === 'wifi') filtered = filtered.filter(d => Boolean(d.wifi));

    if (deviceSortBy === 'recent') {
      filtered.sort((a, b) => (b.lastSeen - a.lastSeen) || (b.active - a.active));
    } else if (deviceSortBy === 'ip') {
      filtered.sort((a, b) => ipToComparable(a.ip) - ipToComparable(b.ip));
    } else if (deviceSortBy === 'name') {
      filtered.sort((a, b) => a.displayName.localeCompare(b.displayName));
    } else {
      filtered.sort((a, b) => (b.active - a.active) || (b.bytes24h - a.bytes24h) || (b.lastSeen - a.lastSeen));
    }

    document.getElementById('devStatTotal').textContent = devices.length;
    document.getElementById('devStatNew').textContent = devices.filter(d => d.active).length;
    document.getElementById('devStatBlocked').textContent = devices.filter(d => d.blocks > 0).length;
    document.getElementById('devStatDhcp').textContent = devices.filter(d => Boolean(d.mac)).length;

    if (filtered.length === 0) {
      devicesGrid.innerHTML = `
        <div class="empty-card">
          <h4>No hay equipos que mostrar</h4>
          <p>${devices.length === 0
            ? 'Conecta la API de tu MikroTik (o carga los datos de ejemplo desde Resumen) para detectar equipos.'
            : 'Ningún equipo coincide con tu búsqueda o filtro actual.'}</p>
        </div>
      `;
      return;
    }

    const isFleetView = (bridge.getActiveRouterId ? bridge.getActiveRouterId() : '') === 'all';
    devicesGrid.innerHTML = filtered.map(dev => {
      const sourceLabel = dev.dhcpServer
        ? `DHCP: ${escapeHtmlSafe(dev.dhcpServer)}`
        : dev.source === 'arp'
          ? `ARP${dev.interface ? ' (' + escapeHtmlSafe(dev.interface) + ')' : ''}`
          : dev.active ? 'Conexión API' : 'Detectado en Logs';
      const totalTraffic = (dev.wanBytes24h || 0) + (dev.lanBytes24h || 0);
      const wanPct = totalTraffic > 0 ? Math.round(((dev.wanBytes24h || 0) / totalTraffic) * 100) : 0;
      const lanPct = totalTraffic > 0 ? 100 - wanPct : 0;
      const wifiPill = dev.wifi && dev.wifi.signal !== null
        ? `<span class="wifi-rssi-pill ${dev.wifi.signal >= -65 ? 'good' : dev.wifi.signal >= -78 ? 'mid' : 'weak'}">📶 ${dev.wifi.signal} dBm</span>`
        : '';
      const routerBadge = isFleetView && dev.sourceRouterName ? `<span class="router-chip">${escapeHtmlSafe(dev.sourceRouterName)}</span>` : '';
      return `
      <article class="device-card" data-device-ip="${escapeHtmlSafe(dev.ip)}">
        <div class="device-card-top">
          <div class="device-identity">
            <div class="device-avatar">${dev.iconEmoji}</div>
            <div>
              <div class="device-name">${escapeHtmlSafe(dev.displayName)}${routerBadge}</div>
              <div class="device-ip">${escapeHtmlSafe(dev.ip)}</div>
              ${dev.mac ? `<div class="device-mac">${escapeHtmlSafe(dev.mac)}</div>` : ''}
              <div class="device-pills-row">
                ${dev.vendor ? `<span class="vendor-pill">${escapeHtmlSafe(dev.vendor)}</span>` : ''}
                ${wifiPill}
              </div>
            </div>
          </div>
          ${dev.active ? '<span class="badge-new-device" style="background:rgba(16,185,129,0.18);color:#34d399;border-color:rgba(16,185,129,0.35);">🟢 Online</span>' : (dev.isNew ? '<span class="badge-new-device">🆕 Nuevo</span>' : '')}
        </div>
        <div class="device-metrics-row">
          <div class="device-stat-box">
            <span>Tráfico 24h</span>
            <strong>${formatBytesShort(dev.bytes24h)}</strong>
          </div>
          <div class="device-stat-box ${dev.blocks > 0 ? 'danger' : ''}">
            <span>Bloqueos</span>
            <strong>${dev.blocks}</strong>
          </div>
          <div class="device-stat-box">
            <span>Servicios</span>
            <strong>${Object.keys(dev.services).length}</strong>
          </div>
        </div>
        ${totalTraffic > 0 ? `
          <div class="wan-lan-bar-wrap" title="WAN: ${formatBytesShort(dev.wanBytes24h)} (${wanPct}%) · LAN: ${formatBytesShort(dev.lanBytes24h)} (${lanPct}%)">
            <div class="wan-lan-bar">
              <div class="wan-seg" style="width:${wanPct}%"></div>
              <div class="lan-seg" style="width:${lanPct}%"></div>
            </div>
          </div>
        ` : ''}
        <div class="device-card-footer">
          <span>${sourceLabel}</span>
          <span>Visto ${formatRelativeTime(dev.lastSeen)}</span>
        </div>
      </article>
    `;
    }).join('');
  }

  devicesGrid.addEventListener('click', (e) => {
    const card = e.target.closest('.device-card[data-device-ip]');
    if (!card) return;
    const ip = card.getAttribute('data-device-ip');
    const dev = buildDevicesInventory().find(d => d.ip === ip);
    if (dev) openDeviceSidePanel(dev);
  });

  if (deviceSearchInput) {
    deviceSearchInput.addEventListener('input', (e) => {
      deviceSearchQuery = e.target.value;
      renderDevicesTab();
    });
  }

  const deviceFilterChipsEl = document.getElementById('deviceFilterChips');
  if (deviceFilterChipsEl) {
    deviceFilterChipsEl.addEventListener('click', (e) => {
      const btn = e.target.closest('.chip[data-dev-filter]');
      if (!btn) return;
      deviceFilterChipsEl.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
      btn.classList.add('active');
      deviceFilterChip = btn.getAttribute('data-dev-filter') || 'all';
      renderDevicesTab();
    });
  }

  const deviceSortSelectEl = document.getElementById('deviceSortSelect');
  if (deviceSortSelectEl) {
    deviceSortSelectEl.addEventListener('change', (e) => {
      deviceSortBy = e.target.value || 'traffic';
      renderDevicesTab();
    });
  }

  function openDeviceSidePanel(dev) {
    sidePanelTitle.textContent = `${dev.iconEmoji} Ficha del Equipo`;
    const iconOptions = Object.entries(DEVICE_ICONS).map(([k, v]) =>
      `<option value="${k}" ${dev.iconKey === k ? 'selected' : ''}>${v.emoji} ${escapeHtmlSafe(v.label)}</option>`
    ).join('');

    const topServices = Object.entries(dev.services)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([p, c]) => `<span class="badge badge-info" style="margin:2px;">${escapeHtmlSafe(getServiceName(p))}: ${c}</span>`)
      .join('') || '<span style="color:var(--text-muted)">Sin puertos registrados</span>';

    const destList = Array.from(dev.destinations).slice(0, 8)
      .map(ip => `<span class="mono" style="font-size:0.75rem; background:rgba(255,255,255,0.06); padding:2px 7px; border-radius:6px;">${escapeHtmlSafe(ip)}</span>`)
      .join(' ') || '<span style="color:var(--text-muted)">Sin destinos salientes registrados</span>';

    const totalTraffic = (dev.wanBytes24h || 0) + (dev.lanBytes24h || 0);
    const wanPct = totalTraffic > 0 ? Math.round(((dev.wanBytes24h || 0) / totalTraffic) * 100) : 0;
    const lanPct = totalTraffic > 0 ? 100 - wanPct : 0;

    const liveConns = (sharedState.mikrotikSnapshot?.connections || [])
      .filter(c => c.srcIp === dev.ip || c.dstIp === dev.ip)
      .sort((a, b) => (b.totalBytes || 0) - (a.totalBytes || 0))
      .slice(0, 15);

    const liveConnsHtml = liveConns.length
      ? `<div class="table-responsive" style="max-height:190px;overflow-y:auto;">
          <table class="data-table" style="font-size:0.75rem;">
            <thead><tr><th>Proto</th><th>Destino / Remoto</th><th>Volumen</th><th>Estado</th></tr></thead>
            <tbody>
              ${liveConns.map(c => {
                const isOut = c.srcIp === dev.ip;
                const peer = isOut ? `${c.dstIp}${c.dstPort ? ':' + c.dstPort : ''}` : `${c.srcIp}${c.srcPort ? ':' + c.srcPort : ''}`;
                return `<tr>
                  <td>${escapeHtmlSafe((c.protocol || '').toUpperCase())}</td>
                  <td class="mono">${isOut ? '→' : '←'} ${escapeHtmlSafe(peer)}</td>
                  <td>${formatBytesShort(c.totalBytes)}</td>
                  <td>${escapeHtmlSafe(c.tcpState || '-')}</td>
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>`
      : '<div class="muted" style="font-size:0.8rem;">Sin conexiones activas en este instante</div>';

    const recentLogsHtml = dev.logs.slice(0, 15).map(l => `
      <div class="device-mini-log">
        <div style="display:flex; justify-content:space-between; margin-bottom:3px;">
          <span class="badge badge-${escapeHtmlSafe(l.severity || 'info')}">${escapeHtmlSafe(l.severity || 'info')}</span>
          <span style="color:var(--text-dim)">${formatTimestamp(l.timestamp)}</span>
        </div>
        <div style="color:var(--text-main)">${escapeHtmlSafe(l.message)}</div>
      </div>
    `).join('');

    const dhcpInfoStr = dev.dhcpServer
      ? `${dev.dhcpServer} (${dev.dhcpDynamic === false ? 'Estático' : 'Dinámico'}${dev.dhcpExpiresAfter ? ' · expira ' + dev.dhcpExpiresAfter : ''})`
      : '--';

    sidePanelBody.innerHTML = `
      <div class="device-edit-form">
        <div class="sp-label">Personalizar Nombre e Icono</div>
        <input type="text" id="devEditName" class="form-input" maxlength="40" placeholder="Ej: Camara Salon" value="${escapeHtmlSafe(dev.displayName === dev.ip ? '' : dev.displayName)}">
        <select id="devEditIcon" class="form-input">${iconOptions}</select>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" class="btn btn-primary" id="btnSaveDeviceAlias" data-key="${escapeHtmlSafe(dev.aliasKey)}" style="flex:1;">Guardar Alias del Equipo</button>
          <button type="button" class="btn btn-secondary" id="btnViewDeviceLogs">📜 Ver logs</button>
        </div>
      </div>

      <div class="sp-field">
        <span class="sp-label">Identificación y Consumo</span>
        <div class="sp-value mono">
          IP: ${escapeHtmlSafe(dev.ip)}<br/>
          MAC: ${escapeHtmlSafe(dev.mac || 'No disponible')}${dev.vendor ? ' (' + escapeHtmlSafe(dev.vendor) + ')' : ''}<br/>
          Hostname: ${escapeHtmlSafe(dev.hostname || '--')}<br/>
          DHCP: ${escapeHtmlSafe(dhcpInfoStr)}<br/>
          Tráfico 24h: ${formatBytesShort(dev.bytes24h)} (WAN: ${formatBytesShort(dev.wanBytes24h)} · LAN: ${formatBytesShort(dev.lanBytes24h)})
        </div>
        ${totalTraffic > 0 ? `
          <div class="wan-lan-bar-wrap" style="margin-top:6px;">
            <div class="wan-lan-bar">
              <div class="wan-seg" style="width:${wanPct}%"></div>
              <div class="lan-seg" style="width:${lanPct}%"></div>
            </div>
            <div class="wan-lan-legend"><span>🌐 WAN ${wanPct}%</span><span>🏠 LAN ${lanPct}%</span></div>
          </div>
        ` : ''}
      </div>

      ${dev.wifi ? `
        <div class="sp-field">
          <span class="sp-label">Enlace Wi-Fi / Radio</span>
          <div class="sp-value mono">
            SSID: ${escapeHtmlSafe(dev.wifi.ssid || '--')} · Interfaz: ${escapeHtmlSafe(dev.wifi.interface || '--')}<br/>
            Señal RSSI: ${dev.wifi.signal !== null ? dev.wifi.signal + ' dBm' : '--'} ${dev.wifi.band ? '· ' + escapeHtmlSafe(dev.wifi.band) : ''}<br/>
            Velocidad: Tx ${escapeHtmlSafe(dev.wifi.txRate || '--')} / Rx ${escapeHtmlSafe(dev.wifi.rxRate || '--')}
          </div>
        </div>
      ` : ''}

      <div class="sp-field">
        <span class="sp-label">Conexiones Activas en Vivo (${liveConns.length})</span>
        ${liveConnsHtml}
      </div>

      <div class="sp-field">
        <span class="sp-label">Servicios / Puertos Asociados</span>
        <div class="sp-value">${topServices}</div>
      </div>

      <div class="sp-field">
        <span class="sp-label">Destinos Recientes</span>
        <div class="sp-value" style="display:flex; gap:6px; flex-wrap:wrap;">${destList}</div>
      </div>

      <div class="sp-field">
        <span class="sp-label">Ultimos Eventos (${dev.logs.length})</span>
        <div style="display:flex; flex-direction:column; gap:6px;">${recentLogsHtml}</div>
      </div>
    `;

    const viewLogsBtn = document.getElementById('btnViewDeviceLogs');
    if (viewLogsBtn) {
      viewLogsBtn.addEventListener('click', () => {
        closeSidePanel();
        bridge.filterLogsByText(dev.ip);
      });
    }

    const saveBtn = document.getElementById('btnSaveDeviceAlias');
    if (saveBtn) {
      saveBtn.addEventListener('click', async () => {
        const key = saveBtn.getAttribute('data-key');
        const name = document.getElementById('devEditName').value.trim();
        const icon = document.getElementById('devEditIcon').value;
        saveBtn.textContent = 'Guardando...';
        try {
          const rid = bridge.getActiveRouterId ? bridge.getActiveRouterId() : 'default';
          const res = await apiFetch('/api/devices/alias', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ key, name, icon, routerId: rid })
          });
          const data = await res.json();
          if (data.success) {
            appSettings.deviceAliases = data.deviceAliases;
            saveBtn.textContent = '✅ Guardado';
            renderDevicesTab();
            setTimeout(() => { saveBtn.textContent = 'Guardar Alias del Equipo'; }, 1200);
          } else {
            saveBtn.textContent = data.error || 'Error';
          }
        } catch (err) {
          saveBtn.textContent = 'Error de red';
        }
      });
    }

    sidePanel.classList.add('active');
    sidePanelOverlay.classList.add('active');
  }

  // =========================================================================
  // TRAFICO, DIRECCION DEL TRAFICO Y PATRONES (API + LOGS)
  // =========================================================================
  function renderFlowsTab() {
    const snap = sharedState.mikrotikSnapshot;
    const apiConns = Array.isArray(snap?.connections) ? snap.connections : [];
    const flowLogs = getScopedLogs().filter(l => Boolean(l.flow));

    let inbound = 0, outbound = 0, lateral = 0;
    const services = {};
    const protos = { TCP: 0, UDP: 0, ICMP: 0, Otros: 0 };

    if (apiConns.length > 0) {
      inbound = snap.summary?.inboundCount || 0;
      outbound = snap.summary?.outboundCount || 0;
      lateral = snap.summary?.lateralCount || 0;
      for (const c of apiConns) {
        if (!snap.summary?.inboundCount && !snap.summary?.outboundCount && !snap.summary?.lateralCount) {
          if (c.flowDirection === 'inbound') inbound++;
          else if (c.flowDirection === 'outbound') outbound++;
          else lateral++;
        }
        const proto = String(c.protocol || '').toUpperCase();
        if (proto === 'TCP' || proto === 'UDP' || proto === 'ICMP') protos[proto]++;
        else protos.Otros++;

        const svc = c.dstPort ? getServiceName(c.dstPort) : (proto || 'Otro');
        services[svc] = (services[svc] || 0) + 1;
      }
    }

    for (const l of flowLogs) {
      const f = l.flow;
      if (apiConns.length === 0) {
        if (f.direction === 'inbound') inbound++;
        else if (f.direction === 'outbound') outbound++;
        else lateral++;

        if (f.proto === 'TCP' || f.proto === 'UDP' || f.proto === 'ICMP') protos[f.proto]++;
        else protos.Otros++;

        const svc = f.dstPort ? getServiceName(f.dstPort) : (f.proto || 'Otro');
        services[svc] = (services[svc] || 0) + 1;
      }
    }

    const total = inbound + outbound + lateral;

    // 1. Direccion del trafico
    const pct = (n) => total > 0 ? Math.round((n / total) * 100) : 0;
    document.getElementById('dirInboundCount').textContent = inbound;
    document.getElementById('dirInboundPct').textContent = `${pct(inbound)}%`;
    document.getElementById('dirInboundBar').style.width = `${pct(inbound)}%`;

    document.getElementById('dirOutboundCount').textContent = outbound;
    document.getElementById('dirOutboundPct').textContent = `${pct(outbound)}%`;
    document.getElementById('dirOutboundBar').style.width = `${pct(outbound)}%`;

    document.getElementById('dirLateralCount').textContent = lateral;
    document.getElementById('dirLateralPct').textContent = `${pct(lateral)}%`;
    document.getElementById('dirLateralBar').style.width = `${pct(lateral)}%`;

    // 2. Grafica de Protocolos (Chart.js)
    const protoLabels = Object.keys(protos);
    const protoValues = Object.values(protos);
    const hasProto = protoValues.some(v => v > 0);
    const protoCanvas = document.getElementById('protocolsChart');
    if (protoCanvas) {
      if (!protocolsChartInstance) {
        const ctx = protoCanvas.getContext('2d');
        protocolsChartInstance = new Chart(ctx, {
          type: 'doughnut',
          data: {
            labels: hasProto ? protoLabels : ['Sin datos'],
            datasets: [{
              data: hasProto ? protoValues : [1],
              backgroundColor: ['#38bdf8', '#10b981', '#f59e0b', '#8b5cf6'],
              borderColor: '#11192b',
              borderWidth: 2
            }]
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { position: 'right', labels: { color: '#cbd5e1', boxWidth: 12 } } }
          }
        });
      } else {
        protocolsChartInstance.data.labels = hasProto ? protoLabels : ['Sin datos'];
        protocolsChartInstance.data.datasets[0].data = hasProto ? protoValues : [1];
        protocolsChartInstance.update();
      }
    }

    // 3. Lista de Top Servicios en Lenguaje Humano
    const svcListEl = document.getElementById('topServicesList');
    if (svcListEl) {
      const topSvcEntries = Object.entries(services).sort((a, b) => b[1] - a[1]).slice(0, 8);
      if (!topSvcEntries.length) {
        svcListEl.innerHTML = '<div class="empty-placeholder">Sin datos de servicios todavía.</div>';
      } else {
        const maxVal = topSvcEntries[0][1] || 1;
        svcListEl.innerHTML = topSvcEntries.map(([name, count]) => `
          <div class="service-bar-row">
            <div class="service-bar-top">
              <span>${escapeHtmlSafe(name)}</span>
              <strong class="mono">${count}</strong>
            </div>
            <div class="service-bar-track">
              <div class="service-bar-fill" style="width:${Math.max(8, Math.round((count / maxVal) * 100))}%"></div>
            </div>
          </div>
        `).join('');
      }
    }

    // 4. Mapa de Calor Horario (24h x 4 categorias)
    renderHeatmap24h();
  }

  function renderHeatmap24h() {
    const container = document.getElementById('heatmapContainer');
    const now = Date.now();
    const hours = [];
    for (let i = 23; i >= 0; i--) {
      const d = new Date(now - i * 3600000);
      hours.push(String(d.getHours()).padStart(2, '0') + 'h');
    }

    const rows = [
      { key: 'inbound', label: '🛡️ Bloqueos Entrantes', color: '239, 68, 68', buckets: new Array(24).fill(0) },
      { key: 'lateral', label: '🔀 Trafico Interno', color: '245, 158, 11', buckets: new Array(24).fill(0) },
      { key: 'dhcp', label: '📡 Eventos DHCP', color: '16, 185, 129', buckets: new Array(24).fill(0) },
      { key: 'alerts', label: '🚨 Alertas / Errores', color: '139, 92, 246', buckets: new Array(24).fill(0) }
    ];

    let maxCell = 1;
    for (const log of getScopedLogs()) {
      const diffHours = Math.floor((now - (log.timeMs || now)) / 3600000);
      if (diffHours < 0 || diffHours >= 24) continue;
      const idx = 23 - diffHours;
      if (log.flow && log.flow.direction === 'inbound' && log.flow.action === 'drop') {
        rows[0].buckets[idx]++;
        maxCell = Math.max(maxCell, rows[0].buckets[idx]);
      } else if (log.flow && log.flow.direction === 'lateral') {
        rows[1].buckets[idx]++;
        maxCell = Math.max(maxCell, rows[1].buckets[idx]);
      } else if (log.severity === 'dhcp' || log.dhcp) {
        rows[2].buckets[idx]++;
        maxCell = Math.max(maxCell, rows[2].buckets[idx]);
      } else if (log.severity === 'error' || log.severity === 'critical' || log.severity === 'warning') {
        rows[3].buckets[idx]++;
        maxCell = Math.max(maxCell, rows[3].buckets[idx]);
      }
    }

    container.innerHTML = `
      <table class="heatmap-table">
        <thead>
          <tr>
            <th></th>
            ${hours.map(h => `<th>${h}</th>`).join('')}
          </tr>
        </thead>
        <tbody>
          ${rows.map(r => `
            <tr>
              <td class="hm-label">${r.label}</td>
              ${r.buckets.map((val, i) => {
                const alpha = val === 0 ? 0.04 : (0.18 + 0.72 * (val / maxCell));
                return `<td class="hm-cell" style="background: rgba(${r.color}, ${alpha.toFixed(2)});" title="${r.label} (${hours[i]}): ${val}">${val > 0 ? val : ''}</td>`;
              }).join('')}
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  // =========================================================================
  // RESUMEN, TOP IPS Y RADAR
  // =========================================================================
  function updateOverviewAndBadges() {
    const snap = sharedState.mikrotikSnapshot;
    const scopedLogs = getScopedLogs();
    const devicesCount = buildDevicesInventory().length;
    let flowsCount = 0;
    let firewallCount = 0;
    let warningsCount = 0;
    for (const l of scopedLogs) {
      if (l.flow) flowsCount++;
      if (l.severity === 'firewall' || l.flow?.action === 'drop') firewallCount++;
      if (l.severity === 'warning' || l.severity === 'error' || l.severity === 'critical') warningsCount++;
    }
    const blTotal = snap?.blacklist?.total || 0;

    document.getElementById('statTotal').textContent = scopedLogs.length;
    document.getElementById('statFirewall').textContent = firewallCount + blTotal;
    document.getElementById('statDevices').textContent = devicesCount;
    document.getElementById('statWarnings').textContent = warningsCount;

    document.getElementById('tabBadgeDevices').textContent = devicesCount;
    const tabTrafficBadge = document.getElementById('tabBadgeTraffic');
    if (tabTrafficBadge && snap?.status !== 'connected') {
      tabTrafficBadge.textContent = flowsCount;
    }
    document.getElementById('tabBadgeLogs').textContent = scopedLogs.length;

    // Mostrar tarjeta de bienvenida si no hay API conectada ni logs y no se oculto
    if (welcomeCard) {
      welcomeCard.classList.toggle('hidden', welcomeDismissed || scopedLogs.length > 0 || snap?.status === 'connected');
    }

    updateTopAttackers();
  }

  let geoRefreshTimer = null;

  function updateTopAttackers() {
    const attackers = {};
    for (const log of getScopedLogs()) {
      if (!log.flow || (log.flow.action !== 'drop' && log.flow.action !== 'alert')) continue;
      const srcIp = log.flow.srcIp;
      if (!srcIp) continue;
      if (!attackers[srcIp]) {
        attackers[srcIp] = {
          srcIp,
          target: log.flow.dstPort ? getServiceName(log.flow.dstPort) : log.flow.dstIp,
          count: 0,
          isExternal: !isPrivateIp(srcIp),
          isIds: Boolean(log.severity === 'critical')
        };
      }
      attackers[srcIp].count++;
    }

    // Complementar con IPs bloqueadas en Address-List de MikroTik
    const blItems = sharedState.mikrotikSnapshot?.blacklist?.items || [];
    for (const item of blItems) {
      const ip = String(item.address || '').split('/')[0].trim();
      if (!ip || isPrivateIp(ip)) continue;
      if (!attackers[ip]) {
        attackers[ip] = {
          srcIp: ip,
          target: `Address-List: ${item.list || 'blacklist'}`,
          count: 1,
          isExternal: true,
          isIds: false
        };
      }
    }

    const all = Object.values(attackers).sort((a, b) => b.count - a.count);
    const ext = all.filter(a => a.isExternal);
    const lan = all.filter(a => !a.isExternal);

    document.getElementById('ipCountAll').textContent = all.length;
    document.getElementById('ipCountExt').textContent = ext.length;
    document.getElementById('ipCountInt').textContent = lan.length;

    const list = (currentIpScope === 'external' ? ext : currentIpScope === 'internal' ? lan : all).slice(0, 40);
    if (!list.length) {
      topAttackersBody.innerHTML = '<div class="empty-placeholder">Sin IPs bloqueadas en esta vista.</div>';
      return;
    }

    const scheduleGeoRefresh = () => {
      if (!geoRefreshTimer) {
        geoRefreshTimer = setTimeout(() => {
          geoRefreshTimer = null;
          updateTopAttackers();
        }, 400);
      }
    };

    topAttackersBody.innerHTML = list.map(att => {
      const geo = geoIpCache[att.srcIp];
      if (!geo && att.isExternal) {
        resolveGeoIP(att.srcIp).then(scheduleGeoRefresh);
      }
      const emoji = att.isExternal ? (geo?.emoji || '🌍') : '🏠';
      const safeIp = escapeHtmlSafe(att.srcIp);
      return `
        <div class="attacker-row" data-filter-ip="${safeIp}" title="Clic para filtrar logs por ${safeIp}">
          <div>
            <div class="attacker-ip">
              <span>${emoji}</span> ${safeIp}
              <span class="ip-scope-badge ${att.isExternal ? 'ext' : 'lan'}">${att.isExternal ? 'EXT' : 'LAN'}</span>
              <button type="button" class="btn-ip-action btn-copy-ip" data-ip="${safeIp}" title="Copiar IP" style="width:22px;height:22px;font-size:0.7rem;">📋</button>
            </div>
            <div class="attacker-dest">hacia ${escapeHtmlSafe(att.target)}</div>
          </div>
          <div class="attacker-right">
            ${att.isExternal ? `
              <div class="attacker-actions">
                <button type="button" class="btn-ip-action btn-locate-ip" data-ip="${safeIp}" title="Enfocar en el Radar Mundial">📍</button>
                <a class="btn-ip-action btn-intel-ip" href="https://www.abuseipdb.com/check/${encodeURIComponent(att.srcIp)}" target="_blank" rel="noopener noreferrer" title="Consultar reputacion en AbuseIPDB">🔍</a>
                <button type="button" class="btn-ip-action btn-mk-block" data-ip="${safeIp}" title="Copiar comando MikroTik de bloqueo">🛡️</button>
              </div>
            ` : ''}
            <div class="attacker-count">${att.count} int.</div>
          </div>
        </div>
      `;
    }).join('');
  }

  topAttackersBody.addEventListener('click', (e) => {
    if (e.target.closest('.btn-intel-ip')) return;

    const locateBtn = e.target.closest('.btn-locate-ip');
    if (locateBtn) {
      e.stopPropagation();
      focusIpOnRadar(locateBtn.getAttribute('data-ip'));
      return;
    }

    const copyBtn = e.target.closest('.btn-copy-ip');
    if (copyBtn) {
      e.stopPropagation();
      navigator.clipboard.writeText(copyBtn.getAttribute('data-ip')).then(() => {
        copyBtn.textContent = '✅';
        setTimeout(() => { copyBtn.textContent = '📋'; }, 1400);
      });
      return;
    }

    const mkBtn = e.target.closest('.btn-mk-block');
    if (mkBtn) {
      e.stopPropagation();
      const ip = String(mkBtn.getAttribute('data-ip') || '').trim();
      if (!isValidIpv4OrCidr(ip)) {
        showToast('IP o CIDR no valido para comando RouterOS.', 'error');
        return;
      }
      const cmd = `/ip firewall address-list add list=blacklist address=${ip} comment="MikroVigia-Block"`;
      navigator.clipboard.writeText(cmd).then(() => {
        mkBtn.textContent = '✅';
        setTimeout(() => { mkBtn.textContent = '🛡️'; }, 1400);
      });
      return;
    }

    const row = e.target.closest('.attacker-row[data-filter-ip]');
    if (row && searchInput) {
      searchInput.value = row.getAttribute('data-filter-ip');
      searchQuery = searchInput.value;
      switchTab('logs');
    }
  });

  if (ipScopeTabs) {
    ipScopeTabs.addEventListener('click', (e) => {
      const btn = e.target.closest('.ip-tab');
      if (!btn) return;
      ipScopeTabs.querySelectorAll('.ip-tab').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentIpScope = btn.getAttribute('data-ip-scope');
      updateTopAttackers();
    });
  }

  // =========================================================================
  // PESTANA 4: GRAFICAS Y TABLA DE LOGS EN VIVO
  // =========================================================================
  function updateLogsCharts() {
    const now = Date.now();
    const hoursLabels = [];
    const seriesFirewall = new Array(24).fill(0);
    const seriesDhcp = new Array(24).fill(0);
    const seriesVpn = new Array(24).fill(0);
    const seriesAlert = new Array(24).fill(0);
    const seriesInfo = new Array(24).fill(0);
    for (let i = 23; i >= 0; i--) {
      const d = new Date(now - i * 3600000);
      hoursLabels.push(String(d.getHours()).padStart(2, '0') + ':00');
    }

    const portCounts = {};
    for (const log of getScopedLogs()) {
      const diffHours = Math.floor((now - (log.timeMs || now)) / 3600000);
      if (diffHours >= 0 && diffHours < 24) {
        const idx = 23 - diffHours;
        const sev = log.severity || 'info';
        if (sev === 'firewall' || log.flow?.action === 'drop') seriesFirewall[idx]++;
        else if (sev === 'dhcp' || log.dhcp) seriesDhcp[idx]++;
        else if (sev === 'vpn') seriesVpn[idx]++;
        else if (sev === 'warning' || sev === 'error' || sev === 'critical') seriesAlert[idx]++;
        else seriesInfo[idx]++;
      }
      if (log.flow && log.flow.dstPort && (log.flow.action === 'drop' || log.flow.action === 'alert')) {
        const p = String(log.flow.dstPort);
        portCounts[p] = (portCounts[p] || 0) + 1;
      }
    }

    const topPorts = Object.entries(portCounts).sort((a, b) => b[1] - a[1]).slice(0, 5);
    const portLabels = topPorts.map(([p]) => getServiceName(p));
    const portData = topPorts.map(([, c]) => c);

    const stackedDatasets = [
      { label: 'Firewall', data: seriesFirewall, backgroundColor: 'rgba(239, 68, 68, 0.78)', borderRadius: 2 },
      { label: 'DHCP', data: seriesDhcp, backgroundColor: 'rgba(16, 185, 129, 0.78)', borderRadius: 2 },
      { label: 'VPN', data: seriesVpn, backgroundColor: 'rgba(139, 92, 246, 0.78)', borderRadius: 2 },
      { label: 'Alertas/Err', data: seriesAlert, backgroundColor: 'rgba(245, 158, 11, 0.8)', borderRadius: 2 },
      { label: 'Info', data: seriesInfo, backgroundColor: 'rgba(56, 189, 248, 0.55)', borderRadius: 2 }
    ];

    if (!activityChartInstance) {
      const ctx = document.getElementById('activityChart').getContext('2d');
      activityChartInstance = new Chart(ctx, {
        type: 'bar',
        data: {
          labels: hoursLabels,
          datasets: stackedDatasets
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            y: { stacked: true, beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#9ca3af' } },
            x: { stacked: true, grid: { display: false }, ticks: { color: '#9ca3af', maxTicksLimit: 12 } }
          },
          plugins: {
            legend: { display: true, position: 'top', labels: { color: '#cbd5e1', boxWidth: 10, font: { size: 11 } } }
          }
        }
      });
    } else {
      activityChartInstance.data.labels = hoursLabels;
      activityChartInstance.data.datasets.forEach((ds, i) => {
        if (stackedDatasets[i]) ds.data = stackedDatasets[i].data;
      });
      activityChartInstance.update();
    }

    if (!portsChartInstance) {
      const ctxP = document.getElementById('portsChart').getContext('2d');
      portsChartInstance = new Chart(ctxP, {
        type: 'doughnut',
        data: {
          labels: portLabels.length ? portLabels : ['Sin datos'],
          datasets: [{
            data: portData.length ? portData : [1],
            backgroundColor: ['#ef4444', '#f59e0b', '#10b981', '#00f2fe', '#8b5cf6'],
            borderColor: '#11192b',
            borderWidth: 2
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { position: 'right', labels: { color: '#cbd5e1', boxWidth: 12 } } }
        }
      });
    } else {
      portsChartInstance.data.labels = portLabels.length ? portLabels : ['Sin datos'];
      portsChartInstance.data.datasets[0].data = portData.length ? portData : [1];
      portsChartInstance.update();
    }
  }

  function formatMessageWithIpChips(rawText) {
    const escaped = escapeHtmlSafe(rawText);
    return escaped.replace(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g, (ip) => {
      const octets = ip.split('.').map(Number);
      if (octets.some(n => n < 0 || n > 255)) return ip;
      return `<button type="button" class="inline-ip-chip" data-ip="${ip}" title="Filtrar logs por ${ip}">${ip}</button>`;
    });
  }

  function renderLogs() {
    const now = Date.now();
    const q = searchQuery.trim().toLowerCase();

    const filtered = getScopedLogs().filter(log => {
      if (activeFilter !== 'all') {
        if (log.severity !== activeFilter) return false;
      }
      if (activeTimeRange !== 'all') {
        const mins = (now - (log.timeMs || now)) / 60000;
        if (mins > parseInt(activeTimeRange, 10)) return false;
      }
      if (q) {
        const tokens = q.match(/(?:[^\s"]+|"[^"]*")+/g) || [];
        const fullText = `${log.timestamp} ${log.host} ${log.topics} ${log.severity} ${log.message} ${log.raw}`.toLowerCase();
        for (const rawToken of tokens) {
          const kv = rawToken.match(/^([a-zA-Z_]+)=(.+)$/);
          if (kv) {
            const key = kv[1];
            const val = kv[2].replace(/^"|"$/g, '');
            if (!val) continue;
            if (key === 'severity' && String(log.severity || '').toLowerCase() !== val) return false;
            else if (key === 'host' && !String(log.host || '').toLowerCase().includes(val)) return false;
            else if (key === 'src_ip' && !String(log.flow?.srcIp || log.message || '').toLowerCase().includes(val)) return false;
            else if (key === 'dst_ip' && !String(log.flow?.dstIp || log.message || '').toLowerCase().includes(val)) return false;
            else if (key === 'dst_port' && !String(log.flow?.dstPort || log.message || '').toLowerCase().includes(val)) return false;
            else if (key === 'proto' && !String(log.flow?.proto || log.message || '').toLowerCase().includes(val)) return false;
            else if (key === 'action' && !String(log.flow?.action || fullText).toLowerCase().includes(val)) return false;
            else if (!['severity', 'host', 'src_ip', 'dst_ip', 'dst_port', 'proto', 'action'].includes(key) && !fullText.includes(val)) return false;
          } else {
            const term = rawToken.replace(/^"|"$/g, '');
            if (term && !fullText.includes(term)) return false;
          }
        }
      }
      return true;
    });

    const countBanner = document.getElementById('logsCountBanner');
    const loadMoreBtn = document.getElementById('btnLoadMoreLogs');
    const shownCount = Math.min(filtered.length, logsDisplayLimit);
    if (countBanner) {
      countBanner.textContent = filtered.length === 0
        ? '0 eventos encontrados'
        : `Mostrando ${shownCount} de ${filtered.length} eventos`;
    }
    if (loadMoreBtn) {
      loadMoreBtn.classList.toggle('hidden', shownCount >= filtered.length);
    }

    if (!filtered.length) {
      logsTbody.innerHTML = '<tr class="empty-row"><td colspan="5">No hay eventos que coincidan con los filtros actuales.</td></tr>';
      return;
    }

    logsTbody.innerHTML = filtered.slice(0, logsDisplayLimit).map(log => {
      const sev = escapeHtmlSafe(log.severity || 'info');
      const actionPill = log.flow?.action === 'drop'
        ? '<span class="action-pill deny">DROP</span>'
        : log.flow?.action === 'accept'
          ? '<span class="action-pill allow">ALLOW</span>'
          : '';
      return `
        <tr data-log-id="${escapeHtmlSafe(log.id)}">
          <td class="mono" style="color:#60a5fa">${formatTimestamp(log.timestamp)}</td>
          <td><strong style="color:#38bdf8">${escapeHtmlSafe(log.host || 'MikroTik')}</strong></td>
          <td style="color:#9ca3af">${escapeHtmlSafe(log.topics || 'info')}</td>
          <td><span class="badge badge-${sev}">${sev}</span></td>
          <td>${actionPill}${formatMessageWithIpChips(log.message || log.raw)}</td>
        </tr>
      `;
    }).join('');
  }

  function getHumanExplanation(log) {
    if (log.dhcp) {
      return `El servidor DHCP del router ${log.dhcp.action === 'assigned' ? 'asigno' : 'libero'} la IP ${log.dhcp.ip} al dispositivo con MAC ${log.dhcp.mac}. Es actividad normal cuando un equipo se conecta a tu red.`;
    }
    if (log.flow) {
      const portExp = log.flow.dstPort ? PORT_EXPLANATIONS[String(log.flow.dstPort)] : null;
      if (log.flow.action === 'drop' && log.flow.direction === 'inbound') {
        return `Tu router bloqueo un intento de conexion desde Internet (${log.flow.srcIp}). ${portExp || 'Es habitual recibir escaneos automaticos en Internet; tu firewall hizo su trabajo.'}`;
      }
      if (log.flow.action === 'drop' && log.flow.direction === 'lateral') {
        return `Se bloqueo un intento de comunicacion interno entre ${log.flow.srcIp} y ${log.flow.dstIp}. ${portExp || 'Revisa si un equipo IoT o invitado esta intentando acceder a otra red.'}`;
      }
      if (log.flow.action === 'accept' && log.flow.direction === 'outbound') {
        return `Conexion saliente permitida desde tu equipo ${log.flow.srcIp} hacia Internet (${log.flow.dstIp}). ${portExp || ''}`;
      }
    }
    return 'Evento informativo o de sistema enviado por tu router MikroTik.';
  }

  function openLogSidePanel(log) {
    sidePanelTitle.textContent = '🔎 Detalles del Evento';
    const externalIps = [];
    const ipMatches = String(log.message || '').match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
    for (const ip of new Set(ipMatches)) {
      if (!isPrivateIp(ip)) externalIps.push(ip);
    }

    sidePanelBody.innerHTML = `
      <div class="sp-explain-box">
        <strong>¿Que significa este evento?</strong><br/>
        ${escapeHtmlSafe(getHumanExplanation(log))}
      </div>
      <div class="sp-field">
        <span class="sp-label">Fecha / Hora</span>
        <div class="sp-value mono">${escapeHtmlSafe(log.timestamp)}</div>
      </div>
      <div class="sp-field">
        <span class="sp-label">Router / Nivel / Topico</span>
        <div class="sp-value">
          <strong>${escapeHtmlSafe(log.host)}</strong> &bull;
          <span class="badge badge-${escapeHtmlSafe(log.severity)}">${escapeHtmlSafe(log.severity)}</span> &bull;
          <span>${escapeHtmlSafe(log.topics)}</span>
        </div>
      </div>
      <div class="sp-field">
        <span class="sp-label">Mensaje</span>
        <div class="sp-value">${escapeHtmlSafe(log.message)}</div>
      </div>
      ${externalIps.length ? `
        <div class="sp-field">
          <span class="sp-label">IPs Externas Detectadas</span>
          <div class="sp-value" style="display:flex; gap:8px; flex-wrap:wrap;">
            ${externalIps.map(ip => `<a class="btn btn-danger" style="padding:5px 10px; font-size:0.76rem; text-decoration:none;" href="https://www.abuseipdb.com/check/${encodeURIComponent(ip)}" target="_blank" rel="noopener noreferrer">🔍 Investigar ${escapeHtmlSafe(ip)}</a>`).join('')}
          </div>
        </div>
      ` : ''}
      <div class="sp-field">
        <span class="sp-label">Registro Original</span>
        <div class="sp-value mono" style="font-size:0.74rem; color:var(--text-muted);">${escapeHtmlSafe(log.raw)}</div>
      </div>
    `;
    sidePanel.classList.add('active');
    sidePanelOverlay.classList.add('active');
  }

  logsTbody.addEventListener('click', (e) => {
    const ipChip = e.target.closest('.inline-ip-chip[data-ip]');
    if (ipChip) {
      e.stopPropagation();
      bridge.filterLogsByText(ipChip.getAttribute('data-ip'));
      return;
    }
    const tr = e.target.closest('tr[data-log-id]');
    if (!tr) return;
    const id = tr.getAttribute('data-log-id');
    const log = logsStore.find(l => String(l.id) === String(id));
    if (log) openLogSidePanel(log);
  });

  function closeSidePanel() {
    sidePanel.classList.remove('active');
    sidePanelOverlay.classList.remove('active');
  }
  btnCloseSidePanel.addEventListener('click', closeSidePanel);
  sidePanelOverlay.addEventListener('click', closeSidePanel);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && sidePanel.classList.contains('active')) {
      closeSidePanel();
    }
  });

  function refreshAllViews(isLive) {
    if (!isLive) {
      // Plot recent external blocked IPs on radar on initial load respecting radarArcTtlMinutes
      const seen = new Set();
      const now = Date.now();
      const ttlMs = (typeof radarArcTtlMinutes === 'number' && radarArcTtlMinutes > 0) ? radarArcTtlMinutes * 60000 : 0;
      for (const l of getScopedLogs()) {
        if (l.flow && !isPrivateIp(l.flow.srcIp) && (l.flow.action === 'drop' || l.flow.action === 'alert') && !seen.has(l.flow.srcIp)) {
          let remainingMs;
          if (ttlMs > 0 && l.timeMs) {
            const ageMs = now - l.timeMs;
            if (ageMs >= ttlMs) continue;
            remainingMs = ttlMs - ageMs;
          }
          seen.add(l.flow.srcIp);
          if (seen.size <= 40) {
            plotIpOnMap(l.flow.srcIp, l.severity === 'critical' ? 'critical' : 'warning', { drawArc: true, remainingMs });
          }
        }
      }
    }
    updateOverviewAndBadges();
    if (activeTab === 'devices') renderDevicesTab();
    if (activeTab === 'traffic') renderFlowsTab();
    if (activeTab === 'logs') {
      updateLogsCharts();
      renderLogs();
    }
  }

  bridge.onActiveRouterChanged = () => {
    clearRadarMarkers();
    refreshAllViews(false);
  };

  bridge.onDevicesDataUpdated = () => {
    const blItems = sharedState.mikrotikSnapshot?.blacklist?.items || [];
    let plotted = 0;
    for (const item of blItems) {
      if (plotted >= 30) break;
      const ip = String(item.address || '').split('/')[0].trim();
      if (ip && !isPrivateIp(ip) && !mapMarkers[ip]) {
        plotIpOnMap(ip, 'warning', { drawArc: true });
        plotted++;
      }
    }
    updateOverviewAndBadges();
    if (activeTab === 'devices') renderDevicesTab();
    if (activeTab === 'traffic') renderFlowsTab();
  };

  // =========================================================================
  // BIENVENIDA, DEMO PACK Y GUIA MIKROTIK
  // =========================================================================
  async function loadDemoPack() {
    try {
      const res = await apiFetch('/api/test-demo-pack', { method: 'POST' });
      const data = await res.json();
      if (data.success && Array.isArray(data.logs)) {
        for (const raw of data.logs) {
          const log = normalizeLog(raw);
          if (log && !seenLogIds.has(log.id)) {
            seenLogIds.add(log.id);
            logsStore.unshift(log);
          }
        }
        refreshAllViews(false);
      }
    } catch (e) {
      console.error('Error cargando datos de ejemplo:', e);
    }
  }

  if (btnDismissWelcome) {
    btnDismissWelcome.addEventListener('click', () => {
      welcomeDismissed = true;
      localStorage.setItem('mikrovigia_welcome_dismissed', '1');
      welcomeCard.classList.add('hidden');
    });
  }
  if (btnWelcomeDemo) btnWelcomeDemo.addEventListener('click', loadDemoPack);
  if (btnLoadDemoMenu) btnLoadDemoMenu.addEventListener('click', loadDemoPack);

  const guideModal = document.getElementById('guideModal');
  const guideTabs = document.getElementById('guideTabs');
  const guideDesc = document.getElementById('guideDesc');
  const scriptSnippet = document.getElementById('scriptSnippet');
  const detectedHostIp = document.getElementById('detectedHostIp');
  const btnCopyScript = document.getElementById('btnCopyScript');

  function renderGuideScript(mode) {
    const rawHost = window.location.hostname || '';
    const isLocalhost = !rawHost || rawHost === 'localhost' || rawHost === '127.0.0.1';
    const serverIp = isLocalhost ? 'IP_DEL_SERVIDOR' : rawHost;
    if (detectedHostIp) {
      detectedHostIp.textContent = isLocalhost ? `${rawHost || 'localhost'} (sustituye por tu IP LAN)` : serverIp;
    }

    if (mode === 'tls') {
      guideDesc.textContent = 'Habilita la API cifrada (api-ssl en puerto 8729, recomendado) creando una CA local y certificado de servidor en el router, más el usuario dedicado de solo lectura (read,api) restringido por IP.';
      scriptSnippet.textContent = `# 1. Crear y firmar una CA local (si no tienes ya una CA en el router)
/certificate add name=mikrovigia-ca common-name=mikrovigia-ca days-valid=3650 key-usage=key-cert-sign,crl-sign
/certificate sign mikrovigia-ca

# 2. Crear certificado de servidor para API-SSL (sustituye IP_DEL_ROUTER por la IP de tu MikroTik)
/certificate add name=mikrovigia-api common-name=mikrotik-api subject-alt-name=IP:IP_DEL_ROUTER days-valid=3650 key-usage=tls-server
/certificate sign mikrovigia-api ca=mikrovigia-ca

# 3. Habilitar API-SSL (TLS 1.2+) restringiendo acceso a la IP de MikroVigia
/ip service enable api-ssl
/ip service set api-ssl port=8729 certificate=mikrovigia-api tls-version=only-1.2 address=${serverIp}/32

# 4. Crear usuario dedicado de solo lectura restringido a la IP de MikroVigia
/user group add name=mikrovigia policy=read,api
/user add name=mikrovigia group=mikrovigia address=${serverIp}/32 password="CAMBIA_ESTA_CLAVE"

# 5. (Recomendado) Deshabilitar la API sin cifrar tras comprobar la conexión por 8729
# /ip service disable api`;
    } else if (mode === 'firewall') {
      guideDesc.textContent = 'Opcional: marca tus reglas de bloqueo (drop) con log=yes para que aparezcan en el Radar Mundial y en la pestaña Logs & Sistema mediante /log/print (sin necesidad de Syslog).';
      scriptSnippet.textContent = `# Ejemplo: registrar intentos bloqueados desde la WAN en memoria del router
/ip firewall filter
add chain=input in-interface-list=WAN action=drop log=yes log-prefix="WAN-DROP" comment="MikroVigia Radar Input"
add chain=forward in-interface-list=WAN connection-state=new action=drop log=yes log-prefix="WAN-DROP" comment="MikroVigia Radar Forward"

# Opcional: ampliar el buffer de memoria local de logs a 1000 lineas (por defecto en MikroTik)
/system logging action set memory memory-lines=1000`;
    } else {
      guideDesc.textContent = 'Habilita el servicio API estándar (puerto 8728, sin cifrar) solo si tu red LAN es de total confianza. Se recomienda usar API-SSL (8729).';
      scriptSnippet.textContent = `# 1. Habilitar API restringiendo acceso a la IP del servidor MikroVigia
/ip service enable api
/ip service set api port=8728 address=${serverIp}/32

# 2. Crear grupo y usuario de solo lectura restringido por IP
/user group add name=mikrovigia policy=read,api
/user add name=mikrovigia group=mikrovigia address=${serverIp}/32 password="CAMBIA_ESTA_CLAVE"`;
    }
  }

  function openGuideModal() {
    renderGuideScript('tls');
    guideTabs.querySelectorAll('.guide-tab').forEach(b => b.classList.toggle('active', b.getAttribute('data-guide') === 'tls'));
    guideModal.classList.add('active');
  }

  if (btnGuide) btnGuide.addEventListener('click', openGuideModal);
  if (btnQuickGuide) btnQuickGuide.addEventListener('click', openGuideModal);
  if (btnWelcomeGuide) btnWelcomeGuide.addEventListener('click', openGuideModal);
  document.getElementById('btnCloseModal').addEventListener('click', () => guideModal.classList.remove('active'));
  guideModal.addEventListener('click', (e) => { if (e.target === guideModal) guideModal.classList.remove('active'); });

  guideTabs.addEventListener('click', (e) => {
    const btn = e.target.closest('.guide-tab');
    if (!btn) return;
    guideTabs.querySelectorAll('.guide-tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    renderGuideScript(btn.getAttribute('data-guide'));
  });

  btnCopyScript.addEventListener('click', () => {
    navigator.clipboard.writeText(scriptSnippet.textContent).then(() => {
      btnCopyScript.textContent = '¡Copiado!';
      setTimeout(() => { btnCopyScript.textContent = 'Copiar Comandos'; }, 1800);
    });
  });

  // =========================================================================
  // CONTROLES DE LOGS, MENU, AJUSTES, ALIAS, HISTORICO Y CSV
  // =========================================================================
  searchInput.addEventListener('input', (e) => { searchQuery = e.target.value; logsDisplayLimit = 400; renderLogs(); });
  timeRangeSelect.addEventListener('change', (e) => { activeTimeRange = e.target.value; logsDisplayLimit = 400; renderLogs(); });

  filterBadges.addEventListener('click', (e) => {
    if (!e.target.classList.contains('chip')) return;
    filterBadges.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
    e.target.classList.add('active');
    activeFilter = e.target.getAttribute('data-filter');
    logsDisplayLimit = 400;
    renderLogs();
  });

  const btnLoadMoreLogs = document.getElementById('btnLoadMoreLogs');
  if (btnLoadMoreLogs) {
    btnLoadMoreLogs.addEventListener('click', () => {
      logsDisplayLimit += 400;
      renderLogs();
    });
  }

  btnToggleStream.addEventListener('click', () => {
    isStreamPaused = !isStreamPaused;
    btnToggleStream.classList.toggle('active', !isStreamPaused);
    btnToggleStream.classList.toggle('paused', isStreamPaused);
    btnToggleStream.querySelector('.pause-icon').style.display = isStreamPaused ? 'none' : 'inline';
    btnToggleStream.querySelector('.play-icon').style.display = isStreamPaused ? 'inline' : 'none';
  });

  btnMenuToggle.addEventListener('click', (e) => {
    e.stopPropagation();
    dropdownMenu.classList.toggle('active');
  });
  document.addEventListener('click', (e) => {
    if (!dropdownMenu.contains(e.target) && e.target !== btnMenuToggle) dropdownMenu.classList.remove('active');
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      dropdownMenu.classList.remove('active');
      document.querySelectorAll('.modal-overlay.active').forEach(m => m.classList.remove('active'));
      document.querySelectorAll('.modal:not(.hidden)').forEach(m => m.classList.add('hidden'));
    }
  });
  dropdownMenu.addEventListener('click', (e) => {
    if (e.target.classList.contains('dropdown-item')) dropdownMenu.classList.remove('active');
  });

  btnClearLogs.addEventListener('click', async () => {
    if (!confirm('¿Vaciar los logs del panel actual? El histórico en MongoDB se mantiene intacto.')) return;
    try {
      const rid = bridge.getActiveRouterId ? bridge.getActiveRouterId() : 'all';
      const res = await apiFetch('/api/logs/clear', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ routerId: rid }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      if (!rid || rid === 'all') {
        logsStore = [];
        seenLogIds.clear();
        clearRadarMarkers();
      } else {
        logsStore = logsStore.filter((l) => (l.sourceRouterId || 'default') !== rid);
        seenLogIds.clear();
        for (const l of logsStore) {
          if (l.id) seenLogIds.add(l.id);
        }
      }
      refreshAllViews(false);
      showToast('Panel de logs vaciado.', 'success');
    } catch (err) {
      showToast('No se pudieron vaciar los logs: ' + err.message, 'error');
    }
  });

  // Ajustes
  const settingsModal = document.getElementById('settingsModal');
  const inputHomeLabel = document.getElementById('inputHomeLabel');
  const inputHomeLat = document.getElementById('inputHomeLat');
  const inputHomeLng = document.getElementById('inputHomeLng');
  const btnSaveSettings = document.getElementById('btnSaveSettings');

  btnSettings.addEventListener('click', async () => {
    await loadSettings();
    inputHomeLabel.value = appSettings.homeCoords?.label || 'Mi Router';
    inputHomeLat.value = appSettings.homeCoords?.lat ?? 40.4168;
    inputHomeLng.value = appSettings.homeCoords?.lng ?? -3.7038;
    settingsModal.classList.add('active');
  });
  document.getElementById('btnCloseSettings').addEventListener('click', () => settingsModal.classList.remove('active'));
  settingsModal.addEventListener('click', (e) => { if (e.target === settingsModal) settingsModal.classList.remove('active'); });

  btnSaveSettings.addEventListener('click', async () => {
    btnSaveSettings.textContent = 'Guardando...';
    const payload = {
      homeCoords: {
        label: inputHomeLabel.value.trim() || 'Mi Router',
        lat: parseFloat(inputHomeLat.value),
        lng: parseFloat(inputHomeLng.value)
      }
    };
    try {
      const res = await apiFetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.success) {
        appSettings = data.settings;
        placeHomeMarker(getHomeCoordsArray());
        btnSaveSettings.textContent = '¡Guardado!';
        setTimeout(() => {
          btnSaveSettings.textContent = 'Guardar Ajustes';
          settingsModal.classList.remove('active');
        }, 900);
      } else {
        btnSaveSettings.textContent = data.error ? `Error: ${data.error}` : 'Error al guardar';
        setTimeout(() => { btnSaveSettings.textContent = 'Guardar Ajustes'; }, 2500);
      }
    } catch (e) {
      btnSaveSettings.textContent = 'Error al guardar';
      setTimeout(() => { btnSaveSettings.textContent = 'Guardar Ajustes'; }, 2500);
    }
  });

  // Alias de puertos
  const aliasModal = document.getElementById('aliasModal');
  const aliasTbody = document.getElementById('aliasTbody');
  const newAliasPort = document.getElementById('newAliasPort');
  const newAliasName = document.getElementById('newAliasName');
  const btnSaveAlias = document.getElementById('btnSaveAlias');
  let draftPortAliases = {};

  function renderAliasTable() {
    aliasTbody.innerHTML = Object.entries(draftPortAliases).map(([port, name]) => `
      <tr>
        <td><span class="badge badge-info">${escapeHtmlSafe(port)}</span></td>
        <td>${escapeHtmlSafe(name)}</td>
        <td><button type="button" class="btn btn-danger" data-del-port="${escapeHtmlSafe(port)}" style="padding:4px 8px; font-size:0.74rem;">Borrar</button></td>
      </tr>
    `).join('');
  }

  btnAlias.addEventListener('click', () => {
    draftPortAliases = { ...(appSettings.portAliases || {}) };
    renderAliasTable();
    aliasModal.classList.add('active');
  });
  document.getElementById('btnCloseAliasModal').addEventListener('click', () => aliasModal.classList.remove('active'));
  document.getElementById('btnCancelAlias').addEventListener('click', () => aliasModal.classList.remove('active'));
  document.getElementById('btnAddAlias').addEventListener('click', () => {
    const p = newAliasPort.value.trim();
    const n = newAliasName.value.trim();
    if (p && n) {
      draftPortAliases[p] = n;
      newAliasPort.value = '';
      newAliasName.value = '';
      renderAliasTable();
    }
  });
  aliasTbody.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-del-port]');
    if (!btn) return;
    delete draftPortAliases[btn.getAttribute('data-del-port')];
    renderAliasTable();
  });
  btnSaveAlias.addEventListener('click', async () => {
    btnSaveAlias.textContent = 'Guardando...';
    try {
      const res = await apiFetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ portAliases: draftPortAliases })
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (data.success) {
        appSettings = data.settings;
        btnSaveAlias.textContent = '¡Guardado!';
        refreshAllViews(false);
        setTimeout(() => {
          btnSaveAlias.textContent = 'Guardar Cambios';
          aliasModal.classList.remove('active');
        }, 800);
      } else {
        throw new Error(data.error || 'Error guardando alias');
      }
    } catch (err) {
      btnSaveAlias.textContent = 'Guardar Cambios';
      alert('No se pudieron guardar los alias: ' + err.message);
    }
  });

  // Historico MongoDB
  const historyModal = document.getElementById('historyModal');
  const histLogsTbody = document.getElementById('histLogsTbody');
  const btnHistPrev = document.getElementById('btnHistPrev');
  const btnHistNext = document.getElementById('btnHistNext');
  const histPageInfo = document.getElementById('histPageInfo');
  const chkHistDemo = document.getElementById('chkHistDemo');
  let histPage = 1;
  const HIST_LIMIT = 50;

  async function loadHistoryPage(page = 1) {
    histPage = Math.max(1, page);
    const from = document.getElementById('histDateFrom').value;
    const to = document.getElementById('histDateTo').value;
    const q = document.getElementById('histSearch').value.trim();
    const includeDemo = chkHistDemo ? chkHistDemo.checked : false;
    histLogsTbody.innerHTML = '<tr><td colspan="5" class="empty-placeholder">Consultando MongoDB...</td></tr>';
    try {
      const rid = bridge.getActiveRouterId ? bridge.getActiveRouterId() : '';
      let url = `/api/history?page=${histPage}&limit=${HIST_LIMIT}&`;
      if (rid && rid !== 'all') url += `routerId=${encodeURIComponent(rid)}&`;
      if (from) url += `from=${encodeURIComponent(from)}&`;
      if (to) url += `to=${encodeURIComponent(to)}&`;
      if (q) url += `q=${encodeURIComponent(q)}&`;
      if (includeDemo) url += 'includeDemo=true&';
      const res = await apiFetch(url);
      const data = await res.json();
      if (!data.success) throw new Error(data.error);
      const total = data.total ?? data.logs.length;
      const totalPages = Math.max(1, Math.ceil(total / HIST_LIMIT));
      if (histPageInfo) histPageInfo.textContent = `Página ${histPage} de ${totalPages} (${total} registros)`;
      if (btnHistPrev) btnHistPrev.disabled = histPage <= 1;
      if (btnHistNext) btnHistNext.disabled = histPage >= totalPages;
      if (!data.logs.length) {
        histLogsTbody.innerHTML = '<tr class="empty-row"><td colspan="5">No se encontraron registros.</td></tr>';
        return;
      }
      histLogsTbody.innerHTML = data.logs.map(log => `
        <tr>
          <td class="mono" style="color:#60a5fa">${formatTimestamp(log.timestamp)}</td>
          <td><strong style="color:#38bdf8">${escapeHtmlSafe(log.host || 'MikroTik')}</strong></td>
          <td style="color:#9ca3af">${escapeHtmlSafe(log.topics || 'info')}</td>
          <td><span class="badge badge-${escapeHtmlSafe(log.severity || 'info')}">${escapeHtmlSafe(log.severity || 'info')}</span></td>
          <td>${escapeHtmlSafe(log.message || log.raw)}</td>
        </tr>
      `).join('');
    } catch (err) {
      histLogsTbody.innerHTML = `<tr class="empty-row"><td colspan="5" style="color:#fb7185;">Error: ${escapeHtmlSafe(err.message)}</td></tr>`;
    }
  }

  btnHistory.addEventListener('click', () => {
    historyModal.classList.add('active');
    loadHistoryPage(1);
  });
  document.getElementById('btnCloseHistory').addEventListener('click', () => historyModal.classList.remove('active'));
  document.getElementById('btnHistSearch').addEventListener('click', () => loadHistoryPage(1));
  if (btnHistPrev) btnHistPrev.addEventListener('click', () => loadHistoryPage(histPage - 1));
  if (btnHistNext) btnHistNext.addEventListener('click', () => loadHistoryPage(histPage + 1));
  if (chkHistDemo) chkHistDemo.addEventListener('change', () => loadHistoryPage(1));

  // Exportar CSV (protegido contra CSV Formula Injection)
  function sanitizeCsvCell(val) {
    let s = String(val ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return s.replace(/"/g, '""');
  }
  btnExportCsv.addEventListener('click', () => {
    const exportLogs = getScopedLogs();
    if (!exportLogs.length) return;
    let csv = 'Fecha/Hora,Router,Topico,Nivel,Mensaje\n';
    exportLogs.forEach(l => {
      csv += `"${sanitizeCsvCell(l.timestamp)}","${sanitizeCsvCell(l.host)}","${sanitizeCsvCell(l.topics)}","${sanitizeCsvCell(l.severity)}","${sanitizeCsvCell(l.message)}"\n`;
    });
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `mikrovigia-logs-${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  });

  // Pantalla completa y sonido
  btnSocMode.addEventListener('click', () => {
    if (!document.fullscreenElement) document.documentElement.requestFullscreen().catch(() => {});
    else document.exitFullscreen();
  });

  let alertsEnabled = false;
  let audioCtx = null;
  function playAlertBeep() {
    try {
      if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(880, audioCtx.currentTime);
      gain.gain.setValueAtTime(0.08, audioCtx.currentTime);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start();
      osc.stop(audioCtx.currentTime + 0.18);
    } catch (e) {}
  }

  // Gestion de API Keys (/api/tokens)
  const tokenCreateForm = document.getElementById('tokenCreateForm');
  const tokenNameInput = document.getElementById('tokenNameInput');
  const tokenExpiresInput = document.getElementById('tokenExpiresInput');
  const tokenCreatedBanner = document.getElementById('tokenCreatedBanner');
  const tokenCreatedValue = document.getElementById('tokenCreatedValue');
  const btnCopyNewToken = document.getElementById('btnCopyNewToken');
  const tokensTableBody = document.getElementById('tokensTableBody');
  const btnCloseTokensModal = document.getElementById('btnCloseTokensModal');

  async function loadApiTokens() {
    if (!tokensTableBody) return;
    tokensTableBody.innerHTML = '<tr class="empty-row"><td colspan="5">Cargando tokens...</td></tr>';
    try {
      const res = await apiFetch('/api/tokens');
      const data = await res.json();
      if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
      const tokens = data.tokens || [];
      if (tokens.length === 0) {
        tokensTableBody.innerHTML = '<tr class="empty-row"><td colspan="5">No hay API Keys creadas.</td></tr>';
        return;
      }
      tokensTableBody.innerHTML = tokens.map((t) => {
        const expStr = t.expiresAt ? new Date(t.expiresAt).toLocaleDateString() : 'Sin caducidad';
        const scopesStr = Array.isArray(t.scopes) ? t.scopes.map(escapeHtmlSafe).join(', ') : '';
        return `
          <tr>
            <td><strong>${escapeHtmlSafe(t.name)}</strong></td>
            <td class="mono">${escapeHtmlSafe(t.prefix)}...</td>
            <td>${scopesStr}</td>
            <td>${escapeHtmlSafe(expStr)}</td>
            <td><button type="button" class="btn btn-danger btn-sm btn-revoke-token" data-token-id="${escapeHtmlSafe(t.id)}">Revocar</button></td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      tokensTableBody.innerHTML = `<tr class="empty-row"><td colspan="5">Error: ${escapeHtmlSafe(err.message)}</td></tr>`;
    }
  }

  if (btnTokensOpen && tokensModal) {
    btnTokensOpen.addEventListener('click', () => {
      if (tokenCreatedBanner) tokenCreatedBanner.classList.add('hidden');
      tokensModal.classList.remove('hidden');
      loadApiTokens();
    });
  }
  if (btnCloseTokensModal && tokensModal) {
    btnCloseTokensModal.addEventListener('click', () => tokensModal.classList.add('hidden'));
  }
  if (tokensModal) {
    const backdrop = tokensModal.querySelector('.modal-backdrop');
    if (backdrop) backdrop.addEventListener('click', () => tokensModal.classList.add('hidden'));
  }
  if (btnCopyNewToken && tokenCreatedValue) {
    btnCopyNewToken.addEventListener('click', () => {
      navigator.clipboard.writeText(tokenCreatedValue.textContent || '').then(() => {
        showToast('API Key copiada al portapapeles.', 'success');
      });
    });
  }
  if (tokenCreateForm) {
    tokenCreateForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = tokenNameInput?.value.trim() || '';
      const expiresInDays = Number(tokenExpiresInput?.value || 0);
      const scopes = Array.from(document.querySelectorAll('.token-scope-cb:checked')).map((el) => el.value);
      try {
        const res = await apiFetch('/api/tokens', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name, scopes, expiresInDays }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
        if (tokenCreatedValue && tokenCreatedBanner) {
          tokenCreatedValue.textContent = data.token;
          tokenCreatedBanner.classList.remove('hidden');
        }
        if (tokenNameInput) tokenNameInput.value = '';
        showToast('API Key generada correctamente.', 'success');
        loadApiTokens();
      } catch (err) {
        showToast('Error creando API Key: ' + err.message, 'error');
      }
    });
  }
  if (tokensTableBody) {
    tokensTableBody.addEventListener('click', async (e) => {
      const btn = e.target.closest('.btn-revoke-token');
      if (!btn) return;
      const id = btn.getAttribute('data-token-id');
      if (!id || !confirm('¿Revocar esta API Key? Dejará de funcionar inmediatamente.')) return;
      try {
        const res = await apiFetch(`/api/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
        showToast('API Key revocada.', 'success');
        loadApiTokens();
      } catch (err) {
        showToast('Error revocando API Key: ' + err.message, 'error');
      }
    });
  }

  btnToggleAlerts.addEventListener('click', () => {
    alertsEnabled = !alertsEnabled;
    btnToggleAlerts.textContent = alertsEnabled ? '🔔 Desactivar Alertas de Sonido' : '🔕 Activar Alertas de Sonido';
    if (alertsEnabled) playAlertBeep();
  });

  initApiV2();
  initVisualizations();
});
