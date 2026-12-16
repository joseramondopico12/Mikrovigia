// Centralized reactive frontend state for MikroVigia OVPN

export const appState = {
  currentUser: null, // { username, displayName, role, authSource, allowedRouters, visibility }
  accessConfig: null,
  activeRouterId: localStorage.getItem('mikrovigia_ovpn_active_router') || 'default',
  defaultRouterId: 'default',
  routers: [],
  snapshot: null,
  events: [],
  metricsRange: '15m',
  metricsPoints: [],
  activeTab: 'overview',
  compareViewMode: 'split', // 'split' | 'table'
  selectedCompareKeys: [],
  filters: {
    search: '',
    role: 'all',
    status: 'all',
    inactivity: 'all',
    profile: 'all',
    sort: 'status_online',
    includeAny: true,
  },
  viewerFilters: {
    search: '',
    status: 'all',
  },
  viewerDisplayMode: 'cards', // 'cards' | 'table'
  viewerPreviewMode: false,
  viewerPreviewField: 'name',
  eventFilters: {
    type: 'all',
    search: '',
  },
  demoMode: false,
  soundAlerts: localStorage.getItem('mikrovigia_ovpn_sound') === 'true',
  refreshIntervalMs: Number(localStorage.getItem('mikrovigia_ovpn_refresh_ms')) || 5000,
};
