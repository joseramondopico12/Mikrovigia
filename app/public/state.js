// Shared ES Module state and cross-module bridge (replaces window.__* globals)

export const sharedState = {
  activeRouterId: 'default',
  routersList: [],
  mikrotikSnapshot: null,
  deviceTrafficMap: new Map(),
  refreshIntervalMs: 5000,
};

export const bridge = {
  resolveDeviceInfo: null,
  openSidePanelHtml: null,
  openDeviceByIp: null,
  filterLogsByText: null,
  getGeoIpCached: null,
  resolveGeoIp: null,
  showLoginScreen: null,
  loadDeviceTraffic: null,
  refreshMetricsHistory: null,
  refreshApiSnapshot: null,
  startApiV2: null,
  stopApiV2: null,
  onActiveRouterChanged: null,
  onDevicesDataUpdated: null,
  onVisualizationsUpdate: null,
  onMikroTikFleet: null,
  onMikroTikUpdate: null,
  onAiTabActivated: null,
  onAiReportCreated: null,
  onRefreshIntervalChanged: null,
  openHistoryModal: null,
  renderFleetOverviewTab: null,
  switchTab: null,
  getActiveRouterId: () => sharedState.activeRouterId,
  setActiveRouterId: null,
  getRoutersList: () => sharedState.routersList,
};
