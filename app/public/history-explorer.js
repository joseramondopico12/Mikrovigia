import {
  escapeHtml,
  formatBytes,
  formatBps,
  apiFetch,
  showToast,
  applyDynamicWidths,
} from './utils.js';
import { bridge } from './state.js';
import { sanitizeCsvCell } from './modals.js';

const SENSOR_COLORS = [
  '#f59e0b',
  '#00f2fe',
  '#22c55e',
  '#a855f7',
  '#fb7185',
  '#38bdf8',
  '#34d399',
  '#f97316',
];

function levelClassForPct(pct) {
  const n = Number(pct);
  if (!Number.isFinite(n)) return 'level-ok';
  if (n >= 85) return 'level-crit';
  if (n >= 65) return 'level-warn';
  return 'level-ok';
}

function toDatetimeLocalValue(isoOrMs) {
  const d = new Date(isoOrMs);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function formatAxisLabel(ts, rangeMs) {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return '--';
  if (rangeMs <= 48 * 3600000) {
    return d.toLocaleString('es-ES', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
  }
  if (rangeMs <= 30 * 86400000) {
    return d.toLocaleString('es-ES', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
  }
  return d.toLocaleDateString('es-ES', { day: '2-digit', month: 'short' });
}

function formatFullDateTime(ts) {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return '--';
  return d.toLocaleString('es-ES', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function initHistoryExplorer({ formatTimestamp }) {
  const historyModal = document.getElementById('historyModal');
  const btnHistory = document.getElementById('btnHistory');
  const btnFleetTabHistory = document.getElementById('btnFleetTabHistory');
  const btnCloseHistory = document.getElementById('btnCloseHistory');

  const routerSelect = document.getElementById('histRouterSelect');
  const rangeButtonsWrap = document.getElementById('histRangeButtons');
  const dateFromInput = document.getElementById('histDateFrom');
  const dateToInput = document.getElementById('histDateTo');
  const btnHistApply = document.getElementById('btnHistApply');
  const btnHistExportCsv = document.getElementById('btnHistExportCsv');
  const rangeMetaEl = document.getElementById('histRangeMeta');

  const kpiStripEl = document.getElementById('histKpiStrip');
  const momentTimeEl = document.getElementById('histMomentTime');
  const momentCounterEl = document.getElementById('histMomentCounter');
  const momentBodyEl = document.getElementById('histMomentBody');
  const btnPointPrev = document.getElementById('btnHistPointPrev');
  const btnPointNext = document.getElementById('btnHistPointNext');

  const ifaceSelect = document.getElementById('histIfaceSelect');
  const sensorsEmptyEl = document.getElementById('histSensorsEmpty');
  const ifacesTbody = document.getElementById('histIfacesTbody');

  const logsDetails = document.getElementById('histLogsDetails');
  const logsBadge = document.getElementById('histLogsBadge');
  const histSearchInput = document.getElementById('histSearch');
  const chkHistDemo = document.getElementById('chkHistDemo');
  const btnHistSearch = document.getElementById('btnHistSearch');
  const histLogsTbody = document.getElementById('histLogsTbody');
  const btnHistPrev = document.getElementById('btnHistPrev');
  const btnHistNext = document.getElementById('btnHistNext');
  const histPageInfo = document.getElementById('histPageInfo');

  let activeRouterId = 'all';
  let activeRangeKey = '24h';
  let useCustomDates = false;
  let currentData = null;
  let selectedPointIdx = -1;
  let selectedIface = '__wan__';
  let histPage = 1;
  const HIST_LOGS_LIMIT = 50;

  let resourcesChart = null;
  let trafficChart = null;
  let sensorsChart = null;
  let archiveReqSeq = 0;

  function populateRouterSelect(preferredId = null) {
    if (!routerSelect) return;
    const routers = typeof bridge.getRoutersList === 'function' ? bridge.getRoutersList() : [];
    const options = ['<option value="all">🌐 Toda la flota</option>'];
    for (const r of routers) {
      options.push(`<option value="${escapeHtml(r.id)}">${escapeHtml(r.displayName || r.name || r.id)}</option>`);
    }
    routerSelect.innerHTML = options.join('');

    const target = preferredId || activeRouterId || 'all';
    const valid = new Set(Array.from(routerSelect.options).map((o) => o.value));
    activeRouterId = valid.has(target) ? target : 'all';
    routerSelect.value = activeRouterId;
  }

  function updateRangeButtonsUi() {
    if (!rangeButtonsWrap) return;
    rangeButtonsWrap.querySelectorAll('.hist-range-btn').forEach((btn) => {
      const key = btn.getAttribute('data-hist-range');
      btn.classList.toggle('active', !useCustomDates && key === activeRangeKey);
    });
  }

  function renderKpis(data) {
    if (!kpiStripEl) return;
    const s = data?.summary || {};
    if (!s.bucketCount) {
      kpiStripEl.innerHTML = `
        <div class="hist-kpi-card hist-kpi-empty">
          <span class="muted">Aún no hay bloques de 15 minutos archivados para este filtro. MikroVigia guarda automáticamente cada bloque de 15 min hasta 6 meses.</span>
        </div>
      `;
      return;
    }

    const wanVolBytes = (s.wanRxBytes || 0) + (s.wanTxBytes || 0);
    const volToShow = wanVolBytes > 0 ? wanVolBytes : ((s.totalRxBytes || 0) + (s.totalTxBytes || 0));
    const lastWanIp = s.wanIps && s.wanIps.length > 0 ? s.wanIps[s.wanIps.length - 1] : '--';
    const sensorHighlights = (s.sensors || [])
      .slice(0, 3)
      .map((sen) => `${escapeHtml(sen.name)}: ${sen.avg !== null ? `${sen.avg}${sen.unit ? ' ' + escapeHtml(sen.unit) : ''}` : escapeHtml(String(sen.last ?? '--'))}`)
      .join(' · ') || 'Sin sensores';

    kpiStripEl.innerHTML = `
      <div class="hist-kpi-card">
        <span class="hist-kpi-label">CPU (Media / Pico)</span>
        <strong class="hist-kpi-val mono">${s.cpuAvg}% <span class="muted">/ ${s.cpuMax}%</span></strong>
        <span class="hist-kpi-sub mono">Conexiones pico: ${s.connsMax || 0}</span>
      </div>
      <div class="hist-kpi-card">
        <span class="hist-kpi-label">RAM / Disco</span>
        <strong class="hist-kpi-val mono">${s.memAvg}% <span class="muted">/ máx ${s.memMax}%</span></strong>
        <span class="hist-kpi-sub mono">Disco medio: ${s.diskAvg}%</span>
      </div>
      <div class="hist-kpi-card">
        <span class="hist-kpi-label">IP WAN en el periodo</span>
        <strong class="hist-kpi-val mono">${escapeHtml(lastWanIp)}</strong>
        <span class="hist-kpi-sub mono">${s.wanIps?.length || 0} IP(s) · ${s.wanChangesCount || 0} cambio(s)</span>
      </div>
      <div class="hist-kpi-card">
        <span class="hist-kpi-label">Tráfico WAN &amp; Volumen</span>
        <strong class="hist-kpi-val mono">↓ ${formatBps(s.wanRxAvg)} · ↑ ${formatBps(s.wanTxAvg)}</strong>
        <span class="hist-kpi-sub mono">Pico ↓ ${formatBps(s.wanRxMax)} · Vol: ${formatBytes(volToShow)}</span>
      </div>
      <div class="hist-kpi-card">
        <span class="hist-kpi-label">Sensores (${s.sensors?.length || 0})</span>
        <strong class="hist-kpi-val hist-kpi-sensors">${sensorHighlights}</strong>
        <span class="hist-kpi-sub mono">${data.totalBuckets || 0} bloques de 15m</span>
      </div>
    `;
  }

  function renderMomentInspector() {
    const pts = currentData?.points || [];
    if (!momentBodyEl || !momentTimeEl || !momentCounterEl) return;

    if (!pts.length || selectedPointIdx < 0 || selectedPointIdx >= pts.length) {
      momentTimeEl.textContent = '--';
      momentCounterEl.textContent = '0 / 0';
      if (btnPointPrev) btnPointPrev.disabled = true;
      if (btnPointNext) btnPointNext.disabled = true;
      momentBodyEl.innerHTML = '<div class="muted mv-text-sm">Sin instantes archivados en este intervalo todavía.</div>';
      return;
    }

    const pt = pts[selectedPointIdx];
    const endLabel = pt.spanEndTs && pt.spanEndTs !== pt.bucketTs
      ? ` — ${formatFullDateTime(pt.spanEndTs)}`
      : '';
    momentTimeEl.textContent = `${formatFullDateTime(pt.bucketTs)}${endLabel}`;
    momentCounterEl.textContent = `${selectedPointIdx + 1} / ${pts.length}`;
    if (btnPointPrev) btnPointPrev.disabled = selectedPointIdx <= 0;
    if (btnPointNext) btnPointNext.disabled = selectedPointIdx >= pts.length - 1;

    const cpuPct = Math.max(0, Math.min(100, Math.round(pt.cpuAvg || 0)));
    const memPct = Math.max(0, Math.min(100, Math.round(pt.memAvg || 0)));
    const diskPct = Math.max(0, Math.min(100, Math.round(pt.diskAvg || 0)));
    const wanText = Array.isArray(pt.wanIps) && pt.wanIps.length > 0
      ? pt.wanIps.join(', ')
      : (pt.wanIp || 'Sin detectar');

    const sensorsHtml = (pt.sensors || []).length
      ? pt.sensors.map((s) => {
          const valStr = s.avg !== null && s.avg !== undefined
            ? `${s.avg}${s.unit ? ' ' + s.unit : ''}`
            : String(s.last ?? '--');
          const maxStr = s.max !== null && s.max !== undefined ? ` (máx ${s.max})` : '';
          return `<span class="noc-sensor-pill">
            <span class="noc-sensor-name">${escapeHtml(s.name)}</span>
            <strong class="mono">${escapeHtml(valStr)}${escapeHtml(maxStr)}</strong>
          </span>`;
        }).join('')
      : '<span class="muted mv-text-xs">Sin sensores en este bloque</span>';

    const ifaces = Array.isArray(pt.interfaces) ? pt.interfaces : [];
    const ifacesHtml = ifaces.length
      ? ifaces.slice(0, 10).map((i) => `
          <div class="hist-moment-iface">
            <span><strong>${escapeHtml(i.name)}</strong>${i.isWan ? ' <span class="tab-badge">WAN</span>' : ''}</span>
            <span class="mono mv-text-xs">↓ ${formatBps(i.rxAvg)} · ↑ ${formatBps(i.txAvg)} <span class="muted">(pico ${formatBps(Math.max(i.rxMax || 0, i.txMax || 0))} · ${formatBytes((i.rxBytes || 0) + (i.txBytes || 0))})</span></span>
          </div>
        `).join('')
      : '<div class="muted mv-text-xs">Sin interfaces registradas en este bloque</div>';

    momentBodyEl.innerHTML = `
      <div class="hist-moment-grid">
        <div class="hist-moment-col">
          <div class="noc-resource-row">
            <div class="noc-resource-head">
              <span>CPU</span>
              <span class="mono"><strong>${pt.cpuAvg}%</strong> <span class="muted">(pico ${pt.cpuMax}%)</span></span>
            </div>
            <div class="health-bar-track"><div class="health-bar-fill ${levelClassForPct(cpuPct)}${cpuPct > 0 ? ' has-value' : ''}" data-pct="${cpuPct}"></div></div>
          </div>
          <div class="noc-resource-row">
            <div class="noc-resource-head">
              <span>RAM</span>
              <span class="mono"><strong>${pt.memAvg}%</strong> <span class="muted">(máx ${pt.memMax}%)</span></span>
            </div>
            <div class="health-bar-track"><div class="health-bar-fill ${levelClassForPct(memPct)}${memPct > 0 ? ' has-value' : ''}" data-pct="${memPct}"></div></div>
          </div>
          <div class="noc-resource-row">
            <div class="noc-resource-head">
              <span>Disco · Conexiones · Equipos</span>
              <span class="mono">${pt.diskAvg}% · ${pt.connsAvg} conns · ${pt.devicesAvg || 0} eq</span>
            </div>
            <div class="health-bar-track"><div class="health-bar-fill ${levelClassForPct(diskPct)}${diskPct > 0 ? ' has-value' : ''}" data-pct="${diskPct}"></div></div>
          </div>
        </div>
        <div class="hist-moment-col">
          <div class="hist-moment-kv">
            <span class="muted">IP WAN en ese momento:</span>
            <strong class="mono">${escapeHtml(wanText)}</strong>
          </div>
          <div class="hist-moment-kv">
            <span class="muted">Tráfico WAN:</span>
            <strong class="mono">↓ ${formatBps(pt.wanRxAvg)} / ↑ ${formatBps(pt.wanTxAvg)} <span class="muted">(picos ${formatBps(pt.wanRxMax)} / ${formatBps(pt.wanTxMax)})</span></strong>
          </div>
          <div class="noc-sensors-list">${sensorsHtml}</div>
        </div>
        <div class="hist-moment-col">
          <div class="hist-moment-ifaces">${ifacesHtml}</div>
        </div>
      </div>
    `;
    applyDynamicWidths(momentBodyEl);
  }

  function selectMoment(index) {
    const pts = currentData?.points || [];
    if (!pts.length) return;
    selectedPointIdx = Math.max(0, Math.min(pts.length - 1, index));
    renderMomentInspector();
  }

  function populateIfaceSelector(data) {
    if (!ifaceSelect) return;
    const names = (data?.summary?.interfaces || []).map((i) => i.name);
    const options = ['<option value="__wan__">WAN agregada</option>'];
    for (const n of names) {
      options.push(`<option value="${escapeHtml(n)}">${escapeHtml(n)}</option>`);
    }
    ifaceSelect.innerHTML = options.join('');
    if (selectedIface !== '__wan__' && !names.includes(selectedIface)) {
      selectedIface = '__wan__';
    }
    ifaceSelect.value = selectedIface;
  }

  function renderTrafficChartOnly() {
    const canvas = document.getElementById('histTrafficChart');
    if (!canvas || typeof Chart === 'undefined') return;
    const pts = currentData?.points || [];
    const fromMs = currentData ? Date.parse(currentData.from) : 0;
    const toMs = currentData ? Date.parse(currentData.to) : 0;
    const rangeMs = Math.max(3600000, (toMs - fromMs) || 86400000);
    const labels = pts.map((p) => formatAxisLabel(p.bucketTs, rangeMs));

    const rxAvg = [];
    const txAvg = [];
    const rxMax = [];
    for (const p of pts) {
      if (selectedIface === '__wan__') {
        rxAvg.push(Number(p.wanRxAvg) || 0);
        txAvg.push(Number(p.wanTxAvg) || 0);
        rxMax.push(Number(p.wanRxMax) || 0);
      } else {
        const iface = (p.interfaces || []).find((i) => i.name === selectedIface);
        rxAvg.push(Number(iface?.rxAvg) || 0);
        txAvg.push(Number(iface?.txAvg) || 0);
        rxMax.push(Number(iface?.rxMax) || 0);
      }
    }

    if (trafficChart) {
      trafficChart.destroy();
      trafficChart = null;
    }

    trafficChart = new Chart(canvas.getContext('2d'), {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: '↓ Rx Media',
            data: rxAvg,
            borderColor: '#00f2fe',
            backgroundColor: 'rgba(0, 242, 254, 0.14)',
            borderWidth: 2,
            fill: true,
            tension: 0.25,
            pointRadius: pts.length > 90 ? 0 : 2,
            pointHoverRadius: 5,
          },
          {
            label: '↑ Tx Media',
            data: txAvg,
            borderColor: '#8b5cf6',
            backgroundColor: 'rgba(139, 92, 246, 0.10)',
            borderWidth: 2,
            fill: true,
            tension: 0.25,
            pointRadius: pts.length > 90 ? 0 : 2,
            pointHoverRadius: 5,
          },
          {
            label: '↓ Rx Pico',
            data: rxMax,
            borderColor: 'rgba(56, 189, 248, 0.55)',
            borderDash: [4, 4],
            borderWidth: 1.5,
            fill: false,
            tension: 0.25,
            pointRadius: 0,
            pointHoverRadius: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        onClick: (_evt, elements) => {
          if (elements && elements.length > 0) selectMoment(elements[0].index);
        },
        scales: {
          y: {
            beginAtZero: true,
            grid: { color: 'rgba(255,255,255,0.06)' },
            ticks: {
              color: '#9ca3af',
              callback: (v) => formatBps(v),
            },
          },
          x: {
            grid: { display: false },
            ticks: { color: '#9ca3af', maxTicksLimit: 8 },
          },
        },
        plugins: {
          legend: { labels: { color: '#cbd5e1', boxWidth: 10, font: { size: 11 } } },
          tooltip: {
            callbacks: {
              label: (ctx) => `${ctx.dataset.label}: ${formatBps(ctx.parsed.y)}`,
            },
          },
        },
      },
    });
  }

  function renderCharts(data) {
    if (typeof Chart === 'undefined') return;
    const pts = data?.points || [];
    const fromMs = data ? Date.parse(data.from) : 0;
    const toMs = data ? Date.parse(data.to) : 0;
    const rangeMs = Math.max(3600000, (toMs - fromMs) || 86400000);
    const labels = pts.map((p) => formatAxisLabel(p.bucketTs, rangeMs));

    const resCanvas = document.getElementById('histResourcesChart');
    if (resCanvas) {
      if (resourcesChart) {
        resourcesChart.destroy();
        resourcesChart = null;
      }
      resourcesChart = new Chart(resCanvas.getContext('2d'), {
        type: 'line',
        data: {
          labels,
          datasets: [
            {
              label: 'CPU Media %',
              data: pts.map((p) => Number(p.cpuAvg) || 0),
              borderColor: '#00f2fe',
              backgroundColor: 'rgba(0, 242, 254, 0.12)',
              borderWidth: 2,
              fill: true,
              tension: 0.25,
              pointRadius: pts.length > 90 ? 0 : 2,
              pointHoverRadius: 5,
            },
            {
              label: 'CPU Pico %',
              data: pts.map((p) => Number(p.cpuMax) || 0),
              borderColor: '#f59e0b',
              borderDash: [4, 4],
              borderWidth: 1.5,
              fill: false,
              tension: 0.25,
              pointRadius: 0,
              pointHoverRadius: 4,
            },
            {
              label: 'RAM Media %',
              data: pts.map((p) => Number(p.memAvg) || 0),
              borderColor: '#a855f7',
              backgroundColor: 'rgba(168, 85, 247, 0.08)',
              borderWidth: 2,
              fill: false,
              tension: 0.25,
              pointRadius: pts.length > 90 ? 0 : 2,
              pointHoverRadius: 5,
            },
            {
              label: 'Disco %',
              data: pts.map((p) => Number(p.diskAvg) || 0),
              borderColor: '#22c55e',
              borderWidth: 1.5,
              fill: false,
              tension: 0.25,
              pointRadius: 0,
              pointHoverRadius: 4,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          interaction: { mode: 'index', intersect: false },
          onClick: (_evt, elements) => {
            if (elements && elements.length > 0) selectMoment(elements[0].index);
          },
          scales: {
            y: {
              min: 0,
              max: 100,
              grid: { color: 'rgba(255,255,255,0.06)' },
              ticks: { color: '#9ca3af', callback: (v) => `${v}%` },
            },
            x: {
              grid: { display: false },
              ticks: { color: '#9ca3af', maxTicksLimit: 8 },
            },
          },
          plugins: {
            legend: { labels: { color: '#cbd5e1', boxWidth: 10, font: { size: 11 } } },
          },
        },
      });
    }

    renderTrafficChartOnly();

    const senCanvas = document.getElementById('histSensorsChart');
    if (senCanvas) {
      if (sensorsChart) {
        sensorsChart.destroy();
        sensorsChart = null;
      }
      const numericSensors = [];
      const seenSensorNames = new Set();
      for (const s of data?.summary?.sensors || []) {
        if (s.avg === null || s.avg === undefined) continue;
        if (seenSensorNames.has(s.name)) continue;
        seenSensorNames.add(s.name);
        numericSensors.push(s);
        if (numericSensors.length >= 8) break;
      }

      if (numericSensors.length === 0 || pts.length === 0) {
        sensorsEmptyEl?.classList.remove('hidden');
      } else {
        sensorsEmptyEl?.classList.add('hidden');
        const sensorDatasets = numericSensors.map((sen, idx) => {
          const color = SENSOR_COLORS[idx % SENSOR_COLORS.length];
          return {
            label: sen.unit ? `${sen.name} (${sen.unit})` : sen.name,
            data: pts.map((p) => {
              const found = (p.sensors || []).find((x) => x.name === sen.name);
              return found && typeof found.avg === 'number' ? found.avg : null;
            }),
            borderColor: color,
            backgroundColor: 'transparent',
            borderWidth: 2,
            spanGaps: true,
            tension: 0.25,
            pointRadius: pts.length > 90 ? 0 : 2,
            pointHoverRadius: 5,
          };
        });

        sensorsChart = new Chart(senCanvas.getContext('2d'), {
          type: 'line',
          data: { labels, datasets: sensorDatasets },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            onClick: (_evt, elements) => {
              if (elements && elements.length > 0) selectMoment(elements[0].index);
            },
            scales: {
              y: {
                grid: { color: 'rgba(255,255,255,0.06)' },
                ticks: { color: '#9ca3af' },
              },
              x: {
                grid: { display: false },
                ticks: { color: '#9ca3af', maxTicksLimit: 8 },
              },
            },
            plugins: {
              legend: { labels: { color: '#cbd5e1', boxWidth: 10, font: { size: 11 } } },
            },
          },
        });
      }
    }
  }

  function renderInterfacesTable(data) {
    if (!ifacesTbody) return;
    const ifaces = data?.summary?.interfaces || [];
    if (!ifaces.length) {
      ifacesTbody.innerHTML = '<tr class="empty-row"><td colspan="5">Sin datos de interfaces en el rango seleccionado.</td></tr>';
      return;
    }
    ifacesTbody.innerHTML = ifaces.map((i) => `
      <tr>
        <td><strong>${escapeHtml(i.name)}</strong></td>
        <td>${i.isWan ? '<span class="tab-badge">WAN</span>' : '<span class="muted">LAN / Túnel</span>'}</td>
        <td class="mono">↓ ${formatBps(i.rxAvg)} <span class="muted">/ pico ${formatBps(i.rxMax)}</span></td>
        <td class="mono">↑ ${formatBps(i.txAvg)} <span class="muted">/ pico ${formatBps(i.txMax)}</span></td>
        <td class="mono">${formatBytes(i.rxBytes)} / ${formatBytes(i.txBytes)}</td>
      </tr>
    `).join('');
  }

  async function loadHistoryLogsPage(page = 1) {
    if (!histLogsTbody) return;
    histPage = Math.max(1, page);
    const q = histSearchInput ? histSearchInput.value.trim() : '';
    const includeDemo = chkHistDemo ? chkHistDemo.checked : false;
    const fromIso = currentData?.from || (dateFromInput?.value ? new Date(dateFromInput.value).toISOString() : '');
    const toIso = currentData?.to || (dateToInput?.value ? new Date(dateToInput.value).toISOString() : '');

    histLogsTbody.innerHTML = '<tr><td colspan="5" class="empty-placeholder">Consultando logs en MongoDB...</td></tr>';
    try {
      const params = new URLSearchParams({ page: String(histPage), limit: String(HIST_LOGS_LIMIT) });
      if (activeRouterId && activeRouterId !== 'all') params.set('routerId', activeRouterId);
      if (fromIso) params.set('from', fromIso);
      if (toIso) params.set('to', toIso);
      if (q) params.set('q', q);
      if (includeDemo) params.set('includeDemo', 'true');

      const res = await apiFetch(`/api/history?${params.toString()}`);
      const data = await res.json();
      if (!data.success) throw new Error(data.error || 'Error al consultar logs.');

      const total = data.total ?? (data.logs?.length || 0);
      if (logsBadge) logsBadge.textContent = String(total);
      const totalPages = Math.max(1, Math.ceil(total / HIST_LOGS_LIMIT));
      if (histPageInfo) histPageInfo.textContent = `Página ${histPage} de ${totalPages} (${total} registros)`;
      if (btnHistPrev) btnHistPrev.disabled = histPage <= 1;
      if (btnHistNext) btnHistNext.disabled = histPage >= totalPages;

      if (!data.logs || data.logs.length === 0) {
        histLogsTbody.innerHTML = '<tr class="empty-row"><td colspan="5">No se encontraron logs en este periodo.</td></tr>';
        return;
      }

      histLogsTbody.innerHTML = data.logs.map((log) => `
        <tr>
          <td class="mono log-ts">${formatTimestamp(log.timestamp)}</td>
          <td><strong class="log-host">${escapeHtml(log.host || 'MikroTik')}</strong></td>
          <td class="log-topics">${escapeHtml(log.topics || 'info')}</td>
          <td><span class="badge badge-${escapeHtml(log.severity || 'info')}">${escapeHtml(log.severity || 'info')}</span></td>
          <td>${escapeHtml(log.message || log.raw)}</td>
        </tr>
      `).join('');
    } catch (err) {
      histLogsTbody.innerHTML = `<tr class="empty-row"><td colspan="5" class="mv-text-err">Error: ${escapeHtml(err.message)}</td></tr>`;
    }
  }

  async function loadArchiveData() {
    const seq = ++archiveReqSeq;
    updateRangeButtonsUi();
    if (rangeMetaEl) rangeMetaEl.textContent = 'Consultando histórico...';
    if (kpiStripEl) {
      kpiStripEl.innerHTML = Array.from({ length: 4 }, () => '<div class="mv-skeleton-shimmer mv-skeleton-kpi"></div>').join('');
    }
    if (momentBodyEl) {
      momentBodyEl.innerHTML = '<div class="mv-skeleton-shimmer mv-skeleton-line"></div><div class="mv-skeleton-shimmer mv-skeleton-line short"></div>';
    }
    if (ifacesTbody) {
      ifacesTbody.innerHTML = '<tr><td colspan="5"><div class="mv-skeleton-shimmer mv-skeleton-line"></div></td></tr>';
    }

    try {
      const params = new URLSearchParams({ routerId: activeRouterId || 'all' });
      if (useCustomDates) {
        const fromVal = dateFromInput?.value ? new Date(dateFromInput.value) : null;
        const toVal = dateToInput?.value ? new Date(dateToInput.value) : null;
        if (fromVal && !Number.isNaN(fromVal.getTime())) params.set('from', fromVal.toISOString());
        if (toVal && !Number.isNaN(toVal.getTime())) params.set('to', toVal.toISOString());
      } else {
        params.set('range', activeRangeKey || '24h');
      }

      const res = await apiFetch(`/api/mikrotik/archive?${params.toString()}`);
      const data = await res.json();
      if (seq !== archiveReqSeq) return;
      if (!res.ok || !data.success) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }

      currentData = data;
      if (!useCustomDates) {
        if (dateFromInput) dateFromInput.value = toDatetimeLocalValue(data.from);
        if (dateToInput) dateToInput.value = toDatetimeLocalValue(data.to);
      }

      const pts = data.points || [];
      selectedPointIdx = pts.length > 0 ? pts.length - 1 : -1;

      if (rangeMetaEl) {
        rangeMetaEl.textContent = `${formatFullDateTime(data.from)} → ${formatFullDateTime(data.to)} · ${data.totalBuckets || 0} bloques (${data.bucketMinutes || 15}m) · Retención ${data.retentionDays || 180}d`;
      }

      renderKpis(data);
      populateIfaceSelector(data);
      renderCharts(data);
      renderMomentInspector();
      renderInterfacesTable(data);

      if (logsDetails?.open) {
        loadHistoryLogsPage(1);
      } else if (logsBadge) {
        logsBadge.textContent = '--';
      }
    } catch (err) {
      if (seq !== archiveReqSeq) return;
      if (rangeMetaEl) rangeMetaEl.textContent = `Error: ${err.message}`;
      showToast(`Error cargando histórico: ${err.message}`, 'error');
    }
  }

  function openHistoryModal(routerId = null, rangeKey = null) {
    if (!historyModal) return;
    const fallbackId = typeof bridge.getActiveRouterId === 'function' ? bridge.getActiveRouterId() : 'all';
    populateRouterSelect(routerId || fallbackId || 'all');
    if (rangeKey) {
      activeRangeKey = rangeKey;
      useCustomDates = false;
    }
    historyModal.classList.add('active');
    loadArchiveData();
  }

  bridge.openHistoryModal = openHistoryModal;

  btnHistory?.addEventListener('click', () => openHistoryModal());
  btnFleetTabHistory?.addEventListener('click', () => openHistoryModal('all'));
  btnCloseHistory?.addEventListener('click', () => historyModal?.classList.remove('active'));
  historyModal?.addEventListener('click', (e) => {
    if (e.target === historyModal) historyModal.classList.remove('active');
  });

  routerSelect?.addEventListener('change', (e) => {
    activeRouterId = e.target.value || 'all';
    loadArchiveData();
  });

  rangeButtonsWrap?.addEventListener('click', (e) => {
    const btn = e.target.closest('.hist-range-btn[data-hist-range]');
    if (!btn) return;
    activeRangeKey = btn.getAttribute('data-hist-range') || '24h';
    useCustomDates = false;
    loadArchiveData();
  });

  btnHistApply?.addEventListener('click', () => {
    useCustomDates = true;
    loadArchiveData();
  });

  ifaceSelect?.addEventListener('change', (e) => {
    selectedIface = e.target.value || '__wan__';
    renderTrafficChartOnly();
  });

  btnPointPrev?.addEventListener('click', () => selectMoment(selectedPointIdx - 1));
  btnPointNext?.addEventListener('click', () => selectMoment(selectedPointIdx + 1));

  btnHistExportCsv?.addEventListener('click', () => {
    const pts = currentData?.points || [];
    if (!pts.length) {
      showToast('No hay datos de histórico para exportar.', 'error');
      return;
    }
    let csv = 'Fecha/Hora,Router,CPU Avg %,CPU Max %,RAM Avg %,RAM Max %,Disco Avg %,Conexiones Avg,Conexiones Max,IP WAN,WAN Rx bps Avg,WAN Rx bps Max,WAN Tx bps Avg,WAN Tx bps Max,Sensores\n';
    for (const p of pts) {
      const sensorsStr = (p.sensors || [])
        .map((s) => `${s.name}=${s.avg ?? s.last ?? ''}${s.unit ? ' ' + s.unit : ''}`)
        .join('; ');
      csv += [
        `"${sanitizeCsvCell(new Date(p.bucketTs).toISOString())}"`,
        `"${sanitizeCsvCell(p.routerName || p.routerId || activeRouterId)}"`,
        `"${sanitizeCsvCell(p.cpuAvg)}"`,
        `"${sanitizeCsvCell(p.cpuMax)}"`,
        `"${sanitizeCsvCell(p.memAvg)}"`,
        `"${sanitizeCsvCell(p.memMax)}"`,
        `"${sanitizeCsvCell(p.diskAvg)}"`,
        `"${sanitizeCsvCell(p.connsAvg)}"`,
        `"${sanitizeCsvCell(p.connsMax)}"`,
        `"${sanitizeCsvCell(p.wanIp || '')}"`,
        `"${sanitizeCsvCell(p.wanRxAvg)}"`,
        `"${sanitizeCsvCell(p.wanRxMax)}"`,
        `"${sanitizeCsvCell(p.wanTxAvg)}"`,
        `"${sanitizeCsvCell(p.wanTxMax)}"`,
        `"${sanitizeCsvCell(sensorsStr)}"`,
      ].join(',') + '\n';
    }
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `mikrovigia-historico-${activeRouterId || 'all'}-${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  });

  logsDetails?.addEventListener('toggle', () => {
    if (logsDetails.open && currentData) {
      loadHistoryLogsPage(1);
    }
  });
  btnHistSearch?.addEventListener('click', () => loadHistoryLogsPage(1));
  chkHistDemo?.addEventListener('change', () => loadHistoryLogsPage(1));
  btnHistPrev?.addEventListener('click', () => loadHistoryLogsPage(histPage - 1));
  btnHistNext?.addEventListener('click', () => loadHistoryLogsPage(histPage + 1));
}
