import { sharedState, bridge } from './state.js';
import { applyDynamicWidths } from './utils.js';

export function initVisualizations() {
  let latestSnapshot = null;
  let ifaceHistoryChart = null;
  let currentIfaceRange = '15m';
  let currentIfaceTarget = 'all';
  let lastHistoryFetchAt = 0;
  let lastIfaceHistoryPoints = [];
  let lastRenderedTarget = 'all';
  let lastMonitoredSignature = '';
  let historyFetchSeq = 0;

  const IFACE_CHART_COLORS = [
    '#00f2fe',
    '#a855f7',
    '#22c55e',
    '#f59e0b',
    '#f43f5e',
    '#3b82f6',
    '#ec4899',
    '#14b8a6',
    '#eab308',
    '#6366f1',
    '#84cc16',
    '#fb923c',
  ];

  function hexToRgba(hex, alpha) {
    const clean = String(hex || '').replace('#', '');
    if (clean.length !== 6) return `rgba(56, 189, 248, ${alpha})`;
    const r = parseInt(clean.slice(0, 2), 16);
    const g = parseInt(clean.slice(2, 4), 16);
    const b = parseInt(clean.slice(4, 6), 16);
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
    return `${(n / 1073741824).toFixed(2)} GB`;
  }

  function formatBps(bps) {
    const n = Number(bps) || 0;
    if (n < 1000) return `${Math.round(n)} bps`;
    if (n < 1e6) return `${(n / 1000).toFixed(1)} Kbps`;
    if (n < 1e9) return `${(n / 1e6).toFixed(2)} Mbps`;
    return `${(n / 1e9).toFixed(2)} Gbps`;
  }

  function formatCompactBps(bps) {
    const n = Math.max(0, Number(bps) || 0);
    if (n < 1000) return `${Math.round(n)}b`;
    const units = ['K', 'M', 'G'];
    let val = n / 1000;
    let idx = 0;
    while (val >= 1000 && idx < units.length - 1) {
      val /= 1000;
      idx++;
    }
    const rounded = val >= 100 ? Math.round(val) : Math.round(val * 10) / 10;
    return `${String(rounded).replace(/\.0$/, '')}${units[idx]}`;
  }

  function levelClass(pct) {
    if (pct >= 85) return 'level-crit';
    if (pct >= 65) return 'level-warn';
    return 'level-ok';
  }

  function setHealthBar(id, pct, valueElId) {
    const el = document.getElementById(id);
    const clamped = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
    const level = levelClass(clamped);
    if (el) {
      el.style.width = `${clamped}%`;
      el.className = `health-bar-fill ${level}${clamped > 0 ? ' has-value' : ''}`;
    }
    if (valueElId) {
      const valEl = document.getElementById(valueElId);
      if (valEl) {
        valEl.classList.remove('level-ok', 'level-warn', 'level-crit');
        valEl.classList.add(level);
      }
    }
  }

  function drawMiniSparkline(canvasId, values, options) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || !canvas.getContext) return;

    const opts = typeof options === 'string'
      ? { strokeColor: options, fillTop: arguments[3] || 'rgba(56,189,248,0.16)' }
      : (options || {});
    const strokeColor = opts.strokeColor || '#00f2fe';
    const minCeiling = Number(opts.minCeiling) > 0 ? Number(opts.minCeiling) : 1;
    const headroom = Number(opts.headroom) > 0 ? Number(opts.headroom) : 1.15;
    const maxCap = Number(opts.maxCap) > 0 ? Number(opts.maxCap) : Infinity;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const cssW = Math.max(120, Math.round(canvas.clientWidth || Number(canvas.getAttribute('width')) || 180));
    const cssH = Math.max(32, Math.round(canvas.clientHeight || Number(canvas.getAttribute('height')) || 42));
    const targetW = Math.round(cssW * dpr);
    const targetH = Math.round(cssH * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }

    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    const padTop = 5;
    const padBottom = 4;
    const padSide = 3;
    const plotW = Math.max(1, cssW - padSide * 2);
    const plotH = Math.max(1, cssH - padTop - padBottom);

    // Subtle horizontal guide lines
    ctx.save();
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.05)';
    ctx.lineWidth = 1;
    ctx.setLineDash([2, 3]);
    [0.25, 0.7].forEach((ratio) => {
      const y = Math.round(padTop + plotH * ratio) + 0.5;
      ctx.beginPath();
      ctx.moveTo(padSide, y);
      ctx.lineTo(cssW - padSide, y);
      ctx.stroke();
    });
    ctx.restore();

    const raw = Array.isArray(values) && values.length >= 2
      ? values.map((v) => Math.max(0, Number(v) || 0))
      : [0, 0];
    const peak = Math.max(...raw);
    const maxVal = Math.min(maxCap, Math.max(minCeiling, peak * headroom));
    const stepX = plotW / (raw.length - 1);

    const points = raw.map((v, idx) => ({
      x: padSide + idx * stepX,
      y: padTop + plotH - (Math.min(maxVal, v) / maxVal) * plotH,
    }));

    // Vertical gradient area fill
    const grad = ctx.createLinearGradient(0, padTop, 0, cssH);
    grad.addColorStop(0, opts.fillTop || 'rgba(0, 242, 254, 0.24)');
    grad.addColorStop(1, 'rgba(0, 0, 0, 0)');

    ctx.beginPath();
    points.forEach((pt, idx) => {
      if (idx === 0) ctx.moveTo(pt.x, pt.y);
      else ctx.lineTo(pt.x, pt.y);
    });
    ctx.lineTo(points[points.length - 1].x, cssH - padBottom);
    ctx.lineTo(points[0].x, cssH - padBottom);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Crisp stroke
    ctx.beginPath();
    points.forEach((pt, idx) => {
      if (idx === 0) ctx.moveTo(pt.x, pt.y);
      else ctx.lineTo(pt.x, pt.y);
    });
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 1.75;
    ctx.lineJoin = 'round';
    ctx.lineCap = 'round';
    ctx.stroke();

    // Glowing dot on the latest sample when real samples exist
    if (Array.isArray(values) && values.length >= 2) {
      const last = points[points.length - 1];
      ctx.beginPath();
      ctx.arc(last.x, last.y, 4.2, 0, Math.PI * 2);
      ctx.fillStyle = opts.glowColor || 'rgba(0, 242, 254, 0.28)';
      ctx.fill();

      ctx.beginPath();
      ctx.arc(last.x, last.y, 2.2, 0, Math.PI * 2);
      ctx.fillStyle = strokeColor;
      ctx.fill();
    }
  }

  // =========================================================================
  // 1. SALUD DEL ROUTER ENRIQUECIDA + MODALES LATERALES (WAN / WG / BL)
  // =========================================================================
  function renderRouterHealthVisuals(snap) {
    if (!snap) return;
    const sys = snap.system || {};
    const cpuPct = sys['cpu-load'] !== undefined ? Number(sys['cpu-load']) || 0 : 0;
    const totalMem = Number(sys['total-memory']) || 0;
    const freeMem = Number(sys['free-memory']) || 0;
    const memUsedPct = totalMem > 0 ? ((totalMem - freeMem) / totalMem) * 100 : 0;
    const totalDisk = Number(sys['total-hdd-space']) || 0;
    const freeDisk = Number(sys['free-hdd-space']) || 0;
    const diskUsedPct = totalDisk > 0 ? ((totalDisk - freeDisk) / totalDisk) * 100 : 0;

    setHealthBar('apiRouterCpuBar', cpuPct, 'apiRouterCpu');
    setHealthBar('apiRouterMemBar', memUsedPct, 'apiRouterMem');
    setHealthBar('apiRouterDiskBar', diskUsedPct, 'apiRouterDisk');

    const metrics = Array.isArray(snap.recentMetrics) ? snap.recentMetrics : [];
    const cpuSeries = metrics.map((m) => Number(m.cpuLoad) || 0);
    const wanSeries = metrics.map((m) => (Number(m.wanRxBps) || 0) + (Number(m.wanTxBps) || 0));

    drawMiniSparkline('routerSparklineCpu', cpuSeries, {
      strokeColor: '#00f2fe',
      fillTop: 'rgba(0, 242, 254, 0.22)',
      glowColor: 'rgba(0, 242, 254, 0.3)',
      minCeiling: 20,
      headroom: 1.2,
      maxCap: 100,
    });
    drawMiniSparkline('routerSparklineWan', wanSeries, {
      strokeColor: '#a78bfa',
      fillTop: 'rgba(139, 92, 246, 0.25)',
      glowColor: 'rgba(167, 139, 250, 0.3)',
      minCeiling: 1000,
      headroom: 1.15,
    });

    const latestMetric = metrics.length ? metrics[metrics.length - 1] : null;
    const cpuPeak = cpuSeries.length ? Math.max(...cpuSeries) : cpuPct;
    const elCpuNow = document.getElementById('sparkCpuNow');
    const elCpuPeak = document.getElementById('sparkCpuPeak');
    const elCpuBox = document.getElementById('sparkCpuBox');
    if (elCpuNow) elCpuNow.textContent = sys['cpu-load'] !== undefined ? `${cpuPct}%` : '--';
    if (elCpuPeak) elCpuPeak.textContent = metrics.length ? `máx ${Math.round(cpuPeak)}%` : 'máx --';
    if (elCpuBox) {
      elCpuBox.title = metrics.length
        ? `CPU actual: ${cpuPct}% · Pico reciente (${metrics.length} muestras): ${Math.round(cpuPeak)}%`
        : 'Esperando muestras de CPU en vivo';
    }

    const wanLiveIfaces = Array.isArray(snap.interfaces)
      ? snap.interfaces.filter((i) => i.isWan && !i.disabled)
      : [];
    const wanRxNow = wanLiveIfaces.length
      ? wanLiveIfaces.reduce((acc, i) => acc + (Number(i.rxBps) || 0), 0)
      : (Number(latestMetric?.wanRxBps) || 0);
    const wanTxNow = wanLiveIfaces.length
      ? wanLiveIfaces.reduce((acc, i) => acc + (Number(i.txBps) || 0), 0)
      : (Number(latestMetric?.wanTxBps) || 0);
    const wanTotalNow = wanRxNow + wanTxNow;
    const wanPeak = wanSeries.length ? Math.max(...wanSeries) : wanTotalNow;

    const elWanNow = document.getElementById('sparkWanNow');
    const elWanSplit = document.getElementById('sparkWanSplit');
    const elWanPeak = document.getElementById('sparkWanPeak');
    const elWanBox = document.getElementById('sparkWanBox');
    if (elWanNow) elWanNow.textContent = (metrics.length || wanLiveIfaces.length) ? formatBps(wanTotalNow) : '--';
    if (elWanSplit) {
      elWanSplit.textContent = (metrics.length || wanLiveIfaces.length)
        ? `↓ ${formatCompactBps(wanRxNow)} · ↑ ${formatCompactBps(wanTxNow)}`
        : '↓ -- · ↑ --';
    }
    if (elWanPeak) elWanPeak.textContent = metrics.length ? `máx ${formatCompactBps(wanPeak)}` : 'máx --';
    if (elWanBox) {
      elWanBox.title = (metrics.length || wanLiveIfaces.length)
        ? `WAN Rx: ${formatBps(wanRxNow)} · Tx: ${formatBps(wanTxNow)} · Pico reciente: ${formatBps(wanPeak)}`
        : 'Esperando muestras de tráfico WAN en vivo';
    }

    const wgListEl = document.getElementById('apiRouterWireguardList');
    if (wgListEl) {
      const peers = Array.isArray(snap.wireguardPeers) ? snap.wireguardPeers : [];
      if (!peers.length) {
        wgListEl.innerHTML = '';
      } else {
        wgListEl.innerHTML = peers.slice(0, 4).map((p) => {
          const label = p.name || p.comment || p.allowedAddress || 'Peer WG';
          const statusDot = p.disabled ? '⏸️' : p.active ? '🟢' : '⚪';
          return `<div class="api-list-item">
            <span>${statusDot} ${esc(label)}</span>
            <span class="muted mono mv-text-xs">${esc(p.lastHandshake || 'sin handshake')}</span>
          </div>`;
        }).join('');
      }
    }
  }

  function openWanHistoryPanel() {
    if (typeof bridge.openSidePanelHtml !== 'function') return;
    const history = Array.isArray(latestSnapshot?.wanIpHistory) ? latestSnapshot.wanIpHistory : [];
    const currentIp = latestSnapshot?.wanIp || 'Sin detectar';
    const body = `
      <div class="sp-field">
        <span class="sp-label">IP WAN Actual</span>
        <div class="sp-value mono">${esc(currentIp)}</div>
      </div>
      <div class="sp-field">
        <span class="sp-label">Cambios Recientes (${history.length})</span>
        ${history.length
          ? history.map((ev) => `
            <div class="device-mini-log">
              <div class="mono mv-text-xs mv-text-dim">${esc(ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '--')}</div>
              <div class="mono mv-mt-3">${esc(ev.oldIp)} &rarr; <strong class="mv-text-accent">${esc(ev.newIp)}</strong></div>
            </div>`).join('')
          : '<div class="muted">No se han registrado cambios de IP WAN en esta sesión.</div>'
        }
      </div>
    `;
    bridge.openSidePanelHtml('🌐 Historial de IP WAN', body);
  }

  function openWireguardSidePanel() {
    if (typeof bridge.openSidePanelHtml !== 'function') return;
    const peers = Array.isArray(latestSnapshot?.wireguardPeers) ? latestSnapshot.wireguardPeers : [];
    const body = peers.length
      ? peers.map((p) => `
        <div class="device-mini-log">
          <div class="mv-flex-between">
            <strong>${p.disabled ? '⏸️' : p.active ? '🟢' : '⚪'} ${esc(p.name || p.comment || 'Peer')}</strong>
            <span class="badge badge-info">${esc(p.interface || 'wg')}</span>
          </div>
          <div class="mono mv-text-xs mv-mt-4 mv-text-muted">
            Allowed: ${esc(p.allowedAddress || '--')}<br/>
            Endpoint: ${esc(p.endpointAddress || '--')}<br/>
            Handshake: ${esc(p.lastHandshake || 'nunca')}<br/>
            Tráfico: Rx ${formatBytes(p.rxBytes)} · Tx ${formatBytes(p.txBytes)}
          </div>
        </div>
      `).join('')
      : '<div class="muted">No hay peers WireGuard configurados en el router.</div>';
    bridge.openSidePanelHtml('🔐 Túneles WireGuard', body);
  }

  function openBlacklistSidePanel() {
    if (typeof bridge.openSidePanelHtml !== 'function') return;
    const items = Array.isArray(latestSnapshot?.blacklist?.items) ? latestSnapshot.blacklist.items : [];
    if (!items.length) {
      bridge.openSidePanelHtml('🛡️ Address-Lists Externas', '<div class="muted">No hay IPs públicas en Address-Lists actualmente.</div>');
      return;
    }
    const byList = new Map();
    for (const item of items) {
      const listName = item.list || 'default';
      if (!byList.has(listName)) byList.set(listName, []);
      byList.get(listName).push(item);
    }
    const html = Array.from(byList.entries()).map(([listName, entries]) => `
      <div class="sp-field">
        <span class="sp-label">Lista: ${esc(listName)} (${entries.length})</span>
        <div class="mv-flex-col mv-gap-6 mv-mt-4">
          ${entries.slice(0, 40).map((it) => `
            <div class="device-mini-log">
              <div class="mv-flex-justify-between">
                <strong class="mono">${esc(it.address)}</strong>
                <span class="muted mv-text-xs-alt">${it.timeout ? 'TTL: ' + esc(it.timeout) : 'Estática'}</span>
              </div>
              ${it.comment ? `<div class="muted mv-text-xs mv-mt-2">${esc(it.comment)}</div>` : ''}
            </div>
          `).join('')}
        </div>
      </div>
    `).join('');
    bridge.openSidePanelHtml(`🛡️ Address-Lists (${latestSnapshot?.blacklist?.total || items.length})`, html);
  }

  // =========================================================================
  // 2. GRAFICA HISTORICA DE ANCHO DE BANDA POR INTERFAZ
  // =========================================================================
  function updateIfaceChartSelector(snap) {
    const sel = document.getElementById('ifaceChartSelect');
    if (!sel || !Array.isArray(snap?.interfaces)) return;
    const prev = sel.value || 'all';
    const hasMonitoredFilter = Array.isArray(snap.monitoredInterfaces) && snap.monitoredInterfaces.length > 0;
    const monitoredSet = new Set(snap.monitoredInterfaces || []);
    const monitored = snap.interfaces.filter((i) => {
      if (i.disabled) return false;
      if (hasMonitoredFilter) {
        return i.monitored !== undefined ? i.monitored : monitoredSet.has(i.name);
      }
      return i.monitored !== false;
    });
    const allLabel = hasMonitoredFilter
      ? 'Todas las monitorizadas (Rx / Tx)'
      : 'Todas las interfaces (Rx / Tx)';
    sel.innerHTML = `<option value="all">${allLabel}</option>` +
      monitored.map((i) => `<option value="${esc(i.name)}">${esc(i.name)}${i.isWan ? ' (WAN)' : ''}</option>`).join('');
    if (prev !== 'all' && monitored.some((i) => i.name === prev)) {
      sel.value = prev;
    } else {
      sel.value = 'all';
      currentIfaceTarget = 'all';
    }
  }

  function resolveAllModeInterfaces(points, snap) {
    const snapIfaces = Array.isArray(snap?.interfaces) ? snap.interfaces : [];
    const snapIfaceByName = new Map(snapIfaces.map((i) => [i.name, i]));
    const hasMonitoredFilter = Array.isArray(snap?.monitoredInterfaces) && snap.monitoredInterfaces.length > 0;
    const monitoredSet = new Set(snap?.monitoredInterfaces || []);

    const seenInPoints = new Set();
    const hasTraffic = new Set();
    for (const p of points) {
      const ifaceMap = p?.interfaces;
      if (!ifaceMap || typeof ifaceMap !== 'object') continue;
      for (const [name, stats] of Object.entries(ifaceMap)) {
        seenInPoints.add(name);
        if ((Number(stats?.rxBps) || 0) > 0 || (Number(stats?.txBps) || 0) > 0) {
          hasTraffic.add(name);
        }
      }
    }

    const candidates = new Set();
    if (hasMonitoredFilter) {
      for (const iface of snapIfaces) {
        if (iface.disabled) continue;
        const isMon = iface.monitored !== undefined ? iface.monitored : monitoredSet.has(iface.name);
        if (isMon) candidates.add(iface.name);
      }
      for (const name of seenInPoints) {
        if (monitoredSet.has(name)) {
          const snapInfo = snapIfaceByName.get(name);
          if (!snapInfo || !snapInfo.disabled) candidates.add(name);
        }
      }
    } else {
      for (const iface of snapIfaces) {
        if (!iface.disabled && iface.running) {
          candidates.add(iface.name);
        }
      }
      for (const name of hasTraffic) {
        const snapInfo = snapIfaceByName.get(name);
        if (!snapInfo || !snapInfo.disabled) {
          candidates.add(name);
        }
      }
    }

    if (candidates.size === 0) {
      for (const iface of snapIfaces) {
        if (!iface.disabled) candidates.add(iface.name);
      }
      if (candidates.size === 0) {
        for (const name of seenInPoints) candidates.add(name);
      }
    }

    return Array.from(candidates)
      .sort((a, b) => {
        const infoA = snapIfaceByName.get(a);
        const infoB = snapIfaceByName.get(b);
        const wanDiff = (infoA?.isWan ? 0 : 1) - (infoB?.isWan ? 0 : 1);
        if (wanDiff !== 0) return wanDiff;
        const runDiff = (infoA?.running ? 0 : 1) - (infoB?.running ? 0 : 1);
        if (runDiff !== 0) return runDiff;
        return a.localeCompare(b, undefined, { numeric: true });
      })
      .slice(0, 12);
  }

  function buildIfaceChartDatasets(points, target, snap) {
    if (target !== 'all') {
      return [
        {
          _key: `${target}:rx`,
          label: `${target} ↓ Rx (Bajada)`,
          data: points.map((p) => Number(p.rxBps) || 0),
          borderColor: '#00f2fe',
          backgroundColor: 'rgba(0, 242, 254, 0.14)',
          borderWidth: 2,
          borderDash: [],
          fill: true,
          tension: 0.25,
          pointRadius: 0,
        },
        {
          _key: `${target}:tx`,
          label: `${target} ↑ Tx (Subida)`,
          data: points.map((p) => Number(p.txBps) || 0),
          borderColor: '#8b5cf6',
          backgroundColor: 'rgba(139, 92, 246, 0.12)',
          borderWidth: 2,
          borderDash: [],
          fill: true,
          tension: 0.25,
          pointRadius: 0,
        },
      ];
    }

    const ifaceNames = resolveAllModeInterfaces(points, snap);
    const hasPerIfaceData = points.some((p) => p.interfaces && Object.keys(p.interfaces).length > 0);
    const hasAggregateTraffic = points.some((p) => (Number(p.rxBps) || 0) > 0 || (Number(p.txBps) || 0) > 0);

    if (ifaceNames.length === 0 || (!hasPerIfaceData && hasAggregateTraffic)) {
      return [
        {
          _key: '__total__:rx',
          label: 'Total ↓ Rx (Bajada)',
          data: points.map((p) => Number(p.rxBps) || 0),
          borderColor: '#00f2fe',
          backgroundColor: 'rgba(0, 242, 254, 0.14)',
          borderWidth: 2,
          borderDash: [],
          fill: true,
          tension: 0.25,
          pointRadius: 0,
        },
        {
          _key: '__total__:tx',
          label: 'Total ↑ Tx (Subida)',
          data: points.map((p) => Number(p.txBps) || 0),
          borderColor: '#8b5cf6',
          backgroundColor: 'rgba(139, 92, 246, 0.12)',
          borderWidth: 2,
          borderDash: [],
          fill: true,
          tension: 0.25,
          pointRadius: 0,
        },
      ];
    }

    const datasets = [];
    ifaceNames.forEach((name, idx) => {
      const color = IFACE_CHART_COLORS[idx % IFACE_CHART_COLORS.length];
      datasets.push({
        _key: `${name}:rx`,
        label: `${name} ↓ Rx`,
        data: points.map((p) => Number(p.interfaces?.[name]?.rxBps) || 0),
        borderColor: color,
        backgroundColor: hexToRgba(color, 0.22),
        borderWidth: 2,
        borderDash: [],
        fill: false,
        tension: 0.25,
        pointRadius: 0,
      });
      datasets.push({
        _key: `${name}:tx`,
        label: `${name} ↑ Tx`,
        data: points.map((p) => Number(p.interfaces?.[name]?.txBps) || 0),
        borderColor: color,
        backgroundColor: 'transparent',
        borderWidth: 1.75,
        borderDash: [5, 4],
        fill: false,
        tension: 0.25,
        pointRadius: 0,
      });
    });
    return datasets;
  }

  function renderIfaceHistoryPoints(points) {
    const canvas = document.getElementById('ifaceTrafficHistoryChart');
    if (!canvas || typeof Chart === 'undefined') return;
    const pts = Array.isArray(points) ? points : [];
    lastIfaceHistoryPoints = pts;

    const labels = pts.map((p) => {
      const d = new Date(p.ts);
      return currentIfaceRange === '24h'
        ? d.toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit' })
        : d.toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    });
    const nextDatasets = buildIfaceChartDatasets(pts, currentIfaceTarget, latestSnapshot);

    if (!ifaceHistoryChart) {
      ifaceHistoryChart = new Chart(canvas.getContext('2d'), {
        type: 'line',
        data: {
          labels,
          datasets: nextDatasets,
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          interaction: { mode: 'index', intersect: false },
          scales: {
            y: {
              beginAtZero: true,
              grid: { color: 'rgba(255,255,255,0.06)' },
              ticks: {
                color: '#9ca3af',
                callback: (val) => formatBps(val),
              },
            },
            x: {
              grid: { display: false },
              ticks: { color: '#9ca3af', maxTicksLimit: 10 },
            },
          },
          plugins: {
            legend: {
              position: 'top',
              labels: { color: '#cbd5e1', boxWidth: 16, boxHeight: 6, padding: 10, font: { size: 11 } },
            },
            tooltip: {
              itemSort: (a, b) => (b.parsed?.y || 0) - (a.parsed?.y || 0),
              callbacks: {
                label: (ctx) => `${ctx.dataset.label}: ${formatBps(ctx.parsed.y)}`,
              },
            },
          },
        },
      });
    } else {
      const sameTarget = lastRenderedTarget === currentIfaceTarget;
      const prevDatasets = ifaceHistoryChart.data.datasets || [];
      const keysMatch = sameTarget &&
        prevDatasets.length === nextDatasets.length &&
        prevDatasets.every((ds, idx) => ds._key === nextDatasets[idx]._key);

      if (keysMatch) {
        ifaceHistoryChart.data.labels = labels;
        nextDatasets.forEach((ds, idx) => {
          prevDatasets[idx].data = ds.data;
          prevDatasets[idx].label = ds.label;
          prevDatasets[idx].borderColor = ds.borderColor;
          prevDatasets[idx].backgroundColor = ds.backgroundColor;
          prevDatasets[idx].borderDash = ds.borderDash;
          prevDatasets[idx].fill = ds.fill;
        });
      } else {
        if (sameTarget) {
          const hiddenKeys = new Set();
          prevDatasets.forEach((ds, idx) => {
            if (!ifaceHistoryChart.isDatasetVisible(idx) && ds._key) {
              hiddenKeys.add(ds._key);
            }
          });
          nextDatasets.forEach((ds) => {
            if (hiddenKeys.has(ds._key)) ds.hidden = true;
          });
        }
        ifaceHistoryChart.data.labels = labels;
        ifaceHistoryChart.data.datasets = nextDatasets;
      }
      ifaceHistoryChart.update('none');
    }
    lastRenderedTarget = currentIfaceTarget;
  }

  async function refreshIfaceHistoryChart(forceFetch = false) {
    const monitoredSignature = JSON.stringify(latestSnapshot?.monitoredInterfaces || []);
    const monitoredChanged = monitoredSignature !== lastMonitoredSignature;
    if (monitoredChanged) {
      lastMonitoredSignature = monitoredSignature;
    }

    if (currentIfaceRange === '15m' && !forceFetch && Array.isArray(latestSnapshot?.recentMetrics) && latestSnapshot.recentMetrics.length >= 2) {
      const pts = latestSnapshot.recentMetrics.map((m) => {
        const ifaceStats = currentIfaceTarget !== 'all' ? (m.interfaces?.[currentIfaceTarget] || { rxBps: 0, txBps: 0 }) : null;
        return {
          ts: m.ts,
          rxBps: ifaceStats ? (ifaceStats.rxBps || 0) : (m.totalRxBps || 0),
          txBps: ifaceStats ? (ifaceStats.txBps || 0) : (m.totalTxBps || 0),
          interfaces: m.interfaces && typeof m.interfaces === 'object' ? m.interfaces : {},
        };
      });
      renderIfaceHistoryPoints(pts);
      return;
    }

    const now = Date.now();
    if (!forceFetch && now - lastHistoryFetchAt < 15000) {
      if (monitoredChanged && lastIfaceHistoryPoints.length > 0) {
        renderIfaceHistoryPoints(lastIfaceHistoryPoints);
      }
      return;
    }
    lastHistoryFetchAt = now;
    const reqSeq = ++historyFetchSeq;

    try {
      const rid = typeof bridge.getActiveRouterId === 'function' ? bridge.getActiveRouterId() : 'default';
      const params = new URLSearchParams({ range: currentIfaceRange, iface: currentIfaceTarget, routerId: rid });
      const res = await fetch(`/api/mikrotik/metrics-history?${params.toString()}`, { credentials: 'same-origin' });
      if (!res.ok || reqSeq !== historyFetchSeq) return;
      const data = await res.json();
      if (reqSeq !== historyFetchSeq) return;
      if (data.success && Array.isArray(data.points)) {
        renderIfaceHistoryPoints(data.points);
      }
    } catch (_) {}
  }

  // =========================================================================
  // 3. TABLA DE CONEXIONES ACTIVAS EN VIVO
  // =========================================================================
  function renderLiveConnections(snap) {
    const tbody = document.getElementById('liveConnectionsBody');
    const countEl = document.getElementById('liveConnCount');
    if (!tbody) return;

    const conns = Array.isArray(snap?.connections) ? snap.connections : [];
    const q = String(document.getElementById('liveConnSearch')?.value || '').trim().toLowerCase();
    const dir = String(document.getElementById('liveConnDir')?.value || 'all');
    const proto = String(document.getElementById('liveConnProto')?.value || 'all');

    const resolveName = (ip) => {
      if (typeof bridge.resolveDeviceInfo === 'function') {
        const info = bridge.resolveDeviceInfo(ip);
        if (info && info.isLocal && info.displayName !== ip) {
          return `${info.iconEmoji} ${info.displayName} (${ip})`;
        }
      }
      return ip;
    };

    const filtered = conns.filter((c) => {
      if (dir !== 'all' && c.flowDirection !== dir) return false;
      if (proto !== 'all' && String(c.protocol || '').toLowerCase() !== proto) return false;
      if (q) {
        const srcName = resolveName(c.srcIp).toLowerCase();
        const dstName = resolveName(c.dstIp).toLowerCase();
        const hay = `${srcName} ${dstName} ${c.srcPort} ${c.dstPort} ${c.protocol} ${c.tcpState}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const shown = filtered.slice(0, 100);
    if (countEl) {
      countEl.textContent = `Mostrando ${shown.length} de ${filtered.length} conexiones`;
    }

    if (!shown.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted">No hay conexiones activas que coincidan con el filtro</td></tr>';
      return;
    }

    const dirBadge = (d) => {
      if (d === 'inbound') return '<span class="dir-pill inbound">⬇️ Entrante</span>';
      if (d === 'outbound') return '<span class="dir-pill outbound">⬆️ Saliente</span>';
      return '<span class="dir-pill lateral">↔️ Lateral</span>';
    };

    const formatEndpoint = (ip, port) => {
      const info = typeof bridge.resolveDeviceInfo === 'function' ? bridge.resolveDeviceInfo(ip) : null;
      const portStr = port ? `:${esc(port)}` : '';
      if (info && info.isLocal) {
        const label = info.isAliased || info.displayName !== ip ? `${info.iconEmoji} ${esc(info.displayName)}` : `${info.iconEmoji} ${esc(ip)}`;
        return `<button type="button" class="inline-ip-chip" data-open-device="${esc(ip)}">${label}${portStr}</button>`;
      }
      return `<span class="mono">${esc(ip)}${portStr}</span>`;
    };

    tbody.innerHTML = shown.map((c) => `
      <tr>
        <td>${dirBadge(c.flowDirection)}</td>
        <td><span class="badge badge-info">${esc((c.protocol || '').toUpperCase())}</span></td>
        <td>${formatEndpoint(c.srcIp, c.srcPort)}</td>
        <td>${formatEndpoint(c.dstIp, c.dstPort)}</td>
        <td class="mono">${formatBytes(c.totalBytes)}</td>
        <td class="muted">${esc(c.tcpState || '-')}</td>
      </tr>
    `).join('');
  }

  // =========================================================================
  // 4. SUBPESTANA NAT & VPN
  // =========================================================================
  function renderSecurityTab(snap) {
    if (!snap) return;

    // 1. NAT Port-Forwarding
    const natBody = document.getElementById('natPortForwardBody');
    const natCount = document.getElementById('natForwardCount');
    const natRules = Array.isArray(snap.firewallNat) ? snap.firewallNat : [];
    const forwards = natRules.filter((r) => r.isPortForward || r.chain === 'dstnat');
    if (natCount) natCount.textContent = `${forwards.length} reglas`;
    if (natBody) {
      natBody.innerHTML = forwards.length
        ? forwards.map((r) => `
          <tr${r.disabled ? ' class="is-dimmed"' : ''}>
            <td>${r.disabled ? '⏸️ Deshab.' : '🟢 Activa'}</td>
            <td><span class="badge badge-info">${esc((r.protocol || 'any').toUpperCase())}</span></td>
            <td class="mono">${esc(r.dstPort || '--')}</td>
            <td class="mono"><strong>${esc(r.toAddresses || '--')}</strong>${r.toPorts ? ':' + esc(r.toPorts) : ''}</td>
            <td>${esc(r.inInterface || 'any')}</td>
            <td class="mono">${(r.packets || 0).toLocaleString()} / ${formatBytes(r.bytes)}</td>
            <td class="muted">${esc(r.comment || '-')}</td>
          </tr>
        `).join('')
        : '<tr><td colspan="7" class="muted">Sin reglas de Port-Forwarding (dstnat) detectadas</td></tr>';
    }

    // 2. VPN Tables (WireGuard, PPP, IPsec)
    const wgBody = document.getElementById('vpnWireguardBody');
    if (wgBody) {
      const peers = Array.isArray(snap.wireguardPeers) ? snap.wireguardPeers : [];
      wgBody.innerHTML = peers.length
        ? peers.map((p) => `<tr>
          <td><strong>${esc(p.name || p.comment || p.allowedAddress || 'Peer')}</strong><div class="muted mono mv-text-2xs">${esc(p.interface)}</div></td>
          <td>${p.disabled ? '⏸️ Deshab.' : p.active ? '🟢 Activo' : '⚪ En espera'}</td>
          <td class="mono">${esc(p.endpointAddress || '--')}</td>
          <td class="mono">${esc(p.lastHandshake || 'nunca')}</td>
          <td class="mono">${formatBytes(p.rxBytes)} / ${formatBytes(p.txBytes)}</td>
        </tr>`).join('')
        : '<tr><td colspan="5" class="muted">Sin peers WireGuard</td></tr>';
    }

    const pppBody = document.getElementById('vpnPppBody');
    if (pppBody) {
      const ppp = Array.isArray(snap.pppActive) ? snap.pppActive : [];
      pppBody.innerHTML = ppp.length
        ? ppp.map((p) => `<tr>
          <td><strong>${esc(p.name)}</strong></td>
          <td><span class="badge badge-info">${esc(p.service || 'ppp')}</span></td>
          <td class="mono">${esc(p.address || '--')}<div class="muted mv-text-2xs">${esc(p.callerId)}</div></td>
          <td class="mono">${esc(p.uptime || '--')}</td>
        </tr>`).join('')
        : '<tr><td colspan="4" class="muted">Sin sesiones PPP activas</td></tr>';
    }

    const ipsecBody = document.getElementById('vpnIpsecBody');
    if (ipsecBody) {
      const ipsec = Array.isArray(snap.ipsecPeers) ? snap.ipsecPeers : [];
      ipsecBody.innerHTML = ipsec.length
        ? ipsec.map((p) => `<tr>
          <td class="mono"><strong>${esc(p.remoteAddress)}</strong></td>
          <td>${esc(p.state || 'established')}</td>
          <td class="mono">${esc(p.uptime || '--')}</td>
          <td class="mono">${formatBytes(p.rxBytes)} / ${formatBytes(p.txBytes)}</td>
        </tr>`).join('')
        : '<tr><td colspan="4" class="muted">Sin túneles IPsec activos</td></tr>';
    }

    const eoipBody = document.getElementById('vpnEoipBody');
    const eoipCount = document.getElementById('vpnEoipCount');
    const eoipTunnels = Array.isArray(snap.eoipTunnels) ? snap.eoipTunnels : [];
    if (eoipCount) eoipCount.textContent = `${eoipTunnels.length} ${eoipTunnels.length === 1 ? 'túnel' : 'túneles'}`;
    if (eoipBody) {
      eoipBody.innerHTML = eoipTunnels.length
        ? eoipTunnels.map((t) => {
          const statusLabel = t.disabled ? '⏸️ Deshab.' : t.running ? '🟢 Activo' : '🔴 Caído';
          const idBadge = t.tunnelId !== null && t.tunnelId !== undefined ? ` <span class="badge badge-info">ID ${esc(t.tunnelId)}</span>` : '';
          const routerChip = t.sourceRouterName ? `<span class="router-chip">${esc(t.sourceRouterName)}</span>` : '';
          const ipsecLabel = t.hasIpsec ? '🔒 IPsec' : 'Sin IPsec';
          const keepaliveStr = t.keepalive ? ` · ${esc(t.keepalive)}` : '';
          const downsStr = t.linkDowns > 0 ? ` <span class="metric-warn-cell">(${t.linkDowns} caídas)</span>` : '';
          return `<tr${t.disabled ? ' class="is-dimmed"' : ''}>
            <td>
              <strong>${esc(t.name || 'eoip')}</strong>${idBadge}${routerChip}
              ${t.comment ? `<div class="muted mv-text-2xs">${esc(t.comment)}</div>` : ''}
            </td>
            <td>${statusLabel}</td>
            <td class="mono">
              ${esc(t.remoteAddress || '--')}
              ${t.localAddress ? `<div class="muted mv-text-2xs">Local: ${esc(t.localAddress)}</div>` : ''}
            </td>
            <td>${ipsecLabel}<span class="muted mv-text-xs">${keepaliveStr}</span></td>
            <td class="mono">${formatBps(t.rxBps)} / ${formatBps(t.txBps)}</td>
            <td class="mono">${formatBytes(t.rxBytes)} / ${formatBytes(t.txBytes)}${downsStr}</td>
          </tr>`;
        }).join('')
        : '<tr><td colspan="6" class="muted">Sin túneles EoIP configurados</td></tr>';
    }
  }

  // =========================================================================
  // 6. SUBPESTANA WI-FI, DHCP POOLS, QUEUES, RUTAS Y DNS
  // =========================================================================
  function renderRssiBars(signal) {
    if (signal === null || signal === undefined || Number.isNaN(Number(signal))) {
      return '<span class="muted">--</span>';
    }
    const dbm = Number(signal);
    const bars = dbm >= -60 ? 4 : dbm >= -72 ? 3 : dbm >= -82 ? 2 : 1;
    const cls = dbm >= -60 ? 'sig-excellent' : dbm >= -72 ? 'sig-good' : dbm >= -82 ? 'sig-mid' : 'sig-weak';
    const barsHtml = [1, 2, 3, 4].map((idx) => `<span class="rssi-b b${idx} ${idx <= bars ? 'on' : ''}"></span>`).join('');
    return `<span class="rssi-wrap ${cls}"><span class="rssi-bars">${barsHtml}</span> <strong class="mono">${dbm} dBm</strong></span>`;
  }

  function renderNetworkServicesTab(snap) {
    if (!snap) return;

    // 1. Wi-Fi Clients
    const wifiBody = document.getElementById('wifiClientsBody');
    const wifiCount = document.getElementById('wifiClientsCount');
    const wifiClients = Array.isArray(snap.wirelessClients) ? snap.wirelessClients : [];
    if (wifiCount) wifiCount.textContent = `${wifiClients.length} clientes`;
    if (wifiBody) {
      const devByMac = new Map();
      for (const d of snap.devices || []) {
        if (d.mac) devByMac.set(d.mac.toUpperCase(), d);
      }
      wifiBody.innerHTML = wifiClients.length
        ? wifiClients.map((w) => {
          const matchedDev = devByMac.get(w.mac);
          const info = typeof bridge.resolveDeviceInfo === 'function'
            ? bridge.resolveDeviceInfo(matchedDev?.ip || '', w.mac)
            : { displayName: matchedDev?.hostname || w.mac, iconEmoji: '📶' };
          return `<tr>
            <td>
              ${matchedDev ? `<button type="button" class="inline-ip-chip" data-open-device="${esc(matchedDev.ip)}">${info.iconEmoji} ${esc(info.displayName)}</button>` : `<span>${info.iconEmoji} ${esc(info.displayName)}</span>`}
              <div class="muted mono mv-text-2xs">${esc(w.mac)}${matchedDev?.ip ? ' · ' + esc(matchedDev.ip) : ''}</div>
            </td>
            <td><strong>${esc(w.ssid || w.interface || '--')}</strong><div class="muted mv-text-xs-alt">${esc(w.interface)}</div></td>
            <td>${renderRssiBars(w.signal)}</td>
            <td class="mono">${esc(w.txRate || '--')} / ${esc(w.rxRate || '--')}</td>
            <td class="muted">${esc(w.band || '--')}</td>
            <td class="mono">${esc(w.uptime || '--')}</td>
          </tr>`;
        }).join('')
        : '<tr><td colspan="6" class="muted">Sin clientes Wi-Fi conectados o router sin radio</td></tr>';
    }

    // 2. DHCP Pools & static/dynamic summary
    const poolsEl = document.getElementById('dhcpPoolsList');
    const dhcpStatsEl = document.getElementById('dhcpLeaseStats');
    const devs = Array.isArray(snap.devices) ? snap.devices : [];
    const staticCount = devs.filter((d) => d.dhcpServer && d.dhcpDynamic === false).length;
    const dynCount = devs.filter((d) => d.dhcpServer && d.dhcpDynamic === true).length;
    if (dhcpStatsEl) dhcpStatsEl.textContent = `${staticCount} estáticos · ${dynCount} dinámicos`;

    if (poolsEl) {
      const pools = Array.isArray(snap.ipPools) ? snap.ipPools : [];
      poolsEl.innerHTML = pools.length
        ? pools.map((p) => {
          const pctClass = levelClass(p.usedPct);
          return `<div class="pool-row">
            <div class="api-list-item mv-mb-4">
              <span><strong>${esc(p.name)}</strong> <span class="muted mono mv-text-xs">(${esc(p.ranges)})</span></span>
              <strong class="mono">${p.usedIps} / ${p.totalIps || '?'} (${p.usedPct}%)</strong>
            </div>
            <div class="health-bar-track"><div class="health-bar-fill ${pctClass}" data-pct="${p.usedPct}"></div></div>
          </div>`;
        }).join('')
        : '<div class="muted">Sin pools IP configurados</div>';
      applyDynamicWidths(poolsEl);
    }

    // 3. Simple Queues
    const queuesEl = document.getElementById('simpleQueuesList');
    if (queuesEl) {
      const queues = Array.isArray(snap.simpleQueues) ? snap.simpleQueues : [];
      queuesEl.innerHTML = queues.length
        ? queues.slice(0, 20).map((q) => {
          const dlPct = q.maxDownloadBps > 0 ? Math.min(100, Math.round((q.downloadBps / q.maxDownloadBps) * 100)) : 0;
          const ulPct = q.maxUploadBps > 0 ? Math.min(100, Math.round((q.uploadBps / q.maxUploadBps) * 100)) : 0;
          const peakPct = Math.max(dlPct, ulPct);
          return `<div class="pool-row${q.disabled ? ' is-dimmed-strong' : ''}">
            <div class="api-list-item mv-mb-4">
              <span><strong>${esc(q.name)}</strong> <span class="muted mono mv-text-xs-alt">${esc(q.target)}</span></span>
              <span class="mono mv-text-sm">↓ ${formatBps(q.downloadBps)} / ↑ ${formatBps(q.uploadBps)} <span class="muted">(límite ${esc(q.maxLimitRaw)})</span></span>
            </div>
            <div class="health-bar-track"><div class="health-bar-fill ${levelClass(peakPct)}" data-pct="${peakPct}"></div></div>
          </div>`;
        }).join('')
        : '<div class="muted">Sin Simple Queues configuradas</div>';
      applyDynamicWidths(queuesEl);
    }

    // 4. IP Routes
    const routesBody = document.getElementById('ipRoutesBody');
    if (routesBody) {
      const routes = Array.isArray(snap.routes) ? snap.routes : [];
      routesBody.innerHTML = routes.length
        ? routes.slice(0, 35).map((r) => {
          const isDef = r.dstAddress === '0.0.0.0/0';
          return `<tr${r.disabled ? ' class="is-dimmed-strong"' : ''}>
            <td class="mono"><strong>${esc(r.dstAddress)}</strong>${isDef ? ' <span class="tab-badge">WAN</span>' : ''}</td>
            <td class="mono">${esc(r.gateway || '--')}</td>
            <td class="mono">${r.distance}</td>
            <td>${r.disabled ? '⏸️ Deshab.' : r.active ? '🟢 Activa' : '⚪ Backup / Inactiva'}</td>
          </tr>`;
        }).join('')
        : '<tr><td colspan="4" class="muted">Sin rutas disponibles</td></tr>';
    }

    // 5. DNS Top Domains
    const dnsList = document.getElementById('dnsCacheList');
    if (dnsList) {
      const q = String(document.getElementById('dnsCacheSearch')?.value || '').trim().toLowerCase();
      const domains = (Array.isArray(snap.dnsTopDomains) ? snap.dnsTopDomains : [])
        .filter((d) => !q || d.name.includes(q) || (d.data || '').toLowerCase().includes(q));
      dnsList.innerHTML = domains.length
        ? domains.map((d) => `
          <div class="api-list-item">
            <span class="mono mv-text-md mv-break-all">${esc(d.name)} <span class="muted">(${esc(d.type)})</span></span>
            <strong class="mono mv-text-sm">${d.count > 1 ? d.count + 'x' : esc(d.data || d.ttl || '-')}</strong>
          </div>
        `).join('')
        : '<div class="muted">Sin dominios en caché DNS que coincidan</div>';
    }
  }

  // =========================================================================
  // ORQUESTADOR E INICIALIZACION DE LISTENERS
  // =========================================================================
  function renderAllVisualizations(snap) {
    latestSnapshot = snap || latestSnapshot;
    if (!latestSnapshot) return;
    renderRouterHealthVisuals(latestSnapshot);
    updateIfaceChartSelector(latestSnapshot);
    refreshIfaceHistoryChart(false);
    renderLiveConnections(latestSnapshot);
    renderSecurityTab(latestSnapshot);
    renderNetworkServicesTab(latestSnapshot);
  }

  function initVisualizationsInner() {
    document.getElementById('apiRouterWanChanges')?.addEventListener('click', openWanHistoryPanel);
    document.getElementById('apiRouterWireguardBadge')?.addEventListener('click', openWireguardSidePanel);
    document.getElementById('apiRouterBlacklistBadge')?.addEventListener('click', openBlacklistSidePanel);

    // Conexiones en vivo
    ['liveConnSearch', 'liveConnDir', 'liveConnProto'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener(id === 'liveConnSearch' ? 'input' : 'change', () => renderLiveConnections(latestSnapshot));
    });

    // Delegar clic en botones [data-open-device]
    document.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-open-device]');
      if (!btn) return;
      const ip = btn.getAttribute('data-open-device');
      if (ip && typeof bridge.openDeviceByIp === 'function') {
        bridge.openDeviceByIp(ip);
      }
    });

    // Selector de interfaz y rango de grafica historica
    document.getElementById('ifaceChartSelect')?.addEventListener('change', (e) => {
      currentIfaceTarget = e.target.value || 'all';
      refreshIfaceHistoryChart(true);
    });
    document.getElementById('ifaceChartRanges')?.addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-range]');
      if (!btn) return;
      document.querySelectorAll('#ifaceChartRanges button[data-range]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      currentIfaceRange = btn.getAttribute('data-range') || '15m';
      refreshIfaceHistoryChart(true);
    });

    // Filtro en DNS
    document.getElementById('dnsCacheSearch')?.addEventListener('input', () => renderNetworkServicesTab(latestSnapshot));

    // Al cambiar de subpestaña en Trafico & Interfaces, re-renderizar por si Chart.js necesita redimensionar
    document.querySelectorAll('.api-subtab').forEach((btn) => {
      btn.addEventListener('click', () => {
        setTimeout(() => {
          if (ifaceHistoryChart) ifaceHistoryChart.resize();
          if (latestSnapshot) renderAllVisualizations(latestSnapshot);
        }, 60);
      });
    });

    bridge.onVisualizationsUpdate = renderAllVisualizations;
    bridge.refreshMetricsHistory = (force = true) => refreshIfaceHistoryChart(force);
    const healthPanel = document.getElementById('apiRouterHealthPanel');
    if (healthPanel) {
      healthPanel.addEventListener('toggle', () => {
        if (healthPanel.open && latestSnapshot) {
          requestAnimationFrame(() => renderRouterHealthVisuals(latestSnapshot));
        }
      });
    }
    let sparkResizeTimer = null;
    window.addEventListener('resize', () => {
      clearTimeout(sparkResizeTimer);
      sparkResizeTimer = setTimeout(() => {
        if (latestSnapshot) renderRouterHealthVisuals(latestSnapshot);
      }, 120);
    });
    if (sharedState.mikrotikSnapshot) {
      renderAllVisualizations(sharedState.mikrotikSnapshot);
    }
  }

  initVisualizationsInner();
}
