// Chart.js visualizations for MikroVigia OVPN (CSP-safe, uses local vendor/chart.umd.min.js)

import { formatBps } from './utils.js';

let timelineChart = null;
let statusDonutChart = null;

function getChartConstructor() {
  return typeof globalThis.Chart === 'function' ? globalThis.Chart : null;
}

export function initCharts() {
  const ChartCtor = getChartConstructor();
  if (!ChartCtor) return;

  const timelineCanvas = document.getElementById('ovpnTimelineChart');
  if (timelineCanvas && !timelineChart) {
    timelineChart = new ChartCtor(timelineCanvas.getContext('2d'), {
      type: 'line',
      data: {
        labels: [],
        datasets: [
          {
            label: 'En Línea',
            data: [],
            borderColor: '#10b981',
            backgroundColor: 'rgba(16, 185, 129, 0.14)',
            fill: true,
            tension: 0.3,
            yAxisID: 'yCount',
            pointRadius: 2,
          },
          {
            label: 'Fuera de Línea',
            data: [],
            borderColor: '#ef4444',
            backgroundColor: 'rgba(239, 68, 68, 0.08)',
            fill: false,
            tension: 0.3,
            yAxisID: 'yCount',
            pointRadius: 2,
          },
          {
            label: 'Tráfico OVPN (Mbps)',
            data: [],
            borderColor: '#00f2fe',
            backgroundColor: 'rgba(0, 242, 254, 0.1)',
            borderDash: [4, 3],
            fill: false,
            tension: 0.3,
            yAxisID: 'yMbps',
            pointRadius: 1,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        plugins: {
          legend: {
            labels: { color: '#cbd5e1', boxWidth: 12, font: { size: 11 } },
          },
          tooltip: {
            callbacks: {
              label(ctx) {
                if (ctx.datasetIndex === 2) {
                  return `${ctx.dataset.label}: ${formatBps((ctx.parsed.y || 0) * 1e6)}`;
                }
                return `${ctx.dataset.label}: ${ctx.parsed.y}`;
              },
            },
          },
        },
        scales: {
          x: {
            ticks: { color: '#9ca3af', maxTicksLimit: 8, font: { size: 10 } },
            grid: { color: 'rgba(255,255,255,0.05)' },
          },
          yCount: {
            type: 'linear',
            position: 'left',
            beginAtZero: true,
            ticks: { color: '#9ca3af', precision: 0, font: { size: 10 } },
            grid: { color: 'rgba(255,255,255,0.06)' },
          },
          yMbps: {
            type: 'linear',
            position: 'right',
            beginAtZero: true,
            ticks: {
              color: '#38bdf8',
              font: { size: 10 },
              callback: (v) => `${v} M`,
            },
            grid: { drawOnChartArea: false },
          },
        },
      },
    });
  }

  const donutCanvas = document.getElementById('ovpnStatusDonutChart');
  if (donutCanvas && !statusDonutChart) {
    statusDonutChart = new ChartCtor(donutCanvas.getContext('2d'), {
      type: 'doughnut',
      data: {
        labels: ['En Línea', 'Offline <24h', 'Offline 1-7d', 'Offline >7d', 'Nunca conectado', 'Deshabilitadas'],
        datasets: [
          {
            data: [0, 0, 0, 0, 0, 0],
            backgroundColor: [
              '#10b981',
              '#f59e0b',
              '#fb7185',
              '#ef4444',
              '#8b5cf6',
              '#4b5563',
            ],
            borderColor: '#11192b',
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '62%',
        plugins: {
          legend: {
            position: 'right',
            labels: { color: '#cbd5e1', boxWidth: 11, font: { size: 11 }, padding: 10 },
          },
        },
      },
    });
  }
}

export function updateCharts(metricsPoints = [], summary = null) {
  initCharts();

  if (timelineChart) {
    const pts = Array.isArray(metricsPoints) ? metricsPoints : [];
    timelineChart.data.labels = pts.map((p) => {
      const dt = new Date(p.ts || Date.now());
      return dt.toLocaleTimeString('es-ES', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    });
    timelineChart.data.datasets[0].data = pts.map((p) => p.online || 0);
    timelineChart.data.datasets[1].data = pts.map((p) => p.offline || 0);
    timelineChart.data.datasets[2].data = pts.map((p) => Math.round((((p.totalRxBps || 0) + (p.totalTxBps || 0)) / 1e6) * 100) / 100);
    timelineChart.update('none');
  }

  if (statusDonutChart && summary) {
    const b = summary.inactivityBuckets || {};
    const over7d = (b.days7to30 || 0) + (b.over30d || 0);
    statusDonutChart.data.datasets[0].data = [
      summary.online || 0,
      b.under24h || 0,
      b.days1to7 || 0,
      over7d,
      b.never || 0,
      summary.disabled || 0,
    ];
    statusDonutChart.update('none');
  }
}
