// Shared frontend utilities, ES Module event bus, and API fetch helper

const listeners = new Map();

export const eventBus = {
  on(event, handler) {
    if (typeof handler !== 'function') return () => {};
    if (!listeners.has(event)) listeners.set(event, new Set());
    listeners.get(event).add(handler);
    return () => eventBus.off(event, handler);
  },
  off(event, handler) {
    const set = listeners.get(event);
    if (set) set.delete(handler);
  },
  emit(event, payload) {
    const set = listeners.get(event);
    if (!set) return;
    for (const fn of set) {
      try {
        fn(payload);
      } catch (err) {
        console.error(`[eventBus:${event}]`, err);
      }
    }
  },
};

export function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n === 0) return '0 B';
  if (n < 1024) return `${n} B`;
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(k)), sizes.length - 1);
  return `${(n / Math.pow(k, i)).toFixed(i >= 2 ? 2 : 1)} ${sizes[i]}`;
}

export function formatBps(bps) {
  const n = Number(bps) || 0;
  if (n <= 0) return '0 bps';
  const units = ['bps', 'Kbps', 'Mbps', 'Gbps'];
  let idx = 0;
  let val = n;
  while (val >= 1000 && idx < units.length - 1) {
    val /= 1000;
    idx += 1;
  }
  return `${val.toFixed(val >= 100 || idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function formatDurationSeconds(sec) {
  if (sec === null || sec === undefined || !Number.isFinite(Number(sec))) return '--';
  const total = Math.max(0, Math.round(Number(sec)));
  const d = Math.floor(total / 86400);
  const h = Math.floor((total % 86400) / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export function formatRelativeTime(isoStr, nowMs = Date.now()) {
  if (!isoStr) return 'Nunca conectado';
  const ts = Date.parse(isoStr);
  if (!Number.isFinite(ts)) return 'Nunca conectado';
  const diffSec = Math.max(0, Math.round((nowMs - ts) / 1000));
  if (diffSec < 60) return `hace ${diffSec}s`;
  const min = Math.floor(diffSec / 60);
  if (min < 60) return `hace ${min} min`;
  const hrs = Math.floor(min / 60);
  if (hrs < 24) return `hace ${hrs}h ${min % 60}m`;
  const days = Math.floor(hrs / 24);
  if (days < 30) return `hace ${days} día${days === 1 ? '' : 's'}`;
  const months = Math.floor(days / 30);
  return `hace ${months} mes${months === 1 ? '' : 'es'}`;
}

export function formatDateTime(isoStr) {
  if (!isoStr) return 'Nunca';
  const dt = new Date(isoStr);
  if (!Number.isFinite(dt.getTime())) return 'Nunca';
  return dt.toLocaleString('es-ES', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

let toastContainer = null;

export function showToast(message, type = 'info', durationMs = 4000) {
  if (typeof document === 'undefined') return;
  if (!toastContainer) {
    toastContainer = document.createElement('div');
    toastContainer.className = 'mv-toast-container';
    toastContainer.setAttribute('aria-live', 'polite');
    document.body.appendChild(toastContainer);
  }
  const toast = document.createElement('div');
  toast.className = `mv-toast mv-toast-${type}`;
  toast.textContent = String(message || '');
  toastContainer.appendChild(toast);
  setTimeout(() => {
    toast.classList.add('mv-toast-hide');
    setTimeout(() => toast.remove(), 250);
  }, durationMs);
}

export async function apiFetch(url, options = {}) {
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...options,
    headers: {
      ...(options.headers || {}),
    },
  });
  if (res.status === 401) {
    eventBus.emit('auth:unauthorized');
  }
  return res;
}

export function applyDynamicWidths(root = document) {
  if (!root || typeof root.querySelectorAll !== 'function') return;
  root.querySelectorAll('[data-pct]').forEach((el) => {
    const raw = Number(el.getAttribute('data-pct'));
    const pct = Number.isFinite(raw) ? Math.max(0, Math.min(100, raw)) : 0;
    el.style.width = `${pct}%`;
  });
}
