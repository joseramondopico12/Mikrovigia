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
  if (n <= 0) return '0 B';
  if (n < 1024) return `${Math.round(n)} B`;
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
  if (idx === 0) return `${Math.round(val)} bps`;
  return `${val.toFixed(val >= 100 ? 1 : 2)} ${units[idx]}`;
}

export function isPrivateIp(ip) {
  if (!ip || typeof ip !== 'string') return false;
  const clean = ip.split('/')[0].split(':')[0].trim();
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(clean)) return false;
  const parts = clean.split('.').map(Number);
  if (parts.some((n) => n < 0 || n > 255)) return false;
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224
  );
}

export function isValidIpv4OrCidr(value) {
  if (typeof value !== 'string') return false;
  const clean = value.trim();
  const [ipPart, prefixPart] = clean.split('/');
  if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ipPart)) return false;
  const octets = ipPart.split('.').map(Number);
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  if (prefixPart !== undefined) {
    if (!/^\d{1,2}$/.test(prefixPart)) return false;
    const prefix = Number(prefixPart);
    if (prefix < 0 || prefix > 32) return false;
  }
  return true;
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

export async function copyToClipboard(text, successMessage = 'Copiado al portapapeles.') {
  const value = String(text ?? '');
  try {
    if (!navigator?.clipboard?.writeText) {
      throw new Error('Portapapeles no disponible en este contexto.');
    }
    await navigator.clipboard.writeText(value);
    if (successMessage) showToast(successMessage, 'success');
    return true;
  } catch (err) {
    showToast(`No se pudo copiar al portapapeles: ${err?.message || 'permiso denegado'}`, 'error');
    return false;
  }
}

export function showConfirmModal({
  title = 'Confirmar acción',
  message = '',
  confirmLabel = 'Confirmar',
  cancelLabel = 'Cancelar',
  danger = true,
} = {}) {
  if (typeof document === 'undefined') return Promise.resolve(false);
  const modal = document.getElementById('confirmModal');
  const titleEl = document.getElementById('confirmModalTitle');
  const msgEl = document.getElementById('confirmModalMessage');
  const okBtn = document.getElementById('btnConfirmOk');
  const cancelBtn = document.getElementById('btnConfirmCancel');
  const closeBtn = document.getElementById('btnConfirmClose');
  if (!modal || !okBtn || !cancelBtn) return Promise.resolve(false);

  if (titleEl) titleEl.textContent = title;
  if (msgEl) msgEl.textContent = message;
  okBtn.textContent = confirmLabel;
  cancelBtn.textContent = cancelLabel;
  okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';

  return new Promise((resolve) => {
    let settled = false;
    const prevFocus = document.activeElement;

    const cleanup = (result) => {
      if (settled) return;
      settled = true;
      modal.classList.remove('active');
      okBtn.removeEventListener('click', onConfirm);
      cancelBtn.removeEventListener('click', onCancel);
      closeBtn?.removeEventListener('click', onCancel);
      modal.removeEventListener('click', onBackdrop);
      document.removeEventListener('keydown', onKeyDown, true);
      if (prevFocus && typeof prevFocus.focus === 'function') {
        try { prevFocus.focus(); } catch (_) {}
      }
      resolve(result);
    };

    const onConfirm = () => cleanup(true);
    const onCancel = () => cleanup(false);
    const onBackdrop = (e) => {
      if (e.target === modal) cleanup(false);
    };
    const onKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        cleanup(false);
      }
    };

    okBtn.addEventListener('click', onConfirm);
    cancelBtn.addEventListener('click', onCancel);
    closeBtn?.addEventListener('click', onCancel);
    modal.addEventListener('click', onBackdrop);
    document.addEventListener('keydown', onKeyDown, true);
    modal.classList.add('active');
    okBtn.focus();
  });
}
