import {
  escapeHtml as escapeHtmlSafe,
  apiFetch,
  showToast,
  copyToClipboard,
  showConfirmModal,
} from './utils.js';
import { bridge } from './state.js';

export function sanitizeCsvCell(val) {
  let s = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return s.replace(/"/g, '""');
}

export function initModals({
  loadSettings,
  getAppSettings,
  setAppSettings,
  placeHomeMarker,
  getHomeCoordsArray,
  refreshAllViews,
  getScopedLogs,
  formatTimestamp,
}) {
  const btnSettings = document.getElementById('btnSettings');
  const btnAlias = document.getElementById('btnAlias');
  const btnHistory = document.getElementById('btnHistory');
  const btnExportCsv = document.getElementById('btnExportCsv');
  const btnTokensOpen = document.getElementById('btnTokensOpen');
  const tokensModal = document.getElementById('tokensModal');

  // Ajustes
  const settingsModal = document.getElementById('settingsModal');
  const inputHomeLabel = document.getElementById('inputHomeLabel');
  const inputHomeLat = document.getElementById('inputHomeLat');
  const inputHomeLng = document.getElementById('inputHomeLng');
  const btnSaveSettings = document.getElementById('btnSaveSettings');

  btnSettings?.addEventListener('click', async () => {
    await loadSettings();
    const settings = getAppSettings();
    inputHomeLabel.value = settings.homeCoords?.label || 'Mi Router';
    inputHomeLat.value = settings.homeCoords?.lat ?? 40.4168;
    inputHomeLng.value = settings.homeCoords?.lng ?? -3.7038;
    settingsModal.classList.add('active');
  });
  document.getElementById('btnCloseSettings')?.addEventListener('click', () => settingsModal.classList.remove('active'));
  settingsModal?.addEventListener('click', (e) => {
    if (e.target === settingsModal) settingsModal.classList.remove('active');
  });

  btnSaveSettings?.addEventListener('click', async () => {
    btnSaveSettings.textContent = 'Guardando...';
    const payload = {
      homeCoords: {
        label: inputHomeLabel.value.trim() || 'Mi Router',
        lat: parseFloat(inputHomeLat.value),
        lng: parseFloat(inputHomeLng.value),
      },
    };
    try {
      const res = await apiFetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.success) {
        setAppSettings(data.settings);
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
    } catch (_) {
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
        <td><button type="button" class="btn btn-danger btn-del-port" data-del-port="${escapeHtmlSafe(port)}">Borrar</button></td>
      </tr>
    `).join('');
  }

  btnAlias?.addEventListener('click', () => {
    draftPortAliases = { ...(getAppSettings().portAliases || {}) };
    renderAliasTable();
    aliasModal.classList.add('active');
  });
  document.getElementById('btnCloseAliasModal')?.addEventListener('click', () => aliasModal.classList.remove('active'));
  document.getElementById('btnCancelAlias')?.addEventListener('click', () => aliasModal.classList.remove('active'));
  aliasModal?.addEventListener('click', (e) => {
    if (e.target === aliasModal) aliasModal.classList.remove('active');
  });
  document.getElementById('btnAddAlias')?.addEventListener('click', () => {
    const p = newAliasPort.value.trim();
    const n = newAliasName.value.trim();
    if (p && n) {
      draftPortAliases[p] = n;
      newAliasPort.value = '';
      newAliasName.value = '';
      renderAliasTable();
    }
  });
  aliasTbody?.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-del-port]');
    if (!btn) return;
    delete draftPortAliases[btn.getAttribute('data-del-port')];
    renderAliasTable();
  });
  btnSaveAlias?.addEventListener('click', async () => {
    btnSaveAlias.textContent = 'Guardando...';
    try {
      const res = await apiFetch('/api/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ portAliases: draftPortAliases }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (data.success) {
        setAppSettings(data.settings);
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
      showToast(`No se pudieron guardar los alias: ${err.message}`, 'error');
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
      histLogsTbody.innerHTML = data.logs.map((log) => `
        <tr>
          <td class="mono log-ts">${formatTimestamp(log.timestamp)}</td>
          <td><strong class="log-host">${escapeHtmlSafe(log.host || 'MikroTik')}</strong></td>
          <td class="log-topics">${escapeHtmlSafe(log.topics || 'info')}</td>
          <td><span class="badge badge-${escapeHtmlSafe(log.severity || 'info')}">${escapeHtmlSafe(log.severity || 'info')}</span></td>
          <td>${escapeHtmlSafe(log.message || log.raw)}</td>
        </tr>
      `).join('');
    } catch (err) {
      histLogsTbody.innerHTML = `<tr class="empty-row"><td colspan="5" class="mv-text-err">Error: ${escapeHtmlSafe(err.message)}</td></tr>`;
    }
  }

  btnHistory?.addEventListener('click', () => {
    historyModal.classList.add('active');
    loadHistoryPage(1);
  });
  document.getElementById('btnCloseHistory')?.addEventListener('click', () => historyModal.classList.remove('active'));
  historyModal?.addEventListener('click', (e) => {
    if (e.target === historyModal) historyModal.classList.remove('active');
  });
  document.getElementById('btnHistSearch')?.addEventListener('click', () => loadHistoryPage(1));
  if (btnHistPrev) btnHistPrev.addEventListener('click', () => loadHistoryPage(histPage - 1));
  if (btnHistNext) btnHistNext.addEventListener('click', () => loadHistoryPage(histPage + 1));
  if (chkHistDemo) chkHistDemo.addEventListener('change', () => loadHistoryPage(1));

  // Exportar CSV (protegido contra CSV Formula Injection)
  btnExportCsv?.addEventListener('click', () => {
    const exportLogs = getScopedLogs();
    if (!exportLogs.length) return;
    let csv = 'Fecha/Hora,Router,Topico,Nivel,Mensaje\n';
    exportLogs.forEach((l) => {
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
      tokensModal.classList.add('active');
      loadApiTokens();
    });
  }
  if (btnCloseTokensModal && tokensModal) {
    btnCloseTokensModal.addEventListener('click', () => tokensModal.classList.remove('active'));
  }
  tokensModal?.addEventListener('click', (e) => {
    if (e.target === tokensModal) tokensModal.classList.remove('active');
  });
  if (btnCopyNewToken && tokenCreatedValue) {
    btnCopyNewToken.addEventListener('click', () => {
      copyToClipboard(tokenCreatedValue.textContent || '', 'API Key copiada al portapapeles.');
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
        showToast(`Error creando API Key: ${err.message}`, 'error');
      }
    });
  }
  if (tokensTableBody) {
    tokensTableBody.addEventListener('click', async (e) => {
      const btn = e.target.closest('.btn-revoke-token');
      if (!btn) return;
      const id = btn.getAttribute('data-token-id');
      if (!id) return;
      const ok = await showConfirmModal({
        title: 'Revocar API Key',
        message: '¿Revocar esta API Key? Dejará de funcionar inmediatamente.',
        confirmLabel: 'Revocar',
        danger: true,
      });
      if (!ok) return;
      try {
        const res = await apiFetch(`/api/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
        showToast('API Key revocada.', 'success');
        loadApiTokens();
      } catch (err) {
        showToast(`Error revocando API Key: ${err.message}`, 'error');
      }
    });
  }
}
