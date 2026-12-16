// Modals controller: Router Manager, Connection Detail Inspector, RouterOS OVPN Guide, and API Keys

import {
  escapeHtml,
  apiFetch,
  showToast,
  formatBytes,
  formatBps,
  formatDateTime,
  formatRelativeTime,
  formatDurationSeconds,
} from './utils.js';

export function initModals({ onRoutersChanged, getRouters, getActiveRouterId, isDemoMode }) {
  // -------------------------------------------------------------------------
  // 1. Router Manager Modal
  // -------------------------------------------------------------------------
  const routerModal = document.getElementById('routerModal');
  const routerModalClose = document.getElementById('btnCloseRouterModal');
  const routerForm = document.getElementById('routerForm');
  const routerListEl = document.getElementById('routerModalList');
  const btnNewRouter = document.getElementById('btnNewRouter');
  const btnTestRouter = document.getElementById('btnTestRouter');
  const routerTestResult = document.getElementById('routerTestResult');

  const fieldId = document.getElementById('routerEditId');
  const fieldName = document.getElementById('routerName');
  const fieldHost = document.getElementById('routerHost');
  const fieldPort = document.getElementById('routerPort');
  const fieldUser = document.getElementById('routerUser');
  const fieldPass = document.getElementById('routerPassword');
  const fieldUseTls = document.getElementById('routerUseTls');
  const fieldTlsVerify = document.getElementById('routerTlsVerifyMode');
  const fieldTlsFp = document.getElementById('routerTlsFingerprint');
  const fieldIncludeAny = document.getElementById('routerIncludeAny');
  const fieldPollMs = document.getElementById('routerPollMs');
  const fieldEnabled = document.getElementById('routerEnabled');

  function resetRouterForm(routerObj = null) {
    if (!routerForm) return;
    fieldId.value = routerObj?.id || '';
    fieldName.value = routerObj?.name || '';
    fieldHost.value = routerObj?.host || '';
    fieldUseTls.checked = routerObj ? Boolean(routerObj.useTls) : true;
    fieldPort.value = routerObj?.port || (fieldUseTls.checked ? 8729 : 8728);
    fieldUser.value = routerObj?.user || 'mikrovigia';
    fieldPass.value = '';
    fieldPass.placeholder = routerObj?.hasPassword ? '(Dejar vacio para conservar contrasena actual)' : 'Contrasena API RouterOS';
    fieldTlsVerify.value = routerObj?.tlsVerifyMode || 'tofu';
    fieldTlsFp.value = routerObj?.tlsFingerprint || '';
    fieldIncludeAny.checked = routerObj ? routerObj.includeAnyService !== false : true;
    fieldPollMs.value = routerObj?.pollIntervalMs || 5000;
    fieldEnabled.checked = routerObj ? routerObj.enabled !== false : true;
    if (routerTestResult) {
      routerTestResult.textContent = '';
      routerTestResult.className = 'modal-status-msg';
    }
  }

  function renderRouterModalList() {
    if (!routerListEl) return;
    const routers = typeof getRouters === 'function' ? getRouters() : [];
    if (routers.length === 0) {
      routerListEl.innerHTML = '<div class="empty-inline">No hay routers configurados todavia. Rellena el formulario para anadir el primero.</div>';
      return;
    }
    routerListEl.innerHTML = routers.map((r) => {
      const badgeCls = r.status === 'connected' ? 'status-online' : (r.status === 'error' ? 'status-offline' : 'status-disabled');
      const statusLabel = r.status === 'connected' ? 'Conectado' : (r.status === 'error' ? 'Error' : (r.status === 'paused' ? 'Pausado' : 'Sin configurar'));
      return `
        <div class="router-list-item">
          <div class="router-list-info">
            <div class="router-list-title">
              <strong>${escapeHtml(r.displayName)}</strong>
              <span class="pill ${badgeCls}">${escapeHtml(statusLabel)}</span>
            </div>
            <div class="router-list-meta mono">${escapeHtml(r.host || '--')}:${escapeHtml(r.port)} · ${r.useTls ? 'TLS' : 'Plain'} · OVPN: ${r.ovpnOnline || 0}/${r.ovpnTotal || 0}</div>
          </div>
          <div class="router-list-actions">
            <button type="button" class="btn btn-secondary btn-xs" data-action="edit-router" data-id="${escapeHtml(r.id)}">Editar</button>
            <button type="button" class="btn btn-danger btn-xs" data-action="delete-router" data-id="${escapeHtml(r.id)}">Eliminar</button>
          </div>
        </div>
      `;
    }).join('');
  }

  async function openRouterModal(targetRouterId = null) {
    if (!routerModal) return;
    renderRouterModalList();
    const routers = typeof getRouters === 'function' ? getRouters() : [];
    const target = targetRouterId
      ? routers.find((r) => r.id === targetRouterId)
      : (routers.find((r) => r.id === getActiveRouterId()) || routers[0] || null);
    resetRouterForm(target || null);
    routerModal.classList.add('active');
  }

  function closeRouterModal() {
    if (routerModal) routerModal.classList.remove('active');
  }

  if (routerModalClose) routerModalClose.addEventListener('click', closeRouterModal);
  if (routerModal) {
    routerModal.addEventListener('click', (e) => {
      if (e.target === routerModal) closeRouterModal();
    });
  }
  if (btnNewRouter) {
    btnNewRouter.addEventListener('click', () => resetRouterForm(null));
  }
  if (fieldUseTls && fieldPort) {
    fieldUseTls.addEventListener('change', () => {
      if (fieldPort.value === '8728' || fieldPort.value === '8729' || !fieldPort.value) {
        fieldPort.value = fieldUseTls.checked ? '8729' : '8728';
      }
    });
  }

  if (routerListEl) {
    routerListEl.addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-action]');
      if (!btn) return;
      const action = btn.getAttribute('data-action');
      const id = btn.getAttribute('data-id');
      const routers = typeof getRouters === 'function' ? getRouters() : [];
      if (action === 'edit-router') {
        const r = routers.find((item) => item.id === id);
        if (r) resetRouterForm(r);
      } else if (action === 'delete-router') {
        if (isDemoMode()) {
          showToast('Desactiva el modo Demo para modificar routers reales.', 'warning');
          return;
        }
        try {
          const res = await apiFetch(`/api/mikrotik/routers/${encodeURIComponent(id)}`, { method: 'DELETE' });
          const data = await res.json();
          if (!res.ok || !data.success) throw new Error(data.error || 'Error eliminando router');
          showToast('Router eliminado correctamente.', 'success');
          if (typeof onRoutersChanged === 'function') await onRoutersChanged(data);
          renderRouterModalList();
          resetRouterForm(null);
        } catch (err) {
          showToast(err.message, 'error');
        }
      }
    });
  }

  function collectRouterPayload() {
    const payload = {
      name: fieldName.value.trim(),
      host: fieldHost.value.trim(),
      port: Number(fieldPort.value) || (fieldUseTls.checked ? 8729 : 8728),
      user: fieldUser.value.trim() || 'mikrovigia',
      useTls: Boolean(fieldUseTls.checked),
      tlsVerifyMode: fieldTlsVerify.value || 'tofu',
      tlsFingerprint: fieldTlsFp.value.trim(),
      includeAnyService: Boolean(fieldIncludeAny.checked),
      pollIntervalMs: Math.max(2000, Number(fieldPollMs.value) || 5000),
      enabled: Boolean(fieldEnabled.checked),
    };
    if (fieldPass.value) payload.password = fieldPass.value;
    return payload;
  }

  if (btnTestRouter) {
    btnTestRouter.addEventListener('click', async () => {
      const payload = collectRouterPayload();
      const editId = fieldId.value.trim();
      if (!payload.host) {
        routerTestResult.textContent = 'Introduce la IP o hostname del MikroTik.';
        routerTestResult.className = 'modal-status-msg text-danger';
        return;
      }
      routerTestResult.textContent = 'Probando conexion API RouterOS...';
      routerTestResult.className = 'modal-status-msg';
      try {
        const url = editId ? `/api/mikrotik/routers/${encodeURIComponent(editId)}/test` : '/api/mikrotik/test';
        const res = await apiFetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Error de conexion');
        if (data.tlsFingerprint && !fieldTlsFp.value.trim()) {
          fieldTlsFp.value = data.tlsFingerprint;
        }
        const srv = data.ovpnServer;
        const srvMsg = srv
          ? ` · OVPN Server: ${srv.enabled ? `Activo (puerto ${srv.port}/${srv.protocol})` : 'Deshabilitado'}`
          : '';
        const board = data.system?.['board-name'] || 'MikroTik';
        const ver = data.system?.version || '';
        routerTestResult.textContent = `Conexion OK: ${board} (RouterOS ${ver})${srvMsg}`;
        routerTestResult.className = 'modal-status-msg text-success';
      } catch (err) {
        routerTestResult.textContent = `Fallo: ${err.message}`;
        routerTestResult.className = 'modal-status-msg text-danger';
      }
    });
  }

  if (routerForm) {
    routerForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isDemoMode()) {
        showToast('Desactiva el modo Demo para guardar routers reales.', 'warning');
        return;
      }
      const payload = collectRouterPayload();
      const editId = fieldId.value.trim();
      try {
        const url = editId ? `/api/mikrotik/routers/${encodeURIComponent(editId)}` : '/api/mikrotik/routers';
        const method = editId ? 'PUT' : 'POST';
        const res = await apiFetch(url, {
          method,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Error guardando router');
        showToast('Router guardado y sondeo iniciado.', 'success');
        if (typeof onRoutersChanged === 'function') await onRoutersChanged(data);
        renderRouterModalList();
        closeRouterModal();
      } catch (err) {
        routerTestResult.textContent = err.message;
        routerTestResult.className = 'modal-status-msg text-danger';
      }
    });
  }

  // -------------------------------------------------------------------------
  // 2. Connection Detail Inspector Modal
  // -------------------------------------------------------------------------
  const connModal = document.getElementById('connDetailModal');
  const btnCloseConnModal = document.getElementById('btnCloseConnModal');
  const connModalTitle = document.getElementById('connModalTitle');
  const connModalBody = document.getElementById('connModalBody');

  function closeConnModal() {
    if (connModal) connModal.classList.remove('active');
  }
  if (btnCloseConnModal) btnCloseConnModal.addEventListener('click', closeConnModal);
  if (connModal) {
    connModal.addEventListener('click', (e) => {
      if (e.target === connModal) closeConnModal();
    });
  }

  async function openConnectionDetail(conn, localEvents = []) {
    if (!connModal || !connModalBody || !conn) return;
    if (connModalTitle) {
      connModalTitle.textContent = `Detalle OVPN: ${conn.name}`;
    }

    const statusBadge = conn.status === 'online'
      ? '<span class="pill status-online">EN LÍNEA</span>'
      : (conn.status === 'disabled'
        ? '<span class="pill status-disabled">DESHABILITADA</span>'
        : '<span class="pill status-offline">FUERA DE LÍNEA</span>');

    const renderBody = (eventsList = []) => {
      const evHtml = eventsList.length === 0
        ? '<div class="empty-inline">Sin eventos recientes registrados para esta conexión.</div>'
        : eventsList.slice(0, 15).map((ev) => `
            <div class="detail-event-row">
              <span class="mono text-muted">${escapeHtml(formatDateTime(ev.timestamp))}</span>
              <span class="pill ev-pill-${escapeHtml(ev.eventType)}">${escapeHtml(ev.eventType)}</span>
              <span>${escapeHtml(ev.message)}</span>
            </div>
          `).join('');

      connModalBody.innerHTML = `
        <div class="detail-header-strip">
          <div>
            <div class="detail-name">${escapeHtml(conn.name)} ${statusBadge}</div>
            <div class="text-muted">${escapeHtml(conn.roleLabel)} · Router: <strong>${escapeHtml(conn.routerName)}</strong></div>
          </div>
          <div class="detail-avail">
            <span class="text-muted">Disponibilidad</span>
            <strong>${conn.availabilityPct !== null && conn.availabilityPct !== undefined ? `${conn.availabilityPct}%` : '--'}</strong>
          </div>
        </div>

        <div class="detail-grid">
          <div class="detail-kv"><span>Perfil / Servicio</span><strong class="mono">${escapeHtml(conn.profile || '--')} (${escapeHtml(conn.service || '--')})</strong></div>
          <div class="detail-kv"><span>IP Cliente / Destino</span><strong class="mono">${escapeHtml(conn.callerId || conn.connectTo || '--')}</strong></div>
          <div class="detail-kv"><span>IP Túnel Remota</span><strong class="mono">${escapeHtml(conn.remoteAddress || '--')}</strong></div>
          <div class="detail-kv"><span>IP Túnel Local</span><strong class="mono">${escapeHtml(conn.localAddress || '--')}</strong></div>
          <div class="detail-kv"><span>Uptime Actual</span><strong class="mono">${escapeHtml(conn.uptime || (conn.online ? 'Activo' : '--'))}</strong></div>
          <div class="detail-kv"><span>Cifrado</span><strong class="mono">${escapeHtml(conn.encoding || '--')}</strong></div>
          <div class="detail-kv"><span>Última Conexión</span><strong>${escapeHtml(formatDateTime(conn.lastConnectedAt))} <small class="text-muted">(${escapeHtml(formatRelativeTime(conn.lastConnectedAt))})</small></strong></div>
          <div class="detail-kv"><span>Última Desconexión</span><strong>${escapeHtml(formatDateTime(conn.lastDisconnectedAt))}</strong></div>
          <div class="detail-kv"><span>Fuente Última Conexión</span><strong class="mono">${escapeHtml(conn.lastConnectionSource)}</strong></div>
          <div class="detail-kv"><span>Tiempo Inactivo</span><strong>${conn.online ? '0s (En línea)' : escapeHtml(formatDurationSeconds(conn.inactivitySeconds))}</strong></div>
          <div class="detail-kv"><span>Tráfico Actual</span><strong class="mono">↓ ${escapeHtml(formatBps(conn.rxBps))} / ↑ ${escapeHtml(formatBps(conn.txBps))}</strong></div>
          <div class="detail-kv"><span>Tráfico Acumulado Interfaz</span><strong class="mono">↓ ${escapeHtml(formatBytes(conn.rxBytes))} / ↑ ${escapeHtml(formatBytes(conn.txBytes))}</strong></div>
          <div class="detail-kv"><span>Sesiones Registradas</span><strong>${escapeHtml(conn.totalSessions ?? 0)}</strong></div>
          <div class="detail-kv"><span>Motivo Última Desconexión</span><strong>${escapeHtml(conn.lastDisconnectReason || '--')}</strong></div>
        </div>

        ${conn.comment ? `<div class="detail-comment"><strong>Comentario RouterOS:</strong> ${escapeHtml(conn.comment)}</div>` : ''}

        <div class="detail-events-section">
          <h4>Historial Reciente de Eventos</h4>
          <div class="detail-events-list">${evHtml}</div>
        </div>
      `;
    };

    const filteredLocal = localEvents.filter((ev) => ev.connectionKey === conn.key || ev.name === conn.name);
    renderBody(filteredLocal);
    connModal.classList.add('active');

    if (!isDemoMode()) {
      try {
        const res = await apiFetch(`/api/ovpn/connections/${encodeURIComponent(conn.key)}/history?routerId=${encodeURIComponent(conn.routerId || 'all')}`);
        if (res.ok) {
          const data = await res.json();
          if (data.success && Array.isArray(data.events) && data.events.length > 0) {
            renderBody(data.events);
          }
        }
      } catch (_) {}
    }
  }

  // -------------------------------------------------------------------------
  // 3. RouterOS OVPN Guide Modal
  // -------------------------------------------------------------------------
  const guideModal = document.getElementById('guideModal');
  const btnCloseGuide = document.getElementById('btnCloseGuideModal');

  function openGuideModal() {
    if (guideModal) guideModal.classList.add('active');
  }
  function closeGuideModal() {
    if (guideModal) guideModal.classList.remove('active');
  }
  if (btnCloseGuide) btnCloseGuide.addEventListener('click', closeGuideModal);
  if (guideModal) {
    guideModal.addEventListener('click', (e) => {
      if (e.target === guideModal) closeGuideModal();
    });
    guideModal.addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-copy-target]');
      if (!btn) return;
      const targetId = btn.getAttribute('data-copy-target');
      const codeEl = document.getElementById(targetId);
      if (codeEl && navigator.clipboard) {
        try {
          await navigator.clipboard.writeText(codeEl.textContent || '');
          showToast('Comandos copiados al portapapeles.', 'success');
        } catch (_) {
          showToast('No se pudo copiar al portapapeles.', 'warning');
        }
      }
    });
  }

  // -------------------------------------------------------------------------
  // 4. API Keys Modal
  // -------------------------------------------------------------------------
  const tokensModal = document.getElementById('tokensModal');
  const btnCloseTokens = document.getElementById('btnCloseTokensModal');
  const tokenForm = document.getElementById('tokenCreateForm');
  const tokenCreatedBox = document.getElementById('tokenCreatedBox');
  const tokenCreatedValue = document.getElementById('tokenCreatedValue');
  const tokensListEl = document.getElementById('tokensList');

  async function refreshTokensList() {
    if (!tokensListEl) return;
    if (isDemoMode()) {
      tokensListEl.innerHTML = '<div class="empty-inline">API Keys deshabilitadas en modo Demo.</div>';
      return;
    }
    try {
      const res = await apiFetch('/api/tokens');
      const data = await res.json();
      if (!res.ok || !data.success) throw new Error(data.error || 'Error cargando tokens');
      if (!data.tokens.length) {
        tokensListEl.innerHTML = '<div class="empty-inline">No hay API keys creadas.</div>';
        return;
      }
      tokensListEl.innerHTML = data.tokens.map((t) => `
        <div class="router-list-item">
          <div class="router-list-info">
            <div class="router-list-title">
              <strong>${escapeHtml(t.name)}</strong>
              <span class="pill ${t.revoked ? 'status-offline' : 'status-online'}">${t.revoked ? 'Revocada' : 'Activa'}</span>
            </div>
            <div class="router-list-meta mono">${escapeHtml(t.prefix)}... · Scopes: ${escapeHtml((t.scopes || []).join(', '))}</div>
          </div>
          ${t.revoked ? '' : `<button type="button" class="btn btn-danger btn-xs" data-revoke-token="${escapeHtml(t.id)}">Revocar</button>`}
        </div>
      `).join('');
    } catch (err) {
      tokensListEl.innerHTML = `<div class="empty-inline text-danger">${escapeHtml(err.message)}</div>`;
    }
  }

  async function openTokensModal() {
    if (!tokensModal) return;
    if (tokenCreatedBox) tokenCreatedBox.classList.add('hidden');
    tokensModal.classList.add('active');
    await refreshTokensList();
  }

  function closeTokensModal() {
    if (tokensModal) tokensModal.classList.remove('active');
  }
  if (btnCloseTokens) btnCloseTokens.addEventListener('click', closeTokensModal);
  if (tokensModal) {
    tokensModal.addEventListener('click', (e) => {
      if (e.target === tokensModal) closeTokensModal();
    });
  }

  if (tokenForm) {
    tokenForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const nameEl = document.getElementById('tokenNameInput');
      const daysEl = document.getElementById('tokenDaysInput');
      const scopes = Array.from(tokenForm.querySelectorAll('input[name="tokenScope"]:checked')).map((el) => el.value);
      try {
        const res = await apiFetch('/api/tokens', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: nameEl?.value.trim() || 'OVPN Client API',
            scopes,
            expiresInDays: Number(daysEl?.value) || 0,
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Error creando token');
        if (tokenCreatedBox && tokenCreatedValue) {
          tokenCreatedValue.textContent = data.apiKey;
          tokenCreatedBox.classList.remove('hidden');
        }
        if (nameEl) nameEl.value = '';
        await refreshTokensList();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  }

  if (tokensListEl) {
    tokensListEl.addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-revoke-token]');
      if (!btn) return;
      const id = btn.getAttribute('data-revoke-token');
      try {
        const res = await apiFetch(`/api/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Error revocando token');
        showToast('API Key revocada.', 'success');
        await refreshTokensList();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  }

  return {
    openRouterModal,
    openConnectionDetail,
    openGuideModal,
    openTokensModal,
  };
}
