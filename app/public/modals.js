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
          tokenCreatedValue.textContent = data.token || data.apiKey || '';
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

  // -------------------------------------------------------------------------
  // 5. Active Directory & RBAC Access Control Modal
  // -------------------------------------------------------------------------
  const accessModal = document.getElementById('accessModal');
  const btnCloseAccessModal = document.getElementById('btnCloseAccessModal');
  const adEnabledEl = document.getElementById('adEnabled');
  const adDomainEl = document.getElementById('adDomain');
  const adServersEl = document.getElementById('adServers');
  const adBaseDnEl = document.getElementById('adBaseDn');
  const adBindDnEl = document.getElementById('adBindDn');
  const adBindPwdEl = document.getElementById('adBindPassword');
  const adAdminGroupsEl = document.getElementById('adAdminGroups');
  const adUseStartTlsEl = document.getElementById('adUseStartTls');
  const adTlsRejectEl = document.getElementById('adTlsRejectUnauth');
  const adNestedGroupsEl = document.getElementById('adNestedGroups');
  const adTestResultEl = document.getElementById('adTestResult');
  const adTestUsernameEl = document.getElementById('adTestUsername');
  const adTestPasswordEl = document.getElementById('adTestPassword');
  const adUserTestResultEl = document.getElementById('adUserTestResult');
  const btnTestAdConn = document.getElementById('btnTestAdConn');
  const btnTestAdUser = document.getElementById('btnTestAdUser');

  const accessRulesListEl = document.getElementById('accessRulesList');
  const btnNewAccessRule = document.getElementById('btnNewAccessRule');
  const accessRuleForm = document.getElementById('accessRuleForm');
  const ruleEditIdEl = document.getElementById('ruleEditId');
  const ruleNameEl = document.getElementById('ruleName');
  const ruleAdGroupEl = document.getElementById('ruleAdGroup');
  const ruleDomainEl = document.getElementById('ruleDomain');
  const ruleConnFilterEl = document.getElementById('ruleConnFilter');
  const ruleCardTitleFieldEl = document.getElementById('ruleCardTitleField');
  const ruleAllRoutersEl = document.getElementById('ruleAllRouters');
  const ruleRoutersChecklistEl = document.getElementById('ruleRoutersChecklist');
  const ruleEnabledEl = document.getElementById('ruleEnabled');
  const btnSaveAccessConfig = document.getElementById('btnSaveAccessConfig');

  let draftRules = [];
  let availableRouters = [];

  function renderRuleRoutersChecklist(selectedIds = ['*']) {
    if (!ruleRoutersChecklistEl || !ruleAllRoutersEl) return;
    const isAll = !Array.isArray(selectedIds) || selectedIds.includes('*') || selectedIds.length === 0;
    ruleAllRoutersEl.checked = isAll;
    const selectedSet = new Set(Array.isArray(selectedIds) ? selectedIds : []);
    ruleRoutersChecklistEl.innerHTML = availableRouters.map((r) => `
      <label class="check-inline">
        <input type="checkbox" name="ruleRouter" value="${escapeHtml(r.id)}" ${!isAll && selectedSet.has(r.id) ? 'checked' : ''} ${isAll ? 'disabled' : ''} />
        <span>${escapeHtml(r.displayName || r.id)}</span>
      </label>
    `).join('');
  }

  function resetRuleForm(rule = null) {
    if (!accessRuleForm) return;
    ruleEditIdEl.value = rule?.id || '';
    ruleNameEl.value = rule?.name || '';
    ruleAdGroupEl.value = rule?.adGroup || '';
    ruleDomainEl.value = rule?.domain || '';
    ruleConnFilterEl.value = rule?.connectionFilter || '';
    if (ruleCardTitleFieldEl) ruleCardTitleFieldEl.value = rule?.cardTitleField || 'name';
    ruleEnabledEl.checked = rule ? rule.enabled !== false : true;
    renderRuleRoutersChecklist(rule?.allowedRouters || ['*']);

    const vis = rule?.visibility || { showOvpnIp: true };
    accessRuleForm.querySelectorAll('input[name="ruleVis"]').forEach((chk) => {
      if (chk.value === 'showOvpnIp') {
        chk.checked = vis.showOvpnIp !== false;
      } else {
        chk.checked = Boolean(vis[chk.value]);
      }
    });
  }

  function summarizeVisibility(vis = {}, cardTitleField = 'name') {
    const fieldMap = {
      name: 'Nombre',
      comment: 'Comentario',
      name_comment: 'Nombre + Comentario',
      profile: 'Perfil + Nombre',
      interfaceName: 'Interfaz OVPN',
      router_name: 'Router + Nombre',
    };
    const labels = [];
    if (vis.showOvpnIp !== false) labels.push('IP OVPN');
    if (vis.showLastConnection) labels.push('Última conexión');
    if (vis.showUptime) labels.push('Uptime');
    if (vis.showRoleProfile) labels.push('Rol/Perfil');
    if (vis.showIps) labels.push('IPs externas');
    if (vis.showTraffic) labels.push('Tráfico');
    if (vis.showComment) labels.push('Comentarios');
    if (vis.showCharts) labels.push('Gráficos');
    if (vis.showCompareTab) labels.push('Comparativa');
    if (vis.showAuditTab) labels.push('Auditoría');
    if (vis.showEventsTab) labels.push('Eventos');
    if (vis.allowExportCsv) labels.push('CSV');
    const titleLabel = fieldMap[cardTitleField] || 'Nombre';
    const extras = labels.length > 0 ? labels.join(', ') : 'Solo estado (En Línea / Desconectado)';
    return `Título: ${titleLabel} · ${extras}`;
  }

  function renderAccessRulesList() {
    if (!accessRulesListEl) return;
    if (!draftRules.length) {
      accessRulesListEl.innerHTML = '<div class="empty-inline">Sin reglas configuradas. Crea una regla abajo para dar acceso de solo lectura (por defecto solo verán Online/Offline).</div>';
      return;
    }
    accessRulesListEl.innerHTML = draftRules.map((r, idx) => {
      const routersTxt = Array.isArray(r.allowedRouters) && r.allowedRouters.includes('*')
        ? 'Todos los routers'
        : (r.allowedRouters || []).join(', ');
      return `
        <div class="router-list-item">
          <div class="router-list-info">
            <div class="router-list-title">
              <strong>${escapeHtml(r.name || r.adGroup)}</strong>
              <span class="pill ${r.enabled !== false ? 'status-online' : 'status-disabled'}">${r.enabled !== false ? 'Activa' : 'Inactiva'}</span>
            </div>
            <div class="router-list-meta">
              Grupo AD: <code class="mono">${escapeHtml(r.adGroup)}</code> · Equipos: <strong>${escapeHtml(routersTxt)}</strong>
              ${r.connectionFilter ? ` · Filtro: <code class="mono">${escapeHtml(r.connectionFilter)}</code>` : ''}
            </div>
            <div class="router-list-meta">Ve: ${escapeHtml(summarizeVisibility(r.visibility, r.cardTitleField))}</div>
          </div>
          <div class="router-list-actions">
            <button type="button" class="btn btn-secondary btn-xs" data-rule-edit="${idx}">Editar</button>
            <button type="button" class="btn btn-danger btn-xs" data-rule-del="${idx}">Quitar</button>
          </div>
        </div>
      `;
    }).join('');
  }

  function collectAdPayload() {
    const ad = {
      enabled: Boolean(adEnabledEl?.checked),
      domain: adDomainEl?.value.trim() || '',
      servers: adServersEl?.value.trim() || '',
      baseDn: adBaseDnEl?.value.trim() || '',
      bindDn: adBindDnEl?.value.trim() || '',
      useStartTls: Boolean(adUseStartTlsEl?.checked),
      tlsRejectUnauthorized: Boolean(adTlsRejectEl?.checked),
      resolveNestedGroups: Boolean(adNestedGroupsEl?.checked),
      adminGroups: adAdminGroupsEl?.value || '',
    };
    if (adBindPwdEl?.value) {
      ad.bindPassword = adBindPwdEl.value;
    }
    return ad;
  }

  async function openAccessModal() {
    if (!accessModal) return;
    if (isDemoMode()) {
      showToast('Desactiva el modo Demo para configurar Active Directory.', 'warning');
      return;
    }
    if (adTestResultEl) adTestResultEl.textContent = '';
    if (adUserTestResultEl) adUserTestResultEl.textContent = '';
    try {
      const res = await apiFetch('/api/access/config');
      const data = await res.json();
      if (!res.ok || !data.success) throw new Error(data.error || 'Error cargando configuracion de acceso');

      const ad = data.config?.ad || {};
      availableRouters = Array.isArray(data.routers) ? data.routers : [];
      draftRules = Array.isArray(data.config?.rules) ? [...data.config.rules] : [];

      if (adEnabledEl) adEnabledEl.checked = Boolean(ad.enabled);
      if (adDomainEl) adDomainEl.value = ad.domain || '';
      if (adServersEl) adServersEl.value = ad.servers || '';
      if (adBaseDnEl) adBaseDnEl.value = ad.baseDn || '';
      if (adBindDnEl) adBindDnEl.value = ad.bindDn || '';
      if (adBindPwdEl) {
        adBindPwdEl.value = '';
        adBindPwdEl.placeholder = ad.hasBindPassword ? '(Dejar vacio para conservar contrasena actual)' : 'Contrasena de la cuenta de servicio';
      }
      if (adAdminGroupsEl) adAdminGroupsEl.value = (ad.adminGroups || []).join(', ');
      if (adUseStartTlsEl) adUseStartTlsEl.checked = Boolean(ad.useStartTls);
      if (adTlsRejectEl) adTlsRejectEl.checked = ad.tlsRejectUnauthorized !== false;
      if (adNestedGroupsEl) adNestedGroupsEl.checked = ad.resolveNestedGroups !== false;

      renderAccessRulesList();
      resetRuleForm(null);
      accessModal.classList.add('active');
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function closeAccessModal() {
    if (accessModal) accessModal.classList.remove('active');
  }
  if (btnCloseAccessModal) btnCloseAccessModal.addEventListener('click', closeAccessModal);
  if (accessModal) {
    accessModal.addEventListener('click', (e) => {
      if (e.target === accessModal) closeAccessModal();
    });
  }

  if (ruleAllRoutersEl) {
    ruleAllRoutersEl.addEventListener('change', () => {
      const dis = ruleAllRoutersEl.checked;
      ruleRoutersChecklistEl?.querySelectorAll('input[name="ruleRouter"]').forEach((chk) => {
        chk.disabled = dis;
        if (dis) chk.checked = false;
      });
    });
  }

  if (btnNewAccessRule) {
    btnNewAccessRule.addEventListener('click', () => resetRuleForm(null));
  }

  if (accessRulesListEl) {
    accessRulesListEl.addEventListener('click', (e) => {
      const editBtn = e.target.closest('button[data-rule-edit]');
      if (editBtn) {
        const idx = Number(editBtn.getAttribute('data-rule-edit'));
        if (draftRules[idx]) resetRuleForm(draftRules[idx]);
        return;
      }
      const delBtn = e.target.closest('button[data-rule-del]');
      if (delBtn) {
        const idx = Number(delBtn.getAttribute('data-rule-del'));
        draftRules.splice(idx, 1);
        renderAccessRulesList();
        resetRuleForm(null);
      }
    });
  }

  if (accessRuleForm) {
    accessRuleForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const adGroup = ruleAdGroupEl.value.trim();
      if (!adGroup) {
        showToast('Debes indicar el grupo de Active Directory.', 'warning');
        return;
      }
      const selectedRouters = ruleAllRoutersEl.checked
        ? ['*']
        : Array.from(accessRuleForm.querySelectorAll('input[name="ruleRouter"]:checked')).map((el) => el.value);
      if (selectedRouters.length === 0) {
        showToast('Selecciona al menos un router o marca "Todos los routers".', 'warning');
        return;
      }

      const visibility = {};
      accessRuleForm.querySelectorAll('input[name="ruleVis"]').forEach((chk) => {
        visibility[chk.value] = Boolean(chk.checked);
      });

      const editId = ruleEditIdEl.value.trim();
      const ruleObj = {
        id: editId || `rule_${Date.now().toString(36)}`,
        name: ruleNameEl.value.trim() || adGroup,
        adGroup,
        domain: ruleDomainEl.value.trim(),
        connectionFilter: ruleConnFilterEl.value.trim(),
        cardTitleField: ruleCardTitleFieldEl?.value || 'name',
        allowedRouters: selectedRouters,
        visibility,
        enabled: Boolean(ruleEnabledEl.checked),
      };

      const existingIdx = editId ? draftRules.findIndex((r) => r.id === editId) : -1;
      if (existingIdx >= 0) {
        draftRules[existingIdx] = ruleObj;
      } else {
        draftRules.push(ruleObj);
      }
      renderAccessRulesList();
      resetRuleForm(null);
      showToast('Regla anadida a la lista. Pulsa "Guardar Politica AD y Permisos" para aplicarla.', 'info');
    });
  }

  if (btnTestAdConn) {
    btnTestAdConn.addEventListener('click', async () => {
      adTestResultEl.textContent = 'Probando conexion LDAP/LDAPS contra Active Directory...';
      adTestResultEl.className = 'modal-status-msg';
      try {
        const res = await apiFetch('/api/access/ad/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ad: collectAdPayload() }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Error probando Active Directory');
        adTestResultEl.textContent = data.message || 'Conexion AD correcta.';
        adTestResultEl.className = 'modal-status-msg text-success';
      } catch (err) {
        adTestResultEl.textContent = `Fallo AD: ${err.message}`;
        adTestResultEl.className = 'modal-status-msg text-danger';
      }
    });
  }

  if (btnTestAdUser) {
    btnTestAdUser.addEventListener('click', async () => {
      const username = adTestUsernameEl?.value.trim() || '';
      const password = adTestPasswordEl?.value || '';
      if (!username || !password) {
        adUserTestResultEl.textContent = 'Introduce usuario y contrasena AD para probar.';
        adUserTestResultEl.className = 'modal-status-msg text-danger';
        return;
      }
      adUserTestResultEl.textContent = 'Autenticando usuario en Active Directory...';
      adUserTestResultEl.className = 'modal-status-msg';
      try {
        const res = await apiFetch('/api/access/ad/test-user', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username,
            password,
            ad: collectAdPayload(),
            rules: draftRules,
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Error autenticando usuario AD');
        const authz = data.authorization || {};
        const grpCount = (data.user?.groups || []).length;
        if (authz.authorized) {
          adUserTestResultEl.textContent = `OK (${data.user.displayName}) · Grupos AD: ${grpCount} · Rol: ${authz.role.toUpperCase()} · Reglas: ${(authz.matchedRuleNames || []).join(', ')} · Ve: ${summarizeVisibility(authz.visibility, authz.cardTitleField)}`;
          adUserTestResultEl.className = 'modal-status-msg text-success';
        } else {
          adUserTestResultEl.textContent = `Autenticado en AD (${grpCount} grupos), pero DENEGADO por politica: ${authz.error}`;
          adUserTestResultEl.className = 'modal-status-msg text-amber';
        }
      } catch (err) {
        adUserTestResultEl.textContent = `Error: ${err.message}`;
        adUserTestResultEl.className = 'modal-status-msg text-danger';
      }
    });
  }

  if (btnSaveAccessConfig) {
    btnSaveAccessConfig.addEventListener('click', async () => {
      try {
        const res = await apiFetch('/api/access/config', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ad: collectAdPayload(),
            rules: draftRules,
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || 'Error guardando politica');
        showToast('Politica de Active Directory y permisos guardada.', 'success');
        closeAccessModal();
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
    openAccessModal,
  };
}
