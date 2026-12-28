import { apiFetch, escapeHtml, showToast, showConfirmModal } from './utils.js';
import { sharedState, bridge } from './state.js';

const STATUS_META = {
  pending: { label: 'Pendiente', cls: 'ai-sev-warning' },
  approved: { label: 'Aprobada', cls: 'ai-sev-ok' },
  executed: { label: 'Ejecutada', cls: 'ai-sev-ok' },
  failed: { label: 'Fallida', cls: 'ai-sev-critical' },
  rejected: { label: 'Rechazada', cls: 'ai-status-muted' },
  rolled_back: { label: 'Revertida', cls: 'ai-status-info' },
  expired: { label: 'Caducada', cls: 'ai-status-muted' },
};

const RISK_META = {
  low: { label: 'Riesgo Bajo', cls: 'ai-sev-ok' },
  medium: { label: 'Riesgo Medio', cls: 'ai-sev-warning' },
  high: { label: 'Riesgo Alto', cls: 'ai-sev-critical' },
};

function formatDateTime(val) {
  if (!val) return '--';
  const d = new Date(val);
  if (Number.isNaN(d.getTime())) return '--';
  return d.toLocaleString('es-ES', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function initAiPhase2() {
  const aiPhasePill = document.getElementById('aiPhasePill');
  const aiKillSwitchBtn = document.getElementById('aiKillSwitchBtn');
  const aiSubtabs = document.getElementById('aiSubtabs');
  const aiPendingBadge = document.getElementById('aiPendingBadge');
  const aiPhase1Section = document.getElementById('aiPhase1Section');
  const aiPhase2Section = document.getElementById('aiPhase2Section');

  const aiProposeRouter = document.getElementById('aiProposeRouter');
  const aiProposeFocus = document.getElementById('aiProposeFocus');
  const btnAiProposeNow = document.getElementById('btnAiProposeNow');
  const btnAiTogglePhase2Config = document.getElementById('btnAiTogglePhase2Config');
  const aiPhase2Feedback = document.getElementById('aiPhase2Feedback');

  const aiCalPending = document.getElementById('aiCalPending');
  const aiCalExecuted = document.getElementById('aiCalExecuted');
  const aiCalRejected = document.getElementById('aiCalRejected');
  const aiCalRate = document.getElementById('aiCalRate');

  const aiPhase2ConfigPanel = document.getElementById('aiPhase2ConfigPanel');
  const aiPhase2ConfigForm = document.getElementById('aiPhase2ConfigForm');
  const aiP2AutonomyMode = document.getElementById('aiP2AutonomyMode');
  const aiP2TtlHours = document.getElementById('aiP2TtlHours');
  const aiP2ProtectedIps = document.getElementById('aiP2ProtectedIps');
  const aiP2AutoEvents = document.getElementById('aiP2AutoEvents');
  const btnAiSavePhase2Config = document.getElementById('btnAiSavePhase2Config');
  const aiPhase2ConfigFeedback = document.getElementById('aiPhase2ConfigFeedback');

  const aiWriteCredForm = document.getElementById('aiWriteCredForm');
  const aiWriteCredRouter = document.getElementById('aiWriteCredRouter');
  const aiWriteCredUser = document.getElementById('aiWriteCredUser');
  const aiWriteCredPass = document.getElementById('aiWriteCredPass');
  const btnAiSaveWriteCred = document.getElementById('btnAiSaveWriteCred');
  const btnAiClearWriteCred = document.getElementById('btnAiClearWriteCred');
  const aiWriteCredStatusList = document.getElementById('aiWriteCredStatusList');

  const aiDecisionStatusFilter = document.getElementById('aiDecisionStatusFilter');
  const aiDecisionsList = document.getElementById('aiDecisionsList');
  const aiDecisionDetail = document.getElementById('aiDecisionDetail');

  if (!aiDecisionsList || !aiDecisionDetail) return null;

  let phase2Config = null;
  let decisionsCache = [];
  let selectedDecisionId = null;
  let activeStatusFilter = 'pending';

  function showFeedback(el, msg, isError = false) {
    if (!el) return;
    if (!msg) {
      el.textContent = '';
      el.classList.add('hidden');
      el.classList.remove('ai-feedback-err', 'ai-feedback-ok');
      return;
    }
    el.textContent = msg;
    el.classList.remove('hidden');
    el.classList.toggle('ai-feedback-err', Boolean(isError));
    el.classList.toggle('ai-feedback-ok', !isError);
  }

  function populatePhase2Routers() {
    const routers = Array.isArray(sharedState.routersList) ? sharedState.routersList : [];
    const targets = [aiProposeRouter, aiWriteCredRouter].filter(Boolean);
    for (const sel of targets) {
      const prev = sel.value;
      sel.innerHTML = '';
      if (routers.length === 0) {
        const opt = document.createElement('option');
        opt.value = 'default';
        opt.textContent = '📡 Router por defecto';
        sel.appendChild(opt);
      } else {
        for (const r of routers) {
          const opt = document.createElement('option');
          opt.value = r.id;
          opt.textContent = `📡 ${r.displayName || r.name || r.id}`;
          sel.appendChild(opt);
        }
      }
      if (Array.from(sel.options).some((o) => o.value === prev)) {
        sel.value = prev;
      }
    }
  }

  function syncPhase2Header(cfg) {
    if (!cfg) return;
    phase2Config = cfg;
    const isSuggest = cfg.autonomyMode === 'suggest';
    if (aiPhasePill) {
      aiPhasePill.textContent = isSuggest
        ? 'Fase 2 · Human-in-the-Loop'
        : 'Fase 2 · Kill Switch OFF (Solo Lectura)';
      aiPhasePill.classList.toggle('ai-phase-active', isSuggest);
    }
    if (aiKillSwitchBtn) {
      aiKillSwitchBtn.textContent = isSuggest ? '🛡️ Fase 2: ACTIVA (Sugerir)' : '🛑 Kill Switch: OFF';
      aiKillSwitchBtn.classList.toggle('ai-ks-on', isSuggest);
      aiKillSwitchBtn.classList.toggle('ai-ks-off', !isSuggest);
    }
    if (aiP2AutonomyMode) aiP2AutonomyMode.value = cfg.autonomyMode || 'off';
    if (aiP2TtlHours) aiP2TtlHours.value = String(cfg.proposalTtlHours || 24);
    if (aiP2ProtectedIps) aiP2ProtectedIps.value = (cfg.protectedIps || []).join(', ');
    if (aiP2AutoEvents) aiP2AutoEvents.checked = Boolean(cfg.autoProposeOnCriticalEvents);

    if (aiWriteCredStatusList) {
      const entries = Object.values(cfg.writeCredentials || {});
      if (entries.length === 0) {
        aiWriteCredStatusList.innerHTML = '<span class="muted mv-text-xs">No hay routers registrados aún.</span>';
      } else {
        aiWriteCredStatusList.innerHTML = entries.map((e) => `
          <span class="ai-meta-chip ${e.configured ? 'ai-cred-ok' : ''}">
            ${e.configured ? '🔑' : '🔒'} ${escapeHtml(e.routerName || e.routerId)}:
            ${e.configured ? `<code>${escapeHtml(e.user)}</code>` : 'Sin credencial de escritura'}
          </span>
        `).join('');
      }
    }
  }

  function renderCalibration(cal) {
    if (!cal) return;
    if (aiCalPending) aiCalPending.textContent = `Pendientes: ${cal.pending || 0}`;
    if (aiCalExecuted) aiCalExecuted.textContent = `Ejecutadas: ${cal.executed || 0}`;
    if (aiCalRejected) aiCalRejected.textContent = `Rechazadas: ${cal.rejected || 0}`;
    if (aiCalRate) aiCalRate.textContent = `Tasa aprobación: ${cal.approvalRatePct !== null && cal.approvalRatePct !== undefined ? `${cal.approvalRatePct}%` : '--'}`;

    if (aiPendingBadge) {
      const count = cal.pending || 0;
      aiPendingBadge.textContent = String(count);
      aiPendingBadge.classList.toggle('hidden', count === 0);
    }
  }

  function renderDecisionsList() {
    const filtered = activeStatusFilter === 'all'
      ? decisionsCache
      : decisionsCache.filter((d) => d.status === activeStatusFilter);

    if (filtered.length === 0) {
      aiDecisionsList.innerHTML = `<div class="empty-placeholder">No hay propuestas en estado "${escapeHtml(activeStatusFilter)}".</div>`;
      if (!filtered.some((d) => d.id === selectedDecisionId)) {
        selectedDecisionId = null;
        renderDecisionDetail(null);
      }
      return;
    }

    if (!selectedDecisionId || !filtered.some((d) => d.id === selectedDecisionId)) {
      selectedDecisionId = filtered[0].id;
    }

    aiDecisionsList.innerHTML = filtered.map((d) => {
      const st = STATUS_META[d.status] || { label: d.status, cls: 'ai-status-muted' };
      const rk = RISK_META[d.risk] || RISK_META.medium;
      const activeCls = d.id === selectedDecisionId ? ' active' : '';
      return `
        <button type="button" class="ai-report-item${activeCls}" data-decision-id="${escapeHtml(d.id)}">
          <div class="ai-report-item-top">
            <span class="ai-sev-badge ${st.cls}">${escapeHtml(st.label)}</span>
            <span class="ai-sev-badge ${rk.cls}">${escapeHtml(rk.label)}</span>
            <span class="muted mv-text-xs">${escapeHtml(formatDateTime(d.createdAt))}</span>
          </div>
          <div class="ai-report-item-title">${escapeHtml(d.title || d.action?.label || 'Propuesta IA')}</div>
          <div class="ai-report-item-meta">
            <span>📡 ${escapeHtml(d.routerName || d.routerId)}</span>
            <span>⚡ ${escapeHtml(d.action?.type || '-')}</span>
          </div>
        </button>
      `;
    }).join('');

    const current = filtered.find((d) => d.id === selectedDecisionId) || filtered[0];
    renderDecisionDetail(current);
  }

  function renderDecisionDetail(dec) {
    if (!dec) {
      aiDecisionDetail.innerHTML = '<div class="empty-placeholder">Selecciona una propuesta para revisar el diagnóstico, los guardrails anti-lockout, simular en Dry-Run, aprobar o rechazar.</div>';
      return;
    }

    const st = STATUS_META[dec.status] || { label: dec.status, cls: 'ai-status-muted' };
    const rk = RISK_META[dec.risk] || RISK_META.medium;
    const checks = Array.isArray(dec.guardrails?.checks) ? dec.guardrails.checks : [];
    const warnings = Array.isArray(dec.guardrails?.warnings) ? dec.guardrails.warnings : [];
    const evidence = Array.isArray(dec.evidence) ? dec.evidence : [];
    const previewLines = Array.isArray(dec.action?.routerOsPreview) ? dec.action.routerOsPreview : [];
    const lastDryRun = Array.isArray(dec.dryRunHistory) && dec.dryRunHistory.length > 0 ? dec.dryRunHistory[0] : null;
    const canRollback = (dec.status === 'executed' || dec.status === 'failed') && Boolean(dec.rollbackPlan?.actionType);

    aiDecisionDetail.innerHTML = `
      <div class="ai-detail-header">
        <div>
          <div class="ai-title-row">
            <span class="ai-sev-badge ${st.cls}">${escapeHtml(st.label)}</span>
            <span class="ai-sev-badge ${rk.cls}">${escapeHtml(rk.label)}</span>
            <span class="ai-meta-chip">📡 ${escapeHtml(dec.routerName || dec.routerId)}</span>
            <span class="ai-meta-chip">⚡ ${escapeHtml(dec.action?.type || '-')}</span>
          </div>
          <h3 class="mv-mt-6 mv-mb-4">${escapeHtml(dec.title || 'Propuesta IA')}</h3>
          <div class="muted mv-text-xs">
            Creada: ${escapeHtml(formatDateTime(dec.createdAt))} · Caduca: ${escapeHtml(formatDateTime(dec.expiresAt))} · Origen: ${escapeHtml(dec.trigger || 'manual')}
          </div>
        </div>
        <div class="ai-detail-actions">
          ${dec.status === 'pending' ? `
            <input type="text" id="aiDecRejectReason" class="form-input ai-reject-input" maxlength="300" placeholder="Motivo opcional si rechazas..." />
            <button type="button" class="btn btn-secondary btn-sm" id="btnDecDryRun" data-id="${escapeHtml(dec.id)}">🧪 Simular (Dry-Run)</button>
            <button type="button" class="btn btn-primary btn-sm" id="btnDecApprove" data-id="${escapeHtml(dec.id)}">✅ Aprobar y Ejecutar</button>
            <button type="button" class="btn btn-danger btn-sm" id="btnDecReject" data-id="${escapeHtml(dec.id)}">❌ Rechazar</button>
          ` : ''}
          ${canRollback ? `
            <button type="button" class="btn btn-secondary btn-sm" id="btnDecRollback" data-id="${escapeHtml(dec.id)}">↩️ Revertir (Rollback)</button>
          ` : ''}
          <button type="button" class="btn btn-secondary btn-sm" id="btnDecDelete" data-id="${escapeHtml(dec.id)}">🗑️</button>
        </div>
      </div>

      <div class="ai-detail-section">
        <h4>🔎 Diagnóstico</h4>
        <p>${escapeHtml(dec.diagnosis || '')}</p>
        ${evidence.length > 0 ? `
          <ul class="ai-evidence-list">
            ${evidence.map((e) => `<li>${escapeHtml(e)}</li>`).join('')}
          </ul>
        ` : ''}
      </div>

      <div class="ai-detail-section">
        <h4>⚡ Acción Propuesta (Catálogo Cerrado)</h4>
        <p><strong>${escapeHtml(dec.action?.summary || '')}</strong></p>
        <pre class="cfg-help-pre">${escapeHtml(previewLines.join('\n'))}</pre>
      </div>

      <div class="ai-detail-section">
        <h4>↩️ Plan de Reversión (Rollback)</h4>
        <p>${escapeHtml(dec.rollbackPlan?.summary || 'Sin plan de reversión.')}</p>
      </div>

      <div class="ai-detail-section">
        <h4>🛡️ Guardrails Deterministas Anti-Lockout</h4>
        <ul class="ai-guardrails-list">
          ${checks.map((c) => `<li>${c.passed ? '✅' : '❌'} ${escapeHtml(c.detail || c.id)}</li>`).join('')}
        </ul>
        ${warnings.length > 0 ? `
          <div class="ai-feedback ai-feedback-err mv-mt-6">${warnings.map((w) => escapeHtml(w)).join(' · ')}</div>
        ` : ''}
      </div>

      ${lastDryRun ? `
        <div class="ai-detail-section">
          <h4>🧪 Última Simulación (Dry-Run · ${escapeHtml(formatDateTime(lastDryRun.at))})</h4>
          <p>
            Guardrails: <strong>${lastDryRun.guardrailsPassed ? 'OK' : 'BLOQUEADO'}</strong> ·
            Credenciales de escritura: <strong>${lastDryRun.writeCredentialsConfigured ? 'Configuradas' : 'Pendientes'}</strong>
          </p>
          ${lastDryRun.liveCheck ? `<p class="muted mv-text-sm">Chequeo en vivo: ${escapeHtml(lastDryRun.liveCheck.details || lastDryRun.liveCheck.wouldExecute || '')}</p>` : ''}
          ${Array.isArray(lastDryRun.warnings) && lastDryRun.warnings.length > 0 ? `<p class="muted mv-text-xs">⚠️ ${escapeHtml(lastDryRun.warnings.join(' · '))}</p>` : ''}
        </div>
      ` : ''}

      ${dec.decision ? `
        <div class="ai-detail-section">
          <h4>👤 Decisión Humana</h4>
          <p>
            <strong>${escapeHtml(dec.decision.action === 'approved' ? 'Aprobada' : 'Rechazada')}</strong>
            por <code>${escapeHtml(dec.decision.by || 'admin')}</code> el ${escapeHtml(formatDateTime(dec.decision.at))}
            ${dec.decision.reason ? ` — Motivo: "${escapeHtml(dec.decision.reason)}"` : ''}
            ${dec.decision.note ? ` — Nota: "${escapeHtml(dec.decision.note)}"` : ''}
          </p>
        </div>
      ` : ''}

      ${dec.execution ? `
        <div class="ai-detail-section">
          <h4>🚀 Resultado de Ejecución</h4>
          <p>
            Estado: <strong>${dec.execution.ok ? 'Éxito' : 'Error'}</strong>
            (${dec.execution.durationMs || 0} ms · usuario <code>${escapeHtml(dec.execution.executedAsUser || '-')}</code>)
          </p>
          <p class="muted mv-text-sm">${escapeHtml(dec.execution.ok ? (dec.execution.output?.message || 'Completado') : (dec.execution.error || 'Error'))}</p>
        </div>
      ` : ''}

      ${dec.rollback ? `
        <div class="ai-detail-section">
          <h4>↩️ Resultado de Rollback</h4>
          <p>${escapeHtml(dec.rollback.ok ? (dec.rollback.output?.message || 'Revertido correctamente') : (dec.rollback.error || 'Error'))}</p>
        </div>
      ` : ''}
    `;

    bindDetailButtons(dec);
  }

  function bindDetailButtons(dec) {
    const btnDryRun = document.getElementById('btnDecDryRun');
    const btnApprove = document.getElementById('btnDecApprove');
    const btnReject = document.getElementById('btnDecReject');
    const btnRollback = document.getElementById('btnDecRollback');
    const btnDelete = document.getElementById('btnDecDelete');

    if (btnDryRun) {
      btnDryRun.addEventListener('click', async () => {
        btnDryRun.disabled = true;
        showFeedback(aiPhase2Feedback, 'Ejecutando simulación Dry-Run (sin modificar RouterOS)...');
        try {
          const res = await apiFetch(`/api/ai/decisions/${encodeURIComponent(dec.id)}/dry-run`, { method: 'POST' });
          const data = await res.json();
          if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
          upsertLocalDecision(data.decision);
          showFeedback(aiPhase2Feedback, 'Simulación Dry-Run completada.');
          showToast('Dry-Run completado.', 'success');
        } catch (err) {
          showFeedback(aiPhase2Feedback, `Error en Dry-Run: ${err.message}`, true);
        } finally {
          btnDryRun.disabled = false;
        }
      });
    }

    if (btnApprove) {
      btnApprove.addEventListener('click', async () => {
        const confirmed = await showConfirmModal({
          title: `Aprobar y ejecutar en ${dec.routerName}`,
          message: `Acción: ${dec.action?.summary || dec.title}. Se ejecutará usando la credencial de escritura separada.`,
          confirmLabel: 'Aprobar y Ejecutar',
          danger: false,
        });
        if (!confirmed) return;
        btnApprove.disabled = true;
        showFeedback(aiPhase2Feedback, 'Ejecutando acción aprobada en RouterOS...');
        try {
          const res = await apiFetch(`/api/ai/decisions/${encodeURIComponent(dec.id)}/approve`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({}),
          });
          const data = await res.json();
          if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
          upsertLocalDecision(data.decision);
          await loadDecisions();
          showFeedback(aiPhase2Feedback, `Acción ejecutada: ${data.decision.execution?.output?.message || 'OK'}`);
          showToast('Acción aprobada y ejecutada.', 'success');
        } catch (err) {
          showFeedback(aiPhase2Feedback, `No se pudo ejecutar: ${err.message}`, true);
          await loadDecisions();
        } finally {
          btnApprove.disabled = false;
        }
      });
    }

    if (btnReject) {
      btnReject.addEventListener('click', async () => {
        const reasonInput = document.getElementById('aiDecRejectReason');
        const reason = reasonInput ? reasonInput.value.trim() : '';
        btnReject.disabled = true;
        try {
          const res = await apiFetch(`/api/ai/decisions/${encodeURIComponent(dec.id)}/reject`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ reason }),
          });
          const data = await res.json();
          if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
          upsertLocalDecision(data.decision);
          await loadDecisions();
          showFeedback(aiPhase2Feedback, 'Propuesta rechazada y registrada para calibración.');
          showToast('Propuesta rechazada.', 'info');
        } catch (err) {
          showFeedback(aiPhase2Feedback, `Error rechazando propuesta: ${err.message}`, true);
        } finally {
          btnReject.disabled = false;
        }
      });
    }

    if (btnRollback) {
      btnRollback.addEventListener('click', async () => {
        const confirmed = await showConfirmModal({
          title: `Ejecutar Rollback en ${dec.routerName}`,
          message: dec.rollbackPlan?.summary || 'Se revertirá la acción ejecutada previamente.',
          confirmLabel: 'Revertir',
          danger: false,
        });
        if (!confirmed) return;
        btnRollback.disabled = true;
        try {
          const res = await apiFetch(`/api/ai/decisions/${encodeURIComponent(dec.id)}/rollback`, { method: 'POST' });
          const data = await res.json();
          if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
          upsertLocalDecision(data.decision);
          await loadDecisions();
          showFeedback(aiPhase2Feedback, `Rollback ejecutado: ${data.decision.rollback?.output?.message || 'OK'}`);
          showToast('Rollback completado.', 'success');
        } catch (err) {
          showFeedback(aiPhase2Feedback, `Error en rollback: ${err.message}`, true);
        } finally {
          btnRollback.disabled = false;
        }
      });
    }

    if (btnDelete) {
      btnDelete.addEventListener('click', async () => {
        const confirmed = await showConfirmModal({
          title: 'Eliminar propuesta',
          message: '¿Eliminar esta propuesta del historial de Fase 2?',
          confirmLabel: 'Eliminar',
          danger: true,
        });
        if (!confirmed) return;
        try {
          const res = await apiFetch(`/api/ai/decisions/${encodeURIComponent(dec.id)}`, { method: 'DELETE' });
          const data = await res.json();
          if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
          decisionsCache = decisionsCache.filter((d) => d.id !== dec.id);
          if (selectedDecisionId === dec.id) selectedDecisionId = null;
          renderDecisionsList();
          showToast('Propuesta eliminada.', 'info');
        } catch (err) {
          showFeedback(aiPhase2Feedback, `Error eliminando propuesta: ${err.message}`, true);
        }
      });
    }
  }

  function upsertLocalDecision(dec) {
    if (!dec || !dec.id) return;
    const idx = decisionsCache.findIndex((d) => d.id === dec.id);
    if (idx >= 0) {
      decisionsCache[idx] = dec;
    } else {
      decisionsCache.unshift(dec);
    }
    selectedDecisionId = dec.id;
    renderDecisionsList();
  }

  async function loadDecisions({ silent = false } = {}) {
    try {
      const res = await apiFetch('/api/ai/decisions?status=all&limit=100');
      const data = await res.json();
      if (!res.ok || !data.success) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      decisionsCache = Array.isArray(data.decisions) ? data.decisions : [];
      if (data.phase2) syncPhase2Header(data.phase2);
      if (data.calibration) renderCalibration(data.calibration);
      renderDecisionsList();
    } catch (err) {
      if (!silent) {
        showToast(`Error cargando propuestas IA: ${err.message}`, 'error');
      }
    }
  }

  // Sub-tab switcher
  if (aiSubtabs) {
    aiSubtabs.addEventListener('click', (e) => {
      const btn = e.target.closest('.ai-subtab-btn');
      if (!btn) return;
      const target = btn.getAttribute('data-ai-subtab');
      aiSubtabs.querySelectorAll('.ai-subtab-btn').forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      if (aiPhase1Section) aiPhase1Section.classList.toggle('hidden', target !== 'reports');
      if (aiPhase2Section) aiPhase2Section.classList.toggle('hidden', target !== 'decisions');
      if (target === 'decisions') {
        populatePhase2Routers();
        loadDecisions();
      }
    });
  }

  // One-click Kill Switch
  if (aiKillSwitchBtn) {
    aiKillSwitchBtn.addEventListener('click', async () => {
      const nextMode = phase2Config?.autonomyMode === 'suggest' ? 'off' : 'suggest';
      aiKillSwitchBtn.disabled = true;
      try {
        const res = await apiFetch('/api/ai/phase2/config', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ autonomyMode: nextMode }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
        syncPhase2Header(data.config);
        showToast(
          nextMode === 'suggest'
            ? 'Fase 2 activada en modo Human-in-the-Loop (Sugerir y Aprobar).'
            : 'Kill Switch activado: Fase 2 congelada (Solo Lectura).',
          nextMode === 'suggest' ? 'success' : 'info'
        );
      } catch (err) {
        showToast(`Error cambiando Kill Switch: ${err.message}`, 'error');
      } finally {
        aiKillSwitchBtn.disabled = false;
      }
    });
  }

  if (btnAiTogglePhase2Config && aiPhase2ConfigPanel) {
    btnAiTogglePhase2Config.addEventListener('click', () => {
      populatePhase2Routers();
      aiPhase2ConfigPanel.classList.toggle('hidden');
    });
  }

  if (aiPhase2ConfigForm) {
    aiPhase2ConfigForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (btnAiSavePhase2Config) btnAiSavePhase2Config.disabled = true;
      showFeedback(aiPhase2ConfigFeedback, 'Guardando guardrails de Fase 2...');
      try {
        const res = await apiFetch('/api/ai/phase2/config', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            autonomyMode: aiP2AutonomyMode?.value || 'off',
            proposalTtlHours: Number.parseInt(aiP2TtlHours?.value || '24', 10),
            protectedIps: aiP2ProtectedIps?.value || '',
            autoProposeOnCriticalEvents: Boolean(aiP2AutoEvents?.checked),
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
        syncPhase2Header(data.config);
        showFeedback(aiPhase2ConfigFeedback, 'Guardrails guardados correctamente.');
        showToast('Configuración Fase 2 guardada.', 'success');
      } catch (err) {
        showFeedback(aiPhase2ConfigFeedback, `Error: ${err.message}`, true);
      } finally {
        if (btnAiSavePhase2Config) btnAiSavePhase2Config.disabled = false;
      }
    });
  }

  if (aiWriteCredForm) {
    aiWriteCredForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (btnAiSaveWriteCred) btnAiSaveWriteCred.disabled = true;
      showFeedback(aiPhase2ConfigFeedback, 'Guardando credencial de escritura cifrada...');
      try {
        const res = await apiFetch('/api/ai/phase2/config', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            writeCredential: {
              routerId: aiWriteCredRouter?.value || 'default',
              user: aiWriteCredUser?.value.trim() || '',
              password: aiWriteCredPass?.value || '',
            },
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
        syncPhase2Header(data.config);
        if (aiWriteCredPass) aiWriteCredPass.value = '';
        showFeedback(aiPhase2ConfigFeedback, 'Credencial de escritura cifrada y guardada.');
        showToast('Credencial de escritura guardada.', 'success');
      } catch (err) {
        showFeedback(aiPhase2ConfigFeedback, `Error: ${err.message}`, true);
      } finally {
        if (btnAiSaveWriteCred) btnAiSaveWriteCred.disabled = false;
      }
    });
  }

  if (btnAiClearWriteCred) {
    btnAiClearWriteCred.addEventListener('click', async () => {
      const routerId = aiWriteCredRouter?.value || 'default';
      const confirmed = await showConfirmModal({
        title: 'Eliminar credencial de escritura',
        message: `¿Eliminar la credencial de escritura configurada para "${routerId}"?`,
        confirmLabel: 'Eliminar',
        danger: true,
      });
      if (!confirmed) return;
      try {
        const res = await apiFetch('/api/ai/phase2/config', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ writeCredential: { routerId, clear: true } }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
        syncPhase2Header(data.config);
        showFeedback(aiPhase2ConfigFeedback, 'Credencial de escritura eliminada.');
      } catch (err) {
        showFeedback(aiPhase2ConfigFeedback, `Error: ${err.message}`, true);
      }
    });
  }

  if (btnAiProposeNow) {
    btnAiProposeNow.addEventListener('click', async () => {
      const routerId = aiProposeRouter?.value || undefined;
      const focusPrompt = aiProposeFocus?.value.trim() || '';
      btnAiProposeNow.disabled = true;
      const prevText = btnAiProposeNow.textContent;
      btnAiProposeNow.textContent = '⏳ Analizando...';
      showFeedback(aiPhase2Feedback, 'Analizando telemetría y validando posibles acciones contra los guardrails...');
      try {
        const res = await apiFetch('/api/ai/decisions/propose', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ routerId, focusPrompt }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) throw new Error(data.error || `HTTP ${res.status}`);
        await loadDecisions();
        const rejectedInfo = Array.isArray(data.rejectedByGuardrails) && data.rejectedByGuardrails.length > 0
          ? ` (${data.rejectedByGuardrails.length} descartada/s por guardrails anti-lockout)`
          : '';
        showFeedback(aiPhase2Feedback, `${data.summary || 'Análisis completado.'}${rejectedInfo}`);
        showToast(`Análisis Fase 2 completado (${(data.proposals || []).length} propuesta/s).`, 'success');
      } catch (err) {
        showFeedback(aiPhase2Feedback, `No se pudieron generar propuestas: ${err.message}`, true);
      } finally {
        btnAiProposeNow.disabled = false;
        btnAiProposeNow.textContent = prevText;
      }
    });
  }

  if (aiDecisionStatusFilter) {
    aiDecisionStatusFilter.addEventListener('click', (e) => {
      const btn = e.target.closest('.chip');
      if (!btn) return;
      aiDecisionStatusFilter.querySelectorAll('.chip').forEach((c) => c.classList.remove('active'));
      btn.classList.add('active');
      activeStatusFilter = btn.getAttribute('data-status') || 'pending';
      renderDecisionsList();
    });
  }

  aiDecisionsList.addEventListener('click', (e) => {
    const item = e.target.closest('.ai-report-item');
    if (!item) return;
    const id = item.getAttribute('data-decision-id');
    if (!id) return;
    selectedDecisionId = id;
    renderDecisionsList();
  });

  bridge.onAiDecisionUpdated = () => {
    loadDecisions();
  };

  bridge.onAiPhase2ConfigUpdated = (cfg) => {
    syncPhase2Header(cfg);
  };

  return {
    populatePhase2Routers,
    loadDecisions,
  };
}
