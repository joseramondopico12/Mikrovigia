import { apiFetch, escapeHtml, showToast, showConfirmModal } from './utils.js';
import { sharedState, bridge } from './state.js';

const SCHEDULE_LABELS = {
  off: 'Desactivada (manual)',
  daily: 'Diaria',
  weekly: 'Semanal',
  both: 'Diaria + Semanal',
};

const DAY_NAMES = ['Domingo', 'Lunes', 'Martes', 'Miércoles', 'Jueves', 'Viernes', 'Sábado'];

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

function getSeverityInfo(severity) {
  const s = String(severity || 'ok').toLowerCase();
  if (s === 'critical') return { label: 'Crítico', cls: 'ai-sev-critical' };
  if (s === 'warning') return { label: 'Atención', cls: 'ai-sev-warning' };
  return { label: 'Saludable', cls: 'ai-sev-ok' };
}

export function initAiReports() {
  const tabBadgeAi = document.getElementById('tabBadgeAi');
  const aiMetaProvider = document.getElementById('aiMetaProvider');
  const aiMetaSchedule = document.getElementById('aiMetaSchedule');
  const aiMetaNextRun = document.getElementById('aiMetaNextRun');
  const aiGeneratePeriod = document.getElementById('aiGeneratePeriod');
  const aiGenerateRouter = document.getElementById('aiGenerateRouter');
  const btnAiGenerateNow = document.getElementById('btnAiGenerateNow');
  const btnAiToggleConfig = document.getElementById('btnAiToggleConfig');
  const aiActionFeedback = document.getElementById('aiActionFeedback');

  const aiConfigPanel = document.getElementById('aiConfigPanel');
  const aiModeSwitcher = document.getElementById('aiModeSwitcher');
  const aiModeHint = document.getElementById('aiModeHint');
  const aiLocalDockerHelp = document.getElementById('aiLocalDockerHelp');
  const aiConfigForm = document.getElementById('aiConfigForm');
  const aiCfgEnabled = document.getElementById('aiCfgEnabled');
  const aiCfgProvider = document.getElementById('aiCfgProvider');
  const aiCfgModel = document.getElementById('aiCfgModel');
  const aiModelChips = document.getElementById('aiModelChips');
  const aiCfgBaseUrl = document.getElementById('aiCfgBaseUrl');
  const aiCfgApiKey = document.getElementById('aiCfgApiKey');
  const aiCfgKeyStatus = document.getElementById('aiCfgKeyStatus');
  const aiCfgTimeoutSec = document.getElementById('aiCfgTimeoutSec');
  const aiCfgSchedule = document.getElementById('aiCfgSchedule');
  const aiCfgHour = document.getElementById('aiCfgHour');
  const aiCfgDayOfWeek = document.getElementById('aiCfgDayOfWeek');
  const aiCfgTargetRouter = document.getElementById('aiCfgTargetRouter');
  const aiCfgRetentionDays = document.getElementById('aiCfgRetentionDays');
  const aiCfgCustomPrompt = document.getElementById('aiCfgCustomPrompt');
  const aiCfgRedact = document.getElementById('aiCfgRedact');
  const aiCfgAllowLocal = document.getElementById('aiCfgAllowLocal');
  const aiCfgDeliverWebhook = document.getElementById('aiCfgDeliverWebhook');
  const aiCfgClearKey = document.getElementById('aiCfgClearKey');
  const btnAiTestConn = document.getElementById('btnAiTestConn');
  const btnAiSaveConfig = document.getElementById('btnAiSaveConfig');
  const aiConfigFeedback = document.getElementById('aiConfigFeedback');

  const aiPeriodFilter = document.getElementById('aiPeriodFilter');
  const aiReportsList = document.getElementById('aiReportsList');
  const aiReportDetail = document.getElementById('aiReportDetail');

  if (!aiReportsList || !aiReportDetail) return;

  let currentConfig = null;
  let reportsCache = [];
  const reportDetailCache = new Map();
  let selectedReportId = null;
  let activePeriodFilter = 'all';
  let activeMode = 'api';
  let loadedOnce = false;

  function showFeedback(el, message, isError = false) {
    if (!el) return;
    if (!message) {
      el.textContent = '';
      el.classList.add('hidden');
      el.classList.remove('ai-feedback-err', 'ai-feedback-ok');
      return;
    }
    el.textContent = message;
    el.classList.remove('hidden');
    el.classList.toggle('ai-feedback-err', Boolean(isError));
    el.classList.toggle('ai-feedback-ok', !isError);
  }

  function populateRouterSelects() {
    const routers = Array.isArray(sharedState.routersList) ? sharedState.routersList : [];
    const targets = [aiGenerateRouter, aiCfgTargetRouter].filter(Boolean);
    for (const sel of targets) {
      const prev = sel.value || 'all';
      sel.innerHTML = '<option value="all">🛰️ Toda la Flota</option>';
      for (const r of routers) {
        const opt = document.createElement('option');
        opt.value = r.id;
        opt.textContent = `📡 ${r.displayName || r.name || r.id}`;
        sel.appendChild(opt);
      }
      if (Array.from(sel.options).some((o) => o.value === prev)) {
        sel.value = prev;
      } else {
        sel.value = 'all';
      }
    }
  }

  function renderModelChips(providerKey) {
    if (!aiModelChips) return;
    const preset = currentConfig?.presets?.[providerKey];
    const models = Array.isArray(preset?.recommendedModels) ? preset.recommendedModels : [];
    if (models.length === 0) {
      aiModelChips.innerHTML = '';
      return;
    }
    aiModelChips.innerHTML = models.map((m) => `
      <button type="button" class="ai-model-chip" data-model-name="${escapeHtml(m)}">${escapeHtml(m)}</button>
    `).join('');
  }

  function applyProviderPreset(providerKey) {
    const preset = currentConfig?.presets?.[providerKey];
    if (!preset) return;
    if (aiCfgBaseUrl) aiCfgBaseUrl.value = preset.baseUrl || '';
    if (aiCfgModel) aiCfgModel.value = preset.defaultModel || '';
    if (aiCfgRedact) aiCfgRedact.checked = Boolean(preset.defaultRedact);
    if (aiCfgAllowLocal) aiCfgAllowLocal.checked = Boolean(preset.allowLocal);
    if (aiCfgTimeoutSec) {
      aiCfgTimeoutSec.value = String(Math.round((preset.defaultTimeoutMs || 90000) / 1000));
    }
    if (aiCfgKeyStatus && !currentConfig?.apiKeyConfigured) {
      aiCfgKeyStatus.textContent = preset.requiresApiKey ? '(requerida)' : '(opcional en local)';
    }
    renderModelChips(providerKey);
  }

  function applyConnectionMode(mode, { applyPresetDefaults = false } = {}) {
    activeMode = mode === 'local' ? 'local' : 'api';

    if (aiModeSwitcher) {
      aiModeSwitcher.querySelectorAll('.ai-mode-btn').forEach((btn) => {
        btn.classList.toggle('active', btn.getAttribute('data-ai-mode') === activeMode);
      });
    }

    if (aiModeHint) {
      aiModeHint.textContent = activeMode === 'local'
        ? 'Modo Local (VM sin GPU / 16 GB RAM): usa modelos ligeros 3B-4B (ej. qwen2.5:3b, ~2.5 GB RAM) y timeout ampliado a 180s. Ollama descarga el modelo de RAM a los 2 min de inactividad.'
        : 'Modo API en la nube: consumo de RAM/CPU casi nulo en tu VM compartida. Se recomienda mantener activado el anonimizado de IPs/MACs/nombres.';
    }

    if (aiLocalDockerHelp) {
      aiLocalDockerHelp.classList.toggle('hidden', activeMode !== 'local');
    }

    if (aiCfgProvider) {
      let currentValidForMode = false;
      let firstForMode = activeMode === 'local' ? 'ollama' : 'gemini';
      Array.from(aiCfgProvider.options).forEach((opt) => {
        const optMode = opt.getAttribute('data-provider-mode') || 'api';
        const visible = optMode === activeMode;
        opt.hidden = !visible;
        opt.disabled = !visible;
        if (visible && opt.value === aiCfgProvider.value) {
          currentValidForMode = true;
        }
      });
      if (!currentValidForMode) {
        aiCfgProvider.value = firstForMode;
      }
      renderModelChips(aiCfgProvider.value);
      if (applyPresetDefaults) {
        applyProviderPreset(aiCfgProvider.value);
      }
    }
  }

  function renderStatusHeader(cfg) {
    if (!cfg) return;
    const presetLabel = cfg.presets?.[cfg.provider]?.label || cfg.provider || 'Sin configurar';
    const modeTag = cfg.connectionMode === 'local' ? '🏠 Local' : '☁️ API';
    if (aiMetaProvider) {
      aiMetaProvider.textContent = cfg.enabled
        ? `${modeTag}: ${presetLabel} (${cfg.model || '--'})`
        : `${modeTag}: Inactivo (${presetLabel})`;
    }
    if (aiMetaSchedule) {
      let schedText = SCHEDULE_LABELS[cfg.schedule] || 'Desactivada';
      if (cfg.schedule === 'daily') {
        schedText += ` · ${String(cfg.scheduleHour).padStart(2, '0')}:00`;
      } else if (cfg.schedule === 'weekly') {
        schedText += ` · ${DAY_NAMES[cfg.scheduleDayOfWeek] || 'Lunes'} ${String(cfg.scheduleHour).padStart(2, '0')}:00`;
      } else if (cfg.schedule === 'both') {
        schedText += ` · ${String(cfg.scheduleHour).padStart(2, '0')}:00`;
      }
      aiMetaSchedule.textContent = `Programación: ${schedText}`;
    }
    if (aiMetaNextRun) {
      aiMetaNextRun.textContent = cfg.nextScheduledRun
        ? `Próximo informe: ${formatDateTime(cfg.nextScheduledRun)}`
        : 'Próximo informe: Manual';
    }
  }

  function syncFormFromConfig(cfg) {
    if (!cfg) return;
    currentConfig = cfg;
    populateRouterSelects();
    renderStatusHeader(cfg);

    const detectedMode = cfg.connectionMode || cfg.presets?.[cfg.provider]?.mode || 'api';
    if (aiCfgEnabled) aiCfgEnabled.checked = Boolean(cfg.enabled);
    if (aiCfgProvider) aiCfgProvider.value = cfg.provider || 'gemini';
    applyConnectionMode(detectedMode, { applyPresetDefaults: false });
    if (aiCfgModel) aiCfgModel.value = cfg.model || '';
    if (aiCfgBaseUrl) aiCfgBaseUrl.value = cfg.baseUrl || '';
    if (aiCfgApiKey) aiCfgApiKey.value = '';
    if (aiCfgClearKey) aiCfgClearKey.checked = false;
    if (aiCfgTimeoutSec) {
      const sec = Math.round((Number(cfg.timeoutMs) || 90000) / 1000);
      aiCfgTimeoutSec.value = String(Math.min(300, Math.max(15, sec)));
    }
    if (aiCfgKeyStatus) {
      const preset = cfg.presets?.[cfg.provider];
      if (cfg.apiKeyConfigured) {
        aiCfgKeyStatus.textContent = `(guardada ${cfg.apiKeyMask || '••••'})`;
      } else if (preset && !preset.requiresApiKey) {
        aiCfgKeyStatus.textContent = '(opcional en local)';
      } else {
        aiCfgKeyStatus.textContent = '(sin configurar)';
      }
    }
    if (aiCfgSchedule) aiCfgSchedule.value = cfg.schedule || 'off';
    if (aiCfgHour) aiCfgHour.value = String(cfg.scheduleHour ?? 8);
    if (aiCfgDayOfWeek) aiCfgDayOfWeek.value = String(cfg.scheduleDayOfWeek ?? 1);
    if (aiCfgTargetRouter && Array.from(aiCfgTargetRouter.options).some((o) => o.value === cfg.targetRouterId)) {
      aiCfgTargetRouter.value = cfg.targetRouterId || 'all';
    }
    if (aiCfgRetentionDays) {
      const retVal = String(cfg.retentionDays ?? 30);
      if (!Array.from(aiCfgRetentionDays.options).some((o) => o.value === retVal)) {
        const opt = document.createElement('option');
        opt.value = retVal;
        opt.textContent = retVal === '0' ? 'No eliminar automáticamente' : `Tras ${retVal} días`;
        aiCfgRetentionDays.appendChild(opt);
      }
      aiCfgRetentionDays.value = retVal;
    }
    if (aiCfgCustomPrompt) aiCfgCustomPrompt.value = cfg.customPrompt || '';
    if (aiCfgRedact) aiCfgRedact.checked = Boolean(cfg.redactSensitive);
    if (aiCfgAllowLocal) aiCfgAllowLocal.checked = Boolean(cfg.allowLocal);
    if (aiCfgDeliverWebhook) aiCfgDeliverWebhook.checked = Boolean(cfg.deliverWebhook);
  }

  function renderReportsList() {
    const filtered = reportsCache.filter((r) => activePeriodFilter === 'all' || r.period === activePeriodFilter);
    if (tabBadgeAi) {
      tabBadgeAi.textContent = String(reportsCache.length);
    }

    if (filtered.length === 0) {
      aiReportsList.innerHTML = '<div class="empty-placeholder">No hay informes para este filtro. Genera uno manualmente o activa el envío diario/semanal.</div>';
      if (!selectedReportId || !reportsCache.some((r) => r.id === selectedReportId)) {
        renderReportDetail(null);
      }
      return;
    }

    if (!selectedReportId || !filtered.some((r) => r.id === selectedReportId)) {
      selectedReportId = filtered[0].id;
    }

    aiReportsList.innerHTML = filtered.map((rep) => {
      const isSelected = rep.id === selectedReportId;
      const sev = getSeverityInfo(rep.severity);
      const periodLabel = rep.period === 'weekly' ? 'Semanal (7d)' : 'Diario (24h)';
      const triggerLabel = rep.trigger === 'scheduled' ? 'Automático' : 'Manual';
      return `
        <button type="button" class="ai-report-item ${isSelected ? 'active' : ''}" data-report-id="${escapeHtml(rep.id)}">
          <div class="ai-report-item-top">
            <span class="ai-period-badge">${escapeHtml(periodLabel)} · ${escapeHtml(triggerLabel)}</span>
            <span class="ai-score-pill ${sev.cls}">${escapeHtml(String(rep.healthScore ?? '--'))}/100</span>
          </div>
          <div class="ai-report-item-title">${escapeHtml(rep.headline || 'Informe IA')}</div>
          <div class="ai-report-item-meta">
            <span>${escapeHtml(formatDateTime(rep.createdAt))}</span>
            <span>${escapeHtml(rep.model || rep.provider || '')}</span>
          </div>
        </button>
      `;
    }).join('');

    const selected = reportsCache.find((r) => r.id === selectedReportId) || filtered[0];
    loadAndRenderReportDetail(selected);
  }

  async function loadAndRenderReportDetail(summaryRep) {
    if (!summaryRep) {
      renderReportDetail(null);
      return;
    }
    const id = summaryRep.id;
    const cached = reportDetailCache.get(id);
    if (cached) {
      renderReportDetail(cached);
      return;
    }
    if (typeof summaryRep.markdownReport === 'string') {
      reportDetailCache.set(id, summaryRep);
      renderReportDetail(summaryRep);
      return;
    }

    aiReportDetail.innerHTML = '<div class="empty-placeholder">Cargando detalle completo del informe IA...</div>';
    try {
      const res = await apiFetch(`/api/ai/reports/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (!res.ok || !data.success || !data.report) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      reportDetailCache.set(id, data.report);
      if (selectedReportId === id) {
        renderReportDetail(data.report);
      }
    } catch (err) {
      if (selectedReportId === id) {
        renderReportDetail(summaryRep);
      }
      showToast(`No se pudo cargar el detalle del informe IA: ${err.message}`, 'error');
    }
  }

  function renderReportDetail(rep) {
    if (!rep) {
      aiReportDetail.innerHTML = '<div class="empty-placeholder">Selecciona un informe de la lista para ver el diagnóstico completo, hallazgos y recomendaciones de solo lectura.</div>';
      return;
    }

    const sev = getSeverityInfo(rep.severity);
    const periodLabel = rep.period === 'weekly' ? 'Semanal (7 días)' : 'Diario (24 horas)';
    const ts = rep.telemetrySummary || {};
    const findings = Array.isArray(rep.findings) ? rep.findings : [];
    const recs = Array.isArray(rep.recommendations) ? rep.recommendations : [];
    const webhookStatus = rep.delivery?.webhook?.attempted
      ? (rep.delivery.webhook.ok ? 'Webhook enviado' : `Webhook error: ${rep.delivery.webhook.error || 'fallo'}`)
      : 'Solo panel web';

    const findingsHtml = findings.length > 0
      ? findings.map((f) => {
        const fSev = String(f.severity || 'info').toLowerCase();
        const fCls = fSev === 'critical' ? 'ai-sev-critical' : fSev === 'warning' ? 'ai-sev-warning' : 'ai-sev-ok';
        return `
          <div class="ai-finding-card">
            <div class="ai-finding-head">
              <strong>${escapeHtml(f.title || 'Hallazgo')}</strong>
              <span class="ai-sev-tag ${fCls}">${escapeHtml(f.category || 'general')} · ${escapeHtml(fSev)}</span>
            </div>
            <p class="mv-text-base mv-mt-4">${escapeHtml(f.detail || '')}</p>
            ${f.evidence ? `<div class="ai-evidence mono">${escapeHtml(f.evidence)}</div>` : ''}
          </div>
        `;
      }).join('')
      : '<div class="muted mv-text-sm">No se registraron hallazgos destacados en este periodo.</div>';

    const recsHtml = recs.length > 0
      ? recs.map((r) => `
        <li class="ai-recommendation-item">
          <div class="ai-rec-head">
            <span class="ai-rec-prio">[${escapeHtml(String(r.priority || 'media').toUpperCase())}]</span>
            <strong>${escapeHtml(r.title || 'Recomendación')}</strong>
          </div>
          <p class="mv-text-base mv-mt-3">${escapeHtml(r.rationale || '')}</p>
          <div class="muted mv-text-xs mv-mt-3">${escapeHtml(r.readOnlyNote || 'Sugerencia en modo solo lectura para revisión humana.')}</div>
        </li>
      `).join('')
      : '<li class="muted mv-text-sm">Sin recomendaciones adicionales para este periodo.</li>';

    aiReportDetail.innerHTML = `
      <div class="ai-detail-header">
        <div class="ai-detail-score-box ${sev.cls}">
          <span class="ai-detail-score-num">${escapeHtml(String(rep.healthScore ?? '--'))}</span>
          <span class="ai-detail-score-lbl">${escapeHtml(sev.label)}</span>
        </div>
        <div class="mv-flex-1">
          <div class="ai-detail-badges">
            <span class="ai-period-badge">${escapeHtml(periodLabel)}</span>
            <span class="ai-meta-chip">Router: ${escapeHtml(rep.routerId || 'all')}</span>
            <span class="ai-meta-chip">${escapeHtml(rep.model || rep.provider || '')}</span>
            <span class="ai-meta-chip">${rep.redactedBeforeSend ? '🔒 Anonimizado' : 'Directo'}</span>
            <span class="ai-meta-chip">📤 ${escapeHtml(webhookStatus)}</span>
          </div>
          <h3 class="mv-mt-6 mv-mb-4">${escapeHtml(rep.headline || 'Informe IA')}</h3>
          <div class="muted mv-text-xs">Generado: ${escapeHtml(formatDateTime(rep.createdAt))} · Latencia: ${escapeHtml(String(rep.latencyMs || 0))} ms</div>
        </div>
        <div class="ai-detail-actions">
          <button type="button" class="btn btn-primary btn-sm" id="btnAiDownloadPdf">📄 Descargar PDF</button>
          <button type="button" class="btn btn-secondary btn-sm" id="btnAiCopyMd">📋 Copiar MD</button>
          <button type="button" class="btn btn-secondary btn-sm" id="btnAiDownloadMd">📥 .md</button>
          <button type="button" class="btn btn-secondary btn-sm text-danger" id="btnAiDeleteReport">🗑️</button>
        </div>
      </div>

      <div class="ai-kpi-strip">
        <div class="ai-kpi-mini"><span>Routers online</span><strong>${escapeHtml(String(ts.routersOnline ?? 0))}/${escapeHtml(String(ts.routersTotal ?? 0))}</strong></div>
        <div class="ai-kpi-mini"><span>Eventos ventana</span><strong>${escapeHtml(String(ts.totalEvents ?? 0))}</strong></div>
        <div class="ai-kpi-mini"><span>Bloqueos FW</span><strong>${escapeHtml(String(ts.blockedCount ?? 0))}</strong></div>
        <div class="ai-kpi-mini"><span>Netwatch caídos</span><strong>${escapeHtml(String(ts.netwatchDownCount ?? 0))}</strong></div>
        <div class="ai-kpi-mini"><span>CPU pico</span><strong>${ts.cpuPeakPct !== null && ts.cpuPeakPct !== undefined ? `${escapeHtml(String(ts.cpuPeakPct))}%` : '--'}</strong></div>
      </div>

      <div class="ai-section-block">
        <h4>📝 Resumen Ejecutivo</h4>
        <p class="ai-exec-summary">${escapeHtml(rep.executiveSummary || '')}</p>
      </div>

      <div class="ai-section-block">
        <h4>🔍 Hallazgos (${findings.length})</h4>
        <div class="ai-findings-list">${findingsHtml}</div>
      </div>

      <div class="ai-section-block">
        <h4>💡 Recomendaciones (Solo Lectura)</h4>
        <ul class="ai-recommendations-list">${recsHtml}</ul>
      </div>

      <details class="ai-markdown-details">
        <summary>📄 Ver informe completo en Markdown</summary>
        <pre class="ai-markdown-pre">${escapeHtml(rep.markdownReport || '')}</pre>
      </details>
    `;

    const btnDownloadPdf = document.getElementById('btnAiDownloadPdf');
    const btnCopyMd = document.getElementById('btnAiCopyMd');
    const btnDownloadMd = document.getElementById('btnAiDownloadMd');
    const btnDelete = document.getElementById('btnAiDeleteReport');

    if (btnDownloadPdf) {
      btnDownloadPdf.addEventListener('click', async () => {
        const prevLabel = btnDownloadPdf.textContent;
        btnDownloadPdf.disabled = true;
        btnDownloadPdf.textContent = '⏳ Generando PDF...';
        try {
          const res = await apiFetch(`/api/ai/reports/${encodeURIComponent(rep.id)}/pdf`);
          if (!res.ok) {
            let errMsg = `HTTP ${res.status}`;
            try {
              const errData = await res.json();
              if (errData?.error) errMsg = errData.error;
            } catch (_) {}
            throw new Error(errMsg);
          }
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = `mikrovigia-informe-${rep.period || 'daily'}-${rep.id || 'ai'}.pdf`;
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          showToast('Informe PDF descargado.', 'success');
        } catch (err) {
          showToast(`Error descargando PDF: ${err.message}`, 'error');
        } finally {
          btnDownloadPdf.disabled = false;
          btnDownloadPdf.textContent = prevLabel;
        }
      });
    }

    if (btnCopyMd) {
      btnCopyMd.addEventListener('click', () => {
        navigator.clipboard.writeText(rep.markdownReport || '').then(() => {
          showToast('Informe Markdown copiado al portapapeles.', 'success');
        }).catch(() => {
          showToast('No se pudo copiar al portapapeles.', 'error');
        });
      });
    }

    if (btnDownloadMd) {
      btnDownloadMd.addEventListener('click', () => {
        const blob = new Blob([rep.markdownReport || ''], { type: 'text/markdown;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `mikrovigia-informe-${rep.period || 'daily'}-${rep.id || 'ai'}.md`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
    }

    if (btnDelete) {
      btnDelete.addEventListener('click', async () => {
        const confirmed = await showConfirmModal({
          title: 'Eliminar informe IA',
          message: '¿Eliminar este informe IA del historial? Esta acción no se puede deshacer.',
          confirmLabel: 'Eliminar',
          danger: true,
        });
        if (!confirmed) return;
        try {
          const res = await apiFetch(`/api/ai/reports/${encodeURIComponent(rep.id)}`, { method: 'DELETE' });
          const data = await res.json();
          if (!res.ok || !data.success) {
            throw new Error(data.error || `HTTP ${res.status}`);
          }
          reportsCache = reportsCache.filter((r) => r.id !== rep.id);
          reportDetailCache.delete(rep.id);
          if (selectedReportId === rep.id) selectedReportId = null;
          renderReportsList();
          showToast('Informe eliminado.', 'success');
        } catch (err) {
          showToast(`Error eliminando informe: ${err.message}`, 'error');
        }
      });
    }
  }

  async function loadConfig() {
    try {
      const res = await apiFetch('/api/ai/config');
      const data = await res.json();
      if (!res.ok || !data.success || !data.config) {
        throw new Error(data?.error || `HTTP ${res.status}`);
      }
      syncFormFromConfig(data.config);
    } catch (err) {
      showToast(`Error cargando configuración IA: ${err.message}`, 'error');
    }
  }

  async function loadReports() {
    try {
      const res = await apiFetch('/api/ai/reports?limit=30');
      const data = await res.json();
      if (!res.ok || !data.success || !Array.isArray(data.reports)) {
        throw new Error(data?.error || `HTTP ${res.status}`);
      }
      reportsCache = data.reports;
      renderReportsList();
    } catch (err) {
      showToast(`Error cargando informes IA: ${err.message}`, 'error');
    }
  }

  async function loadAll() {
    await Promise.all([loadConfig(), loadReports()]);
    loadedOnce = true;
  }

  function readFormPayload() {
    const rawSec = Number.parseInt(aiCfgTimeoutSec?.value || '90', 10);
    const timeoutSec = Number.isInteger(rawSec) ? Math.min(300, Math.max(15, rawSec)) : 90;
    return {
      enabled: Boolean(aiCfgEnabled?.checked),
      connectionMode: activeMode,
      provider: aiCfgProvider?.value || (activeMode === 'local' ? 'ollama' : 'gemini'),
      model: aiCfgModel?.value.trim() || '',
      baseUrl: aiCfgBaseUrl?.value.trim() || '',
      apiKey: aiCfgApiKey?.value.trim() || '',
      clearApiKey: Boolean(aiCfgClearKey?.checked),
      redactSensitive: Boolean(aiCfgRedact?.checked),
      allowLocal: activeMode === 'local' ? true : Boolean(aiCfgAllowLocal?.checked),
      timeoutMs: timeoutSec * 1000,
      schedule: aiCfgSchedule?.value || 'off',
      scheduleHour: Number.parseInt(aiCfgHour?.value || '8', 10),
      scheduleDayOfWeek: Number.parseInt(aiCfgDayOfWeek?.value || '1', 10),
      targetRouterId: aiCfgTargetRouter?.value || 'all',
      retentionDays: Number.parseInt(aiCfgRetentionDays?.value ?? '30', 10),
      deliverWebhook: Boolean(aiCfgDeliverWebhook?.checked),
      customPrompt: aiCfgCustomPrompt?.value.trim() || '',
    };
  }

  if (btnAiToggleConfig && aiConfigPanel) {
    btnAiToggleConfig.addEventListener('click', () => {
      aiConfigPanel.classList.toggle('hidden');
    });
  }

  if (aiModeSwitcher) {
    aiModeSwitcher.addEventListener('click', (e) => {
      const btn = e.target.closest('.ai-mode-btn');
      if (!btn) return;
      const mode = btn.getAttribute('data-ai-mode');
      if (mode && mode !== activeMode) {
        applyConnectionMode(mode, { applyPresetDefaults: true });
      }
    });
  }

  if (aiCfgProvider) {
    aiCfgProvider.addEventListener('change', () => {
      applyProviderPreset(aiCfgProvider.value);
    });
  }

  if (aiModelChips) {
    aiModelChips.addEventListener('click', (e) => {
      const chip = e.target.closest('.ai-model-chip');
      if (!chip || !aiCfgModel) return;
      const modelName = chip.getAttribute('data-model-name') || '';
      if (modelName) aiCfgModel.value = modelName;
    });
  }

  if (btnAiTestConn) {
    btnAiTestConn.addEventListener('click', async () => {
      showFeedback(aiConfigFeedback, 'Probando conexión con el modelo IA...');
      btnAiTestConn.disabled = true;
      try {
        const res = await apiFetch('/api/ai/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(readFormPayload()),
        });
        const data = await res.json();
        if (!res.ok || !data.success) {
          throw new Error(data.error || `HTTP ${res.status}`);
        }
        showFeedback(aiConfigFeedback, `Conexión correcta (${data.model || 'modelo'} · ${data.latencyMs || 0} ms): "${data.reply || 'OK'}"`);
      } catch (err) {
        showFeedback(aiConfigFeedback, `Error de conexión: ${err.message}`, true);
      } finally {
        btnAiTestConn.disabled = false;
      }
    });
  }

  if (aiConfigForm) {
    aiConfigForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      showFeedback(aiConfigFeedback, 'Guardando configuración IA...');
      if (btnAiSaveConfig) btnAiSaveConfig.disabled = true;
      try {
        const res = await apiFetch('/api/ai/config', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(readFormPayload()),
        });
        const data = await res.json();
        if (!res.ok || !data.success) {
          throw new Error(data.error || `HTTP ${res.status}`);
        }
        syncFormFromConfig(data.config);
        await loadReports();
        showFeedback(aiConfigFeedback, 'Configuración IA guardada correctamente.');
        showToast('Configuración IA guardada.', 'success');
      } catch (err) {
        showFeedback(aiConfigFeedback, `No se pudo guardar: ${err.message}`, true);
      } finally {
        if (btnAiSaveConfig) btnAiSaveConfig.disabled = false;
      }
    });
  }

  if (btnAiGenerateNow) {
    btnAiGenerateNow.addEventListener('click', async () => {
      const period = aiGeneratePeriod?.value === 'weekly' ? 'weekly' : 'daily';
      const routerId = aiGenerateRouter?.value || 'all';
      btnAiGenerateNow.disabled = true;
      const prevLabel = btnAiGenerateNow.textContent;
      btnAiGenerateNow.textContent = '⏳ Analizando...';
      showFeedback(aiActionFeedback, 'Recopilando telemetría de solo lectura y consultando a la IA...');
      try {
        const res = await apiFetch('/api/ai/reports/generate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ period, routerId }),
        });
        const data = await res.json();
        if (!res.ok || !data.success || !data.report) {
          throw new Error(data.error || `HTTP ${res.status}`);
        }
        reportDetailCache.set(data.report.id, data.report);
        reportsCache.unshift(data.report);
        selectedReportId = data.report.id;
        renderReportsList();
        showFeedback(aiActionFeedback, `Informe ${period === 'weekly' ? 'semanal' : 'diario'} generado (${data.report.latencyMs || 0} ms).`);
        showToast('Informe IA generado correctamente.', 'success');
      } catch (err) {
        showFeedback(aiActionFeedback, `No se pudo generar el informe: ${err.message}`, true);
        if (/Configura|API Key/i.test(err.message) && aiConfigPanel) {
          aiConfigPanel.classList.remove('hidden');
        }
      } finally {
        btnAiGenerateNow.disabled = false;
        btnAiGenerateNow.textContent = prevLabel;
      }
    });
  }

  if (aiPeriodFilter) {
    aiPeriodFilter.addEventListener('click', (e) => {
      const btn = e.target.closest('.chip');
      if (!btn) return;
      aiPeriodFilter.querySelectorAll('.chip').forEach((c) => c.classList.remove('active'));
      btn.classList.add('active');
      activePeriodFilter = btn.getAttribute('data-period') || 'all';
      renderReportsList();
    });
  }

  aiReportsList.addEventListener('click', (e) => {
    const item = e.target.closest('.ai-report-item');
    if (!item) return;
    const id = item.getAttribute('data-report-id');
    if (!id) return;
    selectedReportId = id;
    renderReportsList();
  });

  bridge.onAiTabActivated = () => {
    populateRouterSelects();
    if (!loadedOnce) {
      loadAll();
    } else {
      loadConfig();
    }
  };

  bridge.onAiReportCreated = () => {
    loadReports();
  };
}
