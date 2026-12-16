'use strict';

const crypto = require('crypto');
const dns = require('dns').promises;
const { validateMikroTikTarget, validateResolvedIp, auditLog } = require('./security');

const DEFAULT_EVENTS = new Set(['WAN-IP-CHANGE', 'MGMT-DENIED', 'NETWATCH-DOWN']);

function createWebhookNotifier({
  webhookUrl = process.env.WEBHOOK_URL || '',
  webhookEvents = process.env.WEBHOOK_EVENTS || '',
  webhookSecret = process.env.WEBHOOK_SECRET || '',
  cooldownMs = 60000,
  fetchImpl = fetch,
  lookupImpl = dns.lookup,
} = {}) {
  const rawUrl = String(webhookUrl || '').trim();
  const secret = String(webhookSecret || '').trim();
  const parsedEvents = String(webhookEvents || '')
    .split(',')
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean);
  const allowedEvents = parsedEvents.length > 0 ? new Set(parsedEvents) : DEFAULT_EVENTS;
  const lastSentMap = new Map();

  async function validateWebhookTarget(urlStr) {
    if (!urlStr) return { valid: false, reason: 'Webhook URL vacia' };
    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch (_) {
      return { valid: false, reason: 'Webhook URL invalida' };
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { valid: false, reason: 'Webhook solo permite http o https' };
    }
    const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
    const targetCheck = validateMikroTikTarget(parsed.hostname, port, { allowedCidrs: '' });
    if (!targetCheck.valid) {
      return { valid: false, reason: targetCheck.error };
    }
    try {
      const records = await lookupImpl(parsed.hostname, { all: true });
      for (const rec of records) {
        const ipCheck = validateResolvedIp(rec.address, '');
        if (!ipCheck.valid) {
          return { valid: false, reason: ipCheck.error };
        }
      }
    } catch (err) {
      return { valid: false, reason: `DNS lookup fallido: ${err.message}` };
    }
    return { valid: true, url: parsed.toString() };
  }

  function buildHeaders(bodyStr) {
    const headers = {
      'Content-Type': 'application/json',
      'User-Agent': 'MikroVigia-Webhook/2.3',
    };
    if (secret) {
      const sig = crypto.createHmac('sha256', secret).update(bodyStr).digest('hex');
      headers['X-MikroVigia-Signature'] = `sha256=${sig}`;
    }
    return headers;
  }

  async function deliverPayload(eventType, event) {
    const check = await validateWebhookTarget(rawUrl);
    if (!check.valid) {
      auditLog('webhook_blocked_ssrf', { type: eventType, reason: check.reason });
      return { ok: false, status: 400, error: check.reason };
    }

    const bodyStr = JSON.stringify({
      source: 'mikrovigia',
      timestamp: event.timestamp || new Date().toISOString(),
      ...event,
      type: eventType,
    });

    try {
      const res = await fetchImpl(check.url, {
        method: 'POST',
        headers: buildHeaders(bodyStr),
        body: bodyStr,
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) {
        auditLog('webhook_delivery_failed', { type: eventType, status: res.status });
        return { ok: false, status: res.status, error: `El destino respondio HTTP ${res.status}` };
      }
      return { ok: true, status: res.status };
    } catch (err) {
      auditLog('webhook_delivery_error', { type: eventType, error: err.message });
      return { ok: false, status: 502, error: err.message };
    }
  }

  async function notify(event) {
    if (!rawUrl || !event || !event.type) return false;
    const eventType = String(event.type).toUpperCase();
    if (!allowedEvents.has(eventType)) return false;

    const dedupKey = `${eventType}|${event.routerId || 'default'}|${event.host || event.newIp || event.srcIp || ''}`;
    const now = Date.now();
    const lastSent = lastSentMap.get(dedupKey) || 0;
    if (now - lastSent < cooldownMs) return false;
    if (lastSentMap.size > 500) lastSentMap.clear();
    lastSentMap.set(dedupKey, now);

    const result = await deliverPayload(eventType, event);
    return result.ok;
  }

  async function sendTest() {
    if (!rawUrl) {
      return { ok: false, status: 400, error: 'WEBHOOK_URL no configurada.' };
    }
    return deliverPayload('WEBHOOK-TEST', {
      type: 'WEBHOOK-TEST',
      routerId: 'system',
      message: 'Prueba de entrega de webhook desde MikroVigia',
    });
  }

  async function sendAiReport(report) {
    if (!rawUrl) {
      return { ok: false, status: 400, error: 'WEBHOOK_URL no configurada.' };
    }
    if (!report || typeof report !== 'object') {
      return { ok: false, status: 400, error: 'Informe IA invalido para entrega webhook.' };
    }
    return deliverPayload('AI-REPORT', {
      type: 'AI-REPORT',
      reportId: report.id || report._id || null,
      period: report.period || 'daily',
      trigger: report.trigger || 'manual',
      routerId: report.routerId || 'all',
      severity: report.severity || 'ok',
      healthScore: report.healthScore ?? null,
      headline: report.headline || '',
      executiveSummary: report.executiveSummary || '',
      findingsCount: Array.isArray(report.findings) ? report.findings.length : 0,
      recommendationsCount: Array.isArray(report.recommendations) ? report.recommendations.length : 0,
      markdownReport: report.markdownReport || '',
      createdAt: report.createdAt ? new Date(report.createdAt).toISOString() : new Date().toISOString(),
    });
  }

  return {
    isEnabled: () => Boolean(rawUrl),
    hasSecret: () => Boolean(secret),
    validateWebhookTarget,
    notify,
    sendTest,
    sendAiReport,
  };
}

module.exports = { createWebhookNotifier };
