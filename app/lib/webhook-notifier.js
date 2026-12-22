'use strict';

const crypto = require('crypto');
const http = require('http');
const https = require('https');
const dns = require('dns').promises;
const { parseIpv4Octets, validateWebhookIp } = require('./net-utils');
const { auditLog } = require('./security');

const DEFAULT_EVENTS = new Set(['WAN-IP-CHANGE', 'MGMT-DENIED', 'NETWATCH-DOWN']);
const WEBHOOK_FORBIDDEN_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'mikrovigia',
  'mikrovigia-ui',
  'mikrovigia-db',
  'mikrovigia-proxy',
  'db',
  'proxy',
  'mongo',
  'mongodb',
  'metadata',
  'metadata.google.internal',
  'host.docker.internal',
]);

function pinnedHttpRequest(
  parsedUrl,
  { resolvedAddress, resolvedFamily, headers = {}, body = '', timeoutMs = 5000, transportImpl = null } = {}
) {
  return new Promise((resolve, reject) => {
    const isHttps = parsedUrl.protocol === 'https:';
    const transport = transportImpl || (isHttps ? https : http);
    const port = parsedUrl.port ? Number(parsedUrl.port) : (isHttps ? 443 : 80);
    const family = resolvedFamily || (String(resolvedAddress || '').includes(':') ? 6 : 4);
    const bodyBuf = Buffer.from(String(body || ''), 'utf8');

    const reqOptions = {
      protocol: parsedUrl.protocol,
      hostname: parsedUrl.hostname,
      port,
      path: `${parsedUrl.pathname}${parsedUrl.search}`,
      method: 'POST',
      headers: {
        ...headers,
        'Content-Length': bodyBuf.length,
      },
      timeout: timeoutMs,
      lookup: (_hostname, opts, cb) => {
        if (typeof opts === 'function') {
          return opts(null, resolvedAddress, family);
        }
        if (opts && opts.all) {
          return cb(null, [{ address: resolvedAddress, family }]);
        }
        return cb(null, resolvedAddress, family);
      },
    };

    if (isHttps) {
      reqOptions.servername = parsedUrl.hostname;
      reqOptions.rejectUnauthorized = true;
    }

    const req = transport.request(reqOptions, (res) => {
      const status = res.statusCode || 0;
      if (typeof res.resume === 'function') res.resume();
      if (status >= 300 && status < 400) {
        req.destroy();
        reject(new Error('Redireccion HTTP bloqueada por seguridad'));
        return;
      }
      resolve({
        ok: status >= 200 && status < 300,
        status,
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error('Webhook timeout'));
    });
    req.on('error', reject);
    req.end(bodyBuf);
  });
}

function createWebhookNotifier({
  webhookUrl = process.env.WEBHOOK_URL || '',
  webhookEvents = process.env.WEBHOOK_EVENTS || '',
  webhookSecret = process.env.WEBHOOK_SECRET || '',
  cooldownMs = 60000,
  fetchImpl = null,
  lookupImpl = dns.lookup,
  transportImpl = null,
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
    if (parsed.username || parsed.password) {
      return { valid: false, reason: 'Webhook URL no permite credenciales embebidas' };
    }
    const cleanHost = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
    if (!cleanHost || cleanHost.length > 253 || /[\s\x00-\x1f\x7f]/.test(cleanHost)) {
      return { valid: false, reason: 'Hostname de webhook invalido' };
    }
    if (
      WEBHOOK_FORBIDDEN_HOSTNAMES.has(cleanHost) ||
      cleanHost.endsWith('.local') ||
      cleanHost.endsWith('.lan') ||
      cleanHost.endsWith('.internal') ||
      cleanHost.endsWith('.localhost')
    ) {
      return { valid: false, reason: `Destino "${cleanHost}" bloqueado por seguridad en webhook.` };
    }
    const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { valid: false, reason: 'Puerto de webhook invalido' };
    }

    if (parseIpv4Octets(cleanHost) || cleanHost.includes(':')) {
      const ipCheck = validateWebhookIp(cleanHost);
      if (!ipCheck.valid) {
        return { valid: false, reason: ipCheck.error };
      }
      return {
        valid: true,
        url: parsed.toString(),
        parsedUrl: parsed,
        resolvedAddress: ipCheck.ip,
        resolvedFamily: ipCheck.ip.includes(':') ? 6 : 4,
      };
    }

    let records;
    try {
      records = await lookupImpl(cleanHost, { all: true });
    } catch (err) {
      return { valid: false, reason: `DNS lookup fallido: ${err.message}` };
    }
    if (!Array.isArray(records) || records.length === 0) {
      return { valid: false, reason: 'DNS lookup sin registros validos' };
    }
    for (const rec of records) {
      const ipCheck = validateWebhookIp(rec.address);
      if (!ipCheck.valid) {
        return { valid: false, reason: ipCheck.error };
      }
    }

    const primary = records[0];
    return {
      valid: true,
      url: parsed.toString(),
      parsedUrl: parsed,
      resolvedAddress: primary.address,
      resolvedFamily: primary.family || (String(primary.address).includes(':') ? 6 : 4),
    };
  }

  function buildHeaders(bodyStr) {
    const headers = {
      'Content-Type': 'application/json',
      'User-Agent': 'MikroVigia-Webhook/3.1.1',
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
    const headers = buildHeaders(bodyStr);

    try {
      const res = typeof fetchImpl === 'function'
        ? await fetchImpl(check.url, {
            method: 'POST',
            headers,
            body: bodyStr,
            redirect: 'error',
            signal: AbortSignal.timeout(5000),
          })
        : await pinnedHttpRequest(check.parsedUrl, {
            resolvedAddress: check.resolvedAddress,
            resolvedFamily: check.resolvedFamily,
            headers,
            body: bodyStr,
            timeoutMs: 5000,
            transportImpl,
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
    if (lastSentMap.size >= 500) {
      for (const [k, ts] of lastSentMap.entries()) {
        if (now - ts >= cooldownMs) lastSentMap.delete(k);
      }
      if (lastSentMap.size >= 500) {
        const oldestKey = lastSentMap.keys().next().value;
        if (oldestKey) lastSentMap.delete(oldestKey);
      }
    }
    if (lastSentMap.has(dedupKey)) lastSentMap.delete(dedupKey);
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

module.exports = { createWebhookNotifier, pinnedHttpRequest };
