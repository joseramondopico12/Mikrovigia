'use strict';

const dns = require('dns').promises;
const {
  parseIpv4Octets,
  isPrivateOrReservedIpv4,
  isForbiddenIpv6,
  validateResolvedIp,
} = require('./net-utils');

const AI_PROVIDER_PRESETS = Object.freeze({
  gemini: Object.freeze({
    mode: 'api',
    apiStyle: 'openai',
    label: 'Google Gemini (API)',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    defaultModel: 'gemini-3.5-flash-lite',
    recommendedModels: ['gemini-3.5-flash-lite', 'gemini-3.8-flash', 'gemini-4-hydrogen', 'gemini-4-neon'],
    requiresApiKey: true,
    defaultRedact: true,
    allowLocal: false,
    defaultTimeoutMs: 90000,
  }),
  openai: Object.freeze({
    mode: 'api',
    apiStyle: 'openai',
    label: 'OpenAI / ChatGPT (API)',
    baseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-4.1-mini',
    recommendedModels: ['gpt-4.1-mini', 'gpt-4o-mini', 'gpt-5-mini', 'gpt-5'],
    requiresApiKey: true,
    defaultRedact: true,
    allowLocal: false,
    defaultTimeoutMs: 90000,
  }),
  anthropic: Object.freeze({
    mode: 'api',
    apiStyle: 'anthropic',
    label: 'Anthropic Claude (API)',
    baseUrl: 'https://api.anthropic.com/v1',
    defaultModel: 'claude-haiku-5-5',
    recommendedModels: ['claude-haiku-5-5', 'claude-sonnet-5-5', 'claude-opus-5-5'],
    requiresApiKey: true,
    defaultRedact: true,
    allowLocal: false,
    defaultTimeoutMs: 90000,
  }),
  custom: Object.freeze({
    mode: 'api',
    apiStyle: 'openai',
    label: 'API Externa OpenAI-Compatible (Groq / OpenRouter)',
    baseUrl: '',
    defaultModel: '',
    recommendedModels: [],
    requiresApiKey: false,
    defaultRedact: true,
    allowLocal: false,
    defaultTimeoutMs: 90000,
  }),
  ollama: Object.freeze({
    mode: 'local',
    apiStyle: 'openai',
    label: 'Ollama (Local en VM / LAN)',
    baseUrl: 'http://ollama:11434/v1',
    defaultModel: 'qwen2.5:3b',
    recommendedModels: ['qwen2.5:3b', 'llama3.2:3b', 'gemma3:4b', 'qwen2.5:7b'],
    requiresApiKey: false,
    defaultRedact: false,
    allowLocal: true,
    defaultTimeoutMs: 180000,
  }),
  local_custom: Object.freeze({
    mode: 'local',
    apiStyle: 'openai',
    label: 'Servidor Local OpenAI-Compatible (LM Studio / llama.cpp / vLLM)',
    baseUrl: 'http://host.docker.internal:1234/v1',
    defaultModel: '',
    recommendedModels: ['qwen2.5:3b', 'llama3.2:3b'],
    requiresApiKey: false,
    defaultRedact: false,
    allowLocal: true,
    defaultTimeoutMs: 180000,
  }),
});

const CLOUD_METADATA_HOSTNAMES = new Set([
  'metadata',
  'metadata.google.internal',
  'metadata.aws.internal',
  '169.254.169.254',
]);

function isAlwaysBlockedMetadataIp(ip) {
  const clean = String(ip || '').trim().replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();
  if (!clean) return true;
  if (clean.includes(':')) {
    // Block ::, fe80::/10 link-local, ff00::/8 multicast, and ::ffff: mapped metadata/0.0.0.0
    if (clean === '::') return true;
    if (/^fe[89ab][0-9a-f]:/i.test(clean) || /^ff[0-9a-f]{2}:/i.test(clean)) return true;
    const mapped = clean.match(/^(?:::ffff:|(?:0{1,4}:){5}ffff:)(.+)$/i);
    if (mapped) return isAlwaysBlockedMetadataIp(mapped[1]);
    return false;
  }
  const octets = parseIpv4Octets(clean);
  if (!octets) return false;
  const [a, b] = octets;
  return a === 0 || (a === 169 && b === 254) || a >= 224;
}

function sanitizeAiErrorMessage(msg, apiKey = '') {
  let out = String(msg || 'Error comunicando con el proveedor IA.');
  if (apiKey && typeof apiKey === 'string' && apiKey.length >= 6) {
    out = out.split(apiKey).join('[REDACTED_KEY]');
  }
  return out.slice(0, 300);
}

async function validateAiEndpoint(baseUrl, {
  provider = 'gemini',
  allowLocal = false,
  lookupImpl = dns.lookup,
} = {}) {
  const raw = String(baseUrl || '').trim();
  if (!raw) {
    return { valid: false, reason: 'La URL base del proveedor IA es obligatoria.' };
  }

  let parsed;
  try {
    parsed = new URL(raw);
  } catch (_) {
    return { valid: false, reason: 'URL base del proveedor IA invalida.' };
  }

  const normalizedProvider = AI_PROVIDER_PRESETS[provider] ? provider : 'custom';
  const isCloudStrict = normalizedProvider === 'gemini'
    || normalizedProvider === 'openai'
    || normalizedProvider === 'anthropic';
  const localPermitted = !isCloudStrict && (
    normalizedProvider === 'ollama' ||
    normalizedProvider === 'local_custom' ||
    Boolean(allowLocal)
  );

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, reason: 'El endpoint IA solo permite protocolos http o https.' };
  }
  if (isCloudStrict && parsed.protocol !== 'https:') {
    return { valid: false, reason: `El proveedor ${normalizedProvider} requiere HTTPS obligatorio.` };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'No se permiten credenciales embebidas en la URL del endpoint IA.' };
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (!hostname || CLOUD_METADATA_HOSTNAMES.has(hostname)) {
    return { valid: false, reason: `Host "${parsed.hostname}" bloqueado por seguridad.` };
  }

  if (isAlwaysBlockedMetadataIp(hostname)) {
    return { valid: false, reason: `Direccion "${parsed.hostname}" bloqueada por seguridad.` };
  }

  if (!localPermitted) {
    if (hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
      return { valid: false, reason: `Host interno "${parsed.hostname}" no permitido para endpoint externo.` };
    }
    const ipv4 = parseIpv4Octets(hostname);
    if (ipv4 && isPrivateOrReservedIpv4(hostname)) {
      return { valid: false, reason: `IP privada o reservada "${hostname}" no permitida sin habilitar acceso local.` };
    }
    if (hostname.includes(':') && isForbiddenIpv6(hostname)) {
      return { valid: false, reason: `IPv6 reservada "${hostname}" no permitida.` };
    }
  }

  // DNS resolution check (literal IPs or hostnames)
  const isLiteralIpv4 = Boolean(parseIpv4Octets(hostname));
  const isLiteralIpv6 = hostname.includes(':');
  if (!isLiteralIpv4 && !isLiteralIpv6) {
    try {
      const records = await lookupImpl(hostname, { all: true });
      const list = Array.isArray(records) ? records : [records];
      for (const rec of list) {
        const addr = rec?.address || '';
        if (!addr || isAlwaysBlockedMetadataIp(addr)) {
          return { valid: false, reason: `IP resuelta "${addr || '-'}" bloqueada por seguridad.` };
        }
        if (!localPermitted) {
          const check = validateResolvedIp(addr, '');
          if (!check.valid) {
            return { valid: false, reason: check.error };
          }
          if (parseIpv4Octets(addr) && isPrivateOrReservedIpv4(addr)) {
            return { valid: false, reason: `IP privada resuelta "${addr}" bloqueada por seguridad.` };
          }
        }
      }
    } catch (err) {
      if (!localPermitted) {
        return { valid: false, reason: `Error resolviendo DNS del endpoint IA: ${err.message}` };
      }
      // For local/docker hostnames when testing or offline, allow lookup error only if explicitly local? No, fail cleanly with clear message
      return { valid: false, reason: `No se pudo resolver el host local "${hostname}": ${err.message}` };
    }
  }

  const normalizedUrl = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
  return { valid: true, baseUrl: normalizedUrl };
}

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Reversible privacy redactor for IPv4, MAC addresses, and configured router/device names.
 */
function createPrivacyRedactor({ sensitiveNames = [] } = {}) {
  const valueToToken = new Map();
  const tokenToValue = new Map();
  let lanIpSeq = 0;
  let pubIpSeq = 0;
  let macSeq = 0;
  let nodeSeq = 0;

  const cleanNames = Array.from(
    new Set(
      (Array.isArray(sensitiveNames) ? sensitiveNames : [])
        .map((n) => String(n || '').trim())
        .filter((n) => n.length >= 3 && !/^\d+$/.test(n))
    )
  ).sort((a, b) => b.length - a.length);

  for (const name of cleanNames) {
    if (!valueToToken.has(name)) {
      nodeSeq += 1;
      const tok = `NODE_${nodeSeq}`;
      valueToToken.set(name, tok);
      tokenToValue.set(tok, name);
    }
  }

  function registerIp(ip) {
    if (valueToToken.has(ip)) return valueToToken.get(ip);
    const tok = isPrivateOrReservedIpv4(ip)
      ? `LAN_IP_${++lanIpSeq}`
      : `PUB_IP_${++pubIpSeq}`;
    valueToToken.set(ip, tok);
    tokenToValue.set(tok, ip);
    return tok;
  }

  function registerMac(mac) {
    const normalized = mac.toUpperCase();
    if (valueToToken.has(normalized)) return valueToToken.get(normalized);
    const tok = `MAC_${++macSeq}`;
    valueToToken.set(normalized, tok);
    tokenToValue.set(tok, normalized);
    return tok;
  }

  function redactText(input) {
    if (typeof input !== 'string' || !input) return input;
    let out = input;

    // 1. Redact MAC addresses first
    out = out.replace(/\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b/g, (m) => registerMac(m));

    // 2. Redact valid IPv4 addresses (preserving optional /prefix)
    out = out.replace(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g, (match) => {
      return parseIpv4Octets(match) ? registerIp(match) : match;
    });

    // 3. Redact configured router/device names (longest first)
    for (const name of cleanNames) {
      const tok = valueToToken.get(name);
      if (!tok) continue;
      const re = new RegExp(`(?<![A-Za-z0-9_])${escapeRegExp(name)}(?![A-Za-z0-9_])`, 'g');
      out = out.replace(re, tok);
    }

    return out;
  }

  function redactJson(value, depth = 0) {
    if (depth > 10 || value === null || value === undefined) return value;
    if (typeof value === 'string') return redactText(value);
    if (Array.isArray(value)) return value.map((item) => redactJson(item, depth + 1));
    if (typeof value === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(value)) {
        out[k] = redactJson(v, depth + 1);
      }
      return out;
    }
    return value;
  }

  function restoreText(input) {
    if (typeof input !== 'string' || !input || tokenToValue.size === 0) return input;
    const tokens = Array.from(tokenToValue.keys()).sort((a, b) => b.length - a.length);
    const pattern = new RegExp(`\\b(${tokens.map(escapeRegExp).join('|')})\\b`, 'g');
    return input.replace(pattern, (tok) => tokenToValue.get(tok) || tok);
  }

  function restoreJson(value, depth = 0) {
    if (depth > 10 || value === null || value === undefined) return value;
    if (typeof value === 'string') return restoreText(value);
    if (Array.isArray(value)) return value.map((item) => restoreJson(item, depth + 1));
    if (typeof value === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(value)) {
        out[k] = restoreJson(v, depth + 1);
      }
      return out;
    }
    return value;
  }

  return {
    redactText,
    redactJson,
    restoreText,
    restoreJson,
    getStats: () => ({
      lanIps: lanIpSeq,
      publicIps: pubIpSeq,
      macs: macSeq,
      nodes: nodeSeq,
      totalTokens: tokenToValue.size,
    }),
  };
}

function createAiClient({ fetchImpl = fetch, lookupImpl = dns.lookup } = {}) {
  async function chatCompletion({
    provider = 'gemini',
    baseUrl,
    apiKey = '',
    model,
    messages = [],
    temperature = 0.2,
    maxTokens = 2200,
    timeoutMs = 60000,
    responseFormatJson = false,
    allowLocal = false,
  } = {}) {
    const normalizedProvider = AI_PROVIDER_PRESETS[provider] ? provider : 'custom';
    const preset = AI_PROVIDER_PRESETS[normalizedProvider];
    const effectiveBaseUrl = String(baseUrl || preset.baseUrl || '').trim();
    const effectiveModel = String(model || preset.defaultModel || '').trim();
    const cleanApiKey = String(apiKey || '').trim();

    if (!effectiveModel) {
      return { ok: false, status: 400, error: 'El nombre del modelo IA es obligatorio.' };
    }
    if (preset.requiresApiKey && !cleanApiKey) {
      return { ok: false, status: 400, error: `Se requiere API Key para el proveedor ${preset.label}.` };
    }

    const endpointCheck = await validateAiEndpoint(effectiveBaseUrl, {
      provider: normalizedProvider,
      allowLocal: allowLocal || preset.allowLocal,
      lookupImpl,
    });
    if (!endpointCheck.valid) {
      return { ok: false, status: 400, error: endpointCheck.reason };
    }

    const isAnthropic = preset.apiStyle === 'anthropic';
    const endpointUrl = isAnthropic
      ? (endpointCheck.baseUrl.endsWith('/messages')
        ? endpointCheck.baseUrl
        : `${endpointCheck.baseUrl}/messages`)
      : (endpointCheck.baseUrl.endsWith('/chat/completions')
        ? endpointCheck.baseUrl
        : `${endpointCheck.baseUrl}/chat/completions`);

    const headers = {
      'Content-Type': 'application/json',
      'User-Agent': 'MikroVigia-AI/3.0',
    };
    if (isAnthropic) {
      headers['anthropic-version'] = '2023-06-01';
      if (cleanApiKey) {
        headers['x-api-key'] = cleanApiKey;
      }
    } else if (cleanApiKey) {
      headers.Authorization = `Bearer ${cleanApiKey}`;
    }

    let basePayload;
    if (isAnthropic) {
      const systemParts = [];
      const anthMessages = [];
      for (const m of (Array.isArray(messages) ? messages : [])) {
        const text = String(m?.content || '');
        if (!text) continue;
        if (m?.role === 'system') {
          systemParts.push(text);
        } else {
          anthMessages.push({
            role: m?.role === 'assistant' ? 'assistant' : 'user',
            content: text,
          });
        }
      }
      if (anthMessages.length === 0) {
        anthMessages.push({ role: 'user', content: 'Genera el analisis solicitado.' });
      }
      basePayload = {
        model: effectiveModel,
        max_tokens: maxTokens,
        temperature,
        messages: anthMessages,
      };
      if (systemParts.length > 0) {
        basePayload.system = systemParts.join('\n\n');
      }
    } else {
      const usesMaxCompletionTokens = normalizedProvider === 'openai'
        && /^(gpt-5|o1|o3|o4)/i.test(effectiveModel);
      basePayload = {
        model: effectiveModel,
        messages,
      };
      if (usesMaxCompletionTokens) {
        basePayload.max_completion_tokens = maxTokens;
      } else {
        basePayload.temperature = temperature;
        basePayload.max_tokens = maxTokens;
      }
    }

    const startMs = Date.now();

    async function doRequest(useJsonFormat) {
      const payload = !isAnthropic && useJsonFormat
        ? { ...basePayload, response_format: { type: 'json_object' } }
        : basePayload;

      return fetchImpl(endpointUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
    }

    try {
      let res = await doRequest(Boolean(responseFormatJson) && !isAnthropic);
      if (!isAnthropic && !res.ok && res.status === 400 && responseFormatJson) {
        // Retry once without response_format for providers/models that reject json_object
        res = await doRequest(false);
      }

      if (!res.ok) {
        let errText = '';
        try {
          const errJson = await res.json();
          errText = errJson?.error?.message || errJson?.message || JSON.stringify(errJson);
        } catch (_) {
          errText = await res.text().catch(() => '');
        }
        return {
          ok: false,
          status: res.status,
          error: sanitizeAiErrorMessage(`Proveedor IA respondio HTTP ${res.status}: ${errText || 'sin detalle'}`, cleanApiKey),
        };
      }

      const data = await res.json();
      let content = '';
      if (isAnthropic) {
        content = Array.isArray(data?.content)
          ? data.content
            .filter((part) => part && part.type === 'text' && typeof part.text === 'string')
            .map((part) => part.text)
            .join('')
          : '';
      } else {
        const rawContent = data?.choices?.[0]?.message?.content;
        content = Array.isArray(rawContent)
          ? rawContent.map((part) => (typeof part === 'string' ? part : part?.text || '')).join('')
          : String(rawContent || '');
      }

      if (!content.trim()) {
        return { ok: false, status: 502, error: 'El modelo IA devolvio una respuesta vacia.' };
      }

      return {
        ok: true,
        content,
        model: data?.model || effectiveModel,
        usage: data?.usage || null,
        latencyMs: Date.now() - startMs,
      };
    } catch (err) {
      return {
        ok: false,
        status: 502,
        error: sanitizeAiErrorMessage(`Error de conexion con IA: ${err.message}`, cleanApiKey),
      };
    }
  }

  async function testConnection(config = {}) {
    const normalizedProvider = AI_PROVIDER_PRESETS[config.provider] ? config.provider : 'custom';
    const preset = AI_PROVIDER_PRESETS[normalizedProvider];
    const isLocal = normalizedProvider === 'ollama' || normalizedProvider === 'local_custom' || Boolean(config.allowLocal);
    const requestedTimeout = Number(config.timeoutMs);
    const testTimeoutMs = Number.isFinite(requestedTimeout) && requestedTimeout > 0
      ? Math.min(requestedTimeout, isLocal ? 60000 : 25000)
      : (isLocal || preset?.allowLocal ? 60000 : 20000);

    const result = await chatCompletion({
      ...config,
      messages: [
        { role: 'system', content: 'Responde brevemente para verificar conectividad.' },
        { role: 'user', content: 'Responde unicamente con OK.' },
      ],
      temperature: 0,
      maxTokens: 32,
      timeoutMs: testTimeoutMs,
      responseFormatJson: false,
    });

    if (!result.ok) {
      return {
        ok: false,
        status: result.status || 502,
        latencyMs: result.latencyMs || 0,
        error: result.error,
      };
    }

    return {
      ok: true,
      latencyMs: result.latencyMs,
      model: result.model,
      reply: result.content.trim().slice(0, 120),
    };
  }

  return {
    chatCompletion,
    testConnection,
  };
}

module.exports = {
  AI_PROVIDER_PRESETS,
  validateAiEndpoint,
  createPrivacyRedactor,
  createAiClient,
};
