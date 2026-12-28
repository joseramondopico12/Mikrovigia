'use strict';

const http = require('http');
const https = require('https');
const dns = require('dns').promises;
const {
  parseIpv4Octets,
  isPrivateOrReservedIpv4,
  isStrictLanIpv4,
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

const INTERNAL_STACK_HOSTNAMES = new Set([
  'mikrovigia',
  'mikrovigia-ui',
  'mikrovigia-db',
  'mikrovigia-proxy',
  'mongo',
  'mongodb',
  'db',
  'proxy',
]);

const FORBIDDEN_AI_PORTS = new Set([27017, 27018, 27019]);

const MAX_AI_RESPONSE_BYTES = 4 * 1024 * 1024;

function pinnedAiHttpRequest(
  parsedUrl,
  { resolvedAddress, resolvedFamily, headers = {}, body = '', timeoutMs = 60000, transportImpl = null } = {}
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
      if (status >= 300 && status < 400) {
        if (typeof res.resume === 'function') res.resume();
        req.destroy();
        reject(new Error('Redireccion HTTP bloqueada por seguridad'));
        return;
      }
      const chunks = [];
      let totalBytes = 0;
      res.on('data', (chunk) => {
        totalBytes += chunk.length;
        if (totalBytes > MAX_AI_RESPONSE_BYTES) {
          req.destroy(new Error('Respuesta del proveedor IA excede el tamano maximo permitido'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        const rawText = Buffer.concat(chunks).toString('utf8');
        resolve({
          ok: status >= 200 && status < 300,
          status,
          text: async () => rawText,
          json: async () => JSON.parse(rawText),
        });
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error('Timeout esperando respuesta del proveedor IA'));
    });
    req.on('error', reject);
    req.end(bodyBuf);
  });
}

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
  allowUnresolvedLocal = false,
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
  if (!hostname || CLOUD_METADATA_HOSTNAMES.has(hostname) || INTERNAL_STACK_HOSTNAMES.has(hostname)) {
    return { valid: false, reason: `Host "${parsed.hostname}" bloqueado por seguridad.` };
  }

  const effectivePort = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
  if (!Number.isInteger(effectivePort) || effectivePort < 1 || effectivePort > 65535) {
    return { valid: false, reason: 'Puerto del endpoint IA invalido.' };
  }
  if (FORBIDDEN_AI_PORTS.has(effectivePort)) {
    return { valid: false, reason: `Puerto "${effectivePort}" bloqueado por seguridad.` };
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

  // DNS resolution check (literal IPs or hostnames) + pinning info (SEC-02)
  const isLiteralIpv4 = Boolean(parseIpv4Octets(hostname));
  const isLiteralIpv6 = hostname.includes(':');
  let resolvedAddress = hostname;
  let resolvedFamily = isLiteralIpv6 ? 6 : 4;
  if (!isLiteralIpv4 && !isLiteralIpv6) {
    try {
      const records = await lookupImpl(hostname, { all: true });
      const list = Array.isArray(records) ? records : [records];
      if (list.length === 0) {
        return { valid: false, reason: `No se obtuvieron registros DNS para "${hostname}".` };
      }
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
      resolvedAddress = list[0].address;
      resolvedFamily = list[0].family || (String(resolvedAddress).includes(':') ? 6 : 4);
    } catch (err) {
      if (!localPermitted) {
        return { valid: false, reason: `Error resolviendo DNS del endpoint IA: ${err.message}` };
      }
      if (allowUnresolvedLocal) {
        const normalizedUrl = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
        return { valid: true, baseUrl: normalizedUrl, resolvedAddress: null, resolvedFamily: null };
      }
      return { valid: false, reason: `No se pudo resolver el host local "${hostname}": ${err.message}` };
    }
  }

  const normalizedUrl = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
  return { valid: true, baseUrl: normalizedUrl, resolvedAddress, resolvedFamily };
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
  let ipv6Seq = 0;
  let macSeq = 0;
  let domainSeq = 0;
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
    const tok = isStrictLanIpv4(ip)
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

  function registerIpv6(ip) {
    const normalized = ip.toLowerCase();
    if (valueToToken.has(normalized)) return valueToToken.get(normalized);
    const tok = `IPV6_${++ipv6Seq}`;
    valueToToken.set(normalized, tok);
    tokenToValue.set(tok, normalized);
    return tok;
  }

  function registerInternalDomain(domain) {
    const normalized = domain.toLowerCase();
    if (valueToToken.has(normalized)) return valueToToken.get(normalized);
    const tok = `INT_DOMAIN_${++domainSeq}`;
    valueToToken.set(normalized, tok);
    tokenToValue.set(tok, normalized);
    return tok;
  }

  function isLikelyIpv6(candidate) {
    if (!candidate || !candidate.includes(':')) return false;
    // Exclude HH:MM:SS timestamps (3 numeric 2-digit groups)
    if (/^\d{1,2}:\d{2}:\d{2}$/.test(candidate)) return false;
    const colonCount = (candidate.match(/:/g) || []).length;
    if (colonCount < 2) return false;
    if (candidate.includes('::')) {
      if (candidate.indexOf('::') !== candidate.lastIndexOf('::')) return false;
      const parts = candidate.split(':').filter((p) => p.length > 0);
      return parts.length <= 7 && parts.every((p) => /^[0-9a-fA-F]{1,4}$/.test(p));
    }
    const parts = candidate.split(':');
    return parts.length === 8 && parts.every((p) => /^[0-9a-fA-F]{1,4}$/.test(p));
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

    // 3. Redact IPv6 addresses (SEC-05)
    out = out.replace(/(?<![A-Za-z0-9_:])([0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})(?![A-Za-z0-9_:])/g, (match) => {
      return isLikelyIpv6(match) ? registerIpv6(match) : match;
    });

    // 4. Redact internal domains (*.lan, *.local, *.internal, *.home.arpa, *.corp, *.intranet, *.localdomain) (SEC-05)
    out = out.replace(
      /\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.(?:lan|local|internal|home\.arpa|corp|intranet|localdomain))\b/gi,
      (match) => registerInternalDomain(match)
    );

    // 5. Redact configured router/device names (longest first)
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
      ipv6s: ipv6Seq,
      macs: macSeq,
      internalDomains: domainSeq,
      nodes: nodeSeq,
      totalTokens: tokenToValue.size,
    }),
  };
}

function createAiClient({ fetchImpl = null, lookupImpl = dns.lookup, transportImpl = null } = {}) {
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
      const bodyStr = JSON.stringify(payload);

      if (typeof fetchImpl === 'function') {
        return fetchImpl(endpointUrl, {
          method: 'POST',
          headers,
          body: bodyStr,
          redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs),
        });
      }

      return pinnedAiHttpRequest(new URL(endpointUrl), {
        resolvedAddress: endpointCheck.resolvedAddress,
        resolvedFamily: endpointCheck.resolvedFamily,
        headers,
        body: bodyStr,
        timeoutMs,
        transportImpl,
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
