'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  validateAiEndpoint,
  createPrivacyRedactor,
  createAiClient,
} = require('../lib/ai-client');

test('validateAiEndpoint blocks metadata/private IPs on cloud providers and allows local Ollama', async () => {
  const publicLookup = async () => [{ address: '142.250.184.10', family: 4 }];
  const privateLookup = async () => [{ address: '192.168.1.50', family: 4 }];
  const metadataLookup = async () => [{ address: '169.254.169.254', family: 4 }];
  const dockerLookup = async () => [{ address: '172.18.0.5', family: 4 }];

  const metaDirect = await validateAiEndpoint('http://169.254.169.254/latest/meta-data', {
    provider: 'ollama',
    allowLocal: true,
    lookupImpl: metadataLookup,
  });
  assert.equal(metaDirect.valid, false);

  const metaDns = await validateAiEndpoint('http://evil.example/v1', {
    provider: 'custom',
    allowLocal: true,
    lookupImpl: metadataLookup,
  });
  assert.equal(metaDns.valid, false);

  const cloudHttp = await validateAiEndpoint('http://api.openai.com/v1', {
    provider: 'openai',
    lookupImpl: publicLookup,
  });
  assert.equal(cloudHttp.valid, false);

  const cloudPrivate = await validateAiEndpoint('https://internal.example/v1', {
    provider: 'gemini',
    lookupImpl: privateLookup,
  });
  assert.equal(cloudPrivate.valid, false);

  const cloudOk = await validateAiEndpoint('https://generativelanguage.googleapis.com/v1beta/openai/', {
    provider: 'gemini',
    lookupImpl: publicLookup,
  });
  assert.equal(cloudOk.valid, true);
  assert.equal(cloudOk.baseUrl, 'https://generativelanguage.googleapis.com/v1beta/openai');

  const ollamaOk = await validateAiEndpoint('http://ollama:11434/v1', {
    provider: 'ollama',
    allowLocal: true,
    lookupImpl: dockerLookup,
  });
  assert.equal(ollamaOk.valid, true);
  assert.equal(ollamaOk.baseUrl, 'http://ollama:11434/v1');

  const localCustomOk = await validateAiEndpoint('http://192.168.88.50:1234/v1', {
    provider: 'local_custom',
    lookupImpl: privateLookup,
  });
  assert.equal(localCustomOk.valid, true);
  assert.equal(localCustomOk.baseUrl, 'http://192.168.88.50:1234/v1');
  assert.equal(localCustomOk.resolvedAddress, '192.168.88.50');

  // SEC-02: block internal Docker stack hostnames and MongoDB port even with allowLocal
  const blockedDb = await validateAiEndpoint('http://mikrovigia-db:27017/v1', {
    provider: 'ollama',
    allowLocal: true,
    lookupImpl: dockerLookup,
  });
  assert.equal(blockedDb.valid, false);

  const blockedMongoPort = await validateAiEndpoint('http://192.168.88.50:27017/v1', {
    provider: 'local_custom',
    allowLocal: true,
    lookupImpl: privateLookup,
  });
  assert.equal(blockedMongoPort.valid, false);
});

test('createPrivacyRedactor redacts and restores IPs, MACs, and sensitive names without token collisions', () => {
  const redactor = createPrivacyRedactor({
    sensitiveNames: ['RouterPrincipal', 'NAS-Casa'],
  });

  // Generate >10 public IPs to test PUB_IP_1 vs PUB_IP_10 restoration
  const extraIps = Array.from({ length: 11 }, (_, i) => `198.51.100.${i + 1}`).join(', ');
  const sample = `RouterPrincipal detecto trafico desde ${extraIps} hacia 192.168.88.20 (NAS-Casa, aa:bb:cc:dd:ee:01).`;

  const redacted = redactor.redactText(sample);
  assert.ok(!redacted.includes('RouterPrincipal'));
  assert.ok(!redacted.includes('NAS-Casa'));
  assert.ok(!redacted.includes('192.168.88.20'));
  assert.ok(!redacted.includes('198.51.100.11'));
  assert.ok(!redacted.toLowerCase().includes('aa:bb:cc:dd:ee:01'));
  assert.ok(redacted.includes('LAN_IP_1'));
  assert.ok(redacted.includes('PUB_IP_11'));
  assert.ok(redacted.includes('MAC_1'));
  assert.ok(redacted.includes('NODE_'));

  const restored = redactor.restoreText(redacted);
  assert.equal(restored, 'RouterPrincipal detecto trafico desde 198.51.100.1, 198.51.100.2, 198.51.100.3, 198.51.100.4, 198.51.100.5, 198.51.100.6, 198.51.100.7, 198.51.100.8, 198.51.100.9, 198.51.100.10, 198.51.100.11 hacia 192.168.88.20 (NAS-Casa, AA:BB:CC:DD:EE:01).');

  // SEC-05: IPv6 and internal domains (*.lan, *.local) are redacted and restored reversibly
  const ipv6Sample = 'Conexion a las 12:34:56 desde 2001:db8::42 hacia nas.mihogar.lan y printer.local';
  const redactedV6 = redactor.redactText(ipv6Sample);
  assert.ok(redactedV6.includes('12:34:56'));
  assert.ok(!redactedV6.includes('2001:db8::42'));
  assert.ok(!redactedV6.includes('nas.mihogar.lan'));
  assert.ok(!redactedV6.includes('printer.local'));
  assert.ok(redactedV6.includes('IPV6_1'));
  assert.ok(redactedV6.includes('INT_DOMAIN_1'));
  assert.equal(redactor.restoreText(redactedV6), ipv6Sample);
});

test('createAiClient sends OpenAI-compatible payload, retries without response_format, and redacts API key on errors', async () => {
  const calls = [];
  const client = createAiClient({
    lookupImpl: async () => [{ address: '142.250.184.10', family: 4 }],
    fetchImpl: async (url, init) => {
      const body = JSON.parse(init.body);
      calls.push({ url, headers: init.headers, body });
      if (body.response_format) {
        return {
          ok: false,
          status: 400,
          json: async () => ({ error: { message: 'response_format not supported' } }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          model: 'gemini-3.5-flash-lite',
          choices: [{ message: { content: '{"healthScore":92}' } }],
          usage: { total_tokens: 120 },
        }),
      };
    },
  });

  const res = await client.chatCompletion({
    provider: 'gemini',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    apiKey: 'secret-gemini-key-123456',
    model: 'gemini-3.5-flash-lite',
    messages: [{ role: 'user', content: 'Hola' }],
    responseFormatJson: true,
  });

  assert.equal(res.ok, true);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].url, 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions');
  assert.equal(calls[0].headers.Authorization, 'Bearer secret-gemini-key-123456');
  assert.deepEqual(calls[0].body.response_format, { type: 'json_object' });
  assert.equal(calls[1].body.response_format, undefined);
  assert.equal(res.content, '{"healthScore":92}');

  const errClient = createAiClient({
    lookupImpl: async () => [{ address: '142.250.184.10', family: 4 }],
    fetchImpl: async () => ({
      ok: false,
      status: 401,
      json: async () => ({ error: { message: 'Invalid key secret-gemini-key-123456' } }),
    }),
  });
  const failRes = await errClient.chatCompletion({
    provider: 'gemini',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    apiKey: 'secret-gemini-key-123456',
    model: 'gemini-3.5-flash-lite',
    messages: [{ role: 'user', content: 'Hola' }],
  });
  assert.equal(failRes.ok, false);
  assert.ok(!failRes.error.includes('secret-gemini-key-123456'));
  assert.ok(failRes.error.includes('[REDACTED_KEY]'));
});

test('createAiClient supports Anthropic Claude Messages API and OpenAI GPT-5 max_completion_tokens', async () => {
  const anthropicCalls = [];
  const anthropicClient = createAiClient({
    lookupImpl: async () => [{ address: '160.79.104.10', family: 4 }],
    fetchImpl: async (url, init) => {
      anthropicCalls.push({ url, headers: init.headers, body: JSON.parse(init.body) });
      return {
        ok: true,
        status: 200,
        json: async () => ({
          model: 'claude-haiku-5-5',
          content: [{ type: 'text', text: '{"healthScore":94}' }],
          usage: { input_tokens: 100, output_tokens: 40 },
        }),
      };
    },
  });

  const anthRes = await anthropicClient.chatCompletion({
    provider: 'anthropic',
    apiKey: 'sk-ant-test-key-123456',
    model: 'claude-haiku-5-5',
    messages: [
      { role: 'system', content: 'Analista solo lectura.' },
      { role: 'user', content: 'Analiza la telemetria.' },
    ],
    responseFormatJson: true,
  });

  assert.equal(anthRes.ok, true);
  assert.equal(anthRes.content, '{"healthScore":94}');
  assert.equal(anthropicCalls.length, 1);
  assert.equal(anthropicCalls[0].url, 'https://api.anthropic.com/v1/messages');
  assert.equal(anthropicCalls[0].headers['x-api-key'], 'sk-ant-test-key-123456');
  assert.equal(anthropicCalls[0].headers['anthropic-version'], '2023-06-01');
  assert.equal(anthropicCalls[0].headers.Authorization, undefined);
  assert.equal(anthropicCalls[0].body.system, 'Analista solo lectura.');
  assert.deepEqual(anthropicCalls[0].body.messages, [{ role: 'user', content: 'Analiza la telemetria.' }]);
  assert.equal(anthropicCalls[0].body.response_format, undefined);

  const openaiCalls = [];
  const openaiClient = createAiClient({
    lookupImpl: async () => [{ address: '104.18.7.192', family: 4 }],
    fetchImpl: async (url, init) => {
      openaiCalls.push({ url, headers: init.headers, body: JSON.parse(init.body) });
      return {
        ok: true,
        status: 200,
        json: async () => ({
          model: 'gpt-5-mini',
          choices: [{ message: { content: 'OK' } }],
        }),
      };
    },
  });

  const gpt5Res = await openaiClient.chatCompletion({
    provider: 'openai',
    apiKey: 'sk-openai-test-123456',
    model: 'gpt-5-mini',
    messages: [{ role: 'user', content: 'OK' }],
    maxTokens: 64,
  });
  assert.equal(gpt5Res.ok, true);
  assert.equal(openaiCalls[0].body.max_completion_tokens, 64);
  assert.equal(openaiCalls[0].body.max_tokens, undefined);
  assert.equal(openaiCalls[0].body.temperature, undefined);
});
