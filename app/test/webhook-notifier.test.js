'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { createWebhookNotifier } = require('../lib/webhook-notifier');

test('webhook-notifier bloquea URLs privadas/loopback y valida protocolo', async () => {
  const notifier = createWebhookNotifier({
    webhookUrl: 'http://127.0.0.1:9000/hook',
  });
  assert.equal(notifier.isEnabled(), true);

  const checkLoopback = await notifier.validateWebhookTarget('http://127.0.0.1:9000/hook');
  assert.equal(checkLoopback.valid, false);

  const checkMetadata = await notifier.validateWebhookTarget('http://169.254.169.254/latest/meta-data');
  assert.equal(checkMetadata.valid, false);

  const checkProto = await notifier.validateWebhookTarget('ftp://hooks.example.com/test');
  assert.equal(checkProto.valid, false);
});

test('webhook-notifier envia con redirect:error, firma HMAC-SHA256 y respeta filtro/cooldown', async () => {
  const calls = [];
  const fakeFetch = async (url, opts) => {
    calls.push({ url, opts });
    return { ok: true, status: 200 };
  };
  const fakeLookup = async () => [{ address: '93.184.216.34', family: 4 }];
  const secret = 'super-webhook-secret-key';

  const notifier = createWebhookNotifier({
    webhookUrl: 'https://hooks.example.com/mikrovigia',
    webhookEvents: 'WAN-IP-CHANGE,NETWATCH-DOWN',
    webhookSecret: secret,
    cooldownMs: 60000,
    fetchImpl: fakeFetch,
    lookupImpl: fakeLookup,
  });

  assert.equal(notifier.hasSecret(), true);

  // Evento no permitido -> false
  const ignored = await notifier.notify({ type: 'MGMT-DENIED', routerId: 'r1' });
  assert.equal(ignored, false);
  assert.equal(calls.length, 0);

  // Evento permitido -> envia con redirect:'error' y firma HMAC valida
  const sent = await notifier.notify({ type: 'WAN-IP-CHANGE', routerId: 'r1', newIp: '198.51.100.5' });
  assert.equal(sent, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].opts.redirect, 'error');

  const sigHeader = calls[0].opts.headers['X-MikroVigia-Signature'];
  assert.ok(sigHeader && sigHeader.startsWith('sha256='));
  const expectedSig = 'sha256=' + crypto.createHmac('sha256', secret).update(calls[0].opts.body).digest('hex');
  assert.equal(sigHeader, expectedSig);

  // Cooldown evita envio duplicado inmediato
  const dup = await notifier.notify({ type: 'WAN-IP-CHANGE', routerId: 'r1', newIp: '198.51.100.5' });
  assert.equal(dup, false);
  assert.equal(calls.length, 1);

  // sendTest salta el filtro y cooldown
  const testRes = await notifier.sendTest();
  assert.equal(testRes.ok, true);
  assert.equal(calls.length, 2);
  assert.equal(JSON.parse(calls[1].opts.body).type, 'WEBHOOK-TEST');
});

test('webhook-notifier sendTest devuelve error si no hay URL configurada', async () => {
  const notifier = createWebhookNotifier({ webhookUrl: '' });
  assert.equal(notifier.isEnabled(), false);
  assert.equal(notifier.hasSecret(), false);
  const res = await notifier.sendTest();
  assert.equal(res.ok, false);
  assert.equal(res.status, 400);
});
