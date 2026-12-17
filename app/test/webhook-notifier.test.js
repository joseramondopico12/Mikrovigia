'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { createWebhookNotifier, pinnedHttpRequest } = require('../lib/webhook-notifier');

test('webhook-notifier bloquea IPs privadas RFC1918, Docker, loopback, IPv6 mapeadas y DNS rebinding', async () => {
  const notifier = createWebhookNotifier({
    webhookUrl: 'http://127.0.0.1:9000/hook',
  });
  assert.equal(notifier.isEnabled(), true);

  assert.equal((await notifier.validateWebhookTarget('http://127.0.0.1:9000/hook')).valid, false);
  assert.equal((await notifier.validateWebhookTarget('http://169.254.169.254/latest/meta-data')).valid, false);
  assert.equal((await notifier.validateWebhookTarget('https://10.0.0.5/hook')).valid, false);
  assert.equal((await notifier.validateWebhookTarget('https://192.168.88.1/hook')).valid, false);
  assert.equal((await notifier.validateWebhookTarget('https://172.17.0.2/hook')).valid, false);
  assert.equal((await notifier.validateWebhookTarget('https://[::ffff:192.168.1.10]/hook')).valid, false);
  assert.equal((await notifier.validateWebhookTarget('https://router.lan/hook')).valid, false);
  assert.equal((await notifier.validateWebhookTarget('ftp://hooks.example.com/test')).valid, false);

  const privateDnsNotifier = createWebhookNotifier({
    webhookUrl: 'https://rebind.example.com/hook',
    lookupImpl: async () => [{ address: '192.168.1.50', family: 4 }],
  });
  assert.equal((await privateDnsNotifier.validateWebhookTarget('https://rebind.example.com/hook')).valid, false);
});

test('pinnedHttpRequest fija IP resuelta en lookup, preserva SNI y bloquea redirecciones 3xx', async () => {
  const captured = [];
  const fakeTransport = {
    request: (opts, cb) => {
      captured.push(opts);
      const handlers = {};
      return {
        on: (ev, fn) => { handlers[ev] = fn; },
        destroy: () => {},
        end: () => {
          cb({ statusCode: 204, resume: () => {} });
        },
      };
    },
  };

  const res = await pinnedHttpRequest(new URL('https://hooks.example.com/mikrovigia'), {
    resolvedAddress: '93.184.216.34',
    resolvedFamily: 4,
    headers: { 'Content-Type': 'application/json' },
    body: '{"ok":true}',
    transportImpl: fakeTransport,
  });
  assert.equal(res.ok, true);
  assert.equal(res.status, 204);
  assert.equal(captured[0].servername, 'hooks.example.com');
  assert.equal(captured[0].rejectUnauthorized, true);

  let lookedUp = null;
  captured[0].lookup('hooks.example.com', { all: true }, (err, list) => {
    lookedUp = { err, list };
  });
  assert.deepEqual(lookedUp, { err: null, list: [{ address: '93.184.216.34', family: 4 }] });

  const redirectTransport = {
    request: (_opts, cb) => ({
      on: () => {},
      destroy: () => {},
      end: () => {
        cb({ statusCode: 302, resume: () => {} });
      },
    }),
  };
  await assert.rejects(
    () => pinnedHttpRequest(new URL('https://hooks.example.com/mikrovigia'), {
      resolvedAddress: '93.184.216.34',
      resolvedFamily: 4,
      transportImpl: redirectTransport,
    }),
    /Redireccion HTTP bloqueada/
  );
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
