'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const MikroTikAPI = require('../lib/mikrotik-api');

test('MikroTikAPI encodeWord y _decodeWords soportan longitudes de 1, 2 y 3 bytes', () => {
  const api = new MikroTikAPI({ host: '192.168.88.1' });

  const shortWord = '/system/resource/print';
  const medWord = 'a'.repeat(200);
  const longWord = 'b'.repeat(17000);

  const sentenceBuf = MikroTikAPI.encodeSentence([shortWord, medWord, longWord]);
  assert.equal(sentenceBuf[sentenceBuf.length - 1], 0x00);

  api.buffer = sentenceBuf;
  const decoded = api._decodeWords();
  assert.deepEqual(decoded, [shortWord, medWord, longWord, '']);
  assert.equal(api.buffer.length, 0);
});

test('MikroTikAPI _decodeWords maneja fragmentacion parcial de buffer', () => {
  const api = new MikroTikAPI({ host: '192.168.88.1' });
  const encoded = MikroTikAPI.encodeSentence(['!re', '=name=ovpn-out1']);

  api.buffer = encoded.subarray(0, 6);
  const partial = api._decodeWords();
  assert.deepEqual(partial, ['!re']);

  api.buffer = Buffer.concat([api.buffer, encoded.subarray(6)]);
  const rest = api._decodeWords();
  assert.deepEqual(rest, ['=name=ovpn-out1', '']);
});

test('MikroTikAPI checkCertMetadataWarnings detecta certificado caducado y mismatch de host', () => {
  const warnings = MikroTikAPI.checkCertMetadataWarnings(
    {
      valid_from: 'Jan 01 00:00:00 2020 GMT',
      valid_to: 'Jan 01 00:00:00 2021 GMT',
      subject: { CN: 'other-router.local' },
      subjectaltname: 'DNS:other-router.local',
    },
    '192.168.88.1'
  );
  assert.ok(warnings.some((w) => w.includes('caducado')));
  assert.ok(warnings.some((w) => w.includes('no coincide')));

  const okWarnings = MikroTikAPI.checkCertMetadataWarnings(
    {
      valid_from: new Date(Date.now() - 86400000).toUTCString(),
      valid_to: new Date(Date.now() + 86400000 * 30).toUTCString(),
      subject: { CN: '192.168.88.1' },
      subjectaltname: 'IP Address:192.168.88.1',
    },
    '192.168.88.1'
  );
  assert.deepEqual(okWarnings, []);
});

test('MikroTikAPI expone metodos OVPN y monitorOvpnClient valida identificador', async () => {
  const api = new MikroTikAPI({ host: '192.168.88.1' });
  assert.equal(typeof api.getPppSecrets, 'function');
  assert.equal(typeof api.getPppProfiles, 'function');
  assert.equal(typeof api.getOvpnServerConfig, 'function');
  assert.equal(typeof api.getOvpnServerBindings, 'function');
  assert.equal(typeof api.getOvpnClients, 'function');
  assert.equal(typeof api.monitorOvpnClient, 'function');

  await assert.rejects(() => api.monitorOvpnClient(''), /Invalid OVPN client identifier/);
  await assert.rejects(() => api.monitorOvpnClient('ovpn\n=bad'), /Invalid OVPN client identifier/);
});
