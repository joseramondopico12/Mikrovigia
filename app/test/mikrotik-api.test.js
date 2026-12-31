'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const MikroTikAPI = require('../lib/mikrotik-api');

test('MikroTikAPI encodeWord y _decodeWords soportan longitudes de 1, 2 y 3 bytes', () => {
  const api = new MikroTikAPI({ host: '192.168.88.1' });

  const shortWord = '/system/resource/print';
  const medWord = 'a'.repeat(200); // >= 0x80 (< 0x4000) -> 2 bytes
  const longWord = 'b'.repeat(17000); // >= 0x4000 (< 0x200000) -> 3 bytes

  const sentenceBuf = MikroTikAPI.encodeSentence([shortWord, medWord, longWord]);
  assert.equal(sentenceBuf[sentenceBuf.length - 1], 0x00);

  api.buffer = sentenceBuf;
  const decoded = api._decodeWords();
  assert.deepEqual(decoded, [shortWord, medWord, longWord, '']);
  assert.equal(api.buffer.length, 0);
});

test('MikroTikAPI _decodeWords maneja fragmentacion parcial de buffer', () => {
  const api = new MikroTikAPI({ host: '192.168.88.1' });
  const encoded = MikroTikAPI.encodeSentence(['!re', '=name=ether1']);

  api.buffer = encoded.subarray(0, 6);
  const partial = api._decodeWords();
  assert.deepEqual(partial, ['!re']);

  api.buffer = Buffer.concat([api.buffer, encoded.subarray(6)]);
  const rest = api._decodeWords();
  assert.deepEqual(rest, ['=name=ether1', '']);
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

test('MikroTikAPI connect rechaza limpiamente si el socket emite timeout antes de conectar', async () => {
  const net = require('net');
  const { EventEmitter } = require('events');
  const origCreateConnection = net.createConnection;

  const fakeSocket = new EventEmitter();
  fakeSocket.destroyed = false;
  fakeSocket.destroy = () => {
    if (!fakeSocket.destroyed) {
      fakeSocket.destroyed = true;
      fakeSocket.emit('close');
    }
  };
  fakeSocket.setKeepAlive = () => {};

  net.createConnection = () => {
    setTimeout(() => fakeSocket.emit('timeout'), 15);
    return fakeSocket;
  };

  try {
    const api = new MikroTikAPI({ host: '192.168.88.1', port: 8728, useTls: false, timeout: 500 });
    await assert.rejects(() => api.connect(), /Connection timeout/);
    assert.equal(api.connected, false);
    assert.equal(fakeSocket.destroyed, true);
  } finally {
    net.createConnection = origCreateConnection;
  }
});

test('MikroTikAPI maneja errores de socket post-conexion sin crash y rechaza comando en curso', async () => {
  const net = require('net');
  const { EventEmitter } = require('events');
  const origCreateConnection = net.createConnection;

  const fakeSocket = new EventEmitter();
  fakeSocket.destroyed = false;
  fakeSocket.keepAliveArgs = null;
  fakeSocket.setKeepAlive = (enable, delay) => {
    fakeSocket.keepAliveArgs = [enable, delay];
  };
  fakeSocket.write = (buf) => {
    // Responder !done al /login inicial
    if (buf.includes('/login')) {
      setImmediate(() => fakeSocket.emit('data', MikroTikAPI.encodeSentence(['!done'])));
    }
  };
  fakeSocket.destroy = () => {
    if (!fakeSocket.destroyed) {
      fakeSocket.destroyed = true;
      fakeSocket.emit('close');
    }
  };

  net.createConnection = (_opts, onConnect) => {
    setImmediate(() => onConnect());
    return fakeSocket;
  };

  try {
    const api = new MikroTikAPI({ host: '192.168.88.1', port: 8728, useTls: false, timeout: 1000 });
    await api.connect();
    assert.equal(api.connected, true);
    assert.deepEqual(fakeSocket.keepAliveArgs, [true, 15000]);

    const pendingCmd = api.send(['/system/resource/print']);
    setImmediate(() => fakeSocket.emit('error', new Error('read ECONNRESET')));

    await assert.rejects(() => pendingCmd, /ECONNRESET/);
    assert.equal(api.connected, false);
    assert.equal(fakeSocket.destroyed, true);
  } finally {
    net.createConnection = origCreateConnection;
  }
});
