'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  escapeLdapFilter,
  parseLdapUrl,
  encodeSequence,
  encodeOctetString,
  encodeInteger,
  encodeFilter,
  decodeBerElement,
  berAsInt,
  berAsString,
  normalizeAdUsername,
} = require('../lib/ldap-client');

test('escapeLdapFilter escapa caracteres especiales RFC 4515', () => {
  assert.equal(escapeLdapFilter('user*(test)\\0'), 'user\\2a\\28test\\29\\5c0');
  assert.equal(escapeLdapFilter('jramon.admin'), 'jramon.admin');
});

test('parseLdapUrl valida protocolos ldap/ldaps y bloquea SSRF loopback', () => {
  const okLdaps = parseLdapUrl('ldaps://dc01.empresa.local');
  assert.equal(okLdaps.useTls, true);
  assert.equal(okLdaps.port, 636);
  assert.equal(okLdaps.host, 'dc01.empresa.local');

  const okLdap = parseLdapUrl('ldap://192.168.10.10:389');
  assert.equal(okLdap.useTls, false);
  assert.equal(okLdap.port, 389);

  assert.throws(() => parseLdapUrl('http://dc01.local'), /Protocolo no soportado/);
  assert.throws(() => parseLdapUrl('ldap://127.0.0.1:389'), /bloqueado/);
});

test('ASN.1 BER encode y decode round-trip para enteros, cadenas y secuencias largas', () => {
  const longStr = 'CN=' + 'x'.repeat(250) + ',DC=empresa,DC=local';
  const packet = encodeSequence([
    encodeInteger(42),
    encodeOctetString(longStr),
    encodeFilter({
      type: 'and',
      items: [
        { type: 'eq', attr: 'sAMAccountName', value: 'jramon' },
        { type: 'extensibleMatch', matchingRule: '1.2.840.113556.1.4.1941', attr: 'member', value: 'CN=u,DC=e,DC=l' },
      ],
    }),
  ]);

  const decoded = decodeBerElement(packet, 0);
  assert.ok(decoded);
  assert.equal(decoded.nextOffset, packet.length);
  assert.equal(berAsInt(decoded.children[0]), 42);
  assert.equal(berAsString(decoded.children[1]), longStr);
  assert.equal(decoded.children[2].tag, 0xa0);
});

test('normalizeAdUsername normaliza sAMAccountName, UPN y DOMAIN\\user', () => {
  const a = normalizeAdUsername('jramon', 'empresa.local');
  assert.equal(a.samAccountName, 'jramon');
  assert.equal(a.upn, 'jramon@empresa.local');
  assert.deepEqual(a.bindCandidates, ['jramon@empresa.local', 'jramon']);

  const b = normalizeAdUsername('EMPRESA\\jramon', 'empresa.local');
  assert.equal(b.samAccountName, 'jramon');
  assert.equal(b.upn, 'jramon@empresa.local');
  assert.ok(b.bindCandidates.includes('EMPRESA\\jramon'));

  const c = normalizeAdUsername('jramon@corp.local', 'empresa.local');
  assert.equal(c.samAccountName, 'jramon');
  assert.equal(c.upn, 'jramon@corp.local');
});
