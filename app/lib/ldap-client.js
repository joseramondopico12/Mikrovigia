'use strict';

const net = require('net');
const tls = require('tls');
const dns = require('dns');
const { validateMikroTikTarget, validateResolvedIp } = require('./security');

const STARTTLS_OID = '1.3.6.1.4.1.1466.20037';
const AD_MATCHING_RULE_IN_CHAIN = '1.2.840.113556.1.4.1941';

function escapeLdapFilter(value) {
  return String(value ?? '').replace(/[\\*()\x00]/g, (ch) => {
    const code = ch.charCodeAt(0).toString(16).padStart(2, '0');
    return `\\${code}`;
  });
}

function parseLdapUrl(rawUrl) {
  const s = String(rawUrl || '').trim();
  if (!s) throw new Error('URL de servidor Active Directory vacia.');
  let parsed;
  try {
    parsed = new URL(s);
  } catch (_) {
    throw new Error(`URL LDAP invalida: "${s}"`);
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'ldap:' && proto !== 'ldaps:') {
    throw new Error(`Protocolo no soportado en "${s}" (usa ldap:// o ldaps://).`);
  }
  const useTls = proto === 'ldaps:';
  const host = parsed.hostname;
  const port = parsed.port ? Number(parsed.port) : (useTls ? 636 : 389);
  const targetCheck = validateMikroTikTarget(host, port, { allowedCidrs: '' });
  if (!targetCheck.valid) {
    throw new Error(`Destino Active Directory bloqueado: ${targetCheck.error}`);
  }
  return { url: s, host: targetCheck.host, port: targetCheck.port, useTls };
}

function createSafeLookup() {
  return function safeLookup(hostname, options, callback) {
    let opts = options;
    let cb = callback;
    if (typeof opts === 'function') {
      cb = opts;
      opts = {};
    }
    dns.lookup(hostname, opts || {}, (err, address, family) => {
      if (err) return cb(err);
      if (Array.isArray(address)) {
        for (const entry of address) {
          const check = validateResolvedIp(entry.address, '');
          if (!check.valid) return cb(new Error(check.error));
        }
        return cb(null, address);
      }
      const check = validateResolvedIp(address, '');
      if (!check.valid) return cb(new Error(check.error));
      return cb(null, address, family);
    });
  };
}

// ---------------------------------------------------------------------------
// ASN.1 BER Encoder / Decoder
// ---------------------------------------------------------------------------
function encodeBerLength(len) {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes = [];
  let tmp = len;
  while (tmp > 0) {
    bytes.unshift(tmp & 0xff);
    tmp >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function encodeBerTag(tag, contentBuf) {
  const buf = Buffer.isBuffer(contentBuf) ? contentBuf : Buffer.from(contentBuf || '');
  return Buffer.concat([Buffer.from([tag]), encodeBerLength(buf.length), buf]);
}

function encodeSequence(parts, tag = 0x30) {
  return encodeBerTag(tag, Buffer.concat(parts));
}

function encodeOctetString(str, tag = 0x04) {
  return encodeBerTag(tag, Buffer.from(String(str ?? ''), 'utf8'));
}

function encodeInteger(val, tag = 0x02) {
  let n = Number(val) || 0;
  if (n === 0) return Buffer.from([tag, 0x01, 0x00]);
  const bytes = [];
  if (n > 0) {
    while (n > 0) {
      bytes.unshift(n & 0xff);
      n >>= 8;
    }
    if (bytes[0] & 0x80) bytes.unshift(0x00);
  } else {
    // Negative 32-bit two's complement
    let u = n >>> 0;
    for (let i = 0; i < 4; i++) {
      bytes.unshift(u & 0xff);
      u >>>= 8;
    }
  }
  return encodeBerTag(tag, Buffer.from(bytes));
}

function encodeEnumerated(val) {
  return encodeInteger(val, 0x0a);
}

function encodeBoolean(val) {
  return Buffer.from([0x01, 0x01, val ? 0xff : 0x00]);
}

function encodeFilter(node) {
  if (!node || typeof node !== 'object') {
    throw new Error('Filtro LDAP invalido.');
  }
  if (node.type === 'and') {
    return encodeSequence((node.items || []).map(encodeFilter), 0xa0);
  }
  if (node.type === 'or') {
    return encodeSequence((node.items || []).map(encodeFilter), 0xa1);
  }
  if (node.type === 'not') {
    return encodeSequence([encodeFilter(node.item)], 0xa2);
  }
  if (node.type === 'eq') {
    return encodeSequence([
      encodeOctetString(node.attr),
      encodeOctetString(node.value),
    ], 0xa3);
  }
  if (node.type === 'extensibleMatch') {
    const parts = [];
    if (node.matchingRule) parts.push(encodeOctetString(node.matchingRule, 0x81));
    if (node.attr) parts.push(encodeOctetString(node.attr, 0x82));
    parts.push(encodeOctetString(node.value, 0x83));
    if (node.dnAttributes) parts.push(Buffer.from([0x84, 0x01, 0xff]));
    return encodeSequence(parts, 0xa9);
  }
  throw new Error(`Tipo de filtro LDAP no soportado: ${node.type}`);
}

function decodeBerElement(buf, offset = 0) {
  if (offset >= buf.length) return null;
  const tag = buf[offset];
  let pos = offset + 1;
  if (pos >= buf.length) return null;

  const lenByte = buf[pos++];
  let length = 0;
  if ((lenByte & 0x80) === 0) {
    length = lenByte;
  } else {
    const numBytes = lenByte & 0x7f;
    if (numBytes === 0 || numBytes > 4) {
      throw new Error('Longitud BER no soportada.');
    }
    if (pos + numBytes > buf.length) return null;
    for (let i = 0; i < numBytes; i++) {
      length = (length * 256) + buf[pos++];
    }
  }

  if (pos + length > buf.length) return null;
  const valueBuf = buf.subarray(pos, pos + length);
  const nextOffset = pos + length;
  const isConstructed = (tag & 0x20) !== 0;

  let children = null;
  if (isConstructed) {
    children = [];
    let childPos = 0;
    while (childPos < valueBuf.length) {
      const child = decodeBerElement(valueBuf, childPos);
      if (!child) break;
      children.push(child);
      childPos = child.nextOffset;
    }
  }

  return {
    tag,
    length,
    value: valueBuf,
    children,
    nextOffset,
  };
}

function berAsInt(el) {
  if (!el || !el.value || el.value.length === 0) return 0;
  let val = (el.value[0] & 0x80) ? -1 : 0;
  for (let i = 0; i < el.value.length; i++) {
    val = (val << 8) | el.value[i];
  }
  return val;
}

function berAsString(el) {
  if (!el || !el.value) return '';
  return el.value.toString('utf8');
}

function parseSearchEntry(protocolOp) {
  const children = protocolOp.children || [];
  const dn = berAsString(children[0]);
  const attrs = {};
  const attrSeq = children[1]?.children || [];
  for (const partialAttr of attrSeq) {
    const pChildren = partialAttr.children || [];
    const name = berAsString(pChildren[0]);
    const valsSet = pChildren[1]?.children || [];
    const vals = valsSet.map((v) => berAsString(v));
    if (name) {
      attrs[name] = vals;
    }
  }
  return { dn, attributes: attrs };
}

// ---------------------------------------------------------------------------
// LDAP v3 Client
// ---------------------------------------------------------------------------
class LdapClient {
  constructor({
    url,
    timeout = 8000,
    useStartTls = false,
    tlsRejectUnauthorized = true,
    tlsCaCert = '',
  }) {
    const parsed = parseLdapUrl(url);
    this.url = parsed.url;
    this.host = parsed.host;
    this.port = parsed.port;
    this.useTls = parsed.useTls;
    this.useStartTls = Boolean(useStartTls) && !this.useTls;
    this.timeout = Number(timeout) || 8000;
    this.tlsRejectUnauthorized = tlsRejectUnauthorized !== false;
    this.tlsCaCert = typeof tlsCaCert === 'string' ? tlsCaCert.trim() : '';

    this.socket = null;
    this.connected = false;
    this.buffer = Buffer.alloc(0);
    this._msgId = 0;
    this._pending = new Map();
  }

  _nextId() {
    this._msgId = (this._msgId % 2147483647) + 1;
    return this._msgId;
  }

  async connect() {
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.connected = false;
        reject(err);
      };
      const onConnect = () => {
        if (this.socket) this.socket.removeListener('error', onError);
        this.connected = true;
        resolve();
      };

      const safeLookup = createSafeLookup();
      if (this.useTls) {
        const tlsOpts = {
          host: this.host,
          port: this.port,
          minVersion: 'TLSv1.2',
          timeout: this.timeout,
          lookup: safeLookup,
          rejectUnauthorized: this.tlsRejectUnauthorized,
        };
        if (this.tlsCaCert) {
          tlsOpts.ca = this.tlsCaCert;
          tlsOpts.rejectUnauthorized = true;
        }
        this.socket = tls.connect(tlsOpts, onConnect);
      } else {
        this.socket = net.createConnection({
          host: this.host,
          port: this.port,
          timeout: this.timeout,
          lookup: safeLookup,
        }, onConnect);
      }

      this._attachSocketListeners(onError);
    });

    if (this.useStartTls) {
      await this._startTls();
    }
  }

  _attachSocketListeners(initialErrorHandler = null) {
    if (!this.socket) return;
    if (initialErrorHandler) {
      this.socket.on('error', initialErrorHandler);
    }
    this.socket.on('error', (err) => {
      this._rejectAllPending(err);
    });
    this.socket.on('timeout', () => {
      this._rejectAllPending(new Error(`Timeout conectando con Active Directory (${this.host}:${this.port})`));
      this.close();
    });
    this.socket.on('close', () => {
      this.connected = false;
      this._rejectAllPending(new Error('Conexion LDAP cerrada.'));
    });
    this.socket.on('data', (chunk) => this._onData(chunk));
  }

  _rejectAllPending(err) {
    for (const [, p] of this._pending.entries()) {
      clearTimeout(p.timer);
      try { p.reject(err); } catch (_) {}
    }
    this._pending.clear();
  }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    if (this.buffer.length > 8 * 1024 * 1024) {
      this._rejectAllPending(new Error('Respuesta LDAP excede tamano maximo.'));
      this.close();
      return;
    }

    while (this.buffer.length > 0) {
      let msg;
      try {
        msg = decodeBerElement(this.buffer, 0);
      } catch (err) {
        this._rejectAllPending(err);
        this.close();
        return;
      }
      if (!msg) break;
      this.buffer = this.buffer.subarray(msg.nextOffset);

      const children = msg.children || [];
      if (children.length < 2) continue;
      const msgId = berAsInt(children[0]);
      const protocolOp = children[1];
      const pending = this._pending.get(msgId);
      if (!pending) continue;

      if (typeof pending.onMessage === 'function') {
        pending.onMessage(protocolOp);
      }
    }
  }

  _sendRequest(msgId, protocolOpBuf, onMessage) {
    if (!this.socket || !this.connected) {
      return Promise.reject(new Error('Cliente LDAP no conectado.'));
    }
    const packet = encodeSequence([encodeInteger(msgId), protocolOpBuf]);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pending.delete(msgId);
        reject(new Error(`Timeout en operacion LDAP (${this.host}:${this.port})`));
      }, this.timeout);

      this._pending.set(msgId, {
        timer,
        resolve: (val) => {
          clearTimeout(timer);
          this._pending.delete(msgId);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          this._pending.delete(msgId);
          reject(err);
        },
        onMessage,
      });

      this.socket.write(packet);
    });
  }

  async _startTls() {
    const msgId = this._nextId();
    const extReq = encodeSequence([encodeOctetString(STARTTLS_OID, 0x80)], 0x77);
    const res = await this._sendRequest(msgId, extReq, (op) => {
      const p = this._pending.get(msgId);
      if (!p) return;
      const code = berAsInt(op.children?.[0]);
      const diag = berAsString(op.children?.[2]);
      if (code === 0) p.resolve(true);
      else p.reject(new Error(diag || `StartTLS fallo (code ${code})`));
    });
    if (!res) return;

    const oldSocket = this.socket;
    oldSocket.removeAllListeners('data');
    oldSocket.removeAllListeners('error');
    oldSocket.removeAllListeners('timeout');
    oldSocket.removeAllListeners('close');

    await new Promise((resolve, reject) => {
      const tlsOpts = {
        socket: oldSocket,
        servername: this.host,
        minVersion: 'TLSv1.2',
        rejectUnauthorized: this.tlsRejectUnauthorized,
      };
      if (this.tlsCaCert) {
        tlsOpts.ca = this.tlsCaCert;
        tlsOpts.rejectUnauthorized = true;
      }
      const tlsSocket = tls.connect(tlsOpts, () => {
        this.socket = tlsSocket;
        this._attachSocketListeners();
        resolve();
      });
      tlsSocket.on('error', (err) => reject(err));
    });
  }

  async bind(dn, password) {
    const msgId = this._nextId();
    const bindReq = encodeSequence([
      encodeInteger(3),
      encodeOctetString(dn || ''),
      encodeOctetString(password || '', 0x80),
    ], 0x60);

    return this._sendRequest(msgId, bindReq, (op) => {
      const p = this._pending.get(msgId);
      if (!p) return;
      if (op.tag !== 0x61) return;
      const code = berAsInt(op.children?.[0]);
      const diag = berAsString(op.children?.[2]);
      if (code === 0) {
        p.resolve(true);
      } else {
        p.reject(new Error(diag || `LDAP bind fallo (codigo ${code})`));
      }
    });
  }

  async search(baseDn, { filter, attributes = [], scope = 2, sizeLimit = 50, timeLimit = 10 } = {}) {
    const msgId = this._nextId();
    const attrSeq = encodeSequence(attributes.map((a) => encodeOctetString(a)));
    const searchReq = encodeSequence([
      encodeOctetString(baseDn || ''),
      encodeEnumerated(scope),
      encodeEnumerated(0),
      encodeInteger(sizeLimit),
      encodeInteger(timeLimit),
      encodeBoolean(false),
      encodeFilter(filter),
      attrSeq,
    ], 0x63);

    const entries = [];
    return this._sendRequest(msgId, searchReq, (op) => {
      const p = this._pending.get(msgId);
      if (!p) return;
      if (op.tag === 0x64) {
        entries.push(parseSearchEntry(op));
      } else if (op.tag === 0x73) {
        // SearchResultReference (AD referrals) - ignore cleanly
      } else if (op.tag === 0x65) {
        const code = berAsInt(op.children?.[0]);
        const diag = berAsString(op.children?.[2]);
        if (code === 0 || code === 4) {
          p.resolve(entries);
        } else {
          p.reject(new Error(diag || `LDAP search fallo (codigo ${code})`));
        }
      }
    });
  }

  unbind() {
    try {
      if (this.socket && this.connected) {
        const msgId = this._nextId();
        const unbindReq = Buffer.from([0x42, 0x00]);
        this.socket.write(encodeSequence([encodeInteger(msgId), unbindReq]));
      }
    } catch (_) {}
  }

  close() {
    this.connected = false;
    this.buffer = Buffer.alloc(0);
    if (this.socket) {
      try { this.socket.destroy(); } catch (_) {}
      this.socket = null;
    }
  }
}

// ---------------------------------------------------------------------------
// Active Directory High-Level Helpers
// ---------------------------------------------------------------------------
function normalizeAdUsername(rawUsername, defaultDomain = '') {
  const clean = String(rawUsername || '').trim();
  const domain = String(defaultDomain || '').trim();
  if (!clean) {
    return { samAccountName: '', upn: '', bindCandidates: [] };
  }

  let samAccountName = clean;
  let upn = clean;
  const candidates = [];

  if (clean.includes('\\')) {
    const parts = clean.split('\\');
    samAccountName = parts[parts.length - 1].trim();
    const netbios = parts[0].trim();
    upn = domain ? `${samAccountName}@${domain}` : clean;
    candidates.push(`${netbios}\\${samAccountName}`);
    if (domain) candidates.push(`${samAccountName}@${domain}`);
  } else if (clean.includes('@')) {
    samAccountName = clean.split('@')[0].trim();
    upn = clean;
    candidates.push(upn);
  } else {
    samAccountName = clean;
    upn = domain ? `${samAccountName}@${domain}` : samAccountName;
    if (domain) candidates.push(`${samAccountName}@${domain}`);
    candidates.push(samAccountName);
  }

  return {
    samAccountName,
    upn,
    bindCandidates: [...new Set(candidates.filter(Boolean))],
  };
}

function parseServerList(serversRaw) {
  return String(serversRaw || '')
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function extractUserFromEntry(entry, fallbackUsername) {
  const attrs = entry?.attributes || {};
  const dn = entry?.dn || attrs.distinguishedName?.[0] || '';
  const sam = attrs.sAMAccountName?.[0] || fallbackUsername;
  const upn = attrs.userPrincipalName?.[0] || '';
  const displayName = attrs.displayName?.[0] || sam;
  const mail = attrs.mail?.[0] || '';
  const memberOf = Array.isArray(attrs.memberOf) ? attrs.memberOf : [];
  return { dn, samAccountName: sam, upn, displayName, mail, memberOf };
}

async function resolveGroupsForUser(client, baseDn, userInfo, resolveNestedGroups = true) {
  const groups = new Set(userInfo.memberOf || []);
  if (resolveNestedGroups && userInfo.dn && baseDn) {
    try {
      const nestedEntries = await client.search(baseDn, {
        filter: {
          type: 'and',
          items: [
            { type: 'eq', attr: 'objectClass', value: 'group' },
            {
              type: 'extensibleMatch',
              matchingRule: AD_MATCHING_RULE_IN_CHAIN,
              attr: 'member',
              value: userInfo.dn,
            },
          ],
        },
        attributes: ['distinguishedName', 'cn'],
        sizeLimit: 200,
        timeLimit: 8,
      });
      for (const g of nestedEntries) {
        if (g.dn) groups.add(g.dn);
        if (g.attributes?.distinguishedName?.[0]) groups.add(g.attributes.distinguishedName[0]);
        if (g.attributes?.cn?.[0]) groups.add(g.attributes.cn[0]);
      }
    } catch (_) {
      // Fallback gracefully to direct memberOf
    }
  }
  return Array.from(groups);
}

async function authenticateAgainstServer(serverUrl, { adConfig, username, password }) {
  const { samAccountName, upn, bindCandidates } = normalizeAdUsername(username, adConfig.domain);
  if (!samAccountName || !password) {
    throw new Error('Usuario y contrasena requeridos.');
  }

  const clientOpts = {
    url: serverUrl,
    timeout: 8000,
    useStartTls: Boolean(adConfig.useStartTls),
    tlsRejectUnauthorized: adConfig.tlsRejectUnauthorized !== false,
    tlsCaCert: adConfig.tlsCaCert || '',
  };

  const userFilter = {
    type: 'and',
    items: [
      { type: 'eq', attr: 'objectClass', value: 'user' },
      {
        type: 'or',
        items: [
          { type: 'eq', attr: 'sAMAccountName', value: samAccountName },
          { type: 'eq', attr: 'userPrincipalName', value: upn },
        ],
      },
    ],
  };
  const userAttrs = ['distinguishedName', 'sAMAccountName', 'userPrincipalName', 'displayName', 'mail', 'memberOf'];

  // Mode A: Service bind account configured
  if (adConfig.bindDn && adConfig.bindPassword) {
    const svcClient = new LdapClient(clientOpts);
    let userInfo = null;
    let groups = [];
    try {
      await svcClient.connect();
      await svcClient.bind(adConfig.bindDn, adConfig.bindPassword);
      const entries = await svcClient.search(adConfig.baseDn, {
        filter: userFilter,
        attributes: userAttrs,
        sizeLimit: 2,
      });
      if (!entries.length) {
        throw new Error('Usuario no encontrado en Active Directory.');
      }
      userInfo = extractUserFromEntry(entries[0], samAccountName);
      groups = await resolveGroupsForUser(svcClient, adConfig.baseDn, userInfo, adConfig.resolveNestedGroups !== false);
      svcClient.unbind();
    } finally {
      svcClient.close();
    }

    // Verify user password with a fresh bind
    const userClient = new LdapClient(clientOpts);
    try {
      await userClient.connect();
      await userClient.bind(userInfo.dn || upn, password);
      userClient.unbind();
    } finally {
      userClient.close();
    }

    return {
      ok: true,
      server: serverUrl,
      user: {
        username: userInfo.samAccountName,
        upn: userInfo.upn || upn,
        dn: userInfo.dn,
        displayName: userInfo.displayName,
        mail: userInfo.mail,
        groups,
      },
    };
  }

  // Mode B: Direct user bind (e.g. user@domain.local)
  const directClient = new LdapClient(clientOpts);
  try {
    await directClient.connect();
    let bound = false;
    let lastBindErr = null;
    for (const cand of bindCandidates) {
      try {
        await directClient.bind(cand, password);
        bound = true;
        break;
      } catch (err) {
        lastBindErr = err;
      }
    }
    if (!bound) {
      throw lastBindErr || new Error('Credenciales de Active Directory invalidas.');
    }

    let userInfo = {
      dn: '',
      samAccountName,
      upn,
      displayName: samAccountName,
      mail: '',
      memberOf: [],
    };
    let groups = [];
    if (adConfig.baseDn) {
      const entries = await directClient.search(adConfig.baseDn, {
        filter: userFilter,
        attributes: userAttrs,
        sizeLimit: 2,
      });
      if (entries.length > 0) {
        userInfo = extractUserFromEntry(entries[0], samAccountName);
        groups = await resolveGroupsForUser(directClient, adConfig.baseDn, userInfo, adConfig.resolveNestedGroups !== false);
      }
    }
    directClient.unbind();
    return {
      ok: true,
      server: serverUrl,
      user: {
        username: userInfo.samAccountName,
        upn: userInfo.upn || upn,
        dn: userInfo.dn,
        displayName: userInfo.displayName,
        mail: userInfo.mail,
        groups,
      },
    };
  } finally {
    directClient.close();
  }
}

async function authenticateActiveDirectory({ config, username, password }) {
  const adConfig = config?.ad || config || {};
  const servers = parseServerList(adConfig.servers);
  if (servers.length === 0) {
    throw new Error('No hay servidores LDAP/LDAPS configurados para Active Directory.');
  }

  let lastErr = null;
  for (const srv of servers) {
    try {
      return await authenticateAgainstServer(srv, { adConfig, username, password });
    } catch (err) {
      lastErr = err;
      // If it's clearly bad credentials (LDAP error 49), fail fast without retrying failover DCs
      if (/49|invalid credentials|52e|user not found|no encontrado/i.test(String(err.message || ''))) {
        throw err;
      }
    }
  }
  throw lastErr || new Error('No se pudo autenticar contra Active Directory.');
}

async function testActiveDirectoryConnection(config) {
  const adConfig = config?.ad || config || {};
  const servers = parseServerList(adConfig.servers);
  if (servers.length === 0) {
    throw new Error('Debes indicar al menos un servidor LDAP o LDAPS.');
  }

  const results = [];
  for (const srv of servers) {
    const client = new LdapClient({
      url: srv,
      timeout: 7000,
      useStartTls: Boolean(adConfig.useStartTls),
      tlsRejectUnauthorized: adConfig.tlsRejectUnauthorized !== false,
      tlsCaCert: adConfig.tlsCaCert || '',
    });
    try {
      await client.connect();
      if (adConfig.bindDn && adConfig.bindPassword) {
        await client.bind(adConfig.bindDn, adConfig.bindPassword);
        if (adConfig.baseDn) {
          await client.search(adConfig.baseDn, {
            filter: { type: 'eq', attr: 'objectClass', value: 'domain' },
            attributes: ['distinguishedName'],
            sizeLimit: 1,
          });
        }
      }
      client.unbind();
      results.push({ server: srv, ok: true });
    } finally {
      client.close();
    }
  }

  return {
    ok: true,
    servers: results,
    message: `Conexion exitosa con ${results.map((r) => r.server).join(', ')}`,
  };
}

module.exports = {
  AD_MATCHING_RULE_IN_CHAIN,
  escapeLdapFilter,
  parseLdapUrl,
  encodeBerLength,
  encodeSequence,
  encodeOctetString,
  encodeInteger,
  encodeEnumerated,
  encodeBoolean,
  encodeFilter,
  decodeBerElement,
  berAsInt,
  berAsString,
  normalizeAdUsername,
  LdapClient,
  authenticateActiveDirectory,
  testActiveDirectoryConnection,
};
