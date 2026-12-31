const net = require('net');
const tls = require('tls');
const dns = require('dns');
const crypto = require('crypto');
const { formatCertFingerprint, normalizeFingerprint, validateResolvedIp, auditLog } = require('./security');

const VALID_TLS_VERIFY_MODES = new Set(['tofu', 'strict', 'pin', 'insecure']);

function createSafeLookup() {
  return function safeLookup(hostname, options, callback) {
    let opts = options;
    let cb = callback;
    if (typeof opts === 'function') {
      cb = opts;
      opts = {};
    }
    const allowedCidrs = process.env.MIKROTIK_ALLOWED_CIDRS || '';
    dns.lookup(hostname, opts || {}, (err, address, family) => {
      if (err) return cb(err);
      if (Array.isArray(address)) {
        for (const entry of address) {
          const check = validateResolvedIp(entry.address, allowedCidrs);
          if (!check.valid) {
            return cb(new Error(check.error));
          }
        }
        return cb(null, address);
      }
      const check = validateResolvedIp(address, allowedCidrs);
      if (!check.valid) {
        return cb(new Error(check.error));
      }
      return cb(null, address, family);
    });
  };
}

function checkCertMetadataWarnings(cert, host) {
  const warnings = [];
  if (!cert || typeof cert !== 'object') return warnings;
  const now = Date.now();
  if (cert.valid_to) {
    const exp = Date.parse(cert.valid_to);
    if (Number.isFinite(exp) && exp < now) {
      warnings.push(`Certificado TLS caducado (${cert.valid_to})`);
    }
  }
  if (cert.valid_from) {
    const start = Date.parse(cert.valid_from);
    if (Number.isFinite(start) && start > now) {
      warnings.push(`Certificado TLS aun no valido (${cert.valid_from})`);
    }
  }
  const cleanHost = String(host || '').replace(/^\[|\]$/g, '').toLowerCase();
  const san = String(cert.subjectaltname || '').toLowerCase();
  const cn = String(cert.subject?.CN || '').toLowerCase();
  if (cleanHost && (san || cn)) {
    const matchesSan = san.includes(`dns:${cleanHost}`) || san.includes(`ip address:${cleanHost}`);
    const matchesCn = cn === cleanHost;
    if (!matchesSan && !matchesCn) {
      warnings.push(`El certificado TLS no coincide con el host "${cleanHost}" (CN=${cn || '-'})`);
    }
  }
  return warnings;
}

/**
 * Lightweight, zero-dependency MikroTik RouterOS Binary API client (ports 8728 / 8729).
 * Supports RouterOS v6.43+ and v7+ plaintext login, as well as legacy MD5 challenge.
 */
class MikroTikAPI {
  constructor({
    host,
    port = 8728,
    user = 'admin',
    password = '',
    useTls = false,
    timeout = 8000,
    tlsVerifyMode = 'tofu',
    tlsFingerprint = '',
    tlsCaCert = '',
    onFingerprintLearned = null,
    onTlsWarning = null,
    allowTofuCertWarnings = String(process.env.MIKROTIK_TLS_TOFU_ALLOW_WARNINGS || 'false').toLowerCase() === 'true',
    allowLegacyMd5 = String(process.env.MIKROTIK_ALLOW_LEGACY_MD5 || 'false').toLowerCase() === 'true',
    maxBufferBytes = 16 * 1024 * 1024,
    maxWordBytes = 4 * 1024 * 1024,
  }) {
    this.host = host;
    this.port = Number(port) || (useTls ? 8729 : 8728);
    this.user = user;
    this.password = password || '';
    this.useTls = Boolean(useTls);
    this.timeout = timeout;
    this.tlsVerifyMode = VALID_TLS_VERIFY_MODES.has(tlsVerifyMode) ? tlsVerifyMode : 'tofu';
    this.tlsFingerprint = normalizeFingerprint(tlsFingerprint || '');
    this.tlsCaCert = typeof tlsCaCert === 'string' ? tlsCaCert.trim() : '';
    this.onFingerprintLearned = typeof onFingerprintLearned === 'function' ? onFingerprintLearned : null;
    this.onTlsWarning = typeof onTlsWarning === 'function' ? onTlsWarning : null;
    this.allowTofuCertWarnings = Boolean(allowTofuCertWarnings);
    this.allowLegacyMd5 = Boolean(allowLegacyMd5);
    this.tlsWarnings = [];
    this.maxBufferBytes = Number(maxBufferBytes) > 0 ? Number(maxBufferBytes) : 16 * 1024 * 1024;
    this.maxWordBytes = Number(maxWordBytes) > 0 ? Number(maxWordBytes) : 4 * 1024 * 1024;
    this.peerFingerprint = null;
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.connected = false;
    this._pending = null;
  }

  /**
   * Encode a single RouterOS API word with length prefix.
   */
  static encodeWord(word) {
    const buf = Buffer.from(String(word), 'utf8');
    const len = buf.length;
    let lenBuf;
    if (len < 0x80) {
      lenBuf = Buffer.from([len]);
    } else if (len < 0x4000) {
      const val = len | 0x8000;
      lenBuf = Buffer.from([(val >> 8) & 0xff, val & 0xff]);
    } else if (len < 0x200000) {
      const val = len | 0xc00000;
      lenBuf = Buffer.from([(val >> 16) & 0xff, (val >> 8) & 0xff, val & 0xff]);
    } else if (len < 0x10000000) {
      const val = len | 0xe0000000;
      lenBuf = Buffer.from([(val >> 24) & 0xff, (val >> 16) & 0xff, (val >> 8) & 0xff, val & 0xff]);
    } else {
      lenBuf = Buffer.from([0xf0, (len >> 24) & 0xff, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]);
    }
    return Buffer.concat([lenBuf, buf]);
  }

  /**
   * Encode a sentence (array of words) terminated by a zero-length word.
   */
  static encodeSentence(words) {
    const parts = words.map((w) => MikroTikAPI.encodeWord(w));
    parts.push(Buffer.from([0x00]));
    return Buffer.concat(parts);
  }

  /**
   * Decode as many complete words as possible from this.buffer.
   */
  _decodeWords() {
    const words = [];
    while (this.buffer.length > 0) {
      const first = this.buffer[0];
      let len = 0;
      let offset = 0;

      if ((first & 0x80) === 0x00) {
        len = first;
        offset = 1;
      } else if ((first & 0xc0) === 0x80) {
        if (this.buffer.length < 2) break;
        len = ((first & 0x3f) << 8) | this.buffer[1];
        offset = 2;
      } else if ((first & 0xe0) === 0xc0) {
        if (this.buffer.length < 3) break;
        len = ((first & 0x1f) << 16) | (this.buffer[1] << 8) | this.buffer[2];
        offset = 3;
      } else if ((first & 0xf0) === 0xe0) {
        if (this.buffer.length < 4) break;
        len = ((first & 0x0f) << 24) | (this.buffer[1] << 16) | (this.buffer[2] << 8) | this.buffer[3];
        offset = 4;
      } else if (first === 0xf0) {
        if (this.buffer.length < 5) break;
        len = this.buffer.readUInt32BE(1);
        offset = 5;
      } else {
        throw new Error(`Invalid RouterOS API length byte: 0x${first.toString(16)}`);
      }

      if (len > this.maxWordBytes) {
        throw new Error(`RouterOS API word size (${len}) exceeds maximum (${this.maxWordBytes})`);
      }

      if (this.buffer.length < offset + len) break;
      const word = this.buffer.slice(offset, offset + len).toString('utf8');
      this.buffer = this.buffer.slice(offset + len);
      words.push(word);
    }
    return words;
  }

  /**
   * Connect to the RouterOS API socket and authenticate.
   */
  async connect() {
    if (!this.host) {
      throw new Error('MikroTik host is required');
    }

    await new Promise((resolve, reject) => {
      let settled = false;
      const connectTimer = setTimeout(() => {
        if (settled) return;
        const err = new Error(`Connection timeout to ${this.host}:${this.port}`);
        this.close();
        finishReject(err);
      }, this.timeout);
      if (typeof connectTimer.unref === 'function') {
        connectTimer.unref();
      }

      const finishResolve = () => {
        if (settled) return;
        settled = true;
        clearTimeout(connectTimer);
        resolve();
      };

      const finishReject = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(connectTimer);
        reject(err);
      };

      const onConnect = () => {
        if (settled || !this.socket) return;
        if (this.useTls) {
          const cert = typeof this.socket.getPeerCertificate === 'function'
            ? this.socket.getPeerCertificate(false)
            : null;
          const peerFp = formatCertFingerprint(cert);
          this.peerFingerprint = peerFp || null;

          if (this.tlsVerifyMode !== 'insecure') {
            if (!peerFp) {
              this.close();
              finishReject(new Error('El router no presento un certificado TLS valido'));
              return;
            }
            const certWarnings = checkCertMetadataWarnings(cert, this.host);
            this.tlsWarnings = certWarnings;
            if (certWarnings.length > 0) {
              auditLog('tls_cert_warning', { host: this.host, port: this.port, warnings: certWarnings });
              if (this.onTlsWarning) {
                try { this.onTlsWarning(certWarnings); } catch (_) {}
              }
            }
            if (this.tlsFingerprint) {
              const expectedBuf = Buffer.from(this.tlsFingerprint, 'utf8');
              const actualBuf = Buffer.from(peerFp, 'utf8');
              if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
                this.close();
                finishReject(new Error(`Huella TLS inesperada (posible MitM o certificado cambiado). Esperada: ${this.tlsFingerprint}, Recibida: ${peerFp}`));
                return;
              }
            } else if (this.tlsVerifyMode === 'pin') {
              this.close();
              finishReject(new Error('Modo pin TLS activo pero no hay huella SHA-256 configurada'));
              return;
            } else if (this.tlsVerifyMode === 'tofu' && !this.tlsCaCert) {
              if (certWarnings.length > 0 && !this.allowTofuCertWarnings) {
                auditLog('tls_tofu_rejected_anomalous_cert', {
                  host: this.host,
                  port: this.port,
                  fingerprint: peerFp,
                  warnings: certWarnings,
                });
                this.close();
                finishReject(new Error(
                  `Certificado TLS anomalo en primera conexion TOFU (${certWarnings.join('; ')}). Huella recibida: ${peerFp}. Corrige el certificado del router o fija esta huella explicitamente en modo pin.`
                ));
                return;
              }
              this.tlsFingerprint = peerFp;
              auditLog('tls_tofu_learned', { host: this.host, port: this.port, fingerprint: peerFp });
              if (this.onFingerprintLearned) {
                try {
                  this.onFingerprintLearned(peerFp, {
                    subject: cert?.subject?.CN || '',
                    validTo: cert?.valid_to || '',
                  });
                } catch (_) {}
              }
            }
          }
        }
        if (typeof this.socket.setKeepAlive === 'function') {
          this.socket.setKeepAlive(true, 15000);
        }
        this.connected = true;
        finishResolve();
      };

      const safeLookup = createSafeLookup();
      if (this.useTls) {
        const tlsOpts = {
          host: this.host,
          port: this.port,
          minVersion: 'TLSv1.2',
          timeout: this.timeout,
          lookup: safeLookup,
        };
        if (this.tlsCaCert) {
          tlsOpts.ca = this.tlsCaCert;
          tlsOpts.rejectUnauthorized = true;
        } else if (this.tlsVerifyMode === 'strict') {
          tlsOpts.rejectUnauthorized = true;
        } else {
          tlsOpts.rejectUnauthorized = false;
        }
        this.socket = tls.connect(tlsOpts, onConnect);
      } else {
        this.socket = net.createConnection(
          {
            host: this.host,
            port: this.port,
            timeout: this.timeout,
            lookup: safeLookup,
          },
          onConnect
        );
      }

      this.socket.on('error', (err) => {
        this.connected = false;
        if (!settled) {
          this.close();
          finishReject(err);
          return;
        }
        if (this._pending) {
          const p = this._pending;
          this._pending = null;
          p.reject(err);
        }
        this.close();
      });
      this.socket.on('timeout', () => {
        const err = new Error(`Connection timeout to ${this.host}:${this.port}`);
        if (!settled) {
          this.close();
          finishReject(err);
          return;
        }
        if (this._pending) {
          const p = this._pending;
          this._pending = null;
          p.reject(err);
        }
        this.close();
      });
      this.socket.on('close', () => {
        this.connected = false;
        if (!settled) {
          finishReject(new Error(`RouterOS API socket closed while connecting to ${this.host}:${this.port}`));
        }
        if (this._pending) {
          const p = this._pending;
          this._pending = null;
          p.reject(new Error('RouterOS API socket closed'));
        }
      });
      this.socket.on('data', (chunk) => this._onData(chunk));
    });

    try {
      await this._login();
    } catch (err) {
      this.close();
      throw err;
    }
  }

  _onData(chunk) {
    if (this.buffer.length + chunk.length > this.maxBufferBytes) {
      const p = this._pending;
      this._pending = null;
      this.close();
      if (p) p.reject(new Error('RouterOS API response exceeds maximum buffer size'));
      return;
    }
    this.buffer = Buffer.concat([this.buffer, chunk]);
    if (!this._pending) return;

    let words;
    try {
      words = this._decodeWords();
    } catch (err) {
      const p = this._pending;
      this._pending = null;
      this.close();
      if (p) p.reject(err);
      return;
    }

    for (const w of words) {
      if (w === '') {
        // End of sentence
        const sentence = this._pending.currentSentence;
        this._pending.currentSentence = [];
        if (sentence.length > 0) {
          this._pending.sentences.push(sentence);
          const tag = sentence[0];
          if (tag === '!done' || tag === '!fatal') {
            const p = this._pending;
            this._pending = null;
            p.resolve(p.sentences);
            return;
          }
        }
      } else {
        this._pending.currentSentence.push(w);
      }
    }
  }

  /**
   * Send a raw command and wait for !done.
   */
  send(words) {
    if (!this.socket || !this.connected) {
      return Promise.reject(new Error('Not connected to RouterOS API'));
    }
    if (this._pending) {
      return Promise.reject(new Error('Another RouterOS API command is in flight'));
    }

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this._pending) {
          const p = this._pending;
          this._pending = null;
          p.reject(new Error(`RouterOS API command timeout: ${words[0]}`));
          this.close();
        }
      }, this.timeout);

      this._pending = {
        sentences: [],
        currentSentence: [],
        resolve: (sentences) => {
          clearTimeout(timer);
          resolve(sentences);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      };

      this.socket.write(MikroTikAPI.encodeSentence(words));
    });
  }

  /**
   * Parse sentences into array of key-value objects. Throws on !trap or !fatal.
   */
  static parseSentences(sentences) {
    const items = [];
    for (const sentence of sentences) {
      const type = sentence[0];
      const obj = {};
      for (let i = 1; i < sentence.length; i++) {
        const word = sentence[i];
        if (word.startsWith('=')) {
          const eqIdx = word.indexOf('=', 1);
          if (eqIdx !== -1) {
            const k = word.slice(1, eqIdx);
            const v = word.slice(eqIdx + 1);
            obj[k] = v;
          }
        }
      }
      if (type === '!trap' || type === '!fatal') {
        throw new Error(obj.message || `RouterOS API error (${type})`);
      }
      if (type === '!re') {
        items.push(obj);
      }
    }
    return items;
  }

  async _login() {
    // RouterOS v6.43+ and v7+ plaintext login
    const sentences = await this.send([
      '/login',
      `=name=${this.user}`,
      `=password=${this.password}`,
    ]);

    // Check if legacy challenge (=ret=...) was returned
    const done = sentences.find((s) => s[0] === '!done');
    const trap = sentences.find((s) => s[0] === '!trap');
    if (trap) {
      const parsedTrap = MikroTikAPI.parseSentences([trap]);
      throw new Error(parsedTrap[0]?.message || 'Authentication failed');
    }
    if (done) {
      const retWord = done.find((w) => w.startsWith('=ret='));
      if (retWord) {
        if (!this.allowLegacyMd5) {
          throw new Error('Autenticacion legacy MD5 deshabilitada por seguridad (activa MIKROTIK_ALLOW_LEGACY_MD5=true si tu RouterOS < 6.43).');
        }
        const challengeHex = retWord.slice(5);
        const challenge = Buffer.from(challengeHex, 'hex');
        const md5 = crypto.createHash('md5');
        md5.update(Buffer.from([0x00]));
        md5.update(Buffer.from(this.password, 'utf8'));
        md5.update(challenge);
        const response = '00' + md5.digest('hex');
        const legacyRes = await this.send([
          '/login',
          `=name=${this.user}`,
          `=response=${response}`,
        ]);
        MikroTikAPI.parseSentences(legacyRes);
      }
    }
  }

  async command(path, params = []) {
    const run = async () => {
      const words = [path, ...params];
      const sentences = await this.send(words);
      return MikroTikAPI.parseSentences(sentences);
    };
    const next = (this._cmdQueue || Promise.resolve()).then(run, run);
    this._cmdQueue = next.catch(() => {});
    return next;
  }

  async getSystemResource() {
    const res = await this.command('/system/resource/print');
    return res[0] || null;
  }

  async getInterfaces() {
    return this.command('/interface/print');
  }

  async getInterfaceTraffic(ifaceName) {
    if (typeof ifaceName !== 'string' || !ifaceName.trim() || /[\x00-\x1f\x7f]/.test(ifaceName)) {
      throw new Error('Invalid interface name');
    }
    const res = await this.command('/interface/monitor-traffic', [
      `=interface=${ifaceName}`,
      '=once=',
    ]);
    return res[0] || null;
  }

  async getFirewallConnections() {
    return this.command('/ip/firewall/connection/print');
  }

  async getDhcpLeases() {
    return this.command('/ip/dhcp-server/lease/print');
  }

  async getIpAddresses() {
    return this.command('/ip/address/print');
  }

  async getNetwatch() {
    return this.command('/tool/netwatch/print');
  }

  async getSystemHealth() {
    return this.command('/system/health/print');
  }

  async getWireguardPeers() {
    return this.command('/interface/wireguard/peers/print');
  }

  async getArpTable() {
    return this.command('/ip/arp/print');
  }

  async getLogs() {
    return this.command('/log/print');
  }

  async getFirewallAddressList() {
    return this.command('/ip/firewall/address-list/print');
  }

  async getFirewallNatRules() {
    return this.command('/ip/firewall/nat/print');
  }

  async getPppActive() {
    return this.command('/ppp/active/print');
  }

  async getIpsecActivePeers() {
    return this.command('/ip/ipsec/active-peers/print');
  }

  async getEoipTunnels() {
    return this.command('/interface/eoip/print');
  }

  async getWifiClients() {
    return this.command('/interface/wifi/registration-table/print');
  }

  async getWirelessClients() {
    return this.command('/interface/wireless/registration-table/print');
  }

  async getSimpleQueues() {
    return this.command('/queue/simple/print');
  }

  async getIpRoutes() {
    return this.command('/ip/route/print');
  }

  async getIpPools() {
    return this.command('/ip/pool/print');
  }

  async getDnsCache() {
    return this.command('/ip/dns/cache/print');
  }

  close() {
    this.connected = false;
    this.buffer = Buffer.alloc(0);
    if (this._pending) {
      const p = this._pending;
      this._pending = null;
      try {
        p.reject(new Error('RouterOS API client closed'));
      } catch (_) {}
    }
    if (this.socket) {
      try {
        this.socket.destroy();
      } catch (_) {}
      this.socket = null;
    }
  }
}

MikroTikAPI.checkCertMetadataWarnings = checkCertMetadataWarnings;

module.exports = MikroTikAPI;
