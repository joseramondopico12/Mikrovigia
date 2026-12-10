'use strict';

const crypto = require('crypto');

const MASTER_SALT = 'mikrovigia-v2.1-master-salt';
const FALLBACK_SALT = 'mikrovigia-v2.1-fallback-salt';

let masterEncryptionKey = null;

function initEncryptionKey({ encryptionKey, adminPassword } = {}) {
  const rawKey = typeof encryptionKey === 'string' ? encryptionKey.trim() : '';
  if (rawKey) {
    if (rawKey === 'cambia-esta-clave-cifrado' || rawKey.length < 16) {
      throw new Error('MIKROVIGIA_ENCRYPTION_KEY invalida (minimo 16 caracteres y distinta del ejemplo).');
    }
    masterEncryptionKey = crypto.scryptSync(rawKey, MASTER_SALT, 32);
    return masterEncryptionKey;
  }

  const fallbackPwd = typeof adminPassword === 'string' ? adminPassword : '';
  if (fallbackPwd) {
    console.warn('[SEGURIDAD] MIKROVIGIA_ENCRYPTION_KEY no definida; derivando clave de cifrado temporal desde ADMIN_PASSWORD. Define MIKROVIGIA_ENCRYPTION_KEY en .env.');
    masterEncryptionKey = crypto.scryptSync(fallbackPwd, FALLBACK_SALT, 32);
    return masterEncryptionKey;
  }

  throw new Error('Se requiere MIKROVIGIA_ENCRYPTION_KEY o ADMIN_PASSWORD para inicializar el cifrado.');
}

function isEncryptedSecret(val) {
  return Boolean(
    val &&
    typeof val === 'object' &&
    val.__enc === 'aes-256-gcm' &&
    typeof val.iv === 'string' &&
    typeof val.tag === 'string' &&
    typeof val.data === 'string'
  );
}

function encryptSecret(plaintext, aad = '') {
  if (plaintext === null || plaintext === undefined || plaintext === '') {
    return '';
  }
  if (!masterEncryptionKey) {
    throw new Error('Clave de cifrado no inicializada.');
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterEncryptionKey, iv);
  if (aad) {
    cipher.setAAD(Buffer.from(String(aad), 'utf8'));
  }
  const encrypted = Buffer.concat([
    cipher.update(String(plaintext), 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return {
    __enc: 'aes-256-gcm',
    v: 1,
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    data: encrypted.toString('base64'),
  };
}

function decryptSecret(value, aad = '') {
  if (value === null || value === undefined || value === '') {
    return '';
  }
  if (typeof value === 'string') {
    return value;
  }
  if (!isEncryptedSecret(value)) {
    return '';
  }
  if (!masterEncryptionKey) {
    throw new Error('Clave de cifrado no inicializada para descifrar secreto.');
  }
  try {
    const iv = Buffer.from(value.iv, 'base64');
    const tag = Buffer.from(value.tag, 'base64');
    const data = Buffer.from(value.data, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', masterEncryptionKey, iv);
    if (aad) {
      decipher.setAAD(Buffer.from(String(aad), 'utf8'));
    }
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(data), decipher.final()]);
    return decrypted.toString('utf8');
  } catch (err) {
    throw new Error(`Error descifrando secreto (clave incorrecta o datos manipulados): ${err.message}`);
  }
}

const FORBIDDEN_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'mikrovigia',
  'mikrovigia-ui',
  'mikrovigia-db',
  'mikrovigia-proxy',
  'db',
  'proxy',
  'mongo',
  'mongodb',
  'metadata',
  'metadata.google.internal',
  'host.docker.internal',
]);

function parseIpv4Octets(ip) {
  if (typeof ip !== 'string' || !/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) return null;
  const nums = ip.split('.').map(Number);
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

function ipv4ToUint32(octets) {
  return (((octets[0] * 256 + octets[1]) * 256 + octets[2]) * 256 + octets[3]) >>> 0;
}

function isIpInIpv4Cidr(ipStr, cidrStr) {
  const octets = parseIpv4Octets(ipStr);
  if (!octets) return false;
  const ipInt = ipv4ToUint32(octets);

  const [netStr, prefixRaw] = String(cidrStr || '').trim().split('/');
  const netOctets = parseIpv4Octets(netStr);
  if (!netOctets) return false;
  const prefix = prefixRaw === undefined ? 32 : Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;

  const netInt = ipv4ToUint32(netOctets);
  if (prefix === 0) return true;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

function isForbiddenIpv6(host) {
  const bare = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (bare === '::' || bare === '::1' || bare === '0:0:0:0:0:0:0:1' || bare === '0:0:0:0:0:0:0:0') {
    return true;
  }
  if (/^fe[89ab][0-9a-f]:/i.test(bare)) {
    return true;
  }
  if (bare.startsWith('::ffff:')) {
    const mapped = bare.slice(7);
    const octets = parseIpv4Octets(mapped);
    if (octets) {
      const [a, b] = octets;
      if (a === 0 || a === 127 || (a === 169 && b === 254) || a >= 224) {
        return true;
      }
    }
    // Reject hex-encoded mapped IPv4 loopback/link-local/unspecified (e.g. ::ffff:7f00:1)
    if (/^(0{0,4}|7f[0-9a-f]{2}|a9fe):/i.test(mapped)) {
      return true;
    }
  }
  return false;
}

function validateMikroTikTarget(host, port, options = {}) {
  if (typeof host !== 'string') {
    return { valid: false, error: 'El Host / IP debe ser texto valido.' };
  }
  const cleanHost = host.trim();
  if (!cleanHost || cleanHost.length > 120) {
    return { valid: false, error: 'El Host / IP del router es obligatorio (max. 120 caracteres).' };
  }
  if (/[\s\x00-\x1f\x7f]/.test(cleanHost) || cleanHost.includes('://') || /[\/@?#]/.test(cleanHost)) {
    return { valid: false, error: 'El Host / IP contiene caracteres no permitidos.' };
  }

  const cleanPort = Number(port);
  if (!Number.isInteger(cleanPort) || cleanPort < 1 || cleanPort > 65535) {
    return { valid: false, error: 'El puerto API debe estar entre 1 y 65535.' };
  }

  const normalizedHost = cleanHost.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (!normalizedHost || FORBIDDEN_HOSTNAMES.has(normalizedHost)) {
    return { valid: false, error: `Destino "${cleanHost}" bloqueado por seguridad (host interno no permitido).` };
  }

  if (normalizedHost.includes(':')) {
    if (isForbiddenIpv6(cleanHost)) {
      return { valid: false, error: `Direccion IPv6 "${cleanHost}" bloqueada por seguridad.` };
    }
  } else {
    const octets = parseIpv4Octets(normalizedHost);
    if (octets) {
      const [a, b] = octets;
      if (a === 0 || a === 127 || (a === 169 && b === 254) || a >= 224) {
        return { valid: false, error: `Direccion IPv4 "${cleanHost}" bloqueada por seguridad (loopback, link-local o reservada).` };
      }
    }
  }

  const rawAllowed = options.allowedCidrs !== undefined
    ? options.allowedCidrs
    : (process.env.MIKROTIK_ALLOWED_CIDRS || '');
  const allowedList = String(rawAllowed || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  if (allowedList.length > 0) {
    const isIpv4 = Boolean(parseIpv4Octets(normalizedHost));
    const matchesAllowed = allowedList.some((entry) => {
      const entryLower = entry.toLowerCase();
      if (entryLower === normalizedHost) return true;
      if (isIpv4 && entry.includes('/')) {
        return isIpInIpv4Cidr(normalizedHost, entry);
      }
      return false;
    });
    if (!matchesAllowed) {
      return { valid: false, error: `Destino "${cleanHost}" fuera de MIKROTIK_ALLOWED_CIDRS.` };
    }
  }

  return { valid: true, host: cleanHost, port: cleanPort };
}

function normalizeFingerprint(fp) {
  if (typeof fp !== 'string') return '';
  const cleaned = fp.replace(/^sha256:/i, '').replace(/[:\-\s]/g, '').toUpperCase();
  if (!/^[0-9A-F]{64}$/.test(cleaned)) return '';
  return cleaned.match(/.{2}/g).join(':');
}

function formatCertFingerprint(cert) {
  if (!cert || typeof cert !== 'object') return '';
  if (cert.fingerprint256) {
    return normalizeFingerprint(cert.fingerprint256);
  }
  if (Buffer.isBuffer(cert.raw) && cert.raw.length > 0) {
    const hex = crypto.createHash('sha256').update(cert.raw).digest('hex');
    return normalizeFingerprint(hex);
  }
  return '';
}

function createAdminPasswordVerifier({ password, passwordHash } = {}) {
  const rawHash = typeof passwordHash === 'string' ? passwordHash.trim() : '';
  if (rawHash) {
    const match = rawHash.match(/^scrypt\$([0-9a-f]+)\$([0-9a-f]+)$/i);
    if (!match || match[1].length < 16 || match[1].length % 2 !== 0 || match[2].length < 32 || match[2].length % 2 !== 0) {
      throw new Error('ADMIN_PASSWORD_HASH invalido (formato esperado: scrypt$<saltHex>$<hashHex>).');
    }
    const saltBuf = Buffer.from(match[1], 'hex');
    const expectedBuf = Buffer.from(match[2], 'hex');
    return function verifyHashedPassword(inputPassword) {
      if (typeof inputPassword !== 'string') return false;
      const derived = crypto.scryptSync(inputPassword, saltBuf, expectedBuf.length);
      return crypto.timingSafeEqual(derived, expectedBuf);
    };
  }

  const rawPwd = typeof password === 'string' ? password : '';
  if (!rawPwd || rawPwd === 'cambia-esta-clave-segura' || rawPwd.length < 8) {
    throw new Error('ADMIN_PASSWORD invalida o no definida (minimo 8 caracteres y distinta del ejemplo).');
  }
  const runtimeSalt = crypto.randomBytes(16);
  const expectedBuf = crypto.scryptSync(rawPwd, runtimeSalt, 64);
  return function verifyPlainPassword(inputPassword) {
    if (typeof inputPassword !== 'string') return false;
    const derived = crypto.scryptSync(inputPassword, runtimeSalt, expectedBuf.length);
    return crypto.timingSafeEqual(derived, expectedBuf);
  };
}

function isStrictLanIpv4(ip) {
  const octets = parseIpv4Octets(ip);
  if (!octets) return false;
  const [a, b] = octets;
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function createTlsAskValidator({ allowedHostsEnv = '', corsOriginsEnv = '', maxDynamicHosts = 32 } = {}) {
  const explicitHosts = String(allowedHostsEnv || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  const corsHostnames = new Set(
    String(corsOriginsEnv || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
      .map((origin) => {
        try {
          return new URL(origin).hostname.toLowerCase();
        } catch (_) {
          return origin;
        }
      })
  );

  const dynamicApproved = new Set();

  return function isAllowedTlsHost(rawDomain, requesterIp = '') {
    if (typeof rawDomain !== 'string') return false;
    const domain = rawDomain.trim().toLowerCase().replace(/\.+$/, '');
    if (!domain || domain.length > 253 || /[\s\x00-\x1f\x7f\/@?#:]/.test(domain)) {
      return false;
    }

    const cleanRequester = typeof requesterIp === 'string'
      ? requesterIp.trim().replace(/^::ffff:/i, '').toLowerCase()
      : '';

    if (explicitHosts.length > 0) {
      if (domain === 'localhost' || domain === '127.0.0.1' || explicitHosts.includes(domain)) {
        return true;
      }
      // Cuando el navegador accede por IP literal (sin SNI), Caddy solicita el cert usando su propia IP interna
      if (cleanRequester && domain === cleanRequester && isStrictLanIpv4(cleanRequester)) {
        return true;
      }
      return false;
    }

    if (domain === 'localhost' || domain === '127.0.0.1' || corsHostnames.has(domain)) {
      return true;
    }

    const isLanIp = isStrictLanIpv4(domain);
    const isLocalDomain = /^[a-z0-9-]+(\.[a-z0-9-]+)*\.(local|lan)$/.test(domain);
    if (isLanIp || isLocalDomain) {
      if (dynamicApproved.has(domain)) return true;
      if (dynamicApproved.size >= maxDynamicHosts) return false;
      dynamicApproved.add(domain);
      return true;
    }

    return false;
  };
}

function asQueryString(val, maxLen = 200) {
  if (typeof val !== 'string') return '';
  return val.trim().slice(0, maxLen);
}

const SENSITIVE_KEY_RE = /pass|secret|token|key|auth/i;

function sanitizeAuditValue(value, depth = 0) {
  if (depth > 4 || value === null || value === undefined) return value;
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => sanitizeAuditValue(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeAuditValue(v, depth + 1);
      }
    }
    return out;
  }
  if (typeof value === 'string') {
    return value.slice(0, 256);
  }
  return value;
}

function auditLog(event, details = {}) {
  const payload = {
    ts: new Date().toISOString(),
    event: String(event || 'unknown'),
    ...sanitizeAuditValue(details && typeof details === 'object' ? details : {}),
  };
  console.log('[AUDIT]', JSON.stringify(payload));
}

module.exports = {
  initEncryptionKey,
  isEncryptedSecret,
  encryptSecret,
  decryptSecret,
  validateMikroTikTarget,
  normalizeFingerprint,
  formatCertFingerprint,
  createAdminPasswordVerifier,
  createTlsAskValidator,
  asQueryString,
  auditLog,
};
