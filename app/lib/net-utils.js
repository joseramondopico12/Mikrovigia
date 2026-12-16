'use strict';

/**
 * Shared IPv4/IPv6 parsing, CIDR matching, and SSRF IP validation helpers.
 */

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

function isPrivateOrReservedIpv4(ip) {
  if (typeof ip !== 'string') return true;
  const clean = ip.split('/')[0].split(':')[0].trim();
  const octets = parseIpv4Octets(clean);
  if (!octets) return true;
  const [a, b, c] = octets;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224
  );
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

function isForbiddenIpv4(ip) {
  const octets = parseIpv4Octets(ip);
  if (!octets) return false;
  const [a, b] = octets;
  return a === 0 || a === 127 || (a === 169 && b === 254) || a >= 224;
}

function isForbiddenIpv6(host) {
  const bare = String(host || '').replace(/^\[|\]$/g, '').split('%')[0].trim().toLowerCase();
  if (!bare) return true;
  if (bare === '::' || bare === '::1') return true;

  // Normalize ::ffff: or expanded 0:0:0:0:0:ffff: IPv4-mapped IPv6 addresses
  const mappedMatch = bare.match(/^(?:::ffff:|(?:0{1,4}:){5}ffff:)(.+)$/i);
  if (mappedMatch) {
    const mapped = mappedMatch[1];
    if (isForbiddenIpv4(mapped)) {
      return true;
    }
    const hexMatch = mapped.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const a = (hi >> 8) & 0xff;
      const b = hi & 0xff;
      const c = (lo >> 8) & 0xff;
      const d = lo & 0xff;
      if (isForbiddenIpv4(`${a}.${b}.${c}.${d}`)) {
        return true;
      }
    }
  }

  // Expand :: shorthand to inspect all 8 hextets
  const parts = bare.split('::');
  if (parts.length > 2) return true;
  let hextets = [];
  if (parts.length === 2) {
    const left = parts[0] ? parts[0].split(':') : [];
    const right = parts[1] ? parts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return true;
    hextets = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    hextets = bare.split(':');
  }

  if (hextets.length === 8 && hextets.every((h) => /^[0-9a-f]{1,4}$/i.test(h))) {
    const nums = hextets.map((h) => parseInt(h, 16));
    const allZero = nums.every((n) => n === 0);
    const isLoopback = nums.slice(0, 7).every((n) => n === 0) && nums[7] === 1;
    if (allZero || isLoopback) return true;

    const first = nums[0];
    // fe80::/10 link-local
    if ((first & 0xffc0) === 0xfe80) return true;
    // fc00::/7 Unique Local Addresses (ULA)
    if ((first & 0xfe00) === 0xfc00) return true;
  }

  // Fallback prefix check for link-local and ULA
  if (/^(fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}):/i.test(bare)) {
    return true;
  }

  return false;
}

function validateResolvedIp(ip, allowedCidrs = '') {
  const clean = String(ip || '').trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (!clean) {
    return { valid: false, error: 'IP resuelta vacia.' };
  }
  if (clean.includes(':')) {
    if (isForbiddenIpv6(clean)) {
      return { valid: false, error: `Direccion IPv6 resuelta "${clean}" bloqueada por seguridad.` };
    }
  } else if (isForbiddenIpv4(clean)) {
    return { valid: false, error: `Direccion IPv4 resuelta "${clean}" bloqueada por seguridad.` };
  }

  const allowedList = String(allowedCidrs || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (allowedList.length > 0) {
    const isIpv4 = Boolean(parseIpv4Octets(clean));
    const matchesAllowed = allowedList.some((entry) => {
      if (entry.toLowerCase() === clean) return true;
      if (isIpv4 && entry.includes('/')) {
        return isIpInIpv4Cidr(clean, entry);
      }
      return false;
    });
    if (!matchesAllowed) {
      return { valid: false, error: `IP resuelta "${clean}" fuera de MIKROTIK_ALLOWED_CIDRS.` };
    }
  }
  return { valid: true, ip: clean };
}

module.exports = {
  parseIpv4Octets,
  ipv4ToUint32,
  isIpInIpv4Cidr,
  isPrivateOrReservedIpv4,
  isStrictLanIpv4,
  isForbiddenIpv4,
  isForbiddenIpv6,
  validateResolvedIp,
};
