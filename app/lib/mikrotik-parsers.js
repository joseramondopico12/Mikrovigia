'use strict';

const { isPrivateOrReservedIpv4 } = require('./parser');

function isPrivateIp(ipWithPort) {
  if (!ipWithPort) return false;
  const ip = String(ipWithPort).split(':')[0].split('/')[0].trim();
  if (!ip) return false;
  if (ip === '::1' || ip.startsWith('fe80:')) return true;
  return isPrivateOrReservedIpv4(ip);
}

function splitIpPort(addr) {
  if (!addr) return { ip: '', port: '' };
  const s = String(addr);
  const idx = s.lastIndexOf(':');
  if (idx === -1) return { ip: s, port: '' };
  return { ip: s.slice(0, idx), port: s.slice(idx + 1) };
}

function parseRouterOsDurationSeconds(str) {
  if (!str || typeof str !== 'string') return null;
  const s = str.trim().toLowerCase();
  if (!s || s === 'never' || s === '--') return null;
  const regex = /(\d+(?:\.\d+)?)(w|d|h|m|s)/g;
  let total = 0;
  let matched = false;
  let m;
  while ((m = regex.exec(s)) !== null) {
    matched = true;
    const val = parseFloat(m[1]);
    const unit = m[2];
    if (unit === 'w') total += val * 604800;
    else if (unit === 'd') total += val * 86400;
    else if (unit === 'h') total += val * 3600;
    else if (unit === 'm') total += val * 60;
    else if (unit === 's') total += val;
  }
  if (!matched) {
    const plain = Number(s);
    return Number.isFinite(plain) && plain >= 0 ? Math.round(plain) : null;
  }
  return Math.round(total);
}

function parseRateToken(token) {
  if (!token) return 0;
  const m = String(token).trim().match(/^(\d+(?:\.\d+)?)\s*([kmg]?)$/i);
  if (!m) return 0;
  const num = parseFloat(m[1]);
  const suf = m[2].toLowerCase();
  const mult = suf === 'g' ? 1e9 : suf === 'm' ? 1e6 : suf === 'k' ? 1e3 : 1;
  return Math.round(num * mult);
}

function parseRouterOsRatePair(str) {
  if (!str || typeof str !== 'string') return { upload: 0, download: 0 };
  const parts = str.split('/');
  if (parts.length !== 2) return { upload: 0, download: 0 };
  return {
    upload: parseRateToken(parts[0]),
    download: parseRateToken(parts[1]),
  };
}

function ipv4ToInt(ip) {
  if (typeof ip !== 'string') return null;
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let res = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    res = (res * 256) + n;
  }
  return res;
}

function parseIpv4Ranges(rangesStr) {
  if (!rangesStr || typeof rangesStr !== 'string') return [];
  const out = [];
  for (const rawPart of rangesStr.split(',')) {
    const part = rawPart.trim();
    if (!part || part.includes(':')) continue;
    if (part.includes('-')) {
      const [aStr, bStr] = part.split('-');
      const a = ipv4ToInt(aStr);
      const b = ipv4ToInt(bStr);
      if (a !== null && b !== null && b >= a && (b - a) <= 16777216) {
        out.push([a, b]);
      }
    } else if (part.includes('/')) {
      const [ipStr, prefixStr] = part.split('/');
      const base = ipv4ToInt(ipStr);
      const prefix = Number(prefixStr);
      if (base !== null && Number.isInteger(prefix) && prefix >= 8 && prefix <= 32) {
        const size = Math.pow(2, 32 - prefix);
        const start = Math.floor(base / size) * size;
        out.push([start, start + size - 1]);
      }
    } else {
      const single = ipv4ToInt(part);
      if (single !== null) out.push([single, single]);
    }
  }
  return out;
}

function estimatePoolSize(rangesStr) {
  const parsed = parseIpv4Ranges(rangesStr);
  let total = 0;
  for (const [start, end] of parsed) {
    total += (end - start + 1);
  }
  return total;
}

function isIpInRanges(ip, rangesStr) {
  const ipNum = ipv4ToInt(ip);
  if (ipNum === null) return false;
  const parsed = parseIpv4Ranges(rangesStr);
  return parsed.some(([start, end]) => ipNum >= start && ipNum <= end);
}

function normalizeInterfaceList(val) {
  if (Array.isArray(val)) {
    return val.map((s) => String(s).trim()).filter(Boolean);
  }
  return String(val || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function buildConnectionSummary(connections) {
  let internetBytes = 0;
  let internalBytes = 0;
  let internetConnections = 0;
  let internalConnections = 0;
  let inboundCount = 0;
  let outboundCount = 0;
  let lateralCount = 0;
  const talkers = new Map();
  const destinations = new Map();
  const protocols = {};

  for (const c of connections) {
    if (c.direction === 'internet') {
      internetBytes += c.totalBytes || 0;
      internetConnections++;
    } else {
      internalBytes += c.totalBytes || 0;
      internalConnections++;
    }

    if (c.flowDirection === 'inbound') inboundCount++;
    else if (c.flowDirection === 'outbound') outboundCount++;
    else lateralCount++;

    protocols[c.protocol] = (protocols[c.protocol] || 0) + (c.totalBytes || 0);

    if (c.srcIp) {
      talkers.set(c.srcIp, (talkers.get(c.srcIp) || 0) + (c.totalBytes || 0));
    }
    if (c.dstIp) {
      destinations.set(c.dstIp, (destinations.get(c.dstIp) || 0) + (c.totalBytes || 0));
    }
  }

  const topTalkers = Array.from(talkers.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([ip, bytes]) => ({ ip, bytes }));

  const topDestinations = Array.from(destinations.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([ip, bytes]) => ({ ip, bytes }));

  return {
    internetBytes,
    internalBytes,
    internetConnections,
    internalConnections,
    inboundCount,
    outboundCount,
    lateralCount,
    totalConnections: connections.length,
    topTalkers,
    topDestinations,
    protocols,
  };
}

module.exports = {
  isPrivateIp,
  splitIpPort,
  parseRouterOsDurationSeconds,
  parseRateToken,
  parseRouterOsRatePair,
  ipv4ToInt,
  parseIpv4Ranges,
  estimatePoolSize,
  isIpInRanges,
  normalizeInterfaceList,
  buildConnectionSummary,
};
