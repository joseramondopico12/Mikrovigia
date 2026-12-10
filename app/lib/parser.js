'use strict';

function isPrivateOrReservedIpv4(ip) {
  if (typeof ip !== 'string') return true;
  const parts = ip.split('.');
  if (parts.length !== 4) return true;
  const nums = parts.map(p => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some(n => n < 0 || n > 255)) return true;
  const [a, b, c] = nums;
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

function classifyFlowDirection(srcIp, dstIp) {
  const srcPriv = isPrivateOrReservedIpv4(srcIp);
  const dstPriv = isPrivateOrReservedIpv4(dstIp);
  if (!srcPriv && dstPriv) return 'inbound';
  if (srcPriv && !dstPriv) return 'outbound';
  if (srcPriv && dstPriv) return 'lateral';
  return 'inbound';
}

function extractFlowFromMessage(msg, severity) {
  if (!msg) return null;
  const flowMatch = msg.match(/\b(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?\s*->\s*(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?\b/);
  if (!flowMatch) return null;

  const srcIp = flowMatch[1];
  const srcPort = flowMatch[2] ? parseInt(flowMatch[2], 10) : null;
  const dstIp = flowMatch[3];
  const dstPort = flowMatch[4] ? parseInt(flowMatch[4], 10) : null;

  const inMatch = msg.match(/\bin:([^\s,]+)/i);
  const outMatch = msg.match(/\bout:([^\s,]+)/i);
  const protoMatch = msg.match(/\bproto\s+([A-Za-z0-9\-]+)/i);

  let inIface = inMatch ? inMatch[1].replace(/^\(unknown.*$/i, 'Desconocida') : null;
  let outIface = outMatch ? outMatch[1].replace(/^\(unknown.*$/i, 'Router') : null;
  const proto = protoMatch ? protoMatch[1].toUpperCase() : 'OTHER';

  const lower = msg.toLowerCase();
  let action = 'accept';
  if (
    severity === 'firewall' ||
    /\b(drop|dropped|block|blocked|denied|reject|rejected|blacklist|iiot-block|vlan-block|mgmt-denied)\b/i.test(lower)
  ) {
    action = /\b(accept|allow|allowed|pass|new-conn)\b/i.test(lower) && !/\b(drop|dropped|block|blocked|denied|reject|rejected)\b/i.test(lower)
      ? 'accept'
      : 'drop';
  }

  const direction = classifyFlowDirection(srcIp, dstIp);
  if (!inIface) {
    inIface = direction === 'inbound' ? 'WAN' : 'LAN';
  }
  if (!outIface) {
    outIface = direction === 'outbound' ? 'WAN' : 'Router';
  }

  return {
    inIface,
    outIface,
    proto,
    srcIp,
    srcPort,
    dstIp,
    dstPort,
    direction,
    action
  };
}

function extractDhcpFromMessage(msg) {
  if (!msg) return null;
  const m = msg.match(/\b(assigned|deassigned)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(?:for|to)\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})(?:\s+([^\s,()]+))?/i);
  if (!m) return null;

  const serverMatch = msg.match(/^([a-zA-Z0-9_\-\.]+)\s+(?:assigned|deassigned)\b/i);
  return {
    action: m[1].toLowerCase(),
    ip: m[2],
    mac: m[3].toUpperCase(),
    hostname: m[4] ? m[4].trim().slice(0, 48) : null,
    server: serverMatch ? serverMatch[1] : 'dhcp'
  };
}

function classifySeverityAndTelemetry(topics, message) {
  let finalTopics = topics || 'info';
  let severity = 'info';
  const fullText = `${finalTopics} ${message}`.toLowerCase();
  if (fullText.includes('firewall')) {
    severity = 'firewall';
  } else if (fullText.includes('dhcp')) {
    severity = 'dhcp';
  } else if (fullText.includes('vpn') || fullText.includes('l2tp') || fullText.includes('wireguard') || fullText.includes('ipsec') || fullText.includes('ovpn')) {
    severity = 'vpn';
  } else if (fullText.includes('critical')) {
    severity = 'critical';
  } else if (fullText.includes('error') || fullText.includes('failed') || fullText.includes('denied') || fullText.includes('timeout')) {
    severity = 'error';
  } else if (fullText.includes('warning')) {
    severity = 'warning';
  }

  let telemetry = null;
  const upperMsg = String(message || '').toUpperCase();
  if (upperMsg.includes('IIOT-BLOCK') || upperMsg.includes('VLAN-BLOCK')) {
    telemetry = { type: 'vlan_block', label: 'VLAN-BLOCK', priority: 'high' };
    severity = 'firewall';
    finalTopics = 'firewall,vlan-block';
  } else if (upperMsg.includes('MGMT-DENIED')) {
    telemetry = { type: 'mgmt_denied', label: 'MGMT-DENIED', priority: 'critical' };
    severity = 'firewall';
    finalTopics = 'firewall,mgmt-denied';
  } else if (upperMsg.includes('NETWATCH-WAN')) {
    const statusMatch = message.match(/status\s*=\s*(up|down)/i) || message.match(/\b(up|down)\b/i);
    const hostMatch = message.match(/(?:host|target)\s*=\s*([a-zA-Z0-9.\-:]+)/i);
    const status = statusMatch ? statusMatch[1].toLowerCase() : 'unknown';
    telemetry = { type: 'netwatch_wan', label: 'NETWATCH-WAN', status, target: hostMatch ? hostMatch[1] : '1.1.1.1' };
    severity = status === 'down' ? 'error' : 'info';
    finalTopics = 'netwatch,wan';
  } else if (upperMsg.includes('MK-HEALTH')) {
    const cpuMatch = message.match(/(?:cpu|cpu_load)\s*[=:]\s*([0-9]+%?)/i);
    const memMatch = message.match(/(?:mem_free|free_mem|ram_free|mem)\s*[=:]\s*([0-9.,]+\s*[a-zA-Z%]*)/i);
    const diskMatch = message.match(/(?:hdd_free|free_hdd|disk_free|disk)\s*[=:]\s*([0-9.,]+\s*[a-zA-Z%]*)/i);
    const uptimeMatch = message.match(/uptime\s*[=:]\s*([0-9a-zA-Z:.\-_]+)/i);
    const blMatch = message.match(/(?:bl_total|blacklist|bl_count|bl)\s*[=:]\s*([0-9]+)/i);
    const cpuVal = cpuMatch ? parseInt(cpuMatch[1], 10) : null;
    telemetry = {
      type: 'mk_health',
      label: 'MK-HEALTH',
      cpu: cpuMatch ? (cpuMatch[1].endsWith('%') ? cpuMatch[1] : `${cpuMatch[1]}%`) : '--',
      cpuNum: Number.isFinite(cpuVal) ? cpuVal : null,
      freeMem: memMatch ? memMatch[1].trim() : '--',
      freeDisk: diskMatch ? diskMatch[1].trim() : '--',
      uptime: uptimeMatch ? uptimeMatch[1].trim() : '--',
      blacklistCount: blMatch ? parseInt(blMatch[1], 10) : null
    };
    severity = (Number.isFinite(cpuVal) && cpuVal >= 85) ? 'warning' : 'info';
    finalTopics = 'system,mk-health';
  } else if (upperMsg.includes('WAN-IP-CHANGE')) {
    const oldMatch = message.match(/(?:old|prev|from)\s*[=:]\s*(\d{1,3}(?:\.\d{1,3}){3})/i);
    const newMatch = message.match(/(?:new|curr|to)\s*[=:]\s*(\d{1,3}(?:\.\d{1,3}){3})/i);
    const ifaceMatch = message.match(/(?:iface|interface)\s*[=:]\s*([a-zA-Z0-9._\-]+)/i);
    telemetry = {
      type: 'wan_ip_change',
      label: 'WAN-IP-CHANGE',
      oldIp: oldMatch ? oldMatch[1] : '--',
      newIp: newMatch ? newMatch[1] : '--',
      iface: ifaceMatch ? ifaceMatch[1] : 'WAN'
    };
    severity = 'warning';
    finalTopics = 'wan,ip-change';
  }

  return { topics: finalTopics, severity, telemetry };
}

const MONTHS_MAP = {
  jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5,
  jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11
};

function parseMikroTikTime(rawTime) {
  if (!rawTime || typeof rawTime !== 'string') return new Date().toISOString();
  const s = rawTime.trim();
  if (!s) return new Date().toISOString();

  // ISO or YYYY-MM-DD HH:MM:SS (RouterOS 7.10+)
  const ymdMatch = s.match(/^(\d{4})-(\d{2})-(\d{2})[T\s](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$/i);
  if (ymdMatch) {
    if (ymdMatch[7]) {
      const dt = new Date(s);
      if (!Number.isNaN(dt.getTime())) return dt.toISOString();
    }
    const dt = new Date(
      Number(ymdMatch[1]),
      Number(ymdMatch[2]) - 1,
      Number(ymdMatch[3]),
      Number(ymdMatch[4]),
      Number(ymdMatch[5]),
      Number(ymdMatch[6])
    );
    if (!Number.isNaN(dt.getTime())) return dt.toISOString();
  }

  // mmm/dd HH:MM:SS (RouterOS v6 / v7.x)
  const mmmMatch = s.match(/^([a-z]{3})\/(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$/i);
  if (mmmMatch) {
    const mon = MONTHS_MAP[mmmMatch[1].toLowerCase()];
    if (mon !== undefined) {
      const now = new Date();
      let year = now.getFullYear();
      const dt = new Date(year, mon, Number(mmmMatch[2]), Number(mmmMatch[3]), Number(mmmMatch[4]), Number(mmmMatch[5]));
      if (dt.getTime() - now.getTime() > 7 * 86400000) {
        dt.setFullYear(year - 1);
      }
      if (!Number.isNaN(dt.getTime())) return dt.toISOString();
    }
  }

  // HH:MM:SS (today)
  const hmsMatch = s.match(/^(\d{2}):(\d{2}):(\d{2})$/);
  if (hmsMatch) {
    const now = new Date();
    const dt = new Date(
      now.getFullYear(),
      now.getMonth(),
      now.getDate(),
      Number(hmsMatch[1]),
      Number(hmsMatch[2]),
      Number(hmsMatch[3])
    );
    if (!Number.isNaN(dt.getTime())) return dt.toISOString();
  }

  const fallback = new Date(s);
  return !Number.isNaN(fallback.getTime()) ? fallback.toISOString() : new Date().toISOString();
}

function parseMikroTikApiLog(entry, host = 'MikroTik') {
  if (!entry || typeof entry !== 'object') return null;
  const message = String(entry.message || '').replace(/\0/g, '').trim();
  if (!message) return null;

  const cleanHost = String(host || 'MikroTik').trim() || 'MikroTik';
  const rawTopics = String(entry.topics || 'info').trim() || 'info';
  const timestamp = parseMikroTikTime(entry.time);
  const routerId = entry['.id'] ? String(entry['.id']) : null;

  const { topics, severity: baseSeverity, telemetry } = classifySeverityAndTelemetry(rawTopics, message);
  let severity = baseSeverity;

  const dhcp = extractDhcpFromMessage(message);
  if (dhcp) severity = 'dhcp';

  const flow = extractFlowFromMessage(message, severity);
  const id = routerId
    ? `mk-${routerId}-${timestamp}`
    : `mk-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;

  return {
    id,
    routerId,
    raw: `${timestamp} ${cleanHost} ${topics}: ${message}`,
    timestamp,
    host: cleanHost,
    vendor: 'MikroTik',
    topics,
    severity,
    message,
    ...(telemetry ? { telemetry } : {}),
    ...(dhcp ? { dhcp } : {}),
    ...(flow ? { flow } : {})
  };
}

function parseSyslogLine(rawLine, id) {
  if (typeof rawLine !== 'string' || rawLine.length > 8192) return null;
  const cleanedLine = String(rawLine || '').replace(/\0/g, '').trim();
  if (cleanedLine.length === 0) return null;

  const syslogRegex = /^(\S+)\s+(\S+)\s+(?:([a-zA-Z0-9_,\-\[\]]+):\s+)?(.*)$/;
  const match = cleanedLine.match(syslogRegex);

  let timestamp = new Date().toISOString();
  let host = 'MikroTik';
  let topics = 'info';
  let message = cleanedLine;
  const vendor = 'MikroTik';

  if (match) {
    timestamp = match[1];
    host = match[2];
    topics = match[3] || 'info';
    message = match[4] || cleanedLine;
  }

  if (topics === 'info' && message) {
    const topicPrefixMatch = message.match(/^([a-zA-Z0-9_,\-\[\]]+)[:\s]+(.*)$/);
    if (topicPrefixMatch) {
      const possibleTopics = topicPrefixMatch[1];
      if (
        possibleTopics.includes(',') ||
        ['firewall', 'dhcp', 'account', 'system', 'interface', 'ipsec', 'l2tp', 'wireguard', 'wireless', 'wifi', 'script'].some(t =>
          possibleTopics.toLowerCase().includes(t)
        )
      ) {
        topics = possibleTopics;
        message = topicPrefixMatch[2];
      }
    }
  }

  const classified = classifySeverityAndTelemetry(topics, message);
  topics = classified.topics;
  let severity = classified.severity;
  const telemetry = classified.telemetry;

  const dhcp = extractDhcpFromMessage(message);
  if (dhcp) severity = 'dhcp';

  const flow = extractFlowFromMessage(message, severity);

  return {
    id: id || `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    raw: cleanedLine,
    timestamp,
    host,
    vendor,
    topics,
    severity,
    message,
    ...(telemetry ? { telemetry } : {}),
    ...(dhcp ? { dhcp } : {}),
    ...(flow ? { flow } : {})
  };
}

module.exports = {
  isPrivateOrReservedIpv4,
  classifyFlowDirection,
  extractFlowFromMessage,
  extractDhcpFromMessage,
  parseMikroTikTime,
  parseMikroTikApiLog,
  parseSyslogLine
};
