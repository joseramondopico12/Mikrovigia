const os = require('os');
const fs = require('fs');

const HOST_PROC = process.env.HOST_PROC || '/proc';
const VM_METRICS_CACHE_MS = 3000;

let lastCpuTimes = null;
let cachedMetrics = null;
let cachedAt = 0;

function getCpuUsagePercent() {
  try {
    const statPath = `${HOST_PROC}/stat`;
    if (fs.existsSync(statPath)) {
      const content = fs.readFileSync(statPath, 'utf8');
      const line = content.split('\n').find((l) => l.startsWith('cpu '));
      if (line) {
        const parts = line.trim().split(/\s+/).slice(1).map(Number);
        const idle = parts[3] + (parts[4] || 0);
        const total = parts.reduce((a, b) => a + b, 0);
        if (lastCpuTimes) {
          const diffIdle = idle - lastCpuTimes.idle;
          const diffTotal = total - lastCpuTimes.total;
          lastCpuTimes = { idle, total };
          if (diffTotal > 0) {
            return Math.round(((diffTotal - diffIdle) / diffTotal) * 1000) / 10;
          }
        }
        lastCpuTimes = { idle, total };
      }
    }
  } catch (_) {}

  // Fallback via os.cpus()
  const cpus = os.cpus();
  if (!cpus || !cpus.length) return 0;
  let idle = 0;
  let total = 0;
  for (const cpu of cpus) {
    for (const type in cpu.times) total += cpu.times[type];
    idle += cpu.times.idle;
  }
  if (lastCpuTimes) {
    const diffIdle = idle - lastCpuTimes.idle;
    const diffTotal = total - lastCpuTimes.total;
    lastCpuTimes = { idle, total };
    if (diffTotal > 0) {
      return Math.round(((diffTotal - diffIdle) / diffTotal) * 1000) / 10;
    }
  }
  lastCpuTimes = { idle, total };
  return 0;
}

function getMemoryInfo() {
  try {
    const memPath = `${HOST_PROC}/meminfo`;
    if (fs.existsSync(memPath)) {
      const content = fs.readFileSync(memPath, 'utf8');
      const getVal = (key) => {
        const m = content.match(new RegExp(`^${key}:\\s+(\\d+)`, 'm'));
        return m ? Number(m[1]) * 1024 : 0;
      };
      const total = getVal('MemTotal');
      const available = getVal('MemAvailable') || getVal('MemFree');
      if (total > 0) {
        const used = total - available;
        return {
          totalBytes: total,
          freeBytes: available,
          usedBytes: used,
          usedPercent: Math.round((used / total) * 1000) / 10,
        };
      }
    }
  } catch (_) {}

  const total = os.totalmem();
  const free = os.freemem();
  const used = total - free;
  return {
    totalBytes: total,
    freeBytes: free,
    usedBytes: used,
    usedPercent: total > 0 ? Math.round((used / total) * 1000) / 10 : 0,
  };
}

function getDiskInfo() {
  try {
    if (process.platform !== 'win32' && typeof fs.statfsSync === 'function') {
      const stat = fs.statfsSync('/');
      const bsize = Number(stat.bsize) || 4096;
      const total = Number(stat.blocks) * bsize;
      const free = Number(stat.bavail !== undefined ? stat.bavail : stat.bfree) * bsize;
      const used = Math.max(0, total - (Number(stat.bfree) * bsize));
      return {
        totalBytes: total,
        usedBytes: used,
        freeBytes: free,
        usedPercent: total > 0 ? Math.round((used / total) * 1000) / 10 : 0,
      };
    }
  } catch (_) {}
  return { totalBytes: 0, usedBytes: 0, freeBytes: 0, usedPercent: 0 };
}

function getVmMetrics() {
  const now = Date.now();
  if (cachedMetrics && now - cachedAt < VM_METRICS_CACHE_MS) {
    return cachedMetrics;
  }
  cachedMetrics = {
    hostname: os.hostname(),
    platform: `${os.type()} ${os.release()} (${os.arch()})`,
    uptimeSeconds: Math.floor(os.uptime()),
    cpuCount: os.cpus().length,
    cpuUsagePercent: getCpuUsagePercent(),
    loadAvg: os.loadavg().map((n) => Math.round(n * 100) / 100),
    memory: getMemoryInfo(),
    disk: getDiskInfo(),
    timestamp: new Date(now).toISOString(),
  };
  cachedAt = now;
  return cachedMetrics;
}

module.exports = { getVmMetrics };
