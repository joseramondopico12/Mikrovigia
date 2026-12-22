'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { initEncryptionKey } = require('../lib/security');
const { createAiReportService } = require('../lib/ai-report-service');

function createMockDependencies() {
  initEncryptionKey({ encryptionKey: 'test-encryption-key-mikrovigia-v3-2026' });

  const appSettings = {
    homeCoords: { lat: 40.4168, lng: -3.7038, label: 'SedeMadrid' },
    deviceAliases: {
      'AA:BB:CC:DD:EE:01': { name: 'ServidorNAS', icon: 'server' },
    },
  };
  let savedCount = 0;

  const mockManager = {
    listRouters: () => [
      {
        id: 'r_main',
        name: 'RouterSedeCentral',
        displayName: 'RouterSedeCentral',
        status: 'connected',
        version: '7.15.2',
        uptime: '4d 12h',
        cpuLoad: 18,
        memUsedPct: 42,
        diskUsedPct: 37,
        health: [{ name: 'temperature', value: '44', type: 'C' }],
        wanIp: '198.51.100.77',
        wanChangesCount: 2,
        devicesCount: 12,
        interfacesUp: 4,
        interfacesDown: 0,
      },
    ],
    getSnapshot: () => ({
      routerId: 'r_main',
      devices: [{ ip: '192.168.88.10', mac: 'AA:BB:CC:DD:EE:01', hostname: 'nas' }],
      summary: { totalConnections: 34, internetBytes: 1024000, internalBytes: 512000, topTalkers: [] },
      blacklist: { total: 3, items: [] },
      netwatch: [{ host: '1.1.1.1', status: 'down', comment: 'DNS Cloudflare', since: '10m' }],
      wireguardPeers: [{ name: 'peer-movil', interface: 'wg0', disabled: false, lastHandshake: '2m10s', handshakeSeconds: 130 }],
      eoipTunnels: [],
      pppActive: [],
      interfaceEvents: [],
      recentMetrics: [{ cpuLoad: 25, memUsedPct: 45, wanRxBps: 5000000, wanTxBps: 1200000 }],
    }),
  };

  const inMemoryLogs = [
    {
      type: 'FIREWALL-BLOCK',
      sourceRouterId: 'r_main',
      sourceRouterName: 'RouterSedeCentral',
      srcIp: '203.0.113.45',
      dstPort: '22',
      message: 'drop in:ether1 src 203.0.113.45:4444 -> 198.51.100.77:22',
      createdAt: new Date(),
    },
  ];

  const insertedReports = [];
  const mockAiReportsCol = {
    insertOne: async (doc) => {
      insertedReports.push(doc);
      return { acknowledged: true, insertedId: doc._id };
    },
    find: () => ({
      sort: () => ({
        limit: () => ({
          toArray: async () => [...insertedReports].reverse(),
        }),
      }),
    }),
    findOne: async (query) => {
      const target = query?.$or?.[0]?._id;
      return insertedReports.find((r) => r._id === target || r.id === target) || null;
    },
    deleteOne: async (query) => {
      const target = query?.$or?.[0]?._id;
      const idx = insertedReports.findIndex((r) => r._id === target || r.id === target);
      if (idx >= 0) {
        insertedReports.splice(idx, 1);
        return { deletedCount: 1 };
      }
      return { deletedCount: 0 };
    },
    deleteMany: async (query) => {
      const cutoff = query?.createdAt?.$lt ? new Date(query.createdAt.$lt).getTime() : null;
      if (!Number.isFinite(cutoff)) return { deletedCount: 0 };
      let deletedCount = 0;
      for (let i = insertedReports.length - 1; i >= 0; i -= 1) {
        const ts = new Date(insertedReports[i].createdAt).getTime();
        if (Number.isFinite(ts) && ts < cutoff) {
          insertedReports.splice(i, 1);
          deletedCount += 1;
        }
      }
      return { deletedCount };
    },
  };

  return {
    appSettings,
    getSavedCount: () => savedCount,
    saveSettingsToDisk: () => { savedCount += 1; },
    mockManager,
    inMemoryLogs,
    insertedReports,
    mockAiReportsCol,
  };
}

test('aiReportService encrypts API key, redacts telemetry before AI call, restores output, and delivers webhook', async () => {
  const deps = createMockDependencies();
  const capturedPrompts = [];
  const deliveredReports = [];

  const mockAiClient = {
    testConnection: async () => ({ ok: true, latencyMs: 42, model: 'qwen2.5:7b', reply: 'OK' }),
    chatCompletion: async ({ messages }) => {
      capturedPrompts.push(messages);
      const userMsg = messages[1].content;
      assert.ok(!userMsg.includes('203.0.113.45'), 'Public attacker IP must be redacted before AI');
      assert.ok(!userMsg.includes('RouterSedeCentral'), 'Router name must be redacted before AI');

      // Echo back redacted tokens in findings to verify restoration
      const pubMatch = userMsg.match(/PUB_IP_\d+/);
      const nodeMatch = userMsg.match(/NODE_\d+/);
      const tokIp = pubMatch ? pubMatch[0] : 'PUB_IP_1';
      const tokNode = nodeMatch ? nodeMatch[0] : 'NODE_1';

      return {
        ok: true,
        model: 'gemini-3.5-flash-lite',
        latencyMs: 310,
        usage: { total_tokens: 450 },
        content: JSON.stringify({
          healthScore: 76,
          severity: 'warning',
          headline: `Atencion en ${tokNode}: 1 Netwatch caido y escaneo desde ${tokIp}`,
          executiveSummary: `El router ${tokNode} registro intentos desde ${tokIp}.`,
          findings: [
            {
              category: 'seguridad',
              severity: 'warning',
              title: `Bloqueos desde ${tokIp}`,
              detail: `Origen ${tokIp} intento conectar al puerto 22 en ${tokNode}.`,
              evidence: `srcIp=${tokIp}`,
            },
          ],
          recommendations: [
            {
              priority: 'alta',
              title: 'Revisar sonda Netwatch caida',
              rationale: 'La sonda DNS Cloudflare reporta estado down.',
              readOnlyNote: 'Sugerencia solo lectura.',
            },
          ],
          markdownReport: `# Informe ${tokNode}\n- Origen detectado: ${tokIp}`,
        }),
      };
    },
  };

  const mockWebhookNotifier = {
    isEnabled: () => true,
    sendAiReport: async (report) => {
      deliveredReports.push(report);
      return { ok: true, status: 200 };
    },
  };

  const svc = createAiReportService({
    env: {},
    mikrotikManager: deps.mockManager,
    getAppSettings: () => deps.appSettings,
    saveSettingsToDisk: deps.saveSettingsToDisk,
    inMemoryLogs: deps.inMemoryLogs,
    getAiReportsCollection: () => deps.mockAiReportsCol,
    webhookNotifier: mockWebhookNotifier,
    aiClient: mockAiClient,
  });

  const updated = await svc.updateConfig({
    enabled: true,
    provider: 'ollama',
    baseUrl: 'http://ollama:11434/v1',
    model: 'qwen2.5:7b',
    apiKey: 'mi-clave-secreta-ai-1234',
    redactSensitive: true,
    allowLocal: true,
    schedule: 'daily',
    scheduleHour: 9,
    deliverWebhook: true,
    customPrompt: 'Vigila especialmente RouterSedeCentral y el servidor 192.168.88.10 en puerto 22.',
  });

  assert.equal(updated.connectionMode, 'local');
  assert.equal(updated.timeoutMs, 180000);
  assert.equal(updated.apiKeyConfigured, true);
  assert.equal(updated.apiKeyMask, '••••1234');
  assert.equal(updated.apiKey, undefined);
  assert.equal(updated.customPrompt, 'Vigila especialmente RouterSedeCentral y el servidor 192.168.88.10 en puerto 22.');
  assert.ok(deps.appSettings.ai.apiKeyEncrypted && typeof deps.appSettings.ai.apiKeyEncrypted === 'object');

  // Switching to API provider adjusts connectionMode and default timeoutMs
  const switchedToApi = await svc.updateConfig({
    provider: 'gemini',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    model: 'gemini-3.5-flash-lite',
  });
  assert.equal(switchedToApi.connectionMode, 'api');
  assert.equal(switchedToApi.allowLocal, false);
  assert.equal(switchedToApi.timeoutMs, 90000);

  // Switching to Anthropic Claude enforces api mode and HTTPS
  const switchedToClaude = await svc.updateConfig({
    provider: 'anthropic',
    baseUrl: 'https://api.anthropic.com/v1',
    model: 'claude-haiku-5-5',
  });
  assert.equal(switchedToClaude.connectionMode, 'api');
  assert.equal(switchedToClaude.allowLocal, false);
  assert.equal(switchedToClaude.provider, 'anthropic');

  // Switch back to local Ollama with lightweight 3b model
  const backToLocal = await svc.updateConfig({
    connectionMode: 'local',
    provider: 'ollama',
    baseUrl: 'http://ollama:11434/v1',
    model: 'qwen2.5:3b',
  });
  assert.equal(backToLocal.connectionMode, 'local');
  assert.equal(backToLocal.allowLocal, true);
  assert.equal(backToLocal.timeoutMs, 180000);

  const report = await svc.generateReport({ period: 'daily', trigger: 'manual' });
  assert.equal(capturedPrompts.length, 1);
  assert.ok(!capturedPrompts[0][0].content.includes('Estado de Flota'), 'System prompt must not hardcode report sections');
  assert.ok(capturedPrompts[0][1].content.includes('Instrucciones del administrador'));
  assert.ok(capturedPrompts[0][1].content.includes('"diskUsedPct":37'));
  assert.ok(capturedPrompts[0][1].content.includes('"handshakeSeconds":130'));
  assert.ok(!capturedPrompts[0][1].content.includes('192.168.88.10'), 'Custom prompt IPs must also be redacted');
  assert.ok(!capturedPrompts[0][1].content.includes('RouterSedeCentral'), 'Custom prompt router names must also be redacted');
  assert.equal(report.healthScore, 76);
  assert.equal(report.severity, 'warning');
  assert.ok(report.headline.includes('RouterSedeCentral') || report.markdownReport.includes('RouterSedeCentral'));
  assert.ok(report.findings[0].detail.includes('203.0.113.45') || report.findings[0].detail.includes('198.51.100.77'));
  assert.equal(report.delivery.webhook.attempted, true);
  assert.equal(report.delivery.webhook.ok, true);
  assert.equal(deliveredReports.length, 1);
  assert.equal(deps.insertedReports.length, 1);

  const list = await svc.listReports();
  assert.equal(list.length, 1);
  const fetched = await svc.getReportById(report.id);
  assert.equal(fetched.id, report.id);
});

test('aiReportService scheduler triggers daily and weekly once per period without duplicates', async () => {
  const deps = createMockDependencies();
  let calls = 0;

  const mockAiClient = {
    chatCompletion: async () => {
      calls += 1;
      return {
        ok: true,
        model: 'qwen2.5:7b',
        latencyMs: 50,
        content: JSON.stringify({
          healthScore: 95,
          severity: 'ok',
          headline: 'Todo estable',
          executiveSummary: 'Flota estable.',
          findings: [],
          recommendations: [],
          markdownReport: '# OK',
        }),
      };
    },
  };

  const svc = createAiReportService({
    env: {},
    mikrotikManager: deps.mockManager,
    getAppSettings: () => deps.appSettings,
    saveSettingsToDisk: deps.saveSettingsToDisk,
    inMemoryLogs: deps.inMemoryLogs,
    getAiReportsCollection: () => deps.mockAiReportsCol,
    aiClient: mockAiClient,
  });

  await svc.updateConfig({
    enabled: true,
    provider: 'ollama',
    baseUrl: 'http://ollama:11434/v1',
    model: 'qwen2.5:7b',
    allowLocal: true,
    schedule: 'both',
    scheduleHour: 8,
    scheduleDayOfWeek: 1, // Monday
  });

  // Monday 2026-12-14 08:15 local time
  const mondayMorning = new Date(2026, 11, 14, 8, 15, 0);
  const firstRun = await svc.checkSchedule(mondayMorning);
  assert.equal(firstRun.length, 2);
  assert.equal(calls, 2);

  // Same Monday 08:30 -> must NOT duplicate
  const sameHour = new Date(2026, 11, 14, 8, 30, 0);
  const secondRun = await svc.checkSchedule(sameHour);
  assert.equal(secondRun.length, 0);
  assert.equal(calls, 2);

  // Tuesday 2026-12-15 08:10 -> only daily should run
  const tuesdayMorning = new Date(2026, 11, 15, 8, 10, 0);
  const thirdRun = await svc.checkSchedule(tuesdayMorning);
  assert.equal(thirdRun.length, 1);
  assert.equal(thirdRun[0].period, 'daily');
  assert.equal(calls, 3);
});

test('aiReportService purges old reports according to retentionDays setting', async () => {
  const deps = createMockDependencies();
  const nowMs = Date.now();
  const daysAgo = (d) => new Date(nowMs - d * 86400000);

  deps.insertedReports.push(
    { _id: 'rep_40d', id: 'rep_40d', period: 'daily', createdAt: daysAgo(40) },
    { _id: 'rep_20d', id: 'rep_20d', period: 'daily', createdAt: daysAgo(20) },
    { _id: 'rep_10d', id: 'rep_10d', period: 'daily', createdAt: daysAgo(10) },
    { _id: 'rep_3d', id: 'rep_3d', period: 'daily', createdAt: daysAgo(3) }
  );

  const svc = createAiReportService({
    env: {},
    mikrotikManager: deps.mockManager,
    getAppSettings: () => deps.appSettings,
    saveSettingsToDisk: deps.saveSettingsToDisk,
    inMemoryLogs: deps.inMemoryLogs,
    getAiReportsCollection: () => deps.mockAiReportsCol,
  });

  // Default retention is 30 days
  assert.equal(svc.getPublicConfig().retentionDays, 30);

  // Invalid retentionDays is rejected
  await assert.rejects(
    () => svc.updateConfig({ retentionDays: -5 }),
    /retencion/i
  );

  // Retention 0 disables automatic purging
  await svc.updateConfig({ retentionDays: 0 });
  const noPurge = await svc.purgeExpiredReports(new Date(nowMs), { force: true });
  assert.equal(noPurge.deletedCount, 0);
  assert.equal(deps.insertedReports.length, 4);

  // Updating retentionDays to 15 purges 40d and 20d reports immediately
  await svc.updateConfig({ retentionDays: 15 });
  assert.deepEqual(deps.insertedReports.map((r) => r.id), ['rep_10d', 'rep_3d']);

  // Updating retentionDays to 7 purges 10d report immediately, keeping 3d report
  await svc.updateConfig({ retentionDays: 7 });
  assert.deepEqual(deps.insertedReports.map((r) => r.id), ['rep_3d']);

  // Adding another expired report later is cleaned up by purgeExpiredReports
  deps.insertedReports.push({ _id: 'rep_9d', id: 'rep_9d', period: 'daily', createdAt: daysAgo(9) });
  const manualPurge = await svc.purgeExpiredReports(new Date(nowMs), { force: true });
  assert.equal(manualPurge.deletedCount, 1);
  assert.deepEqual(deps.insertedReports.map((r) => r.id), ['rep_3d']);
});

test('aiReportService enriches topDevices with alias/host/WAN-LAN, tracks logs truncation, and includes previousReport', async () => {
  const deps = createMockDependencies();
  const capturedPayloads = [];

  // Override snapshot with richer devices (including comment and another device without alias)
  deps.mockManager.getSnapshot = () => ({
    routerId: 'r_main',
    devices: [
      { ip: '192.168.88.10', mac: 'AA:BB:CC:DD:EE:01', hostname: 'nas-principal', comment: 'Backup diario' },
      { ip: '192.168.88.25', mac: 'AA:BB:CC:DD:EE:02', hostname: 'pc-oficina', comment: 'Estacion trabajo' },
    ],
    summary: { totalConnections: 50, internetBytes: 2048000, internalBytes: 1024000, topTalkers: [] },
    blacklist: { total: 4, items: [] },
    netwatch: [],
    wireguardPeers: [{ name: 'peer-movil', interface: 'wg0', disabled: false, lastHandshake: '2m10s', handshakeSeconds: 130 }],
    eoipTunnels: [],
    pppActive: [],
    interfaceEvents: [],
    recentMetrics: [{ cpuLoad: 22, memUsedPct: 44, wanRxBps: 6000000, wanTxBps: 1500000 }],
  });

  // Simulate production deviceTraffic docs (no mac/host stored in MongoDB, only ip + byte counters)
  const mockDeviceTrafficCol = {
    find: () => ({
      sort: () => ({
        limit: () => ({
          toArray: async () => [
            {
              _id: 'r_main::192.168.88.10',
              routerId: 'r_main',
              ip: '192.168.88.10',
              bytes24h: 85566489600,
              wanBytes24h: 3758096384,
              lanBytes24h: 81808393216,
              bytesTotal: 150000000000,
            },
            {
              _id: 'r_main::192.168.88.25',
              routerId: 'r_main',
              ip: '192.168.88.25',
              bytes24h: 1200000000,
              wanBytes24h: 900000000,
              lanBytes24h: 300000000,
              bytesTotal: 5000000000,
            },
          ],
        }),
      }),
    }),
  };

  // Simulate 1500 sampled logs out of 2450 total in MongoDB
  const manyLogs = Array.from({ length: 1500 }, (_, i) => ({
    type: i % 3 === 0 ? 'FIREWALL-BLOCK' : 'INFO',
    sourceRouterId: 'r_main',
    sourceRouterName: 'RouterSedeCentral',
    srcIp: '203.0.113.99',
    dstPort: '443',
    message: `event ${i}`,
    createdAt: new Date(),
  }));
  const mockLogsCol = {
    find: () => ({
      sort: () => ({
        limit: () => ({
          toArray: async () => manyLogs,
        }),
      }),
    }),
    countDocuments: async () => 2450,
  };

  const mockAiClient = {
    chatCompletion: async ({ messages }) => {
      capturedPayloads.push(messages);
      return {
        ok: true,
        model: 'qwen2.5:7b',
        latencyMs: 90,
        content: JSON.stringify({
          healthScore: 91,
          severity: 'ok',
          headline: 'Estado estable',
          executiveSummary: 'Todo correcto.',
          findings: [],
          recommendations: [],
          markdownReport: '# OK',
        }),
      };
    },
  };

  const svc = createAiReportService({
    env: {},
    mikrotikManager: deps.mockManager,
    getAppSettings: () => deps.appSettings,
    saveSettingsToDisk: deps.saveSettingsToDisk,
    getLogsCollection: () => mockLogsCol,
    getDeviceTrafficCollection: () => mockDeviceTrafficCol,
    getAiReportsCollection: () => deps.mockAiReportsCol,
    aiClient: mockAiClient,
  });

  await svc.updateConfig({
    enabled: true,
    provider: 'ollama',
    baseUrl: 'http://ollama:11434/v1',
    model: 'qwen2.5:7b',
    allowLocal: true,
    redactSensitive: false,
  });

  // First report: no previousReport yet
  const first = await svc.generateReport({ period: 'daily', routerId: 'r_main', trigger: 'manual' });
  assert.equal(first.telemetrySummary.totalEvents, 2450);
  assert.equal(first.telemetrySummary.logsTruncated, true);
  assert.equal(first.telemetrySummary.wanIp, '198.51.100.77');
  assert.equal(first.telemetrySummary.topDeviceBytes24h, 85566489600);

  const firstTelemetryStr = capturedPayloads[0][1].content;
  const firstTelemetry = JSON.parse(firstTelemetryStr.split('Telemetria JSON:\n')[1]);
  assert.equal(firstTelemetry.previousReport, null);
  assert.equal(firstTelemetry.logsWindow.totalEvents, 1500);
  assert.equal(firstTelemetry.logsWindow.totalEventsInWindow, 2450);
  assert.equal(firstTelemetry.logsWindow.logsTruncated, true);
  assert.equal(firstTelemetry.topDevices.length, 2);
  assert.equal(firstTelemetry.topDevices[0].mac, 'AA:BB:CC:DD:EE:01');
  assert.equal(firstTelemetry.topDevices[0].host, 'nas-principal');
  assert.equal(firstTelemetry.topDevices[0].comment, 'Backup diario');
  assert.equal(firstTelemetry.topDevices[0].alias, 'ServidorNAS');
  assert.equal(firstTelemetry.topDevices[0].displayName, 'ServidorNAS');
  assert.equal(firstTelemetry.topDevices[0].wanBytes24h, 3758096384);
  assert.equal(firstTelemetry.topDevices[0].lanBytes24h, 81808393216);
  assert.equal(firstTelemetry.topDevices[1].displayName, 'pc-oficina');

  // Second report with redactSensitive enabled: previousReport must be populated and hostnames/IPs redacted
  await svc.updateConfig({ redactSensitive: true });
  await svc.generateReport({ period: 'daily', routerId: 'r_main', trigger: 'manual' });

  const secondTelemetryStr = capturedPayloads[1][1].content;
  assert.ok(!secondTelemetryStr.includes('nas-principal'), 'Device hostname must be redacted');
  assert.ok(!secondTelemetryStr.includes('pc-oficina'), 'Second device hostname must be redacted');
  assert.ok(!secondTelemetryStr.includes('198.51.100.77'), 'WAN IP including previousReport.wanIp must be redacted');
  const secondTelemetry = JSON.parse(secondTelemetryStr.split('Telemetria JSON:\n')[1]);
  assert.ok(secondTelemetry.previousReport, 'Second report must include previousReport');
  assert.equal(secondTelemetry.previousReport.id, first.id);
  assert.equal(secondTelemetry.previousReport.healthScore, 91);
  assert.equal(secondTelemetry.previousReport.topDeviceBytes24h, 85566489600);
  assert.match(secondTelemetry.previousReport.wanIp, /^PUB_IP_\d+$/);
});

test('aiReportService normalizes baseUrl (SEC-03), resolves scoped routerId:: aliases, and projects summaryOnly list', async () => {
  const deps = createMockDependencies();
  deps.appSettings.deviceAliases = {
    'r_main::AA:BB:CC:DD:EE:01': { name: 'NAS-Scoped-MAC', icon: 'server' },
    'r_main::192.168.88.25': { name: 'PC-Scoped-IP', icon: 'pc' },
  };
  deps.mockManager.getSnapshot = () => ({
    routerId: 'r_main',
    devices: [
      { ip: '192.168.88.10', mac: 'AA:BB:CC:DD:EE:01', hostname: 'nas-principal' },
      { ip: '192.168.88.25', mac: '', hostname: 'pc-oficina' },
    ],
    summary: {
      totalConnections: 10,
      internetBytes: 1000,
      internalBytes: 500,
      topTalkers: [
        { ip: '192.168.88.10', mac: 'AA:BB:CC:DD:EE:01', bytes: 5000 },
        { ip: '192.168.88.25', bytes: 3000 },
      ],
    },
    blacklist: { total: 0, items: [] },
    netwatch: [],
    wireguardPeers: [],
    eoipTunnels: [],
    pppActive: [],
    interfaceEvents: [],
    recentMetrics: [],
  });

  const svc = createAiReportService({
    env: {},
    mikrotikManager: deps.mockManager,
    getAppSettings: () => deps.appSettings,
    saveSettingsToDisk: deps.saveSettingsToDisk,
    getAiReportsCollection: () => deps.mockAiReportsCol,
    aiClient: {
      chatCompletion: async () => ({
        ok: true,
        model: 'qwen2.5:3b',
        latencyMs: 20,
        content: JSON.stringify({
          healthScore: 95,
          severity: 'ok',
          headline: 'OK',
          executiveSummary: 'Todo ok',
          findings: [],
          recommendations: [],
          markdownReport: '# Full Markdown Body',
        }),
      }),
    },
  });

  const cfg = await svc.updateConfig({
    enabled: true,
    provider: 'ollama',
    baseUrl: 'http://ollama:11434/v1/?token=should-strip',
    model: 'qwen2.5:3b',
    allowLocal: true,
  });
  assert.equal(cfg.baseUrl, 'http://ollama:11434/v1');

  const { telemetry } = await svc.collectReportTelemetry({ period: 'daily', routerId: 'r_main' });
  assert.equal(telemetry.topDevices[0].alias, 'NAS-Scoped-MAC');
  assert.equal(telemetry.topDevices[1].alias, 'PC-Scoped-IP');

  await svc.generateReport({ period: 'daily', routerId: 'r_main' });
  const summaryList = await svc.listReports({ summaryOnly: true });
  assert.equal(summaryList.length, 1);
  assert.equal(summaryList[0].markdownReport, undefined);
});
