'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { initEncryptionKey } = require('../lib/security');
const { createAiDecisionService } = require('../lib/ai-decision-service');

initEncryptionKey({ encryptionKey: 'test-phase2-encryption-key-at-least-32-chars!!' });

function createMockHarness({ aiReplyJson = null, apiCommands = [], apiClientFactory: customApiClientFactory = null } = {}) {
  const appSettings = { ai: {} };
  const routerSvc = {
    config: {
      id: 'r1',
      name: 'Router-Core',
      host: '192.168.88.1',
      port: 8729,
      useTls: true,
      wanInterfaces: ['ether1'],
    },
    getSnapshot() {
      return {
        routerId: 'r1',
        routerName: 'Router-Core',
        routerIdentity: 'Router-Core',
        wanIp: '45.33.32.10',
        interfaces: [
          { name: 'ether1', type: 'ether', isWan: true },
          { name: 'wg-site2', type: 'wg', isWan: false },
        ],
        pppActive: [{ name: 'vpn-carlos', address: '10.10.0.5' }],
      };
    },
  };

  const mikrotikManager = {
    getDefaultRouterId: () => 'r1',
    getService: (id) => (id === 'r1' || id === 'default' ? routerSvc : null),
    listRouters: () => [{ id: 'r1', displayName: 'Router-Core', host: '192.168.88.1' }],
  };

  const aiReportService = {
    getRuntimeClientConfig: () => ({
      enabled: true,
      connectionMode: 'local',
      provider: 'ollama',
      baseUrl: 'http://127.0.0.1:11434/v1',
      model: 'qwen2.5:3b',
      apiKey: '',
      redactSensitive: true,
      allowLocal: true,
      timeoutMs: 60000,
      deliverWebhook: true,
    }),
    collectReportTelemetry: async () => ({
      telemetry: {
        routers: [{ name: 'Router-Core', wanIp: '45.33.32.10' }],
        logs: [{ message: 'login failure for user admin from 93.184.216.44 via ssh' }],
      },
      sensitiveNames: ['Router-Core'],
    }),
  };

  const webhookEvents = [];
  const webhookNotifier = {
    isEnabled: () => true,
    notify: async (ev) => {
      webhookEvents.push(ev);
      return { sent: true };
    },
  };

  const aiClient = {
    chatCompletion: async ({ messages }) => {
      const userPrompt = (messages || []).find((m) => m.role === 'user')?.content || '';
      const content = typeof aiReplyJson === 'function'
        ? JSON.stringify(aiReplyJson(userPrompt))
        : JSON.stringify(aiReplyJson || { summary: 'Todo OK', proposals: [] });
      return { ok: true, content, model: 'qwen2.5:3b', usage: {} };
    },
  };

  const usedWriteUsers = [];
  const defaultApiClientFactory = (_routerCfg, writeCred) => {
    usedWriteUsers.push(writeCred.user);
    return {
      async connect() {},
      async command(path, args = []) {
        apiCommands.push({ path, args });
        if (path === '/ip/firewall/address-list/print') {
          return apiCommands.some((c) => c.path === '/ip/firewall/address-list/add')
            ? [{ '.id': '*A1', address: '93.184.216.44', list: 'mikrovigia-ai-block' }]
            : [];
        }
        return [];
      },
      close() {},
    };
  };

  const service = createAiDecisionService({
    env: {},
    mikrotikManager,
    aiReportService,
    getAppSettings: () => appSettings,
    saveSettingsToDisk: () => {},
    webhookNotifier,
    aiClient,
    apiClientFactory: customApiClientFactory || defaultApiClientFactory,
  });

  return { service, appSettings, webhookEvents, usedWriteUsers, apiCommands };
}

test('Kill Switch blocks proposal generation in off mode and rejects Phase 3 auto mode', async () => {
  const { service } = createMockHarness();
  assert.equal(service.getPublicPhase2Config().autonomyMode, 'off');

  await assert.rejects(() => service.generateProposals({ routerId: 'r1' }), /Kill Switch/i);
  await assert.rejects(() => service.updatePhase2Config({ autonomyMode: 'auto' }), /Fase 3/i);
});

test('Phase 2 lifecycle: propose -> dry-run -> require write creds -> approve -> execute -> rollback', async () => {
  const apiCommands = [];
  const { service, webhookEvents, usedWriteUsers } = createMockHarness({
    apiCommands,
    aiReplyJson: (userPrompt) => {
      // Extract redacted public IP token for 203.0.113.44 from prompt
      const tokens = userPrompt.match(/PUB_IP_\d+/g) || [];
      const attackerToken = tokens[tokens.length - 1] || '93.184.216.44';
      return {
        summary: 'Detectado ataque SSH en NODE_1.',
        proposals: [
          {
            title: 'Bloquear atacante SSH',
            diagnosis: `Fuerza bruta desde ${attackerToken}`,
            evidence: [`login failure from ${attackerToken}`],
            risk: 'medium',
            actionType: 'block_ip_temp',
            params: { ip: attackerToken, timeout: '1h', reason: 'SSH brute force' },
          },
          {
            title: 'Accion invalida anti-lockout',
            diagnosis: 'Intento de bloquear LAN',
            evidence: ['test'],
            risk: 'high',
            actionType: 'block_ip_temp',
            params: { ip: '192.168.88.50', timeout: '1h' },
          },
        ],
      };
    },
  });

  await service.updatePhase2Config({ autonomyMode: 'suggest' });
  const gen = await service.generateProposals({ routerId: 'r1' });

  // Valid proposal restored from redaction, invalid private-IP proposal discarded by guardrails
  assert.equal(gen.proposals.length, 1);
  assert.equal(gen.rejectedByGuardrails.length, 1);
  assert.equal(gen.proposals[0].action.params.ip, '93.184.216.44');
  assert.equal(webhookEvents.length, 1);
  assert.equal(webhookEvents[0].type, 'AI-PROPOSAL');

  const decId = gen.proposals[0].id;

  // Dry-run works even without write credentials (offline simulation)
  const sim = await service.simulateDecision(decId);
  assert.equal(sim.simulation.guardrailsPassed, true);
  assert.equal(sim.simulation.writeCredentialsConfigured, false);
  assert.equal(apiCommands.length, 0);

  // Approve MUST fail without separated write credentials
  await assert.rejects(
    () => service.approveAndExecuteDecision(decId),
    /Credenciales de escritura separadas no configuradas/i
  );

  // Configure separated write credentials (encrypted in settings)
  const cfgAfterCred = await service.updatePhase2Config({
    writeCredential: { routerId: 'r1', user: 'mikrovigia-ops', password: 'SuperSecretWritePass!' },
  });
  assert.equal(cfgAfterCred.writeCredentials.r1.configured, true);
  assert.equal(cfgAfterCred.writeCredentials.r1.user, 'mikrovigia-ops');

  // Approve and execute succeeds using dedicated write user
  const executed = await service.approveAndExecuteDecision(decId, { note: 'Verificado', approvedBy: 'admin' });
  assert.equal(executed.status, 'executed');
  assert.equal(executed.execution.ok, true);
  assert.equal(usedWriteUsers[0], 'mikrovigia-ops');
  assert.ok(apiCommands.some((c) => c.path === '/ip/firewall/address-list/add'));

  // Rollback removes the IP from address-list
  const rolledBack = await service.rollbackDecision(decId);
  assert.equal(rolledBack.status, 'rolled_back');
  assert.equal(rolledBack.rollback.ok, true);
  assert.ok(apiCommands.some((c) => c.path === '/ip/firewall/address-list/remove'));
});

test('Rejecting proposals updates calibration metrics and critical event creates proposal', async () => {
  const { service } = createMockHarness();
  await service.updatePhase2Config({
    autonomyMode: 'suggest',
    autoProposeOnCriticalEvents: true,
  });

  const prop = await service.handleCriticalEvent({
    type: 'MGMT-DENIED',
    routerId: 'r1',
    routerName: 'Router-Core',
    ip: '45.33.32.88',
    message: 'MGMT-DENIED from 45.33.32.88',
  });
  assert.ok(prop);
  assert.equal(prop.status, 'pending');
  assert.equal(prop.trigger, 'event');

  const rejected = await service.rejectDecision(prop.id, { reason: 'IP de oficina remota' });
  assert.equal(rejected.status, 'rejected');

  const cal = await service.getCalibrationSummary();
  assert.equal(cal.rejected, 1);
  assert.equal(cal.recentRejections[0].reason, 'IP de oficina remota');
});

test('Phase 2 audit fixes: srcIp MGMT-DENIED, SEC-09 lock, SEC-10 routerId validation, SEC-11 failed rollback', async () => {
  const { service } = createMockHarness();
  await service.updatePhase2Config({
    autonomyMode: 'suggest',
    autoProposeOnCriticalEvents: true,
  });

  // SEC-10: reject invalid/prototype routerIds and unknown routers in writeCredential
  await assert.rejects(
    () => service.updatePhase2Config({ writeCredential: { routerId: '__proto__', user: 'ops', password: 'secret' } }),
    /routerId invalido/i
  );
  await assert.rejects(
    () => service.updatePhase2Config({ writeCredential: { routerId: 'r1::bad', user: 'ops', password: 'secret' } }),
    /routerId invalido/i
  );
  await assert.rejects(
    () => service.updatePhase2Config({ writeCredential: { routerId: 'nonexistent', user: 'ops', password: 'secret' } }),
    /no existe/i
  );

  // MGMT-DENIED using srcIp (as emitted by server.js setOnLogs)
  const prop = await service.handleCriticalEvent({
    type: 'MGMT-DENIED',
    routerId: 'r1',
    routerName: 'Router-Core',
    srcIp: '45.33.32.99',
    message: 'MGMT-DENIED from 45.33.32.99',
  });
  assert.ok(prop);
  assert.equal(prop.action.params.ip, '45.33.32.99');

  // SEC-11: allow rollback on failed decision when rollbackPlan.actionType is executable
  let enableAttempts = 0;
  const { service: failSvc } = createMockHarness({
    apiClientFactory: () => ({
      async connect() {},
      async command(cmd) {
        if (cmd === '/interface/print') return [{ '.id': '*2', name: 'ether2', type: 'ether', disabled: 'false' }];
        if (cmd === '/interface/disable') return [];
        if (cmd === '/interface/enable') {
          enableAttempts += 1;
          if (enableAttempts <= 2) {
            throw new Error('Socket closed during enable');
          }
          return [];
        }
        return [];
      },
      close() {},
    }),
  });
  await failSvc.updatePhase2Config({
    autonomyMode: 'suggest',
    writeCredential: { routerId: 'r1', user: 'ops', password: 'WritePass123!' },
  });
  const created = await failSvc.createValidatedProposal({
    routerCtx: {
      routerId: 'r1',
      routerName: 'Router-Core',
      routerHost: '192.168.88.1',
      snapshot: {
        wanIp: '45.33.32.10',
        interfaces: [{ name: 'ether2', type: 'ether', running: true }],
      },
      protectedIps: ['192.168.88.1'],
    },
    rawProposal: {
      title: 'Reiniciar ether2',
      diagnosis: 'Interfaz bloqueada',
      evidence: ['link flap'],
      risk: 'medium',
      actionType: 'toggle_interface',
      params: { interfaceName: 'ether2', reason: 'test' },
    },
    trigger: 'manual',
    provider: 'test',
    model: 'test',
  });
  assert.equal(created.accepted, true);
  await assert.rejects(() => failSvc.approveAndExecuteDecision(created.decision.id), /Error ejecutando/);
  const failedDoc = await failSvc.getDecisionById(created.decision.id);
  assert.equal(failedDoc.status, 'failed');
  const recovered = await failSvc.rollbackDecision(created.decision.id);
  assert.equal(recovered.status, 'rolled_back');
  assert.equal(recovered.rollback.ok, true);
});
