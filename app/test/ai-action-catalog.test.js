'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  ACTION_CATALOG,
  listPublicActionCatalog,
  validateProposalAction,
  parseTimeoutSeconds,
} = require('../lib/ai-action-catalog');

test('validateProposalAction rejects actions outside closed catalog', () => {
  const res = validateProposalAction('run_arbitrary_script', { cmd: '/system/reboot' }, {});
  assert.equal(res.valid, false);
  assert.match(res.error, /catalogo cerrado/i);
  assert.ok(listPublicActionCatalog().length >= 5);
});

test('block_ip_temp enforces anti-lockout for private, router host, WAN, and protected IPs', () => {
  const ctx = {
    routerHost: '45.33.32.1',
    protectedIps: ['93.184.216.34'],
    snapshot: { wanIp: '45.33.32.2' },
  };

  // Private RFC1918 blocked
  assert.equal(validateProposalAction('block_ip_temp', { ip: '192.168.88.10', timeout: '1h' }, ctx).valid, false);
  // Loopback blocked
  assert.equal(validateProposalAction('block_ip_temp', { ip: '127.0.0.1', timeout: '1h' }, ctx).valid, false);
  // Router host blocked
  assert.equal(validateProposalAction('block_ip_temp', { ip: '45.33.32.1', timeout: '1h' }, ctx).valid, false);
  // WAN IP blocked
  assert.equal(validateProposalAction('block_ip_temp', { ip: '45.33.32.2', timeout: '1h' }, ctx).valid, false);
  // Explicit protected IP blocked
  assert.equal(validateProposalAction('block_ip_temp', { ip: '93.184.216.34', timeout: '1h' }, ctx).valid, false);
  // Out-of-range timeout blocked (<5m or >24h)
  assert.equal(validateProposalAction('block_ip_temp', { ip: '45.33.32.99', timeout: '1m' }, ctx).valid, false);
  assert.equal(validateProposalAction('block_ip_temp', { ip: '45.33.32.99', timeout: '48h' }, ctx).valid, false);

  // Valid external attacker IP accepted
  const ok = validateProposalAction('block_ip_temp', { ip: '45.33.32.99', timeout: '2h', reason: 'SSH brute force' }, ctx);
  assert.equal(ok.valid, true);
  assert.equal(ok.action.type, 'block_ip_temp');
  assert.equal(ok.rollbackPlan.actionType, 'unblock_ip_temp');
  assert.equal(ok.rollbackPlan.params.ip, '45.33.32.99');
  assert.equal(parseTimeoutSeconds('2h'), 7200);
});

test('toggle_interface enforces anti-lockout for WAN and bridge interfaces', () => {
  const ctx = {
    wanInterfaces: ['ether1'],
    snapshot: {
      interfaces: [
        { name: 'ether1', type: 'ether', isWan: true },
        { name: 'bridge-lan', type: 'bridge', isWan: false },
        { name: 'eoip-sede2', type: 'eoip', isWan: false },
      ],
    },
  };

  assert.equal(validateProposalAction('toggle_interface', { interfaceName: 'ether1' }, ctx).valid, false);
  assert.equal(validateProposalAction('toggle_interface', { interfaceName: 'bridge-lan' }, ctx).valid, false);

  const ok = validateProposalAction('toggle_interface', { interfaceName: 'eoip-sede2', reason: 'Tunnel stuck' }, ctx);
  assert.equal(ok.valid, true);
  assert.equal(ok.rollbackPlan.actionType, 'enable_interface');
});

test('block_ip_temp execute supports dryRun and real execution without side effects in dryRun', async () => {
  const commands = [];
  const fakeApi = {
    async command(path, args = []) {
      commands.push({ path, args });
      if (path === '/ip/firewall/address-list/print') return [];
      return [];
    },
  };

  const dry = await ACTION_CATALOG.block_ip_temp.execute(
    fakeApi,
    { ip: '198.51.100.55', timeout: '1h', list: 'mikrovigia-ai-block', reason: 'test' },
    { dryRun: true }
  );
  assert.equal(dry.dryRun, true);
  assert.equal(commands.length, 1);
  assert.equal(commands[0].path, '/ip/firewall/address-list/print');

  const execRes = await ACTION_CATALOG.block_ip_temp.execute(
    fakeApi,
    { ip: '198.51.100.55', timeout: '1h', list: 'mikrovigia-ai-block', reason: 'test' },
    { dryRun: false }
  );
  assert.equal(execRes.dryRun, false);
  assert.equal(commands[commands.length - 1].path, '/ip/firewall/address-list/add');
});
