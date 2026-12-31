'use strict';

const { parseIpv4Octets, isPrivateOrReservedIpv4 } = require('./net-utils');

const DEFAULT_BLOCK_LIST_NAME = 'mikrovigia-ai-block';
const VALID_TIMEOUT_RE = /^(\d{1,3})([smhd])$/i;
const SAFE_NAME_RE = /^[a-zA-Z0-9._:@/-]{1,64}$/;
const SAFE_LIST_NAME_RE = /^[a-zA-Z0-9._-]{1,48}$/;

function sanitizeText(val, maxLen = 180) {
  return String(val || '')
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function parseTimeoutSeconds(timeoutStr) {
  const clean = String(timeoutStr || '').trim().toLowerCase();
  const match = clean.match(VALID_TIMEOUT_RE);
  if (!match) return null;
  const value = Number.parseInt(match[1], 10);
  const unit = match[2];
  if (!Number.isInteger(value) || value <= 0) return null;
  const mult = unit === 's' ? 1 : unit === 'm' ? 60 : unit === 'h' ? 3600 : 86400;
  return value * mult;
}

function normalizeProtectedIps(list) {
  const out = new Set();
  if (!Array.isArray(list)) return out;
  for (const raw of list) {
    const clean = String(raw || '').trim();
    if (clean && parseIpv4Octets(clean)) {
      out.add(clean);
    }
  }
  return out;
}

function buildRouterProtectedIps(context = {}) {
  const protectedSet = normalizeProtectedIps(context.protectedIps);
  const routerHost = String(context.routerHost || '').trim();
  if (routerHost && parseIpv4Octets(routerHost)) {
    protectedSet.add(routerHost);
  }
  const wanIp = String(context.snapshot?.wanIp || '').trim();
  if (wanIp && parseIpv4Octets(wanIp)) {
    protectedSet.add(wanIp);
  }
  if (Array.isArray(context.snapshot?.wanIps)) {
    for (const entry of context.snapshot.wanIps) {
      const ip = String(entry?.ip || '').trim();
      if (ip && parseIpv4Octets(ip)) {
        protectedSet.add(ip);
      }
    }
  }
  return protectedSet;
}

function getWanInterfaceNames(context = {}) {
  const wanNames = new Set();
  const cfgWan = Array.isArray(context.wanInterfaces) ? context.wanInterfaces : [];
  for (const name of cfgWan) {
    const clean = String(name || '').trim().toLowerCase();
    if (clean) wanNames.add(clean);
  }
  const ifaces = Array.isArray(context.snapshot?.interfaces) ? context.snapshot.interfaces : [];
  for (const iface of ifaces) {
    if (iface?.isWan && iface?.name) {
      wanNames.add(String(iface.name).trim().toLowerCase());
    }
  }
  return wanNames;
}

/**
 * Closed catalog of strictly-typed, reversible MikroTik RouterOS actions for AI Phase 2.
 * The LLM can NEVER emit arbitrary RouterOS commands; it can only propose an actionType
 * and parameters that must pass deterministic validation and anti-lockout guardrails.
 */
const ACTION_CATALOG = Object.freeze({
  block_ip_temp: Object.freeze({
    type: 'block_ip_temp',
    label: 'Bloquear IP externa temporalmente',
    risk: 'medium',
    supportsRollback: true,
    description: 'Añade una IP pública sospechosa a una address-list de firewall con caducidad automática.',
    paramSchema: {
      ip: 'IPv4 pública (nunca LAN/privada/gestión)',
      timeout: 'Duración entre 5m y 24h (ej. 1h)',
      list: `Nombre de address-list (por defecto ${DEFAULT_BLOCK_LIST_NAME})`,
      reason: 'Motivo breve para el comentario en RouterOS',
    },
    validate(rawParams = {}, context = {}) {
      const checks = [];
      const warnings = [];
      const ip = String(rawParams.ip || '').trim();
      const timeout = String(rawParams.timeout || '1h').trim().toLowerCase();
      const list = String(rawParams.list || DEFAULT_BLOCK_LIST_NAME).trim() || DEFAULT_BLOCK_LIST_NAME;
      const reason = sanitizeText(rawParams.reason || 'Bloqueo temporal propuesto por IA', 120);

      if (!parseIpv4Octets(ip)) {
        return { valid: false, error: `IP invalida para bloqueo: "${ip || '-'}"`, checks, warnings };
      }
      checks.push({ id: 'ipv4_format', passed: true, detail: `IPv4 valida (${ip})` });

      if (isPrivateOrReservedIpv4(ip)) {
        return {
          valid: false,
          error: `Anti-lockout: no se permite bloquear IPs privadas, LAN o reservadas (${ip}).`,
          checks: [...checks, { id: 'anti_lockout_private', passed: false, detail: `IP privada/reservada bloqueada (${ip})` }],
          warnings,
        };
      }
      checks.push({ id: 'anti_lockout_private', passed: true, detail: 'IP publica (fuera de rangos LAN/privados)' });

      const protectedIps = buildRouterProtectedIps(context);
      if (protectedIps.has(ip)) {
        return {
          valid: false,
          error: `Anti-lockout: la IP ${ip} esta protegida (host/WAN/lista blanca).`,
          checks: [...checks, { id: 'anti_lockout_protected', passed: false, detail: `IP protegida (${ip})` }],
          warnings,
        };
      }
      checks.push({ id: 'anti_lockout_protected', passed: true, detail: 'No coincide con IP de gestion, WAN ni lista blanca' });

      const secs = parseTimeoutSeconds(timeout);
      if (!secs || secs < 300 || secs > 86400) {
        return {
          valid: false,
          error: `Timeout invalido "${timeout}": debe estar entre 5m y 24h (ej. 30m, 1h, 6h).`,
          checks,
          warnings,
        };
      }
      checks.push({ id: 'bounded_timeout', passed: true, detail: `Caducidad automatica acotada (${timeout})` });

      if (!SAFE_LIST_NAME_RE.test(list)) {
        return { valid: false, error: `Nombre de address-list invalido: "${list}"`, checks, warnings };
      }
      checks.push({ id: 'safe_list_name', passed: true, detail: `Address-list valida (${list})` });

      return {
        valid: true,
        params: { ip, timeout, list, reason },
        checks,
        warnings,
      };
    },
    describePlan(params) {
      const comment = `MikroVigia-AI: ${params.reason}`;
      return {
        summary: `Añadir ${params.ip} a la address-list "${params.list}" durante ${params.timeout}`,
        routerOsPreview: [
          `/ip/firewall/address-list/add =list=${params.list} =address=${params.ip} =timeout=${params.timeout} =comment=${comment}`,
        ],
        rollback: {
          summary: `Eliminar ${params.ip} de la address-list "${params.list}" (o esperar expiración automática en ${params.timeout})`,
          actionType: 'unblock_ip_temp',
          params: { ip: params.ip, list: params.list },
        },
      };
    },
    async execute(apiClient, params, { dryRun = false } = {}) {
      const comment = `MikroVigia-AI: ${params.reason}`;
      const existing = await apiClient.command('/ip/firewall/address-list/print', [
        `?list=${params.list}`,
        `?address=${params.ip}`,
      ]);
      const alreadyPresent = Array.isArray(existing) && existing.length > 0;
      if (dryRun) {
        return {
          dryRun: true,
          wouldExecute: alreadyPresent ? 'noop_already_blocked' : 'add_address_list_entry',
          preview: `/ip/firewall/address-list/add =list=${params.list} =address=${params.ip} =timeout=${params.timeout}`,
          details: alreadyPresent
            ? `La IP ${params.ip} ya figura en "${params.list}" (${existing.length} entrada/s).`
            : `Se añadiría ${params.ip} a "${params.list}" con timeout ${params.timeout}.`,
        };
      }
      if (alreadyPresent) {
        return {
          dryRun: false,
          noop: true,
          message: `La IP ${params.ip} ya estaba en "${params.list}".`,
        };
      }
      await apiClient.command('/ip/firewall/address-list/add', [
        `=list=${params.list}`,
        `=address=${params.ip}`,
        `=timeout=${params.timeout}`,
        `=comment=${comment}`,
      ]);
      return {
        dryRun: false,
        message: `IP ${params.ip} añadida a "${params.list}" por ${params.timeout}.`,
      };
    },
  }),

  unblock_ip_temp: Object.freeze({
    type: 'unblock_ip_temp',
    label: 'Desbloquear IP de address-list',
    risk: 'low',
    supportsRollback: false,
    description: 'Elimina una IP de la address-list de bloqueo temporal (reversión o falso positivo).',
    paramSchema: {
      ip: 'IPv4 a eliminar de la address-list',
      list: `Nombre de address-list (por defecto ${DEFAULT_BLOCK_LIST_NAME})`,
    },
    validate(rawParams = {}) {
      const checks = [];
      const warnings = [];
      const ip = String(rawParams.ip || '').trim();
      const list = String(rawParams.list || DEFAULT_BLOCK_LIST_NAME).trim() || DEFAULT_BLOCK_LIST_NAME;
      if (!parseIpv4Octets(ip)) {
        return { valid: false, error: `IP invalida: "${ip || '-'}"`, checks, warnings };
      }
      if (!SAFE_LIST_NAME_RE.test(list)) {
        return { valid: false, error: `Nombre de address-list invalido: "${list}"`, checks, warnings };
      }
      checks.push({ id: 'ipv4_format', passed: true, detail: `IPv4 valida (${ip})` });
      checks.push({ id: 'safe_list_name', passed: true, detail: `Address-list valida (${list})` });
      return { valid: true, params: { ip, list }, checks, warnings };
    },
    describePlan(params) {
      return {
        summary: `Eliminar ${params.ip} de la address-list "${params.list}"`,
        routerOsPreview: [
          `/ip/firewall/address-list/print ?list=${params.list} ?address=${params.ip}`,
          '/ip/firewall/address-list/remove =.id=<resolved-id>',
        ],
        rollback: {
          summary: 'No requiere reversión adicional (se puede volver a bloquear si persiste el abuso).',
          actionType: null,
          params: null,
        },
      };
    },
    async execute(apiClient, params, { dryRun = false } = {}) {
      const existing = await apiClient.command('/ip/firewall/address-list/print', [
        `?list=${params.list}`,
        `?address=${params.ip}`,
      ]);
      const matches = Array.isArray(existing) ? existing.filter((e) => e && e['.id']) : [];
      if (dryRun) {
        return {
          dryRun: true,
          wouldExecute: matches.length > 0 ? 'remove_address_list_entries' : 'noop_not_found',
          details: matches.length > 0
            ? `Se eliminarían ${matches.length} entrada(s) de ${params.ip} en "${params.list}".`
            : `No se encontró ${params.ip} en "${params.list}".`,
        };
      }
      for (const entry of matches) {
        await apiClient.command('/ip/firewall/address-list/remove', [`=.id=${entry['.id']}`]);
      }
      return {
        dryRun: false,
        removedCount: matches.length,
        message: matches.length > 0
          ? `Eliminada(s) ${matches.length} entrada(s) de ${params.ip} en "${params.list}".`
          : `La IP ${params.ip} ya no estaba presente en "${params.list}".`,
      };
    },
  }),

  disconnect_ppp_session: Object.freeze({
    type: 'disconnect_ppp_session',
    label: 'Desconectar sesión PPP/VPN atascada',
    risk: 'low',
    supportsRollback: false,
    description: 'Cierra una sesión PPP activa concreta para forzar una reconexión limpia del cliente.',
    paramSchema: {
      name: 'Nombre de usuario/sesión PPP activa',
      reason: 'Motivo breve',
    },
    validate(rawParams = {}, context = {}) {
      const checks = [];
      const warnings = [];
      const name = String(rawParams.name || '').trim();
      const reason = sanitizeText(rawParams.reason || 'Reconexión limpia de sesión PPP', 120);
      if (!name || !SAFE_NAME_RE.test(name)) {
        return { valid: false, error: `Nombre de sesion PPP invalido: "${name || '-'}"`, checks, warnings };
      }
      checks.push({ id: 'safe_ppp_name', passed: true, detail: `Identificador PPP valido (${name})` });

      const activeList = Array.isArray(context.snapshot?.pppActive) ? context.snapshot.pppActive : [];
      if (activeList.length > 0) {
        const found = activeList.some((p) => String(p.name || '').trim() === name);
        if (!found) {
          warnings.push(`La sesión PPP "${name}" no figura en el último snapshot; se verificará en vivo antes de ejecutar.`);
        } else {
          checks.push({ id: 'ppp_session_observed', passed: true, detail: `Sesión "${name}" visible en snapshot actual` });
        }
      }
      return { valid: true, params: { name, reason }, checks, warnings };
    },
    describePlan(params) {
      return {
        summary: `Desconectar sesión PPP activa "${params.name}" para forzar reconexión limpia`,
        routerOsPreview: [
          `/ppp/active/print ?name=${params.name}`,
          '/ppp/active/remove =.id=<resolved-id>',
        ],
        rollback: {
          summary: 'Autorrecuperable: el cliente PPP/VPN reconectará automáticamente con una sesión limpia.',
          actionType: null,
          params: null,
        },
      };
    },
    async execute(apiClient, params, { dryRun = false } = {}) {
      const active = await apiClient.command('/ppp/active/print', [`?name=${params.name}`]);
      const matches = Array.isArray(active) ? active.filter((p) => p && p['.id']) : [];
      if (dryRun) {
        return {
          dryRun: true,
          wouldExecute: matches.length > 0 ? 'remove_ppp_active' : 'noop_session_not_active',
          details: matches.length > 0
            ? `Se desconectaría(n) ${matches.length} sesión(es) activa(s) de "${params.name}".`
            : `La sesión "${params.name}" no está activa en este momento.`,
        };
      }
      for (const sess of matches) {
        await apiClient.command('/ppp/active/remove', [`=.id=${sess['.id']}`]);
      }
      return {
        dryRun: false,
        disconnectedCount: matches.length,
        message: matches.length > 0
          ? `Sesión PPP "${params.name}" desconectada (${matches.length}).`
          : `No había sesiones PPP activas para "${params.name}".`,
      };
    },
  }),

  toggle_interface: Object.freeze({
    type: 'toggle_interface',
    label: 'Reiniciar interfaz no-WAN (disable → enable)',
    risk: 'medium',
    supportsRollback: true,
    description: 'Reinicia una interfaz auxiliar o túnel (EoIP, WireGuard, OVPN, etc.) nunca WAN ni bridge de gestión.',
    paramSchema: {
      interfaceName: 'Nombre exacto de la interfaz (no WAN, no bridge)',
      reason: 'Motivo breve',
    },
    validate(rawParams = {}, context = {}) {
      const checks = [];
      const warnings = [];
      const interfaceName = String(rawParams.interfaceName || rawParams.interface || '').trim();
      const reason = sanitizeText(rawParams.reason || 'Reinicio controlado de interfaz', 120);
      if (!interfaceName || !SAFE_NAME_RE.test(interfaceName)) {
        return { valid: false, error: `Nombre de interfaz invalido: "${interfaceName || '-'}"`, checks, warnings };
      }
      checks.push({ id: 'safe_iface_name', passed: true, detail: `Nombre de interfaz valido (${interfaceName})` });

      const wanNames = getWanInterfaceNames(context);
      if (wanNames.has(interfaceName.toLowerCase())) {
        return {
          valid: false,
          error: `Anti-lockout: no se permite reiniciar la interfaz WAN "${interfaceName}".`,
          checks: [...checks, { id: 'anti_lockout_wan', passed: false, detail: `Interfaz WAN bloqueada (${interfaceName})` }],
          warnings,
        };
      }
      checks.push({ id: 'anti_lockout_wan', passed: true, detail: 'No es una interfaz WAN configurada' });

      const ifaces = Array.isArray(context.snapshot?.interfaces) ? context.snapshot.interfaces : [];
      const match = ifaces.find((i) => String(i.name || '').trim() === interfaceName);
      if (match) {
        const typeLower = String(match.type || '').toLowerCase();
        if (typeLower === 'bridge' || typeLower === 'loopback') {
          return {
            valid: false,
            error: `Anti-lockout: no se permite reiniciar interfaces de tipo "${match.type}" (${interfaceName}).`,
            checks: [...checks, { id: 'anti_lockout_bridge', passed: false, detail: `Tipo protegido (${match.type})` }],
            warnings,
          };
        }
        checks.push({ id: 'iface_exists_safe_type', passed: true, detail: `Interfaz encontrada (tipo ${match.type || 'desconocido'})` });
      } else if (ifaces.length > 0) {
        warnings.push(`La interfaz "${interfaceName}" no figura en el último snapshot; se validará en RouterOS antes de actuar.`);
      }

      return { valid: true, params: { interfaceName, reason }, checks, warnings };
    },
    describePlan(params) {
      return {
        summary: `Reiniciar la interfaz "${params.interfaceName}" (disable → espera 1.5s → enable)`,
        routerOsPreview: [
          `/interface/print ?name=${params.interfaceName}`,
          '/interface/disable =.id=<resolved-id>',
          '/interface/enable =.id=<resolved-id>',
        ],
        rollback: {
          summary: `Asegurar estado habilitado en "${params.interfaceName}" (/interface/enable)`,
          actionType: 'enable_interface',
          params: { interfaceName: params.interfaceName },
        },
      };
    },
    async execute(apiClient, params, { dryRun = false } = {}) {
      const list = await apiClient.command('/interface/print', [`?name=${params.interfaceName}`]);
      const iface = Array.isArray(list) ? list.find((i) => i && i['.id']) : null;
      if (!iface) {
        if (dryRun) {
          return {
            dryRun: true,
            wouldExecute: 'error_not_found',
            details: `No se encontró la interfaz "${params.interfaceName}" en el router.`,
          };
        }
        throw new Error(`Interfaz "${params.interfaceName}" no encontrada en el router.`);
      }
      const typeLower = String(iface.type || '').toLowerCase();
      if (typeLower === 'bridge' || typeLower === 'loopback') {
        throw new Error(`Anti-lockout: la interfaz "${params.interfaceName}" es de tipo ${iface.type}.`);
      }
      if (dryRun) {
        return {
          dryRun: true,
          wouldExecute: 'bounce_interface',
          details: `Se reiniciaría la interfaz "${params.interfaceName}" (id=${iface['.id']}, tipo=${iface.type || '-'}, disabled=${iface.disabled || 'false'}).`,
        };
      }
      await apiClient.command('/interface/disable', [`=.id=${iface['.id']}`]);
      try {
        await new Promise((r) => setTimeout(r, 1500));
        await apiClient.command('/interface/enable', [`=.id=${iface['.id']}`]);
      } catch (err) {
        // Attempt recovery enable immediately
        try {
          await apiClient.command('/interface/enable', [`=.id=${iface['.id']}`]);
        } catch (_) {}
        throw err;
      }
      return {
        dryRun: false,
        message: `Interfaz "${params.interfaceName}" reiniciada (disable → enable) correctamente.`,
      };
    },
  }),

  enable_interface: Object.freeze({
    type: 'enable_interface',
    label: 'Habilitar interfaz (rollback)',
    risk: 'low',
    supportsRollback: false,
    description: 'Asegura que una interfaz quede habilitada (/interface/enable).',
    paramSchema: {
      interfaceName: 'Nombre exacto de la interfaz',
    },
    validate(rawParams = {}) {
      const interfaceName = String(rawParams.interfaceName || rawParams.interface || '').trim();
      if (!interfaceName || !SAFE_NAME_RE.test(interfaceName)) {
        return { valid: false, error: `Nombre de interfaz invalido: "${interfaceName || '-'}"`, checks: [], warnings: [] };
      }
      return {
        valid: true,
        params: { interfaceName },
        checks: [{ id: 'safe_iface_name', passed: true, detail: `Nombre de interfaz valido (${interfaceName})` }],
        warnings: [],
      };
    },
    describePlan(params) {
      return {
        summary: `Habilitar interfaz "${params.interfaceName}"`,
        routerOsPreview: [
          `/interface/print ?name=${params.interfaceName}`,
          '/interface/enable =.id=<resolved-id>',
        ],
        rollback: { summary: 'Acción de recuperación idempotente.', actionType: null, params: null },
      };
    },
    async execute(apiClient, params, { dryRun = false } = {}) {
      const list = await apiClient.command('/interface/print', [`?name=${params.interfaceName}`]);
      const iface = Array.isArray(list) ? list.find((i) => i && i['.id']) : null;
      if (!iface) {
        throw new Error(`Interfaz "${params.interfaceName}" no encontrada.`);
      }
      if (dryRun) {
        return {
          dryRun: true,
          wouldExecute: 'enable_interface',
          details: `Se habilitaría la interfaz "${params.interfaceName}" (id=${iface['.id']}).`,
        };
      }
      await apiClient.command('/interface/enable', [`=.id=${iface['.id']}`]);
      return { dryRun: false, message: `Interfaz "${params.interfaceName}" habilitada.` };
    },
  }),

  flush_dns_cache: Object.freeze({
    type: 'flush_dns_cache',
    label: 'Vaciar caché DNS del router',
    risk: 'low',
    supportsRollback: false,
    description: 'Limpia la caché DNS de RouterOS ante resoluciones obsoletas o saturación de entradas.',
    paramSchema: {
      reason: 'Motivo breve',
    },
    validate(rawParams = {}) {
      const reason = sanitizeText(rawParams.reason || 'Limpieza preventiva de caché DNS', 120);
      return {
        valid: true,
        params: { reason },
        checks: [{ id: 'low_risk_dns_flush', passed: true, detail: 'Operación de bajo riesgo y autorrecuperable' }],
        warnings: [],
      };
    },
    describePlan() {
      return {
        summary: 'Vaciar la caché DNS de RouterOS (/ip/dns/cache/flush)',
        routerOsPreview: ['/ip/dns/cache/flush'],
        rollback: {
          summary: 'Autorrecuperable: la caché DNS se repuebla automáticamente con las nuevas consultas.',
          actionType: null,
          params: null,
        },
      };
    },
    async execute(apiClient, _params, { dryRun = false } = {}) {
      if (dryRun) {
        return {
          dryRun: true,
          wouldExecute: 'flush_dns_cache',
          details: 'Se ejecutaría /ip/dns/cache/flush en el router.',
        };
      }
      await apiClient.command('/ip/dns/cache/flush');
      return { dryRun: false, message: 'Caché DNS vaciada correctamente.' };
    },
  }),
});

function listPublicActionCatalog() {
  return Object.values(ACTION_CATALOG).map((entry) => ({
    type: entry.type,
    label: entry.label,
    risk: entry.risk,
    supportsRollback: entry.supportsRollback,
    description: entry.description,
    paramSchema: entry.paramSchema,
  }));
}

function validateProposalAction(actionType, rawParams = {}, context = {}) {
  const type = String(actionType || '').trim();
  const def = ACTION_CATALOG[type];
  if (!def) {
    return {
      valid: false,
      error: `Accion "${type || '-'}" no permitida en el catalogo cerrado de MikroVigia Fase 2.`,
      checks: [{ id: 'catalog_whitelist', passed: false, detail: `Accion fuera de catalogo (${type || '-'})` }],
      warnings: [],
    };
  }
  const result = def.validate(rawParams || {}, context);
  if (!result.valid) {
    return result;
  }
  const plan = def.describePlan(result.params, context);
  return {
    valid: true,
    action: {
      type: def.type,
      label: def.label,
      risk: def.risk,
      supportsRollback: def.supportsRollback,
      params: result.params,
      summary: plan.summary,
      routerOsPreview: plan.routerOsPreview,
    },
    rollbackPlan: plan.rollback,
    guardrails: {
      passed: true,
      checks: [{ id: 'catalog_whitelist', passed: true, detail: `Accion tipada en catalogo (${def.type})` }, ...(result.checks || [])],
      warnings: result.warnings || [],
    },
  };
}

module.exports = {
  DEFAULT_BLOCK_LIST_NAME,
  ACTION_CATALOG,
  listPublicActionCatalog,
  validateProposalAction,
  parseTimeoutSeconds,
};
