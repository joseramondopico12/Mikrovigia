'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  generateAiReportPdf,
  buildSafePdfFilename,
  normalizeTextForPdf,
  encodePdfString,
} = require('../lib/report-pdf');

test('generateAiReportPdf builds a valid multi-section PDF 1.4 document with Spanish characters', () => {
  const sampleReport = {
    id: 'air_test123456',
    period: 'weekly',
    trigger: 'manual',
    routerId: 'r_main',
    createdAt: new Date('2026-04-10T08:30:00.000Z'),
    provider: 'gemini',
    model: 'gemini-2.5-flash',
    redactedBeforeSend: true,
    latencyMs: 1420,
    healthScore: 76,
    severity: 'warning',
    headline: 'Atención: picos de CPU y bloqueos SSH en Router Sede Central',
    executiveSummary: 'Durante los últimos 7 días se registraron 128 bloqueos de firewall y 1 caída breve de Netwatch. El rendimiento general es aceptable pero requiere revisión.',
    findings: [
      {
        category: 'seguridad',
        severity: 'warning',
        title: 'Intentos repetidos al puerto 22 (SSH)',
        detail: 'Se detectaron múltiples conexiones rechazadas desde IPs externas hacia la interfaz WAN.',
        evidence: 'src=203.0.113.45 dstPort=22 count=64',
      },
      {
        category: 'disponibilidad',
        severity: 'critical',
        title: 'Caída puntual de Netwatch 1.1.1.1',
        detail: 'El monitor DNS reportó pérdida temporal durante 3 minutos.',
        evidence: 'host=1.1.1.1 status=down',
      },
    ],
    recommendations: [
      {
        priority: 'alta',
        title: 'Restringir gestión SSH a subred administrativa',
        rationale: 'Reduce la superficie de exposición en la interfaz WAN.',
        readOnlyNote: 'Sugerencia solo lectura para revisión del administrador.',
      },
    ],
    telemetrySummary: {
      routersTotal: 2,
      routersOnline: 2,
      totalEvents: 412,
      blockedCount: 128,
      netwatchDownCount: 1,
      cpuPeakPct: 68,
    },
    markdownReport: [
      '# Informe Semanal MikroVigia',
      '',
      '## Resumen de tráfico',
      '- Pico de CPU: **68%**',
      '- Eventos analizados: `412`',
      '',
      '---',
      '```',
      '/ip firewall filter print',
      '```',
    ].join('\n'),
    delivery: {
      webhook: { attempted: true, ok: true, error: null },
    },
  };

  const pdfBuffer = generateAiReportPdf(sampleReport);
  assert.ok(Buffer.isBuffer(pdfBuffer));
  assert.ok(pdfBuffer.length > 1000, 'PDF buffer should have non-trivial size');

  const latin1 = pdfBuffer.toString('latin1');
  assert.ok(latin1.startsWith('%PDF-1.4\n'), 'Must start with PDF 1.4 header');
  assert.ok(latin1.includes('/Type /Catalog'), 'Must include Catalog object');
  assert.ok(latin1.includes('/Type /Pages'), 'Must include Pages object');
  assert.ok(latin1.includes('/Type /Page'), 'Must include at least one Page object');
  assert.ok(latin1.includes('/Encoding /WinAnsiEncoding'), 'Must declare WinAnsiEncoding for Spanish text');
  assert.ok(latin1.includes('xref\n0 '), 'Must include xref table');
  assert.ok(latin1.includes('startxref\n'), 'Must include startxref pointer');
  assert.ok(latin1.trimEnd().endsWith('%%EOF'), 'Must terminate with %%EOF');

  // Verify key report content is embedded in streams
  assert.ok(latin1.includes('MIKROVIGIA'));
  assert.ok(latin1.includes('76/100'));
  assert.ok(latin1.includes('Resumen Ejecutivo'));
  assert.ok(latin1.includes('Hallazgos \\(2\\)'));
  assert.ok(latin1.includes('Recomendaciones - Solo Lectura \\(1\\)'));
  assert.ok(latin1.includes('Informe Detallado'));
});

test('generateAiReportPdf paginates cleanly on long reports and rejects invalid input', () => {
  const manyFindings = Array.from({ length: 14 }, (_, idx) => ({
    category: 'red',
    severity: idx % 3 === 0 ? 'critical' : idx % 2 === 0 ? 'warning' : 'info',
    title: `Hallazgo extendido #${idx + 1} en enlace troncal`,
    detail: 'Descripción detallada de comportamiento anómalo observado durante la ventana de telemetría con múltiples muestras consecutivas.',
    evidence: `iface=ether${(idx % 4) + 1} drops=${(idx + 1) * 15}`,
  }));

  const pdfBuffer = generateAiReportPdf({
    id: 'air_long001',
    period: 'daily',
    healthScore: 48,
    severity: 'critical',
    headline: 'Informe extenso con paginación automática',
    executiveSummary: 'Resumen de prueba para verificar múltiples páginas.',
    findings: manyFindings,
    recommendations: [],
    telemetrySummary: {},
  });

  const latin1 = pdfBuffer.toString('latin1');
  assert.ok(latin1.includes('Pagina 2 de '), 'Long report should span multiple pages');
  assert.throws(() => generateAiReportPdf(null), /Informe IA invalido/);
});

test('buildSafePdfFilename and text encoding sanitize unsafe inputs', () => {
  assert.equal(
    buildSafePdfFilename({ period: 'weekly', id: 'air_abc123' }),
    'mikrovigia-informe-weekly-air_abc123.pdf'
  );
  assert.equal(
    buildSafePdfFilename({ period: 'other', id: '../evil\r\n"name' }),
    'mikrovigia-informe-daily-evilname.pdf'
  );

  assert.equal(normalizeTextForPdf('CPU ≥ 80% → alerta ⚠️ 🔒'), 'CPU >= 80% -> alerta [!] ');
  const encoded = encodePdfString('Año (2026) \\ ñ');
  assert.ok(encoded.includes('\\(2026\\)'));
  assert.ok(encoded.includes('\\\\'));
  assert.ok(encoded.includes('\\361')); // ñ in WinAnsi (0xF1 = 361 octal)
});
