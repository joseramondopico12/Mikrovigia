'use strict';

const PAGE_WIDTH = 595.28; // A4 width in pt
const PAGE_HEIGHT = 841.89; // A4 height in pt
const MARGIN_X = 44;
const MARGIN_TOP = 48;
const MARGIN_BOTTOM = 52;
const CONTENT_WIDTH = PAGE_WIDTH - MARGIN_X * 2;

const COLORS = {
  navy: [0.06, 0.09, 0.16],
  navyLight: [0.12, 0.16, 0.25],
  cyan: [0.05, 0.65, 0.91],
  white: [1, 1, 1],
  text: [0.12, 0.16, 0.23],
  muted: [0.4, 0.46, 0.55],
  border: [0.85, 0.88, 0.92],
  surface: [0.97, 0.98, 0.99],
  codeBg: [0.94, 0.96, 0.98],
  ok: [0.06, 0.56, 0.36],
  okBg: [0.92, 0.99, 0.95],
  warn: [0.76, 0.47, 0.04],
  warnBg: [1, 0.97, 0.9],
  crit: [0.8, 0.16, 0.18],
  critBg: [0.99, 0.93, 0.93],
};

const WIN_ANSI_EXT = new Map([
  [0x20ac, 0x80], // €
  [0x201a, 0x82], // ‚
  [0x0192, 0x83], // ƒ
  [0x201e, 0x84], // „
  [0x2026, 0x85], // …
  [0x2020, 0x86], // †
  [0x2021, 0x87], // ‡
  [0x02c6, 0x88], // ˆ
  [0x2030, 0x89], // ‰
  [0x0160, 0x8a], // Š
  [0x2039, 0x8b], // ‹
  [0x0152, 0x8c], // Œ
  [0x017d, 0x8e], // Ž
  [0x2018, 0x91], // ‘
  [0x2019, 0x92], // ’
  [0x201c, 0x93], // “
  [0x201d, 0x94], // ”
  [0x2022, 0x95], // •
  [0x2013, 0x96], // –
  [0x2014, 0x97], // —
  [0x02dc, 0x98], // ˜
  [0x2122, 0x99], // ™
  [0x0161, 0x9a], // š
  [0x203a, 0x9b], // ›
  [0x0153, 0x9c], // œ
  [0x017e, 0x9e], // ž
  [0x0178, 0x9f], // Ÿ
]);

const SYMBOL_REPLACEMENTS = [
  [/\r\n?/g, '\n'],
  [/\t/g, '  '],
  [/\u00a0/g, ' '],
  [/\u2192/g, '->'],
  [/\u2190/g, '<-'],
  [/\u2194/g, '<->'],
  [/\u2265/g, '>='],
  [/\u2264/g, '<='],
  [/\u2260/g, '!='],
  [/\u2248/g, '~'],
  [/[\u2713\u2714\u2705]/g, '[OK]'],
  [/[\u2715\u2716\u2717\u274c]/g, '[X]'],
  [/\u26a0\ufe0f?/g, '[!]'],
  [/[\u25aa\u25b8\u25e6\u25cf\u25cb]/g, '\u2022'],
];

function normalizeTextForPdf(input) {
  let str = String(input ?? '');
  for (const [pattern, replacement] of SYMBOL_REPLACEMENTS) {
    str = str.replace(pattern, replacement);
  }
  let out = '';
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    // Skip surrogate pairs (emojis and non-BMP symbols)
    if (code >= 0xd800 && code <= 0xdbff) {
      i += 1;
      continue;
    }
    if (code === 0x0a || (code >= 0x20 && code <= 0x7e) || (code >= 0xa0 && code <= 0xff)) {
      out += str[i];
    } else if (WIN_ANSI_EXT.has(code)) {
      out += str[i];
    }
  }
  return out;
}

function encodePdfString(input) {
  const clean = normalizeTextForPdf(input).replace(/\n+/g, ' ');
  let out = '(';
  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean[i];
    const code = clean.charCodeAt(i);
    if (ch === '\\' || ch === '(' || ch === ')') {
      out += `\\${ch}`;
    } else if (code >= 0x20 && code <= 0x7e) {
      out += ch;
    } else {
      const byteVal = code >= 0xa0 && code <= 0xff ? code : WIN_ANSI_EXT.get(code);
      if (byteVal !== undefined) {
        out += `\\${byteVal.toString(8).padStart(3, '0')}`;
      }
    }
  }
  out += ')';
  return out;
}

function approxCharWidth(ch, font) {
  if (font === 'F4') return 0.6;
  const boldFactor = font === 'F2' ? 1.05 : 1;
  if ('ijlI1.,:;\'|! '.includes(ch)) return 0.28 * boldFactor;
  if ('ftr()[]{}-/\\'.includes(ch)) return 0.35 * boldFactor;
  if ('mwMW@%#&'.includes(ch)) return 0.84 * boldFactor;
  if (ch >= 'A' && ch <= 'Z') return 0.68 * boldFactor;
  return 0.54 * boldFactor;
}

function estimateTextWidth(text, fontSize, font = 'F1') {
  let width = 0;
  for (let i = 0; i < text.length; i += 1) {
    width += approxCharWidth(text[i], font) * fontSize;
  }
  return width;
}

function wrapLine(line, maxWidth, fontSize, font = 'F1') {
  const clean = normalizeTextForPdf(line).replace(/\n/g, ' ').trimEnd();
  if (!clean.trim()) return [''];

  const words = clean.split(/(\s+)/);
  const lines = [];
  let current = '';

  const pushHardWrapped = (word) => {
    let chunk = '';
    for (let i = 0; i < word.length; i += 1) {
      const next = chunk + word[i];
      if (chunk && estimateTextWidth(next, fontSize, font) > maxWidth) {
        lines.push(chunk);
        chunk = word[i];
      } else {
        chunk = next;
      }
    }
    if (chunk) current = chunk;
  };

  for (const part of words) {
    if (!part) continue;
    const isSpace = /^\s+$/.test(part);
    if (!current && isSpace) continue;

    const candidate = current + part;
    if (estimateTextWidth(candidate, fontSize, font) <= maxWidth) {
      current = candidate;
    } else if (isSpace) {
      if (current) {
        lines.push(current.trimEnd());
        current = '';
      }
    } else {
      if (current.trim()) {
        lines.push(current.trimEnd());
        current = '';
      }
      if (estimateTextWidth(part, fontSize, font) <= maxWidth) {
        current = part;
      } else {
        pushHardWrapped(part);
      }
    }
  }

  if (current.trim() || lines.length === 0) {
    lines.push(current.trimEnd());
  }
  return lines;
}

function wrapParagraphs(text, maxWidth, fontSize, font = 'F1') {
  const normalized = normalizeTextForPdf(text);
  const rawLines = normalized.split('\n');
  const result = [];
  for (const raw of rawLines) {
    const wrapped = wrapLine(raw, maxWidth, fontSize, font);
    for (const w of wrapped) {
      result.push(w);
    }
  }
  return result;
}

function fmtNum(n) {
  return Number(n).toFixed(2);
}

function fmtColor(rgb) {
  return `${fmtNum(rgb[0])} ${fmtNum(rgb[1])} ${fmtNum(rgb[2])}`;
}

function formatDateEs(value) {
  if (!value) return '--';
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return '--';
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function formatPdfDate(date) {
  const d = date instanceof Date && !Number.isNaN(date.getTime()) ? date : new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `D:${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
}

function getSeverityStyle(severity) {
  const s = String(severity || 'ok').toLowerCase();
  if (s === 'critical') return { label: 'CRITICO', color: COLORS.crit, bg: COLORS.critBg };
  if (s === 'warning') return { label: 'ATENCION', color: COLORS.warn, bg: COLORS.warnBg };
  return { label: 'SALUDABLE', color: COLORS.ok, bg: COLORS.okBg };
}

function stripInlineMarkdown(line) {
  return String(line || '')
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/__([^_]+)__/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .replace(/_([^_]+)_/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/^>\s?/, '');
}

function createPdfBuilder({ reportMetaLabel, generatedAtLabel }) {
  const pages = [];
  let ops = [];
  let cursorY = PAGE_HEIGHT - MARGIN_TOP;

  function startPage(isContinuation = false) {
    if (ops.length > 0) {
      pages.push(ops);
    }
    ops = [];
    cursorY = PAGE_HEIGHT - MARGIN_TOP;

    if (isContinuation) {
      // Running header on continuation pages
      const headerY = PAGE_HEIGHT - 28;
      ops.push('BT');
      ops.push(`/F2 8 Tf ${fmtColor(COLORS.navy)} rg`);
      ops.push(`1 0 0 1 ${fmtNum(MARGIN_X)} ${fmtNum(headerY)} Tm ${encodePdfString('MIKROVIGIA')} Tj`);
      ops.push(`/F1 8 Tf ${fmtColor(COLORS.muted)} rg`);
      const rightText = normalizeTextForPdf(reportMetaLabel);
      const rightW = estimateTextWidth(rightText, 8, 'F1');
      ops.push(`1 0 0 1 ${fmtNum(PAGE_WIDTH - MARGIN_X - rightW)} ${fmtNum(headerY)} Tm ${encodePdfString(rightText)} Tj`);
      ops.push('ET');
      ops.push(`${fmtColor(COLORS.border)} RG 0.6 w ${fmtNum(MARGIN_X)} ${fmtNum(headerY - 6)} m ${fmtNum(PAGE_WIDTH - MARGIN_X)} ${fmtNum(headerY - 6)} l S`);
      cursorY = PAGE_HEIGHT - 54;
    }
  }

  function ensureSpace(requiredHeight) {
    if (cursorY - requiredHeight < MARGIN_BOTTOM) {
      startPage(true);
    }
  }

  function drawRect(x, yTop, width, height, { fill = null, stroke = null, lineWidth = 0.7 } = {}) {
    const yBottom = yTop - height;
    ops.push('q');
    if (fill) ops.push(`${fmtColor(fill)} rg`);
    if (stroke) ops.push(`${fmtColor(stroke)} RG ${fmtNum(lineWidth)} w`);
    const paintOp = fill && stroke ? 'B' : fill ? 'f' : 'S';
    ops.push(`${fmtNum(x)} ${fmtNum(yBottom)} ${fmtNum(width)} ${fmtNum(height)} re ${paintOp}`);
    ops.push('Q');
  }

  function drawLine(x1, y1, x2, y2, color = COLORS.border, lineWidth = 0.7) {
    ops.push('q');
    ops.push(`${fmtColor(color)} RG ${fmtNum(lineWidth)} w ${fmtNum(x1)} ${fmtNum(y1)} m ${fmtNum(x2)} ${fmtNum(y2)} l S`);
    ops.push('Q');
  }

  function drawTextLine(text, x, yBaseline, { font = 'F1', size = 10, color = COLORS.text } = {}) {
    const clean = normalizeTextForPdf(text);
    if (!clean) return;
    ops.push('BT');
    ops.push(`/${font} ${fmtNum(size)} Tf ${fmtColor(color)} rg`);
    ops.push(`1 0 0 1 ${fmtNum(x)} ${fmtNum(yBaseline)} Tm ${encodePdfString(clean)} Tj`);
    ops.push('ET');
  }

  function drawWrappedText(text, {
    x = MARGIN_X,
    maxWidth = CONTENT_WIDTH,
    font = 'F1',
    size = 9.5,
    lineHeight = 13.5,
    color = COLORS.text,
    paragraphGap = 4,
  } = {}) {
    const lines = wrapParagraphs(text, maxWidth, size, font);
    for (const line of lines) {
      if (!line.trim()) {
        cursorY -= paragraphGap;
        continue;
      }
      ensureSpace(lineHeight);
      drawTextLine(line, x, cursorY - size, { font, size, color });
      cursorY -= lineHeight;
    }
  }

  function drawSectionTitle(title) {
    ensureSpace(34);
    cursorY -= 8;
    drawTextLine(title, MARGIN_X, cursorY - 12, { font: 'F2', size: 11.5, color: COLORS.navy });
    cursorY -= 16;
    drawLine(MARGIN_X, cursorY, PAGE_WIDTH - MARGIN_X, cursorY, COLORS.cyan, 1.1);
    cursorY -= 10;
  }

  function finalize(info) {
    if (ops.length > 0) {
      pages.push(ops);
    }
    const totalPages = pages.length;
    const footerY = 26;

    for (let i = 0; i < totalPages; i += 1) {
      const pageOps = pages[i];
      pageOps.push('q');
      pageOps.push(`${fmtColor(COLORS.border)} RG 0.5 w ${fmtNum(MARGIN_X)} ${fmtNum(footerY + 12)} m ${fmtNum(PAGE_WIDTH - MARGIN_X)} ${fmtNum(footerY + 12)} l S`);
      pageOps.push('Q');

      const leftFooter = `MikroVigia · Informe IA (Solo Lectura) · ${generatedAtLabel}`;
      const rightFooter = `Pagina ${i + 1} de ${totalPages}`;
      const rightW = estimateTextWidth(rightFooter, 8, 'F1');

      pageOps.push('BT');
      pageOps.push(`/F1 8 Tf ${fmtColor(COLORS.muted)} rg`);
      pageOps.push(`1 0 0 1 ${fmtNum(MARGIN_X)} ${fmtNum(footerY)} Tm ${encodePdfString(leftFooter)} Tj`);
      pageOps.push(`1 0 0 1 ${fmtNum(PAGE_WIDTH - MARGIN_X - rightW)} ${fmtNum(footerY)} Tm ${encodePdfString(rightFooter)} Tj`);
      pageOps.push('ET');
    }

    return assemblePdfDocument(pages, info);
  }

  startPage(false);

  return {
    getCursorY: () => cursorY,
    moveCursor: (delta) => { cursorY += delta; },
    ensureSpace,
    drawRect,
    drawLine,
    drawTextLine,
    drawWrappedText,
    drawSectionTitle,
    finalize,
  };
}

function assemblePdfDocument(pagesOps, info = {}) {
  const pageCount = pagesOps.length;
  const kidsRefs = [];
  for (let i = 0; i < pageCount; i += 1) {
    kidsRefs.push(`${9 + i * 2} 0 R`);
  }

  const objects = [];
  // 1: Catalog
  objects.push('<< /Type /Catalog /Pages 2 0 R >>');
  // 2: Pages
  objects.push(`<< /Type /Pages /Kids [${kidsRefs.join(' ')}] /Count ${pageCount} >>`);
  // 3..6: Standard Type1 Fonts with WinAnsiEncoding
  objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
  objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>');
  objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>');
  // 7: Info
  objects.push([
    '<<',
    `/Title ${encodePdfString(info.title || 'Informe IA MikroVigia')}`,
    `/Author ${encodePdfString('MikroVigia')}`,
    `/Subject ${encodePdfString(info.subject || 'Informe tecnico de monitorizacion MikroTik')}`,
    `/Creator ${encodePdfString('MikroVigia AI Report PDF Generator')}`,
    `/CreationDate (${formatPdfDate(info.createdAt)})`,
    '>>',
  ].join(' '));

  // 8..: Page Content & Page Objects
  for (let i = 0; i < pageCount; i += 1) {
    const contentObjNum = 8 + i * 2;
    const streamBody = `${pagesOps[i].join('\n')}\n`;
    const streamLen = Buffer.byteLength(streamBody, 'latin1');
    objects.push(`<< /Length ${streamLen} >>\nstream\n${streamBody}endstream`);
    objects.push(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${fmtNum(PAGE_WIDTH)} ${fmtNum(PAGE_HEIGHT)}] ` +
      `/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> /Contents ${contentObjNum} 0 R >>`
    );
  }

  const chunks = [];
  let offset = 0;
  const pushChunk = (buf) => {
    chunks.push(buf);
    offset += buf.length;
  };

  // PDF 1.4 Header + binary marker
  pushChunk(Buffer.from([
    0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34, 0x0a, // %PDF-1.4\n
    0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a, // binary comment\n
  ]));

  const offsets = [0];
  for (let i = 0; i < objects.length; i += 1) {
    offsets.push(offset);
    const objStr = `${i + 1} 0 obj\n${objects[i]}\nendobj\n`;
    pushChunk(Buffer.from(objStr, 'latin1'));
  }

  const xrefOffset = offset;
  let xref = `xref\n0 ${objects.length + 1}\n`;
  xref += '0000000000 65535 f \n';
  for (let i = 1; i <= objects.length; i += 1) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  xref += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info 7 0 R >>\n`;
  xref += `startxref\n${xrefOffset}\n%%EOF\n`;
  pushChunk(Buffer.from(xref, 'latin1'));

  return Buffer.concat(chunks);
}

function buildSafePdfFilename(report) {
  const period = report?.period === 'weekly' ? 'weekly' : 'daily';
  const rawId = String(report?.id || 'ai').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48) || 'ai';
  return `mikrovigia-informe-${period}-${rawId}.pdf`;
}

function generateAiReportPdf(report) {
  if (!report || typeof report !== 'object') {
    throw new Error('Informe IA invalido para exportar a PDF.');
  }

  const periodLabel = report.period === 'weekly' ? 'Semanal (7 dias)' : 'Diario (24 horas)';
  const triggerLabel = report.trigger === 'scheduled' ? 'Automatico' : 'Manual';
  const createdAtLabel = formatDateEs(report.createdAt);
  const routerLabel = report.routerId && report.routerId !== 'all' ? report.routerId : 'Toda la Flota';
  const modelLabel = report.model || report.provider || 'IA';
  const sev = getSeverityStyle(report.severity);
  const scoreText = report.healthScore !== undefined && report.healthScore !== null
    ? String(report.healthScore)
    : '--';

  const pdf = createPdfBuilder({
    reportMetaLabel: `${periodLabel} · ${routerLabel} · ${createdAtLabel}`,
    generatedAtLabel: createdAtLabel,
  });

  // 1. Top Navy Banner
  const bannerHeight = 68;
  const bannerTop = PAGE_HEIGHT;
  pdf.drawRect(0, bannerTop, PAGE_WIDTH, bannerHeight, { fill: COLORS.navy });
  pdf.drawRect(0, bannerTop - bannerHeight, PAGE_WIDTH, 3, { fill: COLORS.cyan });

  pdf.drawTextLine('MIKROVIGIA', MARGIN_X, bannerTop - 30, { font: 'F2', size: 17, color: COLORS.white });
  pdf.drawTextLine('Informe Tecnico de Monitorizacion IA (Solo Lectura)', MARGIN_X, bannerTop - 48, {
    font: 'F1',
    size: 9.5,
    color: [0.78, 0.85, 0.94],
  });

  const rightLine1 = `${periodLabel} · ${triggerLabel}`;
  const rightLine2 = `Generado: ${createdAtLabel}`;
  const rightLine3 = `Router: ${routerLabel} · Modelo: ${modelLabel}`;
  const drawRightHeader = (txt, y, font, size, color) => {
    const clean = normalizeTextForPdf(txt);
    const w = estimateTextWidth(clean, size, font);
    pdf.drawTextLine(clean, PAGE_WIDTH - MARGIN_X - w, y, { font, size, color });
  };
  drawRightHeader(rightLine1, bannerTop - 22, 'F2', 9, COLORS.white);
  drawRightHeader(rightLine2, bannerTop - 36, 'F1', 8.5, [0.8, 0.86, 0.93]);
  drawRightHeader(rightLine3, bannerTop - 49, 'F1', 8, [0.68, 0.76, 0.86]);

  // Set cursor below banner
  pdf.moveCursor(-(bannerHeight - MARGIN_TOP + 22));

  // 2. Score + Headline Card
  const headline = String(report.headline || 'Informe IA de MikroVigia');
  const headlineLines = wrapParagraphs(headline, CONTENT_WIDTH - 102, 12, 'F2').slice(0, 3);
  const webhookStatus = report.delivery?.webhook?.attempted
    ? (report.delivery.webhook.ok ? 'Webhook enviado' : 'Webhook con error')
    : 'Solo panel web';
  const metaSub = `ID: ${report.id || '--'}  |  Latencia: ${report.latencyMs || 0} ms  |  ${report.redactedBeforeSend ? 'Anonimizado' : 'Directo'}  |  ${webhookStatus}`;
  const cardHeight = Math.max(66, 28 + headlineLines.length * 15 + 16);

  const cardTop = pdf.getCursorY();
  pdf.drawRect(MARGIN_X, cardTop, CONTENT_WIDTH, cardHeight, { fill: COLORS.surface, stroke: COLORS.border });

  // Score badge box on left
  const badgeW = 76;
  const badgeH = cardHeight - 12;
  pdf.drawRect(MARGIN_X + 6, cardTop - 6, badgeW, badgeH, { fill: sev.bg, stroke: sev.color, lineWidth: 1 });
  const scoreDisplay = `${scoreText}/100`;
  const scoreW = estimateTextWidth(scoreDisplay, 15, 'F2');
  pdf.drawTextLine(scoreDisplay, MARGIN_X + 6 + (badgeW - scoreW) / 2, cardTop - 6 - badgeH * 0.48, {
    font: 'F2',
    size: 15,
    color: sev.color,
  });
  const sevW = estimateTextWidth(sev.label, 7.5, 'F2');
  pdf.drawTextLine(sev.label, MARGIN_X + 6 + (badgeW - sevW) / 2, cardTop - 6 - badgeH * 0.78, {
    font: 'F2',
    size: 7.5,
    color: sev.color,
  });

  // Headline & metadata on right of badge
  let hy = cardTop - 22;
  for (const hLine of headlineLines) {
    pdf.drawTextLine(hLine, MARGIN_X + badgeW + 16, hy, { font: 'F2', size: 12, color: COLORS.navy });
    hy -= 15;
  }
  pdf.drawTextLine(metaSub, MARGIN_X + badgeW + 16, cardTop - cardHeight + 12, {
    font: 'F1',
    size: 7.8,
    color: COLORS.muted,
  });

  pdf.moveCursor(-(cardHeight + 12));

  // 3. KPI Summary Strip
  const ts = report.telemetrySummary || {};
  const kpis = [
    { label: 'Routers online', value: `${ts.routersOnline ?? 0}/${ts.routersTotal ?? 0}` },
    { label: 'Eventos ventana', value: String(ts.totalEvents ?? 0) },
    { label: 'Bloqueos FW', value: String(ts.blockedCount ?? 0) },
    { label: 'Netwatch caidos', value: String(ts.netwatchDownCount ?? 0) },
    {
      label: 'CPU pico',
      value: ts.cpuPeakPct !== null && ts.cpuPeakPct !== undefined ? `${ts.cpuPeakPct}%` : '--',
    },
  ];
  const kpiGap = 8;
  const kpiW = (CONTENT_WIDTH - kpiGap * (kpis.length - 1)) / kpis.length;
  const kpiH = 42;
  const kpiTop = pdf.getCursorY();
  for (let i = 0; i < kpis.length; i += 1) {
    const kx = MARGIN_X + i * (kpiW + kpiGap);
    pdf.drawRect(kx, kpiTop, kpiW, kpiH, { fill: COLORS.white, stroke: COLORS.border });
    pdf.drawTextLine(kpis[i].label, kx + 8, kpiTop - 15, { font: 'F1', size: 7.5, color: COLORS.muted });
    pdf.drawTextLine(kpis[i].value, kx + 8, kpiTop - 32, { font: 'F2', size: 12, color: COLORS.navy });
  }
  pdf.moveCursor(-(kpiH + 14));

  // 4. Executive Summary
  pdf.drawSectionTitle('Resumen Ejecutivo');
  const execSummary = String(report.executiveSummary || '').trim()
    || 'Sin resumen ejecutivo disponible para este informe.';
  pdf.drawWrappedText(execSummary, { size: 9.5, lineHeight: 14 });
  pdf.moveCursor(-6);

  // 5. Findings
  const findings = Array.isArray(report.findings) ? report.findings : [];
  pdf.drawSectionTitle(`Hallazgos (${findings.length})`);
  if (findings.length === 0) {
    pdf.drawWrappedText('No se registraron hallazgos destacados en este periodo.', {
      font: 'F3',
      size: 9,
      color: COLORS.muted,
    });
  } else {
    for (const f of findings) {
      const fSev = String(f?.severity || 'info').toLowerCase();
      const fColor = fSev === 'critical' ? COLORS.crit : fSev === 'warning' ? COLORS.warn : COLORS.ok;
      const fBg = fSev === 'critical' ? COLORS.critBg : fSev === 'warning' ? COLORS.warnBg : COLORS.surface;
      const fTitle = String(f?.title || 'Hallazgo');
      const fTag = `[${String(f?.category || 'general').toUpperCase()} · ${fSev.toUpperCase()}]`;
      const fDetail = String(f?.detail || '').trim();
      const fEvidence = String(f?.evidence || '').trim();

      const innerW = CONTENT_WIDTH - 24;
      const titleLines = wrapParagraphs(`${fTitle}  ${fTag}`, innerW, 9.5, 'F2');
      const detailLines = fDetail ? wrapParagraphs(fDetail, innerW, 9, 'F1') : [];
      const evidenceLines = fEvidence ? wrapParagraphs(`Evidencia: ${fEvidence}`, innerW - 8, 8, 'F4') : [];

      const boxHeight = 14 +
        titleLines.length * 13 +
        (detailLines.length > 0 ? 4 + detailLines.length * 12.5 : 0) +
        (evidenceLines.length > 0 ? 8 + evidenceLines.length * 11 + 6 : 0);

      pdf.ensureSpace(boxHeight + 8);
      const boxTop = pdf.getCursorY();
      pdf.drawRect(MARGIN_X, boxTop, CONTENT_WIDTH, boxHeight, { fill: fBg, stroke: COLORS.border });
      pdf.drawRect(MARGIN_X, boxTop, 3.5, boxHeight, { fill: fColor });

      let fy = boxTop - 15;
      for (const tl of titleLines) {
        pdf.drawTextLine(tl, MARGIN_X + 12, fy, { font: 'F2', size: 9.5, color: COLORS.navy });
        fy -= 13;
      }
      if (detailLines.length > 0) {
        fy -= 3;
        for (const dl of detailLines) {
          pdf.drawTextLine(dl, MARGIN_X + 12, fy, { font: 'F1', size: 9, color: COLORS.text });
          fy -= 12.5;
        }
      }
      if (evidenceLines.length > 0) {
        fy -= 2;
        const evH = evidenceLines.length * 11 + 6;
        pdf.drawRect(MARGIN_X + 12, fy + 8, innerW, evH, { fill: COLORS.codeBg });
        let ey = fy - 2;
        for (const el of evidenceLines) {
          pdf.drawTextLine(el, MARGIN_X + 16, ey, { font: 'F4', size: 8, color: COLORS.navyLight });
          ey -= 11;
        }
      }

      pdf.moveCursor(-(boxHeight + 8));
    }
  }

  // 6. Recommendations
  const recommendations = Array.isArray(report.recommendations) ? report.recommendations : [];
  pdf.drawSectionTitle(`Recomendaciones - Solo Lectura (${recommendations.length})`);
  if (recommendations.length === 0) {
    pdf.drawWrappedText('Sin recomendaciones adicionales para este periodo.', {
      font: 'F3',
      size: 9,
      color: COLORS.muted,
    });
  } else {
    for (const r of recommendations) {
      const prio = String(r?.priority || 'media').toUpperCase();
      const prioColor = prio === 'ALTA' ? COLORS.crit : prio === 'MEDIA' ? COLORS.warn : COLORS.ok;
      const rTitle = `[${prio}] ${String(r?.title || 'Recomendacion')}`;
      const rRationale = String(r?.rationale || '').trim();
      const rNote = String(r?.readOnlyNote || 'Sugerencia en modo solo lectura para revision humana.').trim();

      const innerW = CONTENT_WIDTH - 22;
      const titleLines = wrapParagraphs(rTitle, innerW, 9.5, 'F2');
      const rationaleLines = rRationale ? wrapParagraphs(rRationale, innerW, 9, 'F1') : [];
      const noteLines = wrapParagraphs(rNote, innerW, 8, 'F3');

      const boxHeight = 14 +
        titleLines.length * 13 +
        (rationaleLines.length > 0 ? 3 + rationaleLines.length * 12.5 : 0) +
        4 + noteLines.length * 11;

      pdf.ensureSpace(boxHeight + 8);
      const boxTop = pdf.getCursorY();
      pdf.drawRect(MARGIN_X, boxTop, CONTENT_WIDTH, boxHeight, { fill: COLORS.white, stroke: COLORS.border });
      pdf.drawRect(MARGIN_X, boxTop, 3.5, boxHeight, { fill: prioColor });

      let ry = boxTop - 15;
      for (const tl of titleLines) {
        pdf.drawTextLine(tl, MARGIN_X + 12, ry, { font: 'F2', size: 9.5, color: COLORS.navy });
        ry -= 13;
      }
      if (rationaleLines.length > 0) {
        ry -= 2;
        for (const rl of rationaleLines) {
          pdf.drawTextLine(rl, MARGIN_X + 12, ry, { font: 'F1', size: 9, color: COLORS.text });
          ry -= 12.5;
        }
      }
      ry -= 2;
      for (const nl of noteLines) {
        pdf.drawTextLine(nl, MARGIN_X + 12, ry, { font: 'F3', size: 8, color: COLORS.muted });
        ry -= 11;
      }

      pdf.moveCursor(-(boxHeight + 8));
    }
  }

  // 7. Full Markdown Report (if it contains additional detail beyond executiveSummary)
  const mdRaw = String(report.markdownReport || '').trim();
  if (mdRaw && mdRaw !== execSummary) {
    pdf.drawSectionTitle('Informe Detallado');
    const mdLines = normalizeTextForPdf(mdRaw).split('\n');
    let inCodeBlock = false;

    for (const rawLine of mdLines) {
      const trimmed = rawLine.trim();
      if (trimmed.startsWith('```')) {
        inCodeBlock = !inCodeBlock;
        pdf.moveCursor(-3);
        continue;
      }

      if (inCodeBlock) {
        pdf.drawWrappedText(rawLine || ' ', {
          x: MARGIN_X + 10,
          maxWidth: CONTENT_WIDTH - 20,
          font: 'F4',
          size: 8,
          lineHeight: 11,
          color: COLORS.navyLight,
          paragraphGap: 3,
        });
        continue;
      }

      if (!trimmed) {
        pdf.moveCursor(-5);
        continue;
      }

      if (/^[-*_]{3,}$/.test(trimmed)) {
        pdf.ensureSpace(10);
        pdf.drawLine(MARGIN_X, pdf.getCursorY() - 4, PAGE_WIDTH - MARGIN_X, pdf.getCursorY() - 4, COLORS.border, 0.6);
        pdf.moveCursor(-10);
        continue;
      }

      const hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (hMatch) {
        const level = hMatch[1].length;
        const headingText = stripInlineMarkdown(hMatch[2]);
        const hSize = level === 1 ? 11.5 : level === 2 ? 10.5 : 9.8;
        pdf.ensureSpace(24);
        pdf.moveCursor(-4);
        pdf.drawWrappedText(headingText, {
          font: 'F2',
          size: hSize,
          lineHeight: hSize + 4,
          color: COLORS.navy,
        });
        pdf.moveCursor(-2);
        continue;
      }

      const bulletMatch = trimmed.match(/^[-*+]\s+(.+)$/);
      if (bulletMatch) {
        const itemText = `\u2022 ${stripInlineMarkdown(bulletMatch[1])}`;
        pdf.drawWrappedText(itemText, {
          x: MARGIN_X + 10,
          maxWidth: CONTENT_WIDTH - 10,
          font: 'F1',
          size: 9,
          lineHeight: 13,
          color: COLORS.text,
        });
        continue;
      }

      const numMatch = trimmed.match(/^(\d+\.)\s+(.+)$/);
      if (numMatch) {
        const itemText = `${numMatch[1]} ${stripInlineMarkdown(numMatch[2])}`;
        pdf.drawWrappedText(itemText, {
          x: MARGIN_X + 10,
          maxWidth: CONTENT_WIDTH - 10,
          font: 'F1',
          size: 9,
          lineHeight: 13,
          color: COLORS.text,
        });
        continue;
      }

      pdf.drawWrappedText(stripInlineMarkdown(trimmed), {
        font: 'F1',
        size: 9,
        lineHeight: 13,
        color: COLORS.text,
      });
    }
  }

  return pdf.finalize({
    title: `MikroVigia - ${headline}`,
    subject: `Informe IA ${periodLabel} (${routerLabel})`,
    createdAt: report.createdAt ? new Date(report.createdAt) : new Date(),
  });
}

module.exports = {
  generateAiReportPdf,
  buildSafePdfFilename,
  normalizeTextForPdf,
  encodePdfString,
};
