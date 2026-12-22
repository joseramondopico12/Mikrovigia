'use strict';

const express = require('express');
const { asQueryString, auditLog } = require('../security');
const { createRateLimiter } = require('../middleware/auth');
const { parseBoundedPositiveInt } = require('./logs-routes');
const { generateAiReportPdf, buildSafePdfFilename } = require('../report-pdf');

function createAiRouter({ authCtx, aiReportService }) {
  const router = express.Router();
  const { requireAdminAuth } = authCtx;

  const aiActionLimiter = createRateLimiter({
    windowMs: 60000,
    max: 5,
    message: 'Demasiadas peticiones al motor IA. Espera un minuto.',
  });

  router.get('/ai/config', (req, res) => {
    try {
      res.json({ success: true, config: aiReportService.getPublicConfig() });
    } catch (err) {
      res.status(500).json({ success: false, error: 'No se pudo obtener la configuracion IA.' });
    }
  });

  router.post('/ai/config', requireAdminAuth, async (req, res) => {
    try {
      const config = await aiReportService.updateConfig(req.body || {});
      res.json({ success: true, config });
    } catch (err) {
      res.status(400).json({ success: false, error: err.message || 'Configuracion IA invalida.' });
    }
  });

  router.post('/ai/test', requireAdminAuth, aiActionLimiter, async (req, res) => {
    try {
      const result = await aiReportService.testConnection(req.body || {});
      auditLog('ai_connection_test', {
        ok: Boolean(result?.ok),
        model: result?.model || null,
        status: result?.status || null,
      });
      if (!result?.ok) {
        const statusCode = result?.status && result.status >= 400 && result.status < 500 ? 400 : 502;
        return res.status(statusCode).json({ success: false, ...result });
      }
      return res.json({ success: true, ...result });
    } catch (err) {
      return res.status(502).json({ success: false, ok: false, error: err.message || 'Error probando conexion IA.' });
    }
  });

  router.get('/ai/reports', async (req, res) => {
    try {
      const limitCheck = parseBoundedPositiveInt(req.query.limit, {
        defaultValue: 25,
        min: 1,
        max: 100,
        name: 'limit',
      });
      if (!limitCheck.valid) {
        return res.status(400).json({ success: false, error: limitCheck.error });
      }
      const period = asQueryString(req.query.period, 16) || 'all';
      const reports = await aiReportService.listReports({
        limit: limitCheck.value,
        period,
        summaryOnly: true,
      });
      res.json({ success: true, reports });
    } catch (err) {
      res.status(500).json({ success: false, error: 'Error consultando informes IA.' });
    }
  });

  router.get('/ai/reports/:id/pdf', async (req, res) => {
    try {
      const id = asQueryString(req.params.id, 64);
      if (!id) {
        return res.status(400).json({ success: false, error: 'ID de informe invalido.' });
      }
      const report = await aiReportService.getReportById(id);
      if (!report) {
        return res.status(404).json({ success: false, error: 'Informe IA no encontrado.' });
      }
      const pdfBuffer = generateAiReportPdf(report);
      const filename = buildSafePdfFilename(report);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Length', String(pdfBuffer.length));
      return res.status(200).send(pdfBuffer);
    } catch (err) {
      return res.status(500).json({ success: false, error: 'Error generando el PDF del informe IA.' });
    }
  });

  router.get('/ai/reports/:id', async (req, res) => {
    try {
      const id = asQueryString(req.params.id, 64);
      if (!id) {
        return res.status(400).json({ success: false, error: 'ID de informe invalido.' });
      }
      const report = await aiReportService.getReportById(id);
      if (!report) {
        return res.status(404).json({ success: false, error: 'Informe IA no encontrado.' });
      }
      res.json({ success: true, report });
    } catch (err) {
      res.status(500).json({ success: false, error: 'Error obteniendo el informe IA.' });
    }
  });

  router.post('/ai/reports/generate', requireAdminAuth, aiActionLimiter, async (req, res) => {
    try {
      const body = req.body || {};
      const period = body.period === 'weekly' ? 'weekly' : 'daily';
      const routerId = asQueryString(body.routerId, 64) || undefined;
      const deliver = body.deliverWebhook !== undefined ? Boolean(body.deliverWebhook) : undefined;
      const customPrompt = typeof body.customPrompt === 'string' ? body.customPrompt.slice(0, 4000) : undefined;

      const report = await aiReportService.generateReport({
        period,
        routerId,
        trigger: 'manual',
        deliver,
        customPrompt,
      });

      res.json({ success: true, report });
    } catch (err) {
      const statusCode = /Configura|Falta la API Key|invalida/i.test(err.message || '') ? 400 : 502;
      res.status(statusCode).json({ success: false, error: err.message || 'Error generando informe IA.' });
    }
  });

  router.delete('/ai/reports/:id', requireAdminAuth, async (req, res) => {
    try {
      const id = asQueryString(req.params.id, 64);
      if (!id) {
        return res.status(400).json({ success: false, error: 'ID de informe invalido.' });
      }
      const deleted = await aiReportService.deleteReport(id);
      if (!deleted) {
        return res.status(404).json({ success: false, error: 'Informe IA no encontrado.' });
      }
      auditLog('ai_report_deleted', { reportId: id });
      res.json({ success: true, deletedId: id });
    } catch (err) {
      res.status(500).json({ success: false, error: 'Error eliminando el informe IA.' });
    }
  });

  return router;
}

module.exports = { createAiRouter };
