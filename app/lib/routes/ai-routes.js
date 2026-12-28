'use strict';

const express = require('express');
const { asQueryString, auditLog } = require('../security');
const { createRateLimiter } = require('../middleware/auth');
const { parseBoundedPositiveInt } = require('./logs-routes');

function createAiRouter({ authCtx, aiReportService, aiDecisionService = null }) {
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
      const reports = await aiReportService.listReports({ limit: limitCheck.value, period });
      res.json({ success: true, reports });
    } catch (err) {
      res.status(500).json({ success: false, error: 'Error consultando informes IA.' });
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
      const customPrompt = typeof body.customPrompt === 'string' ? body.customPrompt.slice(0, 2000) : undefined;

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

  // =========================================================================
  // FASE 2: HUMAN-IN-THE-LOOP (PROPUESTAS, DRY-RUN, APROBACION, ROLLBACK)
  // =========================================================================
  if (aiDecisionService) {
    const decisionActionLimiter = createRateLimiter({
      windowMs: 60000,
      max: 20,
      message: 'Demasiadas operaciones de decisiones IA. Espera un momento.',
    });

    router.get('/ai/phase2/config', (_req, res) => {
      try {
        res.json({ success: true, config: aiDecisionService.getPublicPhase2Config() });
      } catch (err) {
        res.status(500).json({ success: false, error: 'No se pudo obtener la configuracion de Fase 2.' });
      }
    });

    router.post('/ai/phase2/config', requireAdminAuth, async (req, res) => {
      try {
        const config = await aiDecisionService.updatePhase2Config(req.body || {});
        res.json({ success: true, config });
      } catch (err) {
        res.status(400).json({ success: false, error: err.message || 'Configuracion de Fase 2 invalida.' });
      }
    });

    router.get('/ai/decisions', async (req, res) => {
      try {
        const limitCheck = parseBoundedPositiveInt(req.query.limit, {
          defaultValue: 50,
          min: 1,
          max: 200,
          name: 'limit',
        });
        if (!limitCheck.valid) {
          return res.status(400).json({ success: false, error: limitCheck.error });
        }
        const status = asQueryString(req.query.status, 24) || 'all';
        const routerId = asQueryString(req.query.routerId, 64) || 'all';
        const [decisions, calibration] = await Promise.all([
          aiDecisionService.listDecisions({ status, routerId, limit: limitCheck.value }),
          aiDecisionService.getCalibrationSummary(),
        ]);
        res.json({
          success: true,
          decisions,
          calibration,
          phase2: aiDecisionService.getPublicPhase2Config(),
        });
      } catch (err) {
        res.status(500).json({ success: false, error: 'Error consultando propuestas IA.' });
      }
    });

    router.get('/ai/decisions/:id', async (req, res) => {
      try {
        const id = asQueryString(req.params.id, 64);
        if (!id) {
          return res.status(400).json({ success: false, error: 'ID de propuesta invalido.' });
        }
        const decision = await aiDecisionService.getDecisionById(id);
        if (!decision) {
          return res.status(404).json({ success: false, error: 'Propuesta IA no encontrada.' });
        }
        res.json({ success: true, decision });
      } catch (err) {
        res.status(500).json({ success: false, error: 'Error obteniendo la propuesta IA.' });
      }
    });

    router.post('/ai/decisions/propose', requireAdminAuth, aiActionLimiter, async (req, res) => {
      try {
        const body = req.body || {};
        const routerId = asQueryString(body.routerId, 64) || undefined;
        const focusPrompt = typeof body.focusPrompt === 'string' ? body.focusPrompt.slice(0, 800) : '';
        const result = await aiDecisionService.generateProposals({
          routerId,
          focusPrompt,
          trigger: 'manual',
        });
        res.json({ success: true, ...result });
      } catch (err) {
        const msg = err.message || 'Error generando propuestas IA.';
        const statusCode = /Kill Switch|Activa el motor|Falta la API Key|invalida|No se encontro|No se encontró/i.test(msg) ? 400 : 502;
        res.status(statusCode).json({ success: false, error: msg });
      }
    });

    router.post('/ai/decisions/:id/dry-run', requireAdminAuth, decisionActionLimiter, async (req, res) => {
      try {
        const id = asQueryString(req.params.id, 64);
        if (!id) return res.status(400).json({ success: false, error: 'ID invalido.' });
        const result = await aiDecisionService.simulateDecision(id);
        res.json({ success: true, ...result });
      } catch (err) {
        const statusCode = /no encontrada/i.test(err.message || '') ? 404 : 400;
        res.status(statusCode).json({ success: false, error: err.message || 'Error simulando propuesta.' });
      }
    });

    router.post('/ai/decisions/:id/approve', requireAdminAuth, decisionActionLimiter, async (req, res) => {
      try {
        const id = asQueryString(req.params.id, 64);
        if (!id) return res.status(400).json({ success: false, error: 'ID invalido.' });
        const note = typeof req.body?.note === 'string' ? req.body.note.slice(0, 300) : '';
        const decision = await aiDecisionService.approveAndExecuteDecision(id, {
          note,
          approvedBy: req.auth?.label || 'admin',
        });
        res.json({ success: true, decision });
      } catch (err) {
        const msg = err.message || 'Error aprobando y ejecutando propuesta.';
        const statusCode = /no encontrada/i.test(msg)
          ? 404
          : /Error ejecutando accion|Error ejecutando acción/i.test(msg)
            ? 502
            : 400;
        res.status(statusCode).json({ success: false, error: msg });
      }
    });

    router.post('/ai/decisions/:id/reject', requireAdminAuth, decisionActionLimiter, async (req, res) => {
      try {
        const id = asQueryString(req.params.id, 64);
        if (!id) return res.status(400).json({ success: false, error: 'ID invalido.' });
        const reason = typeof req.body?.reason === 'string' ? req.body.reason.slice(0, 300) : '';
        const decision = await aiDecisionService.rejectDecision(id, {
          reason,
          rejectedBy: req.auth?.label || 'admin',
        });
        res.json({ success: true, decision });
      } catch (err) {
        const statusCode = /no encontrada/i.test(err.message || '') ? 404 : 400;
        res.status(statusCode).json({ success: false, error: err.message || 'Error rechazando propuesta.' });
      }
    });

    router.post('/ai/decisions/:id/rollback', requireAdminAuth, decisionActionLimiter, async (req, res) => {
      try {
        const id = asQueryString(req.params.id, 64);
        if (!id) return res.status(400).json({ success: false, error: 'ID invalido.' });
        const decision = await aiDecisionService.rollbackDecision(id, {
          requestedBy: req.auth?.label || 'admin',
        });
        res.json({ success: true, decision });
      } catch (err) {
        const msg = err.message || 'Error ejecutando rollback.';
        const statusCode = /no encontrada/i.test(msg) ? 404 : /Error ejecutando rollback/i.test(msg) ? 502 : 400;
        res.status(statusCode).json({ success: false, error: msg });
      }
    });

    router.delete('/ai/decisions/:id', requireAdminAuth, async (req, res) => {
      try {
        const id = asQueryString(req.params.id, 64);
        if (!id) return res.status(400).json({ success: false, error: 'ID invalido.' });
        const deleted = await aiDecisionService.deleteDecision(id);
        if (!deleted) {
          return res.status(404).json({ success: false, error: 'Propuesta IA no encontrada.' });
        }
        auditLog('ai_decision_deleted', { decisionId: id });
        res.json({ success: true, deletedId: id });
      } catch (err) {
        res.status(500).json({ success: false, error: 'Error eliminando la propuesta IA.' });
      }
    });
  }

  return router;
}

module.exports = { createAiRouter };
