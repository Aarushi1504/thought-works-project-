import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import { detectAndValidateTarget } from './services/validation.js';
import { getTinyFishConfigStatus } from './services/tinyfish.js';
import {
  getInvestigation,
  listInvestigations,
  startInvestigation,
} from './services/investigationManager.js';
import { getEarlyWarningState, refreshEarlyWarning } from './services/earlyWarning.js';

const app = express();
const PORT = Number(process.env.PORT) || 3001;

app.use(cors());
app.use(express.json({ limit: '1mb' }));

// Health check & TinyFish configuration verification
app.get('/api/health', (_req, res) => {
  const tinyfish = getTinyFishConfigStatus();
  const llmConfigured = Boolean(process.env.OPENAI_API_KEY?.trim() || process.env.GEMINI_API_KEY?.trim());
  res.json({
    ok: true,
    data: {
      service: 'CyberSentinel X API',
      status: 'operational',
      timestamp: new Date().toISOString(),
      tinyfishConfigured: tinyfish.configured,
      tinyfishEndpoint: tinyfish.endpoint,
      llmConfigured,
    },
  });
});

// Start a new live threat investigation
app.post('/api/investigate', (req, res) => {
  const { target, type } = req.body || {};
  const validation = detectAndValidateTarget(target, type);
  if (!validation.valid) {
    return res.status(400).json({
      ok: false,
      error: {
        code: 'INVALID_INPUT',
        message: validation.error,
      },
    });
  }

  try {
    const investigation = startInvestigation({
      type: validation.type,
      target: validation.target,
    });
    return res.status(202).json({
      ok: true,
      data: investigation,
    });
  } catch (err) {
    const status = err.code === 'MISSING_CREDENTIALS' ? 503 : 500;
    return res.status(status).json({
      ok: false,
      error: {
        code: err.code || 'INVESTIGATION_START_FAILED',
        message: err.message,
      },
    });
  }
});

// Fetch investigation status, live events, and report data
app.get('/api/investigation/:id', (req, res) => {
  const inv = getInvestigation(req.params.id);
  if (!inv) {
    return res.status(404).json({
      ok: false,
      error: {
        code: 'NOT_FOUND',
        message: `Investigation "${req.params.id}" was not found.`,
      },
    });
  }
  return res.json({
    ok: true,
    data: inv,
  });
});

// Return live session investigations, summary metrics, and Early Warning advisories
app.get('/api/threats', (_req, res) => {
  const all = listInvestigations();
  const completed = all.filter((i) => i.status === 'completed');

  const criticalThreats = completed.filter((i) => i.risk?.severity === 'Critical').length;
  const highRiskFindings = completed.filter(
    (i) => i.risk?.severity === 'Critical' || i.risk?.severity === 'High'
  ).length;
  const sourcesAnalysed = all.reduce(
    (sum, i) => sum + (i.correlation?.summaryMetrics?.sourcesSucceeded || 0),
    0
  );

  return res.json({
    ok: true,
    data: {
      metrics: {
        totalInvestigations: all.length,
        criticalThreats,
        highRiskFindings,
        sourcesAnalysed,
      },
      investigations: all,
      earlyWarning: getEarlyWarningState(),
    },
  });
});

// Trigger a live TinyFish scan of CISA KEV recent advisories for the Early Warning panel
app.post('/api/early-warning/refresh', async (_req, res) => {
  try {
    const state = await refreshEarlyWarning();
    return res.json({
      ok: true,
      data: state,
    });
  } catch (err) {
    const status = err.code === 'MISSING_CREDENTIALS' ? 503 : 500;
    return res.status(status).json({
      ok: false,
      error: {
        code: err.code || 'EARLY_WARNING_FAILED',
        message: err.message,
      },
    });
  }
});

app.use((err, _req, res, _next) => {
  res.status(500).json({
    ok: false,
    error: {
      code: 'INTERNAL_ERROR',
      message: err?.message || 'Unexpected backend error',
    },
  });
});

app.listen(PORT, () => {
  const tf = getTinyFishConfigStatus();
  console.log(`[CyberSentinel X API] Listening on http://localhost:${PORT}`);
  console.log(`[CyberSentinel X API] TinyFish API configured: ${tf.configured}`);
});
