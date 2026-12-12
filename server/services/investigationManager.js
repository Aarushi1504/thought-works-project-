import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { planResearchTasks } from './sources.js';
import { getTinyFishConfigStatus, runTinyFishSSE } from './tinyfish.js';
import { buildCorrelatedIntelligence } from './correlationEngine.js';
import { evaluateThreatRisk } from './riskEngine.js';
import { generateDefensiveActions, synthesizeExecutiveAssessment } from './defensiveEngine.js';

const DATA_DIR = path.resolve(process.cwd(), 'server', 'data');
const STORE_PATH = path.join(DATA_DIR, 'investigations.json');

const investigations = new Map();

function ensureStoreLoaded() {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    if (fs.existsSync(STORE_PATH)) {
      const raw = fs.readFileSync(STORE_PATH, 'utf-8');
      const items = JSON.parse(raw);
      if (Array.isArray(items)) {
        for (const item of items) {
          if (item?.id) investigations.set(item.id, item);
        }
      }
    }
  } catch {
    // Start fresh if store cannot be read
  }
}

function persistStore() {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const list = Array.from(investigations.values())
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
      .slice(0, 50);
    fs.writeFileSync(STORE_PATH, JSON.stringify(list, null, 2), 'utf-8');
  } catch {
    // Non-fatal persistence failure
  }
}

ensureStoreLoaded();

function addEvent(inv, stage, message, meta = {}) {
  inv.events.push({
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    stage,
    message,
    ...meta,
  });
  inv.currentStage = stage;
  inv.updatedAt = new Date().toISOString();
}

export function startInvestigation({ type, target }) {
  const cfg = getTinyFishConfigStatus();
  if (!cfg.configured) {
    const err = new Error(
      'TINYFISH_API_KEY is not configured on the backend. Add TINYFISH_API_KEY to .env and restart the server to run live TinyFish investigations.'
    );
    err.code = 'MISSING_CREDENTIALS';
    throw err;
  }

  const id = `inv_${crypto.randomBytes(5).toString('hex')}`;
  const tasks = planResearchTasks(type, target);
  const now = new Date().toISOString();

  const inv = {
    id,
    target,
    type,
    isLive: true,
    status: 'running',
    currentStage: 'Initializing investigation',
    createdAt: now,
    updatedAt: now,
    completedAt: null,
    plannedSources: tasks.map((t) => ({
      sourceId: t.id,
      sourceName: t.sourceName,
      url: t.url,
      reliability: t.reliability,
      status: 'queued',
      streamingUrl: null,
      error: null,
    })),
    events: [],
    sourceResults: [],
    correlation: null,
    risk: null,
    actions: [],
    executiveSummary: null,
    synthesisMode: null,
    error: null,
  };

  addEvent(inv, 'Initializing investigation', `Validated ${type.toUpperCase()} target: ${target}`);
  addEvent(
    inv,
    'Connecting to TinyFish',
    `Dispatching ${tasks.length} passive TinyFish Web Agent SSE task(s): ${tasks.map((t) => t.sourceName).join(', ')}`
  );

  investigations.set(id, inv);
  persistStore();

  // Execute live TinyFish research asynchronously while API returns immediately with investigation ID.
  runInvestigationPipeline(inv, tasks).catch((err) => {
    inv.status = 'failed';
    inv.error = err.message || 'Investigation pipeline failed unexpectedly.';
    addEvent(inv, 'Failed', inv.error);
    persistStore();
  });

  return inv;
}

async function recomputeAssessment(inv, tasks, isFinal = false) {
  const completedResults = [];
  for (const task of tasks) {
    const found = inv.sourceResults.find((r) => r.sourceId === task.id);
    if (found) completedResults.push(found);
  }
  if (completedResults.length === 0) return;

  const correlation = buildCorrelatedIntelligence({
    target: inv.target,
    type: inv.type,
    sourceResults: completedResults,
  });
  inv.correlation = correlation;

  const risk = evaluateThreatRisk({
    type: inv.type,
    correlation,
  });
  inv.risk = risk;

  const actions = generateDefensiveActions({
    type: inv.type,
    target: inv.target,
    correlation,
    risk,
  });
  inv.actions = actions;

  if (isFinal) {
    const { executiveSummary, synthesisMode } = await synthesizeExecutiveAssessment({
      target: inv.target,
      type: inv.type,
      correlation,
      risk,
      actions,
    });
    inv.executiveSummary = executiveSummary;
    inv.synthesisMode = synthesisMode;
  } else {
    inv.executiveSummary = `Preliminary assessment from ${completedResults.filter((r) => r.ok).length}/${tasks.length} source(s) completed so far (updating live as remaining TinyFish agents finish)...`;
    inv.synthesisMode = 'incremental-live';
  }
}

async function runInvestigationPipeline(inv, tasks) {
  addEvent(inv, 'Visiting intelligence sources', 'TinyFish browser agents are navigating security databases...');

  await Promise.all(
    tasks.map(async (task) => {
      const planned = inv.plannedSources.find((p) => p.sourceId === task.id);
      if (planned) planned.status = 'running';

      const result = await runTinyFishSSE({
        url: task.url,
        goal: task.goal,
        sourceName: task.sourceName,
        onProgress: (prog) => {
          if (prog.streamingUrl && planned) {
            planned.streamingUrl = prog.streamingUrl;
          }
          const stageLabel =
            prog.phase === 'extracting' || prog.phase === 'extracted'
              ? 'Extracting evidence'
              : prog.phase === 'connecting'
                ? 'Connecting to TinyFish'
                : 'Visiting intelligence sources';
          addEvent(inv, stageLabel, `[${task.sourceName}] ${prog.message}`, {
            sourceId: task.id,
            streamingUrl: prog.streamingUrl || null,
          });
        },
      });

      if (planned) {
        planned.status = result.ok ? 'completed' : 'failed';
        planned.error = result.ok ? null : result.error;
        if (result.streamingUrl) planned.streamingUrl = result.streamingUrl;
      }

      const enriched = {
        ...result,
        sourceId: task.id,
        reliability: task.reliability,
      };
      inv.sourceResults.push(enriched);
      await recomputeAssessment(inv, tasks, false);
      persistStore();

      return enriched;
    })
  );

  addEvent(inv, 'Correlating findings', 'Running Evidence Correlation Engine across extracted intelligence...');
  addEvent(inv, 'Generating threat assessment', 'Calculating explainable risk score and defensive playbook...');
  await recomputeAssessment(inv, tasks, true);

  inv.status = inv.correlation?.summaryMetrics?.sourcesSucceeded > 0 ? 'completed' : 'failed';
  if (inv.status === 'failed') {
    inv.error = 'All TinyFish intelligence tasks failed or returned no verifiable evidence.';
  }
  inv.completedAt = new Date().toISOString();
  addEvent(
    inv,
    inv.status === 'completed' ? 'Completed' : 'Completed with errors',
    inv.status === 'completed'
      ? `Threat assessment finalized (${inv.risk.severity}${inv.risk.score !== null ? ` · ${inv.risk.score}/100` : ''}).`
      : inv.error
  );

  persistStore();
}

export function getInvestigation(id) {
  return investigations.get(id) || null;
}

export function listInvestigations() {
  return Array.from(investigations.values()).sort(
    (a, b) => new Date(b.createdAt) - new Date(a.createdAt)
  );
}
