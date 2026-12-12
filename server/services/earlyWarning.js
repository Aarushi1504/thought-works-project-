import fs from 'node:fs';
import path from 'node:path';
import { getTinyFishConfigStatus, runTinyFishSSE } from './tinyfish.js';

const DATA_DIR = path.resolve(process.cwd(), 'server', 'data');
const EW_PATH = path.join(DATA_DIR, 'early_warning.json');

let earlyWarningState = {
  status: 'idle', // idle | running | ready | error
  isLive: false,
  researchedAt: null,
  sourceName: 'CISA Known Exploited Vulnerabilities',
  sourceUrl: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
  advisories: [],
  error: null,
};

function loadEarlyWarning() {
  try {
    if (fs.existsSync(EW_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(EW_PATH, 'utf-8'));
      if (parsed && typeof parsed === 'object') {
        earlyWarningState = { ...earlyWarningState, ...parsed, status: parsed.advisories?.length ? 'ready' : 'idle' };
      }
    }
  } catch {
    // Ignore read error
  }
}

function saveEarlyWarning() {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(EW_PATH, JSON.stringify(earlyWarningState, null, 2), 'utf-8');
  } catch {
    // Non-fatal
  }
}

loadEarlyWarning();

export function getEarlyWarningState() {
  return earlyWarningState;
}

export async function refreshEarlyWarning() {
  const cfg = getTinyFishConfigStatus();
  if (!cfg.configured) {
    const err = new Error('TINYFISH_API_KEY is not configured. Add it to .env to fetch live advisories.');
    err.code = 'MISSING_CREDENTIALS';
    throw err;
  }

  if (earlyWarningState.status === 'running') {
    return earlyWarningState;
  }

  earlyWarningState = {
    ...earlyWarningState,
    status: 'running',
    error: null,
  };

  const result = await runTinyFishSSE({
    url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    sourceName: 'CISA KEV Early Warning',
    goal: [
      'Extract the 5 most recently added vulnerabilities from the CISA Known Exploited Vulnerabilities (KEV) catalog shown on this page.',
      'Return ONLY entries directly visible on the page. Never invent CVEs or dates.',
      'Return strictly structured JSON:',
      '{',
      '  "advisories": [',
      '    {',
      '      "cve_id": string,',
      '      "vendor_project": string|null,',
      '      "product": string|null,',
      '      "vulnerability_name": string|null,',
      '      "date_added": string|null,',
      '      "due_date": string|null,',
      '      "required_action": string|null,',
      '      "known_ransomware_campaign_use": string|null,',
      '      "source_url": string',
      '    }',
      '  ],',
      '  "source_url": string',
      '}',
    ].join(' '),
  });

  if (!result.ok) {
    earlyWarningState = {
      ...earlyWarningState,
      status: 'error',
      error: result.error,
    };
    return earlyWarningState;
  }

  const list = Array.isArray(result.resultJson?.advisories) ? result.resultJson.advisories : [];
  earlyWarningState = {
    status: 'ready',
    isLive: true,
    researchedAt: result.completedAt,
    sourceName: 'CISA KEV Catalog (Live via TinyFish)',
    sourceUrl: result.resultJson?.source_url || 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    advisories: list.slice(0, 8),
    error: list.length === 0 ? 'TinyFish completed but no advisory rows were extracted.' : null,
  };
  saveEarlyWarning();
  return earlyWarningState;
}
