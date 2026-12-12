import { sanitizeUntrustedData, sanitizeUntrustedString } from './validation.js';

const TINYFISH_SSE_URL = 'https://agent.tinyfish.ai/v1/automation/run-sse';
const DEFAULT_TIMEOUT_MS = 150_000;

export function getTinyFishConfigStatus() {
  const key = process.env.TINYFISH_API_KEY?.trim();
  const configured = Boolean(key && key !== 'your_tinyfish_api_key_here');
  return {
    configured,
    endpoint: TINYFISH_SSE_URL,
  };
}

function tryParseJson(raw) {
  if (raw && typeof raw === 'object') return raw;
  if (typeof raw !== 'string') return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function validateExtractedEvidence(resultJson) {
  if (!resultJson || typeof resultJson !== 'object') {
    return { valid: false, reason: 'No structured JSON returned by TinyFish.' };
  }
  const values = Object.values(resultJson).filter((v) => {
    if (v === null || v === undefined || v === '') return false;
    if (Array.isArray(v) && v.length === 0) return false;
    return true;
  });
  if (values.length === 0) {
    return { valid: false, reason: 'TinyFish returned an empty evidence object.' };
  }
  return { valid: true };
}

/**
 * Executes a live TinyFish Web Agent SSE run and captures streamed progress + final resultJson.
 */
export async function runTinyFishSSE({ url, goal, sourceName, timeoutMs = DEFAULT_TIMEOUT_MS, onProgress }) {
  const apiKey = process.env.TINYFISH_API_KEY?.trim();
  if (!apiKey || apiKey === 'your_tinyfish_api_key_here') {
    const err = new Error(
      'TINYFISH_API_KEY is not configured. Add your key to the project .env file to run live web intelligence.'
    );
    err.code = 'MISSING_CREDENTIALS';
    throw err;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error(`TinyFish run timed out after ${timeoutMs / 1000}s`)), timeoutMs);
  const startedAt = new Date().toISOString();

  const progressLog = [];
  let runId = null;
  let streamingUrl = null;
  let completedPayload = null;
  let failureMessage = null;

  const emitProgress = (msg, meta = {}) => {
    const entry = {
      timestamp: new Date().toISOString(),
      source: sourceName,
      message: sanitizeUntrustedString(msg, 300),
      ...meta,
    };
    progressLog.push(entry);
    if (onProgress) onProgress(entry);
  };

  try {
    emitProgress(`Connecting to TinyFish for ${sourceName}`, { phase: 'connecting' });

    const response = await fetch(TINYFISH_SSE_URL, {
      method: 'POST',
      headers: {
        'X-API-Key': apiKey,
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
      },
      body: JSON.stringify({ url, goal }),
      signal: controller.signal,
    });

    if (!response.ok) {
      const errorText = await response.text().catch(() => '');
      const err = new Error(
        `TinyFish API returned HTTP ${response.status}${errorText ? `: ${errorText.slice(0, 240)}` : ''}`
      );
      err.code = response.status === 401 || response.status === 403 ? 'AUTH_ERROR' : 'API_ERROR';
      throw err;
    }

    if (!response.body) {
      const err = new Error('TinyFish SSE response had no readable stream body.');
      err.code = 'INCOMPLETE_STREAM';
      throw err;
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';

    const processEventBlock = (block) => {
      const lines = block.split(/\r?\n/);
      const dataLines = [];
      for (const line of lines) {
        if (!line || line.startsWith(':')) continue;
        if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trimStart());
        }
      }
      if (dataLines.length === 0) return;

      const rawData = dataLines.join('\n').trim();
      if (!rawData || rawData === '[DONE]') return;

      const parsed = tryParseJson(rawData);
      if (!parsed) {
        emitProgress(rawData, { phase: 'visiting' });
        return;
      }

      if (parsed.runId && !runId) {
        runId = String(parsed.runId);
      }

      const eventType = String(parsed.type || parsed.event || '').toUpperCase();
      const status = String(parsed.status || '').toUpperCase();

      if (eventType === 'STREAMING_URL' || parsed.streamingUrl) {
        streamingUrl = parsed.streamingUrl || streamingUrl;
        emitProgress(`Live browser session active for ${sourceName}`, {
          phase: 'visiting',
          streamingUrl,
          runId,
        });
      }

      if (eventType === 'STARTED') {
        emitProgress(`TinyFish agent started on ${url}`, { phase: 'visiting', runId });
      } else if (eventType === 'PROGRESS' || parsed.purpose || parsed.message) {
        const msg = parsed.purpose || parsed.message || `Inspecting ${sourceName}`;
        emitProgress(msg, { phase: 'extracting', runId });
      }

      if (eventType === 'FAILED' || eventType === 'ERROR' || status === 'FAILED' || status === 'ERROR') {
        failureMessage =
          parsed.error?.message ||
          (typeof parsed.error === 'string' ? parsed.error : null) ||
          parsed.message ||
          `TinyFish run failed for ${sourceName}`;
      }

      if (eventType === 'COMPLETE' || status === 'COMPLETE' || status === 'COMPLETED') {
        completedPayload = parsed;
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      const blocks = buffer.split(/\r?\n\r?\n/);
      buffer = blocks.pop() || '';
      for (const block of blocks) {
        processEventBlock(block);
      }
    }

    // Flush any remaining buffered SSE block
    if (buffer.trim()) {
      processEventBlock(buffer);
    }

    if (failureMessage) {
      const err = new Error(failureMessage);
      err.code = 'RUN_FAILED';
      throw err;
    }

    if (!completedPayload) {
      const err = new Error(`TinyFish SSE stream for ${sourceName} ended without a COMPLETE event.`);
      err.code = 'INCOMPLETE_RUN';
      throw err;
    }

    const rawResult =
      tryParseJson(completedPayload.resultJson) ||
      tryParseJson(completedPayload.result) ||
      tryParseJson(completedPayload.data) ||
      completedPayload.resultJson;

    const sanitizedResult = sanitizeUntrustedData(rawResult);
    const check = validateExtractedEvidence(sanitizedResult);
    if (!check.valid) {
      const err = new Error(check.reason);
      err.code = 'INVALID_EVIDENCE';
      throw err;
    }

    emitProgress(`Completed verified extraction from ${sourceName}`, { phase: 'extracted', runId });

    return {
      ok: true,
      sourceName,
      requestedUrl: url,
      runId,
      streamingUrl,
      startedAt,
      completedAt: new Date().toISOString(),
      resultJson: sanitizedResult,
      progressLog,
    };
  } catch (error) {
    const isTimeout = error.name === 'AbortError' || /timed out/i.test(error.message || '');
    const code = isTimeout ? 'TIMEOUT' : error.code || 'TINYFISH_ERROR';
    emitProgress(`${sourceName} failed: ${error.message}`, { phase: 'error', runId });
    return {
      ok: false,
      sourceName,
      requestedUrl: url,
      runId,
      streamingUrl,
      startedAt,
      completedAt: new Date().toISOString(),
      errorCode: code,
      error: error.message || 'Unknown TinyFish error',
      progressLog,
    };
  } finally {
    clearTimeout(timer);
  }
}
