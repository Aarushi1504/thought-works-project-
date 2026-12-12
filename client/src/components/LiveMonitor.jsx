import { Activity, CheckCircle2, Clock, ExternalLink, Loader2, Radio, XCircle } from 'lucide-react';

const STAGES = [
  'Initializing investigation',
  'Connecting to TinyFish',
  'Visiting intelligence sources',
  'Extracting evidence',
  'Correlating findings',
  'Generating threat assessment',
];

function getStageIndex(currentStage, status) {
  if (status === 'completed' || status === 'failed') return STAGES.length;
  const idx = STAGES.indexOf(currentStage);
  return idx >= 0 ? idx : 0;
}

export default function LiveMonitor({ investigation }) {
  if (!investigation) return null;

  const activeIdx = getStageIndex(investigation.currentStage, investigation.status);
  const events = [...(investigation.events || [])].reverse();

  return (
    <section className="glass-panel glow-border">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14, flexWrap: 'wrap', gap: 10 }}>
        <h3 className="section-title" style={{ margin: 0 }}>
          <Radio size={17} color="#00f0ff" />
          Live Investigation Monitor
          <span className="mono" style={{ fontSize: 12, color: '#92abc9', fontWeight: 500 }}>
            ({investigation.target})
          </span>
        </h3>
        <span className={`pill ${investigation.status === 'running' ? 'pill-warn' : investigation.status === 'completed' ? 'pill-ok' : 'sev-critical'}`}>
          {investigation.status === 'running' && <Loader2 size={13} className="spin" />}
          {investigation.status.toUpperCase()} · {investigation.currentStage}
        </span>
      </div>

      <div className="progress-steps">
        {STAGES.map((stage, i) => {
          const isDone = i < activeIdx || investigation.status === 'completed';
          const isActive = investigation.status === 'running' && i === activeIdx;
          return (
            <div key={stage} className={`p-step ${isDone ? 'done' : isActive ? 'active' : ''}`}>
              <div style={{ fontWeight: 600, marginBottom: 3 }}>0{i + 1}</div>
              <div>{stage}</div>
            </div>
          );
        })}
      </div>

      {/* Per-source TinyFish agent cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10, marginBottom: 14 }}>
        {(investigation.plannedSources || []).map((src) => (
          <div
            key={src.sourceId}
            style={{
              padding: '11px 13px',
              borderRadius: 10,
              background: 'rgba(5, 10, 19, 0.9)',
              border: `1px solid ${
                src.status === 'completed'
                  ? 'rgba(0, 217, 165, 0.4)'
                  : src.status === 'failed'
                    ? 'rgba(255, 59, 92, 0.4)'
                    : 'rgba(0, 180, 255, 0.2)'
              }`,
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
              <span style={{ fontWeight: 600, fontSize: 13 }}>{src.sourceName}</span>
              {src.status === 'completed' && <CheckCircle2 size={15} color="#00d9a5" />}
              {src.status === 'failed' && <XCircle size={15} color="#ff3b5c" />}
              {(src.status === 'running' || src.status === 'queued') && <Clock size={15} color="#f5b800" />}
            </div>
            <div style={{ fontSize: 11.5, color: '#92abc9', marginTop: 4 }}>{src.reliability}</div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 8, gap: 6 }}>
              <a href={src.url} target="_blank" rel="noreferrer" style={{ fontSize: 11.5, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                Source <ExternalLink size={11} />
              </a>
              {src.streamingUrl && (
                <a href={src.streamingUrl} target="_blank" rel="noreferrer" style={{ fontSize: 11.5, color: '#f5b800' }}>
                  Live Browser View ↗
                </a>
              )}
            </div>
            {src.error && (
              <div style={{ marginTop: 6, fontSize: 11, color: '#ff8a8a' }}>{src.error}</div>
            )}
          </div>
        ))}
      </div>

      {/* Real-time Telemetry Event Feed */}
      <div className="event-feed">
        {events.length === 0 ? (
          <div style={{ color: '#5d7491' }}>Waiting for TinyFish SSE stream events...</div>
        ) : (
          events.map((ev) => (
            <div key={ev.id} style={{ display: 'flex', gap: 10, lineHeight: 1.45 }}>
              <span style={{ color: '#5d7491', flexShrink: 0 }}>
                {new Date(ev.timestamp).toLocaleTimeString()}
              </span>
              <span style={{ color: '#00f0ff', flexShrink: 0 }}>[{ev.stage}]</span>
              <span style={{ color: '#dbeafe' }}>{ev.message}</span>
            </div>
          ))
        )}
      </div>
    </section>
  );
}
