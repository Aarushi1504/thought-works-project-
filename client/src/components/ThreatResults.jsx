import { AlertOctagon, CheckSquare, ExternalLink, FileText, ShieldAlert, ShieldCheck } from 'lucide-react';

export function severityClass(severity) {
  const s = String(severity || '').toLowerCase();
  if (s === 'critical') return 'sev-critical';
  if (s === 'high') return 'sev-high';
  if (s === 'medium') return 'sev-medium';
  if (s === 'low') return 'sev-low';
  return 'sev-unknown';
}

function gaugeColor(score, insufficient) {
  if (insufficient || score === null) return '#5d7491';
  if (score >= 80) return '#ff3b5c';
  if (score >= 60) return '#ff8a00';
  if (score >= 30) return '#f5b800';
  return '#00d9a5';
}

export default function ThreatResults({ investigation, onOpenReport }) {
  if (!investigation || !investigation.correlation || !investigation.risk) return null;

  const { target, type, risk, correlation, actions = [], executiveSummary, sourceResults = [], isDemo } = investigation;
  const profile = correlation.extractedProfile || {};
  const color = gaugeColor(risk.score, risk.insufficientEvidence);
  const pct = risk.score ?? 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {/* Top Executive Assessment & Risk Gauge */}
      <div className="two-col">
        <section className="glass-panel">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <span className="pill" style={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}>{type.toUpperCase()}</span>
                <span className={`sev-badge ${severityClass(risk.severity)}`}>{risk.severity}</span>
                {isDemo && <span className="pill pill-demo">DEMO DATA</span>}
              </div>
              <h2 className="mono" style={{ margin: '10px 0 6px', fontSize: 22 }}>{target}</h2>
            </div>

            <button className="btn-gold" onClick={onOpenReport}>
              <FileText size={15} /> Generate Threat Report
            </button>
          </div>

          <p style={{ fontSize: 14, color: '#dbeafe', lineHeight: 1.6, margin: '10px 0 14px' }}>
            {executiveSummary || profile.description || risk.reasoning}
          </p>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))', gap: 10 }}>
            <div style={{ padding: 11, borderRadius: 10, background: 'rgba(5, 10, 19, 0.88)', border: '1px solid rgba(0, 180, 255, 0.18)' }}>
              <div style={{ fontSize: 11, color: '#92abc9', textTransform: 'uppercase' }}>CVSS Score</div>
              <div className="mono" style={{ fontSize: 16, fontWeight: 700, marginTop: 4, color: profile.cvssScore !== null ? '#00f0ff' : '#92abc9' }}>
                {profile.cvssScore !== null ? `${profile.cvssScore}${profile.cvssVersion ? ` (v${profile.cvssVersion})` : ''}` : 'Not Published / N/A'}
              </div>
            </div>

            <div style={{ padding: 11, borderRadius: 10, background: 'rgba(5, 10, 19, 0.88)', border: '1px solid rgba(0, 180, 255, 0.18)' }}>
              <div style={{ fontSize: 11, color: '#92abc9', textTransform: 'uppercase' }}>Exploitation Status</div>
              <div style={{ fontSize: 13, fontWeight: 600, marginTop: 4, color: /confirmed|flagged/i.test(profile.exploitationStatus) ? '#ff3b5c' : '#e2e8f0' }}>
                {profile.exploitationStatus}
              </div>
            </div>

            <div style={{ padding: 11, borderRadius: 10, background: 'rgba(5, 10, 19, 0.88)', border: '1px solid rgba(0, 180, 255, 0.18)' }}>
              <div style={{ fontSize: 11, color: '#92abc9', textTransform: 'uppercase' }}>Published / Added</div>
              <div className="mono" style={{ fontSize: 12.5, marginTop: 4 }}>
                {profile.publishedDate || profile.kevDateAdded || 'Not verified'}
              </div>
            </div>
          </div>

          {profile.affectedProducts?.length > 0 && (
            <div style={{ marginTop: 14 }}>
              <div style={{ fontSize: 12, fontWeight: 700, color: '#92abc9', marginBottom: 6, textTransform: 'uppercase' }}>
                Affected Products ({profile.affectedProducts.length})
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {profile.affectedProducts.slice(0, 10).map((prod, idx) => (
                  <span key={idx} className="pill" style={{ fontSize: 11.5, borderRadius: 8 }}>{prod}</span>
                ))}
              </div>
            </div>
          )}
        </section>

        {/* Explainable Threat Risk Engine */}
        <section className="glass-panel">
          <h3 className="section-title">
            <ShieldAlert size={18} color={color} />
            Explainable Threat Risk Engine
          </h3>

          <div className="risk-gauge-wrap" style={{ marginBottom: 14 }}>
            <div
              className="risk-circle"
              style={{
                background: `conic-gradient(${color} ${pct * 3.6}deg, rgba(255,255,255,0.08) 0deg)`,
                boxShadow: `0 0 24px ${color}33`,
              }}
            >
              <div className="risk-circle-inner">
                <span className="mono" style={{ fontSize: 22, fontWeight: 800, color }}>
                  {risk.insufficientEvidence ? 'N/A' : risk.score}
                </span>
                <span style={{ fontSize: 10, color: '#92abc9' }}>/ 100</span>
              </div>
            </div>

            <div>
              <div style={{ fontWeight: 700, fontSize: 15, color }}>{risk.severity}</div>
              <div style={{ fontSize: 12, color: '#92abc9', marginTop: 2 }}>
                Confidence: <strong>{risk.confidence}</strong>
              </div>
              <div style={{ fontSize: 12.5, color: '#dbeafe', marginTop: 6, lineHeight: 1.45 }}>
                {risk.reasoning}
              </div>
            </div>
          </div>

          {risk.insufficientEvidence ? (
            <div style={{ padding: 12, borderRadius: 10, background: 'rgba(146, 171, 201, 0.1)', border: '1px solid rgba(146, 171, 201, 0.3)', fontSize: 12.5 }}>
              <AlertOctagon size={15} style={{ verticalAlign: 'middle', marginRight: 6 }} />
              Insufficient verified evidence to compute a quantitative risk score. Unknown fields are never scored as confirmed threats.
            </div>
          ) : (
            <div style={{ display: 'grid', gap: 8 }}>
              {(risk.breakdown || []).map((b, i) => (
                <div key={i} style={{ padding: '9px 11px', borderRadius: 9, background: 'rgba(5, 10, 19, 0.85)', border: '1px solid rgba(0, 180, 255, 0.14)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5, fontWeight: 600 }}>
                    <span>{b.factor}</span>
                    <span className="mono" style={{ color: b.points > 0 ? '#00f0ff' : '#5d7491' }}>
                      +{b.points} / {b.maxPoints}
                    </span>
                  </div>
                  <div style={{ fontSize: 11.5, color: '#92abc9', marginTop: 3 }}>{b.evidence}</div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Defensive Action Center */}
      <section className="glass-panel">
        <h3 className="section-title">
          <ShieldCheck size={18} color="#00d9a5" />
          Defensive Action Center
        </h3>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 12 }}>
          {actions.map((act, idx) => (
            <div
              key={idx}
              style={{
                padding: 14,
                borderRadius: 12,
                background: 'rgba(5, 10, 19, 0.9)',
                border: `1px solid ${
                  act.urgency === 'Immediate'
                    ? 'rgba(255, 59, 92, 0.42)'
                    : act.urgency === 'High'
                      ? 'rgba(255, 138, 0, 0.38)'
                      : 'rgba(0, 180, 255, 0.24)'
                }`,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <span className={`sev-badge ${act.urgency === 'Immediate' ? 'sev-critical' : act.urgency === 'High' ? 'sev-high' : 'sev-medium'}`}>
                  {act.urgency}
                </span>
                <CheckSquare size={15} color="#00f0ff" />
              </div>
              <div style={{ fontWeight: 700, fontSize: 13.5, marginBottom: 5 }}>{act.title}</div>
              <div style={{ fontSize: 12.5, color: '#92abc9', lineHeight: 1.5 }}>{act.whyItMatters}</div>
              {act.sourceUrl && (
                <a href={act.sourceUrl} target="_blank" rel="noreferrer" style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: 11.5, marginTop: 8 }}>
                  Reference Guidance <ExternalLink size={11} />
                </a>
              )}
            </div>
          ))}
        </div>
      </section>

      {/* Per-Source Extracted Evidence */}
      <section className="glass-panel">
        <h3 className="section-title">Extracted Evidence by Intelligence Source</h3>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 12 }}>
          {sourceResults.map((src) => {
            const citationUrl = src.resultJson?.source_url || src.requestedUrl;
            return (
              <div key={src.sourceId || src.sourceName} style={{ padding: 14, borderRadius: 12, background: 'rgba(4, 8, 16, 0.92)', border: '1px solid rgba(0, 180, 255, 0.2)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <strong style={{ fontSize: 14 }}>{src.sourceName}</strong>
                  <span className={`sev-badge ${src.ok ? 'sev-low' : 'sev-critical'}`}>
                    {src.ok ? 'Verified' : 'Failed'}
                  </span>
                </div>
                <a href={citationUrl} target="_blank" rel="noreferrer" style={{ fontSize: 12, wordBreak: 'break-all', display: 'inline-flex', alignItems: 'center', gap: 4, marginBottom: 10 }}>
                  {citationUrl} <ExternalLink size={11} />
                </a>
                {src.ok ? (
                  <pre
                    className="mono"
                    style={{
                      margin: 0,
                      padding: 10,
                      borderRadius: 8,
                      background: '#02050b',
                      color: '#cbd5e1',
                      fontSize: 11.5,
                      maxHeight: 210,
                      overflow: 'auto',
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-word',
                    }}
                  >
                    {JSON.stringify(src.resultJson, null, 2)}
                  </pre>
                ) : (
                  <div style={{ fontSize: 12.5, color: '#ff8a8a' }}>{src.error}</div>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
