import { AlertTriangle, CheckCircle2, Clock, ExternalLink, GitBranch, HelpCircle, ShieldCheck } from 'lucide-react';

export default function CorrelationPanel({ correlation }) {
  if (!correlation) return null;

  const {
    confirmedFacts = [],
    crossSourceMatches = [],
    conflictingInfo = [],
    missingInfo = [],
    evidenceFreshness,
    sourceReliability = [],
    graph,
  } = correlation;

  const sourceNodes = (graph?.nodes || []).filter((n) => n.kind === 'source-ok' || n.kind === 'source-fail');

  return (
    <section className="glass-panel">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16, flexWrap: 'wrap', gap: 10 }}>
        <h3 className="section-title" style={{ margin: 0 }}>
          <GitBranch size={18} color="#f5b800" />
          Evidence Correlation Engine
        </h3>
        <span className="pill" style={{ borderColor: 'rgba(245, 184, 0, 0.4)', color: '#f5b800' }}>
          {crossSourceMatches.length} Cross-Source Match(es) · {confirmedFacts.length} Verified Fact(s)
        </span>
      </div>

      {/* Lightweight Visual Source Relationship Flow */}
      <div
        style={{
          padding: 16,
          borderRadius: 12,
          background: 'rgba(3, 7, 15, 0.9)',
          border: '1px solid rgba(0, 180, 255, 0.2)',
          marginBottom: 18,
          display: 'grid',
          gridTemplateColumns: 'minmax(150px, 0.9fr) auto minmax(220px, 1.4fr) auto minmax(170px, 0.9fr)',
          alignItems: 'center',
          gap: 12,
          overflowX: 'auto',
        }}
      >
        <div
          style={{
            padding: '14px 12px',
            borderRadius: 12,
            border: '1px solid rgba(0, 240, 255, 0.5)',
            background: 'rgba(0, 153, 255, 0.12)',
            textAlign: 'center',
          }}
        >
          <div style={{ fontSize: 10.5, textTransform: 'uppercase', color: '#00f0ff', letterSpacing: '0.08em' }}>
            Target Indicator
          </div>
          <div className="mono" style={{ fontWeight: 700, fontSize: 14, marginTop: 4, wordBreak: 'break-all' }}>
            {graph?.nodes?.[0]?.label}
          </div>
        </div>

        <div style={{ color: '#00f0ff', fontFamily: 'var(--font-mono)', fontSize: 13 }}>━━▶</div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {sourceNodes.map((node) => (
            <div
              key={node.id}
              style={{
                padding: '8px 12px',
                borderRadius: 10,
                border: `1px solid ${node.kind === 'source-ok' ? 'rgba(0, 217, 165, 0.45)' : 'rgba(255, 59, 92, 0.4)'}`,
                background: node.kind === 'source-ok' ? 'rgba(0, 217, 165, 0.08)' : 'rgba(255, 59, 92, 0.08)',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 8,
              }}
            >
              <span style={{ fontSize: 12.5, fontWeight: 600 }}>{node.label}</span>
              <span style={{ fontSize: 11, color: node.kind === 'source-ok' ? '#00d9a5' : '#ff6b81' }}>
                {node.sublabel}
              </span>
            </div>
          ))}
        </div>

        <div style={{ color: '#f5b800', fontFamily: 'var(--font-mono)', fontSize: 13 }}>━━▶</div>

        <div
          style={{
            padding: '14px 12px',
            borderRadius: 12,
            border: '1px solid rgba(245, 184, 0, 0.5)',
            background: 'rgba(245, 184, 0, 0.1)',
            textAlign: 'center',
          }}
        >
          <div style={{ fontSize: 10.5, textTransform: 'uppercase', color: '#f5b800', letterSpacing: '0.08em' }}>
            Correlated Intel
          </div>
          <div style={{ fontWeight: 700, fontSize: 13, marginTop: 4 }}>
            {graph?.nodes?.find((n) => n.id === 'correlation')?.sublabel}
          </div>
        </div>
      </div>

      {/* Cross-Source Matches */}
      {crossSourceMatches.length > 0 && (
        <div style={{ marginBottom: 16 }}>
          <div style={{ fontSize: 12.5, fontWeight: 700, color: '#f5b800', marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.06em' }}>
            Why Combined Evidence Matters (Cross-Source Links)
          </div>
          <div style={{ display: 'grid', gap: 10 }}>
            {crossSourceMatches.map((m, idx) => (
              <div
                key={idx}
                style={{
                  padding: 13,
                  borderRadius: 10,
                  background: 'rgba(245, 184, 0, 0.07)',
                  border: '1px solid rgba(245, 184, 0, 0.3)',
                }}
              >
                <div style={{ fontWeight: 700, fontSize: 13.5, color: '#fde68a' }}>{m.title}</div>
                <div style={{ fontSize: 13, color: '#e2e8f0', marginTop: 4, lineHeight: 1.5 }}>{m.significance}</div>
                <div style={{ display: 'flex', gap: 12, marginTop: 8, flexWrap: 'wrap' }}>
                  {m.sources.map((s) => (
                    <a key={s.name} href={s.url} target="_blank" rel="noreferrer" style={{ fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                      {s.name} <ExternalLink size={11} />
                    </a>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="equal-two-col">
        {/* Confirmed Facts */}
        <div style={{ padding: 14, borderRadius: 12, background: 'rgba(6, 12, 22, 0.85)', border: '1px solid rgba(0, 217, 165, 0.25)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 700, fontSize: 13.5, color: '#00d9a5', marginBottom: 10 }}>
            <CheckCircle2 size={16} /> Confirmed Facts ({confirmedFacts.length})
          </div>
          {confirmedFacts.length === 0 ? (
            <div style={{ fontSize: 12.5, color: '#5d7491' }}>No facts verified yet.</div>
          ) : (
            <div style={{ display: 'grid', gap: 10 }}>
              {confirmedFacts.map((item, i) => (
                <div key={i} style={{ borderBottom: '1px solid rgba(255,255,255,0.06)', paddingBottom: 8 }}>
                  <div style={{ fontSize: 13, fontWeight: 600 }}>{item.fact}</div>
                  {item.detail && <div style={{ fontSize: 12, color: '#92abc9', marginTop: 3 }}>{item.detail}</div>}
                  <a href={item.sourceUrl} target="_blank" rel="noreferrer" style={{ fontSize: 11.5, display: 'inline-flex', alignItems: 'center', gap: 4, marginTop: 4 }}>
                    {item.sourceName} <ExternalLink size={11} />
                  </a>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Conflicts, Missing Info, Freshness & Reliability */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ padding: 14, borderRadius: 12, background: 'rgba(6, 12, 22, 0.85)', border: '1px solid rgba(255, 138, 0, 0.25)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 700, fontSize: 13.5, color: '#ff8a00', marginBottom: 8 }}>
              <AlertTriangle size={16} /> Conflicting Information ({conflictingInfo.length})
            </div>
            {conflictingInfo.length === 0 ? (
              <div style={{ fontSize: 12.5, color: '#92abc9' }}>No contradictions detected across verified sources.</div>
            ) : (
              conflictingInfo.map((c, i) => (
                <div key={i} style={{ fontSize: 12.5, marginBottom: 6 }}>
                  <strong style={{ color: '#fed7aa' }}>{c.title}:</strong> {c.detail}
                </div>
              ))
            )}
          </div>

          <div style={{ padding: 14, borderRadius: 12, background: 'rgba(6, 12, 22, 0.85)', border: '1px solid rgba(146, 171, 201, 0.25)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 700, fontSize: 13.5, color: '#92abc9', marginBottom: 8 }}>
              <HelpCircle size={16} /> Missing / Unverified Information ({missingInfo.length})
            </div>
            {missingInfo.length === 0 ? (
              <div style={{ fontSize: 12.5, color: '#00d9a5' }}>All planned evidence fields were successfully verified.</div>
            ) : (
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, color: '#92abc9', display: 'grid', gap: 4 }}>
                {missingInfo.map((m, i) => (
                  <li key={i}>{m}</li>
                ))}
              </ul>
            )}
          </div>

          <div style={{ padding: 14, borderRadius: 12, background: 'rgba(6, 12, 22, 0.85)', border: '1px solid rgba(0, 180, 255, 0.22)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 700, fontSize: 13.5, color: '#00f0ff', marginBottom: 8 }}>
              <Clock size={16} /> Evidence Freshness & Source Reliability
            </div>
            <div style={{ fontSize: 12, color: '#dbeafe', marginBottom: 8 }}>
              {evidenceFreshness?.freshnessLabel} · Checked {evidenceFreshness?.researchedAt ? new Date(evidenceFreshness.researchedAt).toLocaleString() : 'N/A'}
            </div>
            <div style={{ display: 'grid', gap: 6 }}>
              {sourceReliability.map((s) => (
                <div key={s.sourceName} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, gap: 8 }}>
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                    <ShieldCheck size={13} color={s.status === 'verified' ? '#00d9a5' : '#ff6b81'} />
                    {s.sourceName}
                  </span>
                  <span style={{ color: '#92abc9' }}>{s.reliability}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
