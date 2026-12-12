import { BellRing, ExternalLink, Loader2, RefreshCw } from 'lucide-react';

export default function EarlyWarningPanel({ earlyWarning, onRefresh, onInvestigateCve, tinyfishConfigured }) {
  const isRunning = earlyWarning?.status === 'running';
  const advisories = earlyWarning?.advisories || [];

  return (
    <section className="glass-panel">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14, flexWrap: 'wrap', gap: 10 }}>
        <div>
          <h3 className="section-title" style={{ margin: 0 }}>
            <BellRing size={18} color="#f5b800" />
            Early Warning — Live CISA KEV Feed
          </h3>
          <div style={{ fontSize: 12, color: '#92abc9', marginTop: 4 }}>
            {earlyWarning?.researchedAt
              ? `Live TinyFish research completed: ${new Date(earlyWarning.researchedAt).toLocaleString()}`
              : 'Not yet scanned in this session. Click Fetch Live Advisories to run TinyFish against CISA KEV.'}
          </div>
        </div>

        <button
          className="btn-gold"
          onClick={onRefresh}
          disabled={isRunning || !tinyfishConfigured}
        >
          {isRunning ? <Loader2 size={15} className="spin" /> : <RefreshCw size={15} />}
          {isRunning ? 'Scanning CISA KEV...' : 'Fetch Live Advisories'}
        </button>
      </div>

      {earlyWarning?.error && (
        <div style={{ padding: 12, borderRadius: 10, background: 'rgba(255, 59, 92, 0.12)', border: '1px solid rgba(255, 59, 92, 0.35)', fontSize: 12.5, marginBottom: 12 }}>
          {earlyWarning.error}
        </div>
      )}

      {advisories.length === 0 ? (
        <div style={{ padding: 18, borderRadius: 12, background: 'rgba(5, 10, 19, 0.85)', border: '1px dashed rgba(0, 180, 255, 0.25)', fontSize: 13, color: '#92abc9' }}>
          No live Early Warning advisories cached yet. CyberSentinel X never displays fabricated advisories—trigger a live TinyFish scan above to populate real CISA KEV entries.
        </div>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))', gap: 12 }}>
          {advisories.map((adv, i) => (
            <div key={`${adv.cve_id}-${i}`} style={{ padding: 14, borderRadius: 12, background: 'rgba(5, 10, 19, 0.9)', border: '1px solid rgba(245, 184, 0, 0.28)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                <span className="mono" style={{ fontWeight: 700, color: '#00f0ff', fontSize: 14 }}>{adv.cve_id}</span>
                {adv.date_added && (
                  <span className="mono" style={{ fontSize: 11, color: '#f5b800' }}>Added {adv.date_added}</span>
                )}
              </div>
              <div style={{ fontWeight: 600, fontSize: 13, marginTop: 6 }}>
                {[adv.vendor_project, adv.product].filter(Boolean).join(' — ') || adv.vulnerability_name}
              </div>
              {adv.required_action && (
                <div style={{ fontSize: 12, color: '#92abc9', marginTop: 5, lineHeight: 1.45 }}>
                  {adv.required_action}
                </div>
              )}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 10, gap: 8 }}>
                <a href={adv.source_url || earlyWarning.sourceUrl} target="_blank" rel="noreferrer" style={{ fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                  CISA Source <ExternalLink size={11} />
                </a>
                <button className="chip-btn" onClick={() => onInvestigateCve(adv.cve_id)}>
                  Investigate CVE →
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
