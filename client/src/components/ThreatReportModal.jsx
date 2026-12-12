import { Download, ExternalLink, Printer, X } from 'lucide-react';

export default function ThreatReportModal({ investigation, onClose }) {
  if (!investigation) return null;

  const { target, type, createdAt, completedAt, risk, correlation, actions = [], executiveSummary, sourceResults = [], isDemo } = investigation;
  const profile = correlation?.extractedProfile || {};

  const downloadMarkdown = () => {
    const lines = [
      `# CyberSentinel X — Threat Intelligence Report`,
      `**Target:** ${target} (${type.toUpperCase()})`,
      `**Timestamp:** ${completedAt || createdAt}`,
      `**Overall Risk:** ${risk?.insufficientEvidence ? 'Insufficient Evidence' : `${risk?.score}/100 (${risk?.severity})`}`,
      ``,
      `## 1. Investigation Summary`,
      executiveSummary || risk?.reasoning || '',
      ``,
      `## 2. Target Information`,
      `- Identifier: ${target}`,
      `- Type: ${type.toUpperCase()}`,
      `- Exploitation Status: ${profile.exploitationStatus || 'Unknown'}`,
      `- CVSS: ${profile.cvssScore ?? 'Not published'}`,
      ``,
      `## 3. Overall Risk Score & Reasoning`,
      risk?.reasoning || '',
      ...(risk?.breakdown || []).map((b) => `- **${b.factor}**: +${b.points}/${b.maxPoints} — ${b.evidence}`),
      ``,
      `## 4. Vulnerability Details`,
      profile.description || 'No description extracted.',
      ``,
      `## 5. Correlated Evidence`,
      ...(correlation?.crossSourceMatches || []).map((m) => `- **${m.title}**: ${m.significance}`),
      ...(correlation?.confirmedFacts || []).map((f) => `- ${f.fact} (${f.sourceName}: ${f.sourceUrl})`),
      ``,
      `## 6. Sources & Links`,
      ...sourceResults.map((s) => `- ${s.sourceName}: ${s.resultJson?.source_url || s.requestedUrl} [${s.ok ? 'Verified' : 'Failed'}]`),
      ``,
      `## 7. Affected Systems`,
      ...(profile.affectedProducts?.length ? profile.affectedProducts.map((p) => `- ${p}`) : ['- Not documented in extracted sources.']),
      ``,
      `## 8. Defensive Recommendations`,
      ...actions.map((a) => `- [${a.urgency}] **${a.title}** — ${a.whyItMatters}`),
      ``,
      `## 9. Limitations & Unknown Information`,
      ...(correlation?.missingInfo?.length ? correlation.missingInfo.map((m) => `- ${m}`) : ['- No critical gaps recorded.']),
      ``,
      `## 10. Investigation Timestamp`,
      `Completed at: ${completedAt || createdAt}`,
    ];

    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `CyberSentinelX-${target.replace(/[^a-zA-Z0-9._-]/g, '_')}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="no-print" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 18, gap: 10, flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', gap: 10 }}>
            <button className="btn-primary" onClick={() => window.print()}>
              <Printer size={15} /> Print / Save as PDF
            </button>
            <button className="btn-secondary" onClick={downloadMarkdown}>
              <Download size={15} /> Export Markdown
            </button>
          </div>
          <button className="btn-secondary" onClick={onClose}>
            <X size={15} /> Close
          </button>
        </div>

        <div style={{ borderBottom: '1px solid rgba(0, 180, 255, 0.25)', paddingBottom: 14, marginBottom: 18 }}>
          <div style={{ fontFamily: 'var(--font-display)', fontSize: 19, fontWeight: 800, letterSpacing: '0.06em' }}>
            CYBERSENTINEL X — THREAT INTELLIGENCE REPORT
          </div>
          <div style={{ fontSize: 12.5, color: '#92abc9', marginTop: 4 }}>
            Autonomous Cyber Threat Intelligence & Early Warning System {isDemo ? '· [DEMO DATA]' : '· [LIVE TINYFISH RESEARCH]'}
          </div>
        </div>

        <div style={{ display: 'grid', gap: 16, fontSize: 13.5, lineHeight: 1.55 }}>
          <div>
            <strong>1. Investigation Summary</strong>
            <p style={{ margin: '6px 0 0' }}>{executiveSummary || risk?.reasoning}</p>
          </div>

          <div>
            <strong>2. Target Information</strong>
            <p style={{ margin: '6px 0 0' }}>
              Identifier: <span className="mono">{target}</span> · Type: {type.toUpperCase()} · Exploitation Status: {profile.exploitationStatus || 'Unknown'} · CVSS: {profile.cvssScore ?? 'Not Published'}
            </p>
          </div>

          <div>
            <strong>3. Overall Risk Score & Reasoning</strong>
            <p style={{ margin: '6px 0 4px' }}>
              {risk?.insufficientEvidence ? 'Insufficient Evidence (Score withheld)' : `${risk?.score}/100 (${risk?.severity})`} — {risk?.reasoning}
            </p>
            <ul style={{ margin: 0, paddingLeft: 18 }}>
              {(risk?.breakdown || []).map((b, i) => (
                <li key={i}>{b.factor}: +{b.points}/{b.maxPoints} ({b.evidence})</li>
              ))}
            </ul>
          </div>

          <div>
            <strong>4. Vulnerability / Threat Details</strong>
            <p style={{ margin: '6px 0 0' }}>{profile.description || 'No full vulnerability description extracted.'}</p>
          </div>

          <div>
            <strong>5. Correlated Evidence</strong>
            <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
              {(correlation?.crossSourceMatches || []).map((m, i) => (
                <li key={`m-${i}`}><strong>{m.title}:</strong> {m.significance}</li>
              ))}
              {(correlation?.confirmedFacts || []).map((f, i) => (
                <li key={`f-${i}`}>{f.fact} ({f.sourceName})</li>
              ))}
            </ul>
          </div>

          <div>
            <strong>6. Sources & Clickable Links</strong>
            <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
              {sourceResults.map((s) => {
                const url = s.resultJson?.source_url || s.requestedUrl;
                return (
                  <li key={s.sourceName}>
                    {s.sourceName} [{s.ok ? 'Verified' : 'Failed'}]:{' '}
                    <a href={url} target="_blank" rel="noreferrer">
                      {url} <ExternalLink size={11} />
                    </a>
                  </li>
                );
              })}
            </ul>
          </div>

          <div>
            <strong>7. Affected Systems</strong>
            <p style={{ margin: '6px 0 0' }}>
              {profile.affectedProducts?.length ? profile.affectedProducts.join(', ') : 'No affected systems list was documented in extracted sources.'}
            </p>
          </div>

          <div>
            <strong>8. Defensive Recommendations</strong>
            <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
              {actions.map((a, i) => (
                <li key={i}><strong>[{a.urgency}] {a.title}:</strong> {a.whyItMatters}</li>
              ))}
            </ul>
          </div>

          <div>
            <strong>9. Limitations & Unknown Information</strong>
            <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
              {(correlation?.missingInfo?.length ? correlation.missingInfo : ['No critical gaps reported.']).map((m, i) => (
                <li key={i}>{m}</li>
              ))}
            </ul>
          </div>

          <div>
            <strong>10. Investigation Timestamp</strong>
            <p className="mono" style={{ margin: '6px 0 0', fontSize: 12.5 }}>
              Started: {new Date(createdAt).toLocaleString()} · Completed: {completedAt ? new Date(completedAt).toLocaleString() : 'In progress'}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
