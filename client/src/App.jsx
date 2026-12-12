import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BellRing,
  CheckCircle2,
  Database,
  History,
  LayoutDashboard,
  Loader2,
  Radar,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import LiveMonitor from './components/LiveMonitor.jsx';
import ThreatResults, { severityClass } from './components/ThreatResults.jsx';
import CorrelationPanel from './components/CorrelationPanel.jsx';
import ThreatReportModal from './components/ThreatReportModal.jsx';
import EarlyWarningPanel from './components/EarlyWarningPanel.jsx';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'investigate', label: 'New Investigation', icon: Radar },
  { id: 'intelligence', label: 'Threat Intelligence', icon: ShieldAlert },
  { id: 'early-warning', label: 'Early Warning', icon: BellRing },
  { id: 'history', label: 'Investigation History', icon: History },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const TARGET_TYPES = [
  { id: 'cve', label: 'CVE ID', placeholder: 'e.g. CVE-2021-44228' },
  { id: 'domain', label: 'Domain', placeholder: 'e.g. example.com' },
  { id: 'url', label: 'URL', placeholder: 'e.g. https://example.com/path' },
  { id: 'ip', label: 'IP Address', placeholder: 'e.g. 93.184.216.34' },
];

export default function App() {
  const [activeNav, setActiveNav] = useState('overview');
  const [health, setHealth] = useState(null);
  const [metrics, setMetrics] = useState({
    totalInvestigations: 0,
    criticalThreats: 0,
    highRiskFindings: 0,
    sourcesAnalysed: 0,
  });
  const [investigations, setInvestigations] = useState([]);
  const [earlyWarning, setEarlyWarning] = useState(null);

  const [targetType, setTargetType] = useState('cve');
  const [targetInput, setTargetInput] = useState('CVE-2021-44228');
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState(null);
  const [activeInvestigation, setActiveInvestigation] = useState(null);
  const [reportOpen, setReportOpen] = useState(false);

  const fetchHealthAndThreats = useCallback(async () => {
    try {
      const [hRes, tRes] = await Promise.all([fetch('/api/health'), fetch('/api/threats')]);
      const hJson = await hRes.json();
      const tJson = await tRes.json();
      if (hJson.ok) setHealth(hJson.data);
      if (tJson.ok) {
        setMetrics(tJson.data.metrics);
        setInvestigations(tJson.data.investigations || []);
        setEarlyWarning(tJson.data.earlyWarning || null);
        setActiveInvestigation((prev) => {
          if (prev) {
            const updated = (tJson.data.investigations || []).find((i) => i.id === prev.id);
            return updated || prev;
          }
          return (tJson.data.investigations || [])[0] || null;
        });
      }
    } catch {
      // Backend may still be booting
    }
  }, []);

  useEffect(() => {
    fetchHealthAndThreats();
  }, [fetchHealthAndThreats]);

  // Poll active running investigation for real-time TinyFish SSE progress
  useEffect(() => {
    if (!activeInvestigation || activeInvestigation.status !== 'running') return;
    const timer = setInterval(async () => {
      try {
        const res = await fetch(`/api/investigation/${activeInvestigation.id}`);
        const json = await res.json();
        if (json.ok) {
          setActiveInvestigation(json.data);
          if (json.data.status !== 'running') {
            fetchHealthAndThreats();
          }
        }
      } catch {
        // Retry on next tick
      }
    }, 800);
    return () => clearInterval(timer);
  }, [activeInvestigation, fetchHealthAndThreats]);

  const startInvestigation = async (overrideTarget, overrideType) => {
    const finalTarget = (overrideTarget ?? targetInput).trim();
    const finalType = overrideType ?? targetType;
    setSubmitError(null);
    if (!finalTarget) {
      setSubmitError('Please enter a CVE ID, domain, URL, or IP address.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch('/api/investigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: finalTarget, type: finalType }),
      });
      const json = await res.json();
      if (!res.ok || !json.ok) {
        setSubmitError(json.error?.message || 'Failed to start investigation.');
        return;
      }
      setActiveInvestigation(json.data);
      setActiveNav('overview');
      fetchHealthAndThreats();
    } catch (err) {
      setSubmitError(err.message || 'Could not reach backend API.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRefreshEarlyWarning = async () => {
    try {
      setEarlyWarning((prev) => ({ ...(prev || {}), status: 'running', error: null }));
      const res = await fetch('/api/early-warning/refresh', { method: 'POST' });
      const json = await res.json();
      if (json.ok) {
        setEarlyWarning(json.data);
      } else {
        setEarlyWarning((prev) => ({
          ...(prev || {}),
          status: 'error',
          error: json.error?.message || 'Early Warning refresh failed.',
        }));
      }
    } catch (err) {
      setEarlyWarning((prev) => ({
        ...(prev || {}),
        status: 'error',
        error: err.message || 'Network error while fetching Early Warning feed.',
      }));
    }
  };

  const currentTypeCfg = TARGET_TYPES.find((t) => t.id === targetType) || TARGET_TYPES[0];
  const tinyfishReady = Boolean(health?.tinyfishConfigured);

  return (
    <div className="app-shell">
      {/* Sidebar */}
      <aside className="sidebar no-print">
        <div className="brand-box">
          <div className="shield-emblem">
            <div className="shield-ring-outer" />
            <div className="shield-ring" />
            <Shield size={20} color="#00f0ff" />
          </div>
          <div>
            <div className="brand-title">CYBERSENTINEL X</div>
            <div className="brand-sub">Threat Intel SOC</div>
          </div>
        </div>

        <nav className="nav-list">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                className={`nav-btn ${activeNav === item.id ? 'active' : ''}`}
                onClick={() => setActiveNav(item.id)}
              >
                <span className="nav-left">
                  <Icon size={16} />
                  <span>{item.label}</span>
                </span>
                {item.id === 'history' && investigations.length > 0 && (
                  <span className="nav-badge">{investigations.length}</span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 600, color: '#00f0ff' }}>
            <Sparkles size={14} /> TinyFish Autonomous Engine
          </div>
          <div style={{ color: '#92abc9', marginTop: 6, lineHeight: 1.45 }}>
            Live browser-based evidence gathering from NVD, CISA KEV, OWASP & URLhaus.
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="main-area">
        {/* Top Header */}
        <header className="top-header no-print">
          <div className="header-title-row">
            <div>
              <h1 className="header-h1">CYBERSENTINEL X</h1>
              <p className="header-tagline">Autonomous Cyber Threat Intelligence & Early Warning System</p>
            </div>
          </div>

          <div className="status-pills">
            {health ? (
              <span className={`pill ${tinyfishReady ? 'pill-ok' : 'pill-warn'}`}>
                {tinyfishReady ? <span className="dot-live" /> : <AlertTriangle size={14} />}
                {tinyfishReady ? 'TinyFish Live API Ready' : 'TinyFish API Key Missing'}
              </span>
            ) : (
              <span className="pill pill-warn">Connecting to Backend...</span>
            )}
            <span className="pill" style={{ color: '#00f0ff' }}>
              <Database size={13} /> Session Data: LIVE
            </span>
          </div>
        </header>

        {/* Missing Credentials Alert */}
        {health && !tinyfishReady && (
          <div className="glass-panel" style={{ borderColor: 'rgba(245, 184, 0, 0.5)', background: 'rgba(245, 184, 0, 0.08)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontWeight: 700, color: '#f5b800' }}>
              <AlertTriangle size={18} /> TinyFish API Key Not Configured
            </div>
            <p style={{ margin: '6px 0 0', fontSize: 13.5, color: '#fde68a' }}>
              CyberSentinel X never fakes live research. Add <code className="mono">TINYFISH_API_KEY=...</code> to the project <code className="mono">.env</code> file and restart the backend server to enable live investigations.
            </p>
          </div>
        )}

        {/* Four Summary Cards (Overview & New Investigation) */}
        {(activeNav === 'overview' || activeNav === 'investigate') && (
          <section className="stats-grid no-print">
            <div className="stat-card">
              <div className="stat-label">Total Investigations</div>
              <div className="stat-value">{metrics.totalInvestigations}</div>
              <div className="stat-sub">Live session runs stored</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Critical Threats</div>
              <div className="stat-value" style={{ color: metrics.criticalThreats > 0 ? '#ff3b5c' : '#eef6ff' }}>
                {metrics.criticalThreats}
              </div>
              <div className="stat-sub">Score 80–100 verified</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">High-Risk Findings</div>
              <div className="stat-value" style={{ color: metrics.highRiskFindings > 0 ? '#f5b800' : '#eef6ff' }}>
                {metrics.highRiskFindings}
              </div>
              <div className="stat-sub">Critical + High severity</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Sources Analysed</div>
              <div className="stat-value" style={{ color: '#00f0ff' }}>{metrics.sourcesAnalysed}</div>
              <div className="stat-sub">Live TinyFish extractions</div>
            </div>
          </section>
        )}

        {/* Investigation Workspace */}
        {(activeNav === 'overview' || activeNav === 'investigate') && (
          <section className="hero-investigate no-print">
            <div className="radar-orbit" />
            <div style={{ fontSize: 12, color: '#00f0ff', fontWeight: 700, letterSpacing: '0.09em', textTransform: 'uppercase' }}>
              Autonomous Passive Reconnaissance
            </div>
            <h2 style={{ margin: '6px 0 14px', fontSize: 21, fontWeight: 700 }}>
              Investigate a Cyber Threat
            </h2>

            <div className="type-tabs">
              {TARGET_TYPES.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  className={`type-tab ${targetType === t.id ? 'active' : ''}`}
                  onClick={() => setTargetType(t.id)}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <form
              className="search-row"
              onSubmit={(e) => {
                e.preventDefault();
                startInvestigation();
              }}
            >
              <input
                className="target-input"
                value={targetInput}
                onChange={(e) => setTargetInput(e.target.value)}
                placeholder={currentTypeCfg.placeholder}
                aria-label="Threat Target Input"
              />
              <button
                type="submit"
                className="btn-primary"
                disabled={submitting || activeInvestigation?.status === 'running' || !tinyfishReady}
              >
                {submitting || activeInvestigation?.status === 'running' ? (
                  <>
                    <Loader2 size={17} className="spin" /> Investigating Live...
                  </>
                ) : (
                  <>
                    <Search size={17} /> Investigate Threat
                  </>
                )}
              </button>
            </form>

            {submitError && (
              <div style={{ marginTop: 10, padding: '10px 12px', borderRadius: 10, background: 'rgba(255, 59, 92, 0.14)', border: '1px solid rgba(255, 59, 92, 0.4)', color: '#fecaca', fontSize: 13 }}>
                {submitError}
              </div>
            )}

            <div className="quick-chips">
              <span style={{ fontSize: 12, color: '#92abc9' }}>Primary Demo Target (Live TinyFish):</span>
              <button
                type="button"
                className="chip-btn"
                onClick={() => {
                  setTargetType('cve');
                  setTargetInput('CVE-2021-44228');
                }}
              >
                CVE-2021-44228 (Log4Shell)
              </button>
              <button
                type="button"
                className="chip-btn"
                onClick={() => {
                  setTargetType('cve');
                  setTargetInput('CVE-2024-3094');
                }}
              >
                CVE-2024-3094 (XZ Utils)
              </button>
              <button
                type="button"
                className="chip-btn"
                onClick={() => {
                  setTargetType('domain');
                  setTargetInput('example.com');
                }}
              >
                example.com (Passive IOC)
              </button>
            </div>
          </section>
        )}

        {/* Live Investigation Monitor + Results + Correlation */}
        {(activeNav === 'overview' || activeNav === 'investigate' || activeNav === 'intelligence') && activeInvestigation && (
          <>
            <LiveMonitor investigation={activeInvestigation} />
            <ThreatResults
              investigation={activeInvestigation}
              onOpenReport={() => setReportOpen(true)}
            />
            <CorrelationPanel correlation={activeInvestigation.correlation} />
          </>
        )}

        {activeNav === 'intelligence' && !activeInvestigation && (
          <div className="glass-panel">
            <h3 className="section-title">Threat Intelligence Workspace</h3>
            <p style={{ color: '#92abc9', fontSize: 13.5, margin: 0 }}>
              No active investigation selected yet. Launch a live investigation (such as <span className="mono">CVE-2021-44228</span>) from the Overview or New Investigation tab.
            </p>
          </div>
        )}

        {/* Early Warning View */}
        {(activeNav === 'overview' || activeNav === 'early-warning') && (
          <EarlyWarningPanel
            earlyWarning={earlyWarning}
            onRefresh={handleRefreshEarlyWarning}
            tinyfishConfigured={tinyfishReady}
            onInvestigateCve={(cve) => {
              setTargetType('cve');
              setTargetInput(cve);
              startInvestigation(cve, 'cve');
            }}
          />
        )}

        {/* Investigation History View */}
        {activeNav === 'history' && (
          <section className="glass-panel">
            <h3 className="section-title">
              <History size={18} color="#00f0ff" />
              Investigation History ({investigations.length})
            </h3>
            {investigations.length === 0 ? (
              <p style={{ color: '#92abc9', fontSize: 13.5 }}>No live investigations recorded in this session yet.</p>
            ) : (
              <div style={{ display: 'grid', gap: 10 }}>
                {investigations.map((inv) => (
                  <div
                    key={inv.id}
                    style={{
                      padding: 14,
                      borderRadius: 12,
                      background: 'rgba(5, 10, 19, 0.9)',
                      border: '1px solid rgba(0, 180, 255, 0.2)',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      flexWrap: 'wrap',
                      gap: 10,
                    }}
                  >
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span className="mono" style={{ fontWeight: 700, fontSize: 15 }}>{inv.target}</span>
                        <span className="pill" style={{ fontSize: 11 }}>{inv.type.toUpperCase()}</span>
                        {inv.risk && (
                          <span className={`sev-badge ${severityClass(inv.risk.severity)}`}>
                            {inv.risk.severity}{inv.risk.score !== null ? ` (${inv.risk.score})` : ''}
                          </span>
                        )}
                      </div>
                      <div style={{ fontSize: 12, color: '#92abc9', marginTop: 4 }}>
                        {new Date(inv.createdAt).toLocaleString()} · Status: {inv.status}
                      </div>
                    </div>

                    <button
                      className="btn-secondary"
                      onClick={() => {
                        setActiveInvestigation(inv);
                        setActiveNav('intelligence');
                      }}
                    >
                      Open Analysis →
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Settings View */}
        {activeNav === 'settings' && (
          <section className="glass-panel">
            <h3 className="section-title">
              <Settings size={18} color="#00f0ff" />
              Backend & TinyFish Configuration
            </h3>
            <div style={{ display: 'grid', gap: 12, fontSize: 13.5 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <CheckCircle2 size={16} color={tinyfishReady ? '#00d9a5' : '#f5b800'} />
                <span>
                  TinyFish API Key Status: <strong>{tinyfishReady ? 'Configured on Backend (.env)' : 'Not Configured'}</strong>
                </span>
              </div>
              <div>
                TinyFish SSE Endpoint: <code className="mono">{health?.tinyfishEndpoint || 'https://agent.tinyfish.ai/v1/automation/run-sse'}</code>
              </div>
              <div>
                Optional LLM Synthesis: <code className="mono">{health?.llmConfigured ? 'Enabled' : 'Deterministic Evidence Engine (Zero-Hallucination Mode)'}</code>
              </div>
              <div style={{ padding: 12, borderRadius: 10, background: 'rgba(5, 10, 19, 0.9)', border: '1px solid rgba(0, 180, 255, 0.2)', fontSize: 12.5, color: '#92abc9' }}>
                API keys are read strictly on the backend via <code className="mono">process.env.TINYFISH_API_KEY</code> (loaded from <code className="mono">.env</code>) and are never exposed to browser clients.
              </div>
            </div>
          </section>
        )}
      </main>

      {reportOpen && (
        <ThreatReportModal
          investigation={activeInvestigation}
          onClose={() => setReportOpen(false)}
        />
      )}
    </div>
  );
}
