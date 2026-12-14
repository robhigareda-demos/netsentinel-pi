import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { api, connectLiveSocket } from './api';

function formatTime(epochSec) {
  if (!epochSec) return '--:--:--';
  return new Date(epochSec * 1000).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function ShieldIcon() {
  return (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path d="M9 12L11 14L15.5 9.5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function ThemeIcon({ isDark }) {
  if (isDark) {
    return (
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <circle cx="12" cy="12" r="4.5" stroke="currentColor" strokeWidth="2" />
        <path
          d="M12 2V4.5M12 19.5V22M4.93 4.93L6.7 6.7M17.3 17.3L19.07 19.07M2 12H4.5M19.5 12H22M4.93 19.07L6.7 17.3M17.3 6.7L19.07 4.93"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
        />
      </svg>
    );
  }
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export default function App() {
  const [theme, setTheme] = useState(() => {
    const saved = window.localStorage.getItem('netsentinel_theme');
    return saved === 'dark' ? 'dark' : 'light';
  });
  const [wsConnected, setWsConnected] = useState(false);
  const [overview, setOverview] = useState(null);
  const [threats, setThreats] = useState([]);
  const [devices, setDevices] = useState([]);
  const [filterMode, setFilterMode] = useState('all');
  const [deviceFilterIp, setDeviceFilterIp] = useState('');
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [intelData, setIntelData] = useState(null);
  const [intelLoading, setIntelLoading] = useState(false);
  const [geminiResult, setGeminiResult] = useState(null);
  const [geminiLoading, setGeminiLoading] = useState(false);
  const [busyAction, setBusyAction] = useState(false);
  const [toast, setToast] = useState('');
  const [clock, setClock] = useState(() =>
    new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  );

  const showToast = useCallback((msg) => {
    setToast(msg);
    window.setTimeout(() => setToast(''), 3400);
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    root.classList.remove('theme-light', 'theme-dark');
    root.classList.add(theme === 'dark' ? 'theme-dark' : 'theme-light');
    window.localStorage.setItem('netsentinel_theme', theme);
  }, [theme]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setClock(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
    }, 15000);
    return () => window.clearInterval(timer);
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [ov, th, dv] = await Promise.all([
        api.getOverview(),
        api.getThreats({ limit: 120 }),
        api.getDevices(),
      ]);
      setOverview(ov);
      setThreats(th.threats || []);
      setDevices(dv.devices || []);
    } catch (err) {
      showToast(`Sync error: ${err.message}`);
    }
  }, [showToast]);

  useEffect(() => {
    refreshAll();
    const poll = window.setInterval(refreshAll, 20000);
    const disconnect = connectLiveSocket(
      (msg) => {
        if (msg.type === 'threat' && msg.payload) {
          setThreats((prev) => {
            const exists = prev.some((t) => t.id === msg.payload.id);
            return exists ? prev : [msg.payload, ...prev].slice(0, 150);
          });
        } else if (msg.type === 'threat_updated' && msg.payload) {
          setThreats((prev) =>
            prev.map((t) => (t.id === msg.payload.id ? msg.payload : t))
          );
          setSelectedThreat((cur) =>
            cur && cur.id === msg.payload.id ? msg.payload : cur
          );
        } else if (msg.type === 'summary' && msg.payload) {
          setOverview((cur) => (cur ? { ...cur, summary: msg.payload } : cur));
        } else if (msg.type === 'devices' && msg.payload) {
          setDevices(msg.payload.devices || []);
        } else if (msg.type === 'device_updated' && msg.payload) {
          setDevices((prev) =>
            prev.map((d) => (d.mac === msg.payload.mac ? msg.payload : d))
          );
          setSelectedDevice((cur) =>
            cur && cur.mac === msg.payload.mac ? msg.payload : cur
          );
        } else if (msg.type === 'protection' && msg.payload) {
          setOverview((cur) =>
            cur
              ? {
                  ...cur,
                  adguard: {
                    ...cur.adguard,
                    protection_enabled: Boolean(msg.payload.enabled),
                  },
                }
              : cur
          );
        }
      },
      setWsConnected
    );
    return () => {
      window.clearInterval(poll);
      disconnect();
    };
  }, [refreshAll]);

  const openThreatInspector = useCallback(async (threat) => {
    setSelectedDevice(null);
    setSelectedThreat(threat);
    setIntelData(null);
    setGeminiResult(null);
    setIntelLoading(true);
    try {
      const res = await api.getThreatIntel(threat.id);
      setIntelData(res.intel || null);
    } catch {
      setIntelData(null);
    } finally {
      setIntelLoading(false);
    }
  }, []);

  const handleExplainGemini = async () => {
    if (!selectedThreat) return;
    setGeminiLoading(true);
    try {
      const res = await api.explainThreat(selectedThreat.id);
      setGeminiResult(res.explanation || null);
    } catch (err) {
      showToast(`AI triage failed: ${err.message}`);
    } finally {
      setGeminiLoading(false);
    }
  };

  const handleProtectionToggle = async () => {
    const currentlyEnabled = Boolean(overview?.adguard?.protection_enabled);
    setBusyAction(true);
    try {
      await api.toggleProtection(!currentlyEnabled, 5);
      showToast(
        currentlyEnabled
          ? 'DNS Shield paused for 5 minutes'
          : 'DNS Shield re-enabled'
      );
      await refreshAll();
    } catch (err) {
      showToast(`Could not toggle shield: ${err.message}`);
    } finally {
      setBusyAction(false);
    }
  };

  const handleThreatAction = async (kind) => {
    if (!selectedThreat) return;
    setBusyAction(true);
    try {
      if (kind === 'block') {
        await api.blockDomain(selectedThreat.target, selectedThreat.id);
        showToast(`Permanently blocked ${selectedThreat.target}`);
      } else if (kind === 'allow') {
        await api.allowDomain(selectedThreat.target, selectedThreat.id);
        showToast(`Allowlisted ${selectedThreat.target}`);
      } else if (kind === 'ack') {
        await api.acknowledgeThreat(selectedThreat.id, true);
        showToast('Alert acknowledged');
      } else if (kind === 'quarantine') {
        const dev = devices.find(
          (d) =>
            (selectedThreat.device_mac && d.mac === selectedThreat.device_mac) ||
            d.ip === selectedThreat.device_ip
        );
        if (!dev) {
          showToast('Device MAC not in ARP table yet');
        } else {
          await api.updateDevice(dev.mac, { quarantined: true });
          showToast(`Quarantined ${dev.hostname || dev.ip} DNS`);
        }
      }
      await refreshAll();
    } catch (err) {
      showToast(`Action failed: ${err.message}`);
    } finally {
      setBusyAction(false);
    }
  };

  const handleDeviceAction = async (device, patch, label) => {
    setBusyAction(true);
    try {
      await api.updateDevice(device.mac, patch);
      showToast(label);
      await refreshAll();
    } catch (err) {
      showToast(`Device update failed: ${err.message}`);
    } finally {
      setBusyAction(false);
    }
  };

  const filteredThreats = useMemo(() => {
    return threats.filter((t) => {
      if (deviceFilterIp && t.device_ip !== deviceFilterIp) return false;
      if (filterMode === 'critical') return t.severity === 'CRITICAL' || t.source === 'canary';
      if (filterMode === 'malware') return ['malware', 'phishing', 'cryptojacking'].includes(t.category);
      if (filterMode === 'devices') return ['new_device', 'arp_anomaly'].includes(t.category);
      if (filterMode === 'trackers') return t.category === 'tracker';
      return true;
    });
  }, [threats, filterMode, deviceFilterIp]);

  const summary = overview?.summary || {
    threat_level: 'NORMAL',
    blocked_24h: 0,
    canary_hits_24h: 0,
    active_devices: 0,
    untrusted_devices: 0,
    hourly_activity: Array(24).fill(0),
  };
  const adguard = overview?.adguard || {
    reachable: false,
    protection_enabled: false,
    num_dns_queries: 0,
    avg_processing_time_ms: 0,
  };
  const trapsArmed = (overview?.canary_traps || []).filter(
    (t) => t.status === 'listening'
  ).length;
  const maxSpark = Math.max(1, ...(summary.hourly_activity || [1]));

  const postureClass =
    summary.threat_level === 'CRITICAL'
      ? 'pill-critical'
      : summary.threat_level === 'ELEVATED'
      ? 'pill-elevated'
      : 'pill-normal';

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand-group">
          <div className="brand-icon">
            <ShieldIcon />
          </div>
          <div>
            <div className="brand-title">NetSentinel Home SOC</div>
            <div className="brand-sub">Raspberry Pi 4 Touch Command Console</div>
          </div>
        </div>

        <div className="status-pills">
          <span className={`pill ${postureClass}`}>
            <span className="dot" />
            {summary.threat_level === 'CRITICAL'
              ? 'CRITICAL ALERT'
              : summary.threat_level === 'ELEVATED'
              ? 'ELEVATED'
              : 'NETWORK PROTECTED'}
          </span>
          <span className="pill pill-info mono">
            DNS: {overview?.host_ip || 'Detecting...'}
          </span>
          <span className="pill pill-subtle">
            Canaries: {trapsArmed} Armed
          </span>
          <span className="pill pill-subtle">
            <span
              className="dot"
              style={{
                background: wsConnected ? 'var(--accent-green)' : 'var(--accent-red)',
              }}
            />
            {wsConnected ? 'LIVE' : 'RECONNECTING'} · {clock}
          </span>
        </div>

        <div className="topbar-actions">
          <button
            type="button"
            className="btn"
            aria-label={theme === 'dark' ? 'Toggle Light' : 'Toggle Dark'}
            onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
          >
            <ThemeIcon isDark={theme === 'dark'} />
            {theme === 'dark' ? 'Light' : 'Dark'}
          </button>

          <button
            type="button"
            className={`btn ${
              adguard.protection_enabled ? 'btn-success' : 'btn-amber'
            }`}
            disabled={!adguard.reachable || busyAction}
            onClick={handleProtectionToggle}
          >
            {!adguard.reachable
              ? 'DNS Offline'
              : adguard.protection_enabled
              ? 'Shield Active (Tap to Pause 5m)'
              : 'Shield Paused (Tap to Resume)'}
          </button>
        </div>
      </header>

      <main className="workspace">
        {/* LEFT RAIL: KPIs + Activity + Touch Filters */}
        <section className="left-rail" aria-label="Security Telemetry">
          <div className="kpi-grid">
            <div className="kpi-card">
              <span className="kpi-label">Blocked (24h)</span>
              <span className="kpi-value" style={{ color: 'var(--accent-blue)' }}>
                {summary.blocked_24h}
              </span>
              <span className="kpi-sub">
                {adguard.num_dns_queries.toLocaleString()} DNS queries
              </span>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">Canary Hits</span>
              <span
                className="kpi-value"
                style={{
                  color:
                    summary.canary_hits_24h > 0
                      ? 'var(--accent-red)'
                      : 'var(--accent-green)',
                }}
              >
                {summary.canary_hits_24h}
              </span>
              <span className="kpi-sub">LAN decoy traps</span>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">LAN Devices</span>
              <span className="kpi-value">{summary.active_devices}</span>
              <span className="kpi-sub">
                {summary.untrusted_devices} new / unverified
              </span>
            </div>
            <div className="kpi-card">
              <span className="kpi-label">DNS Latency</span>
              <span className="kpi-value">
                {adguard.avg_processing_time_ms}
                <span style={{ fontSize: 14, fontWeight: 600 }}>ms</span>
              </span>
              <span className="kpi-sub">
                {adguard.reachable ? 'AdGuard Home OK' : 'Waiting on AdGuard'}
              </span>
            </div>
          </div>

          <div className="panel spark-panel">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="panel-title">24-Hour Threat Activity</span>
              <span className="panel-meta">Hourly blocks</span>
            </div>
            <div className="spark-bars" aria-label="24 hour activity bars">
              {(summary.hourly_activity || []).map((val, idx) => (
                <div
                  key={idx}
                  className="spark-bar"
                  title={`Hour -${24 - idx}: ${val} event(s)`}
                  style={{ height: `${Math.max(6, Math.round((val / maxSpark) * 100))}%` }}
                />
              ))}
            </div>
          </div>

          <div className="panel" style={{ flex: 1 }}>
            <div className="panel-header">
              <span className="panel-title">Threat Filters</span>
              {deviceFilterIp && (
                <button
                  type="button"
                  className="btn"
                  style={{ minHeight: 32, padding: '0 10px', fontSize: 12 }}
                  onClick={() => setDeviceFilterIp('')}
                >
                  Clear {deviceFilterIp}
                </button>
              )}
            </div>
            <div className="filter-grid">
              <button
                type="button"
                className={`filter-btn full ${filterMode === 'all' ? 'active' : ''}`}
                onClick={() => setFilterMode('all')}
              >
                All Events ({threats.length})
              </button>
              <button
                type="button"
                className={`filter-btn ${filterMode === 'critical' ? 'active' : ''}`}
                onClick={() => setFilterMode('critical')}
              >
                Critical / Canary
              </button>
              <button
                type="button"
                className={`filter-btn ${filterMode === 'malware' ? 'active' : ''}`}
                onClick={() => setFilterMode('malware')}
              >
                Malware / Phish
              </button>
              <button
                type="button"
                className={`filter-btn ${filterMode === 'devices' ? 'active' : ''}`}
                onClick={() => setFilterMode('devices')}
              >
                New Devices / ARP
              </button>
              <button
                type="button"
                className={`filter-btn ${filterMode === 'trackers' ? 'active' : ''}`}
                onClick={() => setFilterMode('trackers')}
              >
                Trackers / Ads
              </button>
            </div>
          </div>
        </section>

        {/* CENTER PANEL: Live Threat Stream */}
        <section className="panel" aria-label="Live Threat Stream">
          <div className="panel-header">
            <span className="panel-title">
              Live Threat & Alert Stream
              {deviceFilterIp ? ` — ${deviceFilterIp}` : ''}
            </span>
            <span className="panel-meta">Tap any alert to inspect or act</span>
          </div>

          {filteredThreats.length === 0 ? (
            <div className="empty-state">
              <h3>No Threats Recorded Yet</h3>
              <p>
                Point your computer or router DNS to{' '}
                <strong className="mono">{overview?.host_ip || 'this Pi IP'}</strong>.
                Blocked malware, phishing, tracker queries, rogue devices, and LAN
                canary hits will appear here in real time.
              </p>
            </div>
          ) : (
            <div className="scroll-list">
              {filteredThreats.map((threat) => (
                <button
                  key={threat.id}
                  type="button"
                  className={`threat-card sev-${threat.severity} ${
                    threat.acknowledged ? 'ack' : ''
                  }`}
                  onClick={() => openThreatInspector(threat)}
                >
                  <div className="threat-main">
                    <div className="threat-top">
                      <span className={`badge badge-${threat.severity}`}>
                        {threat.severity}
                      </span>
                      <span className="badge badge-LOW">{threat.category}</span>
                      <span className="threat-target mono">{threat.target}</span>
                    </div>
                    <div className="threat-reason">{threat.reason}</div>
                  </div>
                  <div className="threat-meta">
                    <span className="mono" style={{ fontSize: 13, fontWeight: 700 }}>
                      {threat.device_name || threat.device_ip}
                    </span>
                    <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                      {formatTime(threat.created_at)} · {threat.action_taken}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </section>

        {/* RIGHT PANEL: LAN Devices Watchlist */}
        <section className="panel" aria-label="LAN Devices">
          <div className="panel-header">
            <span className="panel-title">LAN Device Watchlist</span>
            <span className="panel-meta">{devices.length} discovered</span>
          </div>

          {devices.length === 0 ? (
            <div className="empty-state">
              <h3>Scanning Local Subnet...</h3>
              <p>Active LAN devices will appear automatically via ARP discovery.</p>
            </div>
          ) : (
            <div className="scroll-list">
              {devices.map((dev) => (
                <button
                  key={dev.mac}
                  type="button"
                  className="device-card"
                  onClick={() => {
                    setSelectedThreat(null);
                    setSelectedDevice(dev);
                  }}
                >
                  <div>
                    <div className="device-name">
                      {dev.hostname || dev.vendor || dev.ip}
                    </div>
                    <div className="device-sub mono">
                      {dev.ip} · {dev.mac}
                    </div>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 4 }}>
                    {dev.quarantined ? (
                      <span className="badge badge-quarantined">Quarantined</span>
                    ) : dev.trusted ? (
                      <span className="badge badge-trusted">Trusted</span>
                    ) : (
                      <span className="badge badge-HIGH">New Device</span>
                    )}
                    <span className="device-sub">
                      {dev.blocked_count} blocked
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </section>
      </main>

      {/* THREAT INSPECTOR DRAWER */}
      {selectedThreat && (
        <div
          className="drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Threat Inspector"
          onClick={() => setSelectedThreat(null)}
        >
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-header">
              <div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 4 }}>
                  <span className={`badge badge-${selectedThreat.severity}`}>
                    {selectedThreat.severity}
                  </span>
                  <span className="badge badge-LOW">{selectedThreat.source}</span>
                  <span className="badge badge-LOW">{selectedThreat.category}</span>
                </div>
                <div className="mono" style={{ fontSize: 17, fontWeight: 700, wordBreak: 'break-all' }}>
                  {selectedThreat.target}
                </div>
              </div>
              <button
                type="button"
                className="btn"
                onClick={() => setSelectedThreat(null)}
              >
                Close
              </button>
            </div>

            <div className="drawer-body">
              <div className="detail-grid">
                <div className="detail-box">
                  <div className="detail-label">Source Device</div>
                  <div className="detail-value">
                    {selectedThreat.device_name || 'Unknown Host'}
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                    {selectedThreat.device_ip}
                    {selectedThreat.device_mac ? ` · ${selectedThreat.device_mac}` : ''}
                  </div>
                </div>
                <div className="detail-box">
                  <div className="detail-label">Detected At</div>
                  <div className="detail-value">
                    {formatTime(selectedThreat.created_at)}
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                    Status: {selectedThreat.action_taken}
                  </div>
                </div>
              </div>

              <div className="intel-card">
                <h4>Detection Reason</h4>
                <div style={{ fontSize: 14, lineHeight: 1.45 }}>
                  {selectedThreat.reason}
                </div>
                {selectedThreat.details?.payload_preview && (
                  <div
                    className="mono"
                    style={{
                      marginTop: 8,
                      padding: 8,
                      borderRadius: 8,
                      background: 'var(--bg-subtle)',
                      fontSize: 12,
                    }}
                  >
                    Payload: {selectedThreat.details.payload_preview}
                  </div>
                )}
              </div>

              <div className="intel-card">
                <h4>Live Threat Intelligence</h4>
                {intelLoading ? (
                  <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                    Querying ThreatFox & GeoIP...
                  </div>
                ) : intelData ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 13 }}>
                    {intelData.threatfox?.matched ? (
                      <div style={{ color: 'var(--accent-red)', fontWeight: 700 }}>
                        ThreatFox Match: {intelData.threatfox.malware} (
                        {intelData.threatfox.threat_type}, confidence{' '}
                        {intelData.threatfox.confidence_level}%)
                      </div>
                    ) : (
                      <div>
                        ThreatFox IOC: No active match ({intelData.threatfox?.status || 'clean'})
                      </div>
                    )}
                    {intelData.geo?.country && (
                      <div>
                        GeoIP: {intelData.geo.city ? `${intelData.geo.city}, ` : ''}
                        {intelData.geo.country} · {intelData.geo.org} (AS{intelData.geo.asn})
                      </div>
                    )}
                    {intelData.geo?.note && <div>{intelData.geo.note}</div>}
                    {intelData.resolved_ips?.length > 0 && (
                      <div className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                        Resolved IPs: {intelData.resolved_ips.join(', ')}
                      </div>
                    )}
                  </div>
                ) : (
                  <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                    External enrichment unavailable.
                  </div>
                )}
              </div>

              <div className="intel-card">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <h4 style={{ margin: 0 }}>
                    Gemini AI Triage ({overview?.gemini_model || 'gemini-3.8-flash'})
                  </h4>
                  <button
                    type="button"
                    className="btn btn-purple"
                    style={{ minHeight: 36, fontSize: 13 }}
                    disabled={geminiLoading}
                    onClick={handleExplainGemini}
                  >
                    {geminiLoading ? 'Analyzing...' : 'Explain Threat'}
                  </button>
                </div>
                {geminiResult ? (
                  <div style={{ fontSize: 13, lineHeight: 1.5 }}>
                    <p style={{ margin: '0 0 6px 0' }}>{geminiResult.summary}</p>
                    <p style={{ margin: 0, fontWeight: 700 }}>
                      Next step: {geminiResult.recommended_action}
                    </p>
                  </div>
                ) : (
                  <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                    {overview?.gemini_configured
                      ? 'Tap "Explain Threat" for a concise plain-English risk analysis.'
                      : 'Optional: set GEMINI_API_KEY in /etc/netsentinel/.env to enable live AI summaries.'}
                  </div>
                )}
              </div>
            </div>

            <div className="drawer-actions">
              {selectedThreat.source === 'dns' && (
                <>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={busyAction}
                    onClick={() => handleThreatAction('block')}
                  >
                    Block Forever
                  </button>
                  <button
                    type="button"
                    className="btn btn-success"
                    disabled={busyAction}
                    onClick={() => handleThreatAction('allow')}
                  >
                    Allowlist Domain
                  </button>
                </>
              )}
              <button
                type="button"
                className="btn btn-amber"
                disabled={busyAction}
                onClick={() => handleThreatAction('quarantine')}
              >
                Quarantine Device DNS
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busyAction}
                onClick={() => handleThreatAction('ack')}
              >
                Acknowledge Alert
              </button>
            </div>
          </div>
        </div>
      )}

      {/* DEVICE INSPECTOR DRAWER */}
      {selectedDevice && (
        <div
          className="drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Device Inspector"
          onClick={() => setSelectedDevice(null)}
        >
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-header">
              <div>
                <div style={{ fontSize: 18, fontWeight: 700 }}>
                  {selectedDevice.hostname || selectedDevice.vendor}
                </div>
                <div className="mono" style={{ fontSize: 13, color: 'var(--text-secondary)' }}>
                  {selectedDevice.ip} · {selectedDevice.mac}
                </div>
              </div>
              <button
                type="button"
                className="btn"
                onClick={() => setSelectedDevice(null)}
              >
                Close
              </button>
            </div>

            <div className="drawer-body">
              <div className="detail-grid">
                <div className="detail-box">
                  <div className="detail-label">Hardware Vendor</div>
                  <div className="detail-value">{selectedDevice.vendor}</div>
                </div>
                <div className="detail-box">
                  <div className="detail-label">Blocked Threats</div>
                  <div className="detail-value">{selectedDevice.blocked_count}</div>
                </div>
                <div className="detail-box">
                  <div className="detail-label">First Seen</div>
                  <div className="detail-value">{formatTime(selectedDevice.first_seen)}</div>
                </div>
                <div className="detail-box">
                  <div className="detail-label">Last Seen</div>
                  <div className="detail-value">{formatTime(selectedDevice.last_seen)}</div>
                </div>
              </div>
            </div>

            <div className="drawer-actions">
              <button
                type="button"
                className="btn btn-success"
                disabled={busyAction}
                onClick={() =>
                  handleDeviceAction(
                    selectedDevice,
                    { trusted: !selectedDevice.trusted },
                    selectedDevice.trusted ? 'Marked device unverified' : 'Marked device trusted'
                  )
                }
              >
                {selectedDevice.trusted ? 'Revoke Trust' : 'Mark Trusted'}
              </button>
              <button
                type="button"
                className={`btn ${selectedDevice.quarantined ? 'btn-primary' : 'btn-danger'}`}
                disabled={busyAction}
                onClick={() =>
                  handleDeviceAction(
                    selectedDevice,
                    { quarantined: !selectedDevice.quarantined },
                    selectedDevice.quarantined
                      ? `Restored DNS for ${selectedDevice.ip}`
                      : `Quarantined DNS for ${selectedDevice.ip}`
                  )
                }
              >
                {selectedDevice.quarantined ? 'Release Quarantine' : 'Quarantine DNS'}
              </button>
              <button
                type="button"
                className="btn"
                style={{ gridColumn: 'span 2' }}
                onClick={() => {
                  setDeviceFilterIp(selectedDevice.ip);
                  setSelectedDevice(null);
                }}
              >
                Filter Threat Stream to {selectedDevice.ip}
              </button>
            </div>
          </div>
        </div>
      )}

      {toast && (
        <div className="toast" role="status" aria-live="polite">
          {toast}
        </div>
      )}
    </div>
  );
}
