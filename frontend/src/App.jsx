import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, connectLiveSocket } from './api';

function formatTime(epochSec) {
  if (!epochSec) return '--:--:--';
  return new Date(epochSec * 1000).toLocaleTimeString([], {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function getStardate() {
  const now = new Date();
  const year = now.getFullYear();
  const start = new Date(year, 0, 1);
  const dayOfYear = Math.floor((now - start) / 86400000);
  const frac = Math.floor((dayOfYear / 365) * 1000);
  return `${year - 1900}${String(frac).padStart(3, '0')}.${now.getHours()}`;
}

/** Low-CPU Matrix Digital Rain Canvas (~18 FPS for Raspberry Pi 4) */
function MatrixRainCanvas({ enabled }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    if (!enabled) return undefined;
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext('2d');
    if (!ctx) return undefined;

    const width = window.innerWidth || 1920;
    const height = window.innerHeight || 720;
    canvas.width = width;
    canvas.height = height;

    const fontSize = 15;
    const columns = Math.floor(width / fontSize);
    const drops = Array.from({ length: columns }, () => Math.floor(Math.random() * 48));
    const glyphs = '01アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホABCDEF9742';

    let animId = 0;
    let lastFrame = 0;

    const draw = (ts) => {
      animId = window.requestAnimationFrame(draw);
      if (ts - lastFrame < 58) return; // ~17 FPS keeps Pi 4 CPU cool
      lastFrame = ts;

      ctx.fillStyle = 'rgba(3, 7, 10, 0.14)';
      ctx.fillRect(0, 0, width, height);
      ctx.font = `${fontSize}px monospace`;

      for (let i = 0; i < drops.length; i += 1) {
        const ch = glyphs[Math.floor(Math.random() * glyphs.length)];
        const x = i * fontSize;
        const y = drops[i] * fontSize;
        ctx.fillStyle = Math.random() > 0.94 ? '#ccffdd' : '#00ff66';
        ctx.fillText(ch, x, y);

        if (y > height && Math.random() > 0.975) {
          drops[i] = 0;
        }
        drops[i] += 1;
      }
    };

    animId = window.requestAnimationFrame(draw);
    return () => window.cancelAnimationFrame(animId);
  }, [enabled]);

  if (!enabled) return null;
  return <canvas ref={canvasRef} className="matrix-bg" aria-hidden="true" />;
}

/** Hackers / Gibson Tactical Threat Radar Canvas (~20 FPS) */
function TacticalRadar({ threatLevel, threatCount, deviceCount }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext('2d');
    if (!ctx) return undefined;

    const size = 176;
    const cx = size / 2;
    const cy = size / 2;
    const r = 78;
    let angle = 0;
    let animId = 0;
    let lastTs = 0;

    const blips = Array.from({ length: Math.min(12, Math.max(3, deviceCount + threatCount)) }, (_, idx) => ({
      dist: 18 + ((idx * 17) % 52),
      theta: (idx * 1.37) % (Math.PI * 2),
      hostile: idx < Math.min(4, threatCount),
    }));

    const render = (ts) => {
      animId = window.requestAnimationFrame(render);
      if (ts - lastTs < 50) return;
      lastTs = ts;

      angle = (angle + 0.06) % (Math.PI * 2);
      ctx.clearRect(0, 0, size, size);

      const primary =
        threatLevel === 'CRITICAL'
          ? '#ff294d'
          : threatLevel === 'ELEVATED'
          ? '#ff9900'
          : '#00ff66';

      // Concentric rings
      ctx.strokeStyle = 'rgba(0, 229, 255, 0.28)';
      ctx.lineWidth = 1;
      [0.33, 0.66, 1].forEach((scale) => {
        ctx.beginPath();
        ctx.arc(cx, cy, r * scale, 0, Math.PI * 2);
        ctx.stroke();
      });

      // Crosshairs
      ctx.beginPath();
      ctx.moveTo(cx - r, cy);
      ctx.lineTo(cx + r, cy);
      ctx.moveTo(cx, cy - r);
      ctx.lineTo(cx, cy + r);
      ctx.stroke();

      // Rotating sweep wedge
      ctx.save();
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, r, angle - 0.55, angle);
      ctx.closePath();
      ctx.fillStyle =
        threatLevel === 'CRITICAL'
          ? 'rgba(255, 41, 77, 0.25)'
          : 'rgba(0, 255, 102, 0.22)';
      ctx.fill();
      ctx.restore();

      // Sweep arm
      ctx.strokeStyle = primary;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(angle) * r, cy + Math.sin(angle) * r);
      ctx.stroke();

      // Target blips
      blips.forEach((b) => {
        const bx = cx + Math.cos(b.theta) * b.dist;
        const by = cy + Math.sin(b.theta) * b.dist;
        ctx.beginPath();
        ctx.arc(bx, by, b.hostile ? 4 : 2.6, 0, Math.PI * 2);
        ctx.fillStyle = b.hostile ? '#ff294d' : '#00e5ff';
        ctx.fill();
      });
    };

    animId = window.requestAnimationFrame(render);
    return () => window.cancelAnimationFrame(animId);
  }, [threatLevel, threatCount, deviceCount]);

  return <canvas ref={canvasRef} width={176} height={176} className="radar-canvas" aria-hidden="true" />;
}

export default function App() {
  const [rainEnabled, setRainEnabled] = useState(true);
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
    new Date().toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
  );

  const showToast = useCallback((msg) => {
    setToast(msg);
    window.setTimeout(() => setToast(''), 3400);
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setClock(
        new Date().toLocaleTimeString([], {
          hour12: false,
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        })
      );
    }, 1000);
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
    } catch {
      // Handled by WS status indicator
    }
  }, []);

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

  const summary = overview?.summary || {
    threat_level: 'NORMAL',
    blocked_24h: 0,
    canary_hits_24h: 0,
    active_devices: 0,
    untrusted_devices: 0,
    hourly_activity: Array(24).fill(0),
  };

  useEffect(() => {
    const root = document.documentElement;
    if (summary.threat_level === 'CRITICAL') {
      root.classList.add('theme-red-alert');
    } else {
      root.classList.remove('theme-red-alert');
    }
  }, [summary.threat_level]);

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
      showToast(`AI TRIAGE ERROR: ${err.message}`);
    } finally {
      setGeminiLoading(false);
    }
  };

  const handleProtectionToggle = async () => {
    const currentlyEnabled = Boolean(overview?.adguard?.protection_enabled);
    setBusyAction(true);
    try {
      await api.toggleProtection(!currentlyEnabled, 5);
      showToast(currentlyEnabled ? 'ICE SHIELD PAUSED (5 MIN)' : 'ICE SHIELD RE-ENGAGED');
      await refreshAll();
    } catch (err) {
      showToast(`SHIELD ERROR: ${err.message}`);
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
        showToast(`TERMINATED :: ${selectedThreat.target}`);
      } else if (kind === 'allow') {
        await api.allowDomain(selectedThreat.target, selectedThreat.id);
        showToast(`WHITELISTED :: ${selectedThreat.target}`);
      } else if (kind === 'ack') {
        await api.acknowledgeThreat(selectedThreat.id, true);
        showToast('ALERT ACKNOWLEDGED');
      } else if (kind === 'quarantine') {
        const dev = devices.find(
          (d) =>
            (selectedThreat.device_mac && d.mac === selectedThreat.device_mac) ||
            d.ip === selectedThreat.device_ip
        );
        if (!dev) {
          showToast('NODE MAC NOT YET IN ARP TABLE');
        } else {
          await api.updateDevice(dev.mac, { quarantined: true });
          showToast(`NODE QUARANTINED :: ${dev.hostname || dev.ip}`);
        }
      }
      await refreshAll();
    } catch (err) {
      showToast(`COMMAND FAILED: ${err.message}`);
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
      showToast(`NODE UPDATE FAILED: ${err.message}`);
    } finally {
      setBusyAction(false);
    }
  };

  const counts = useMemo(() => {
    return {
      all: threats.length,
      critical: threats.filter((t) => t.severity === 'CRITICAL' || t.source === 'canary').length,
      malware: threats.filter((t) => ['malware', 'phishing', 'cryptojacking'].includes(t.category)).length,
      devices: threats.filter((t) => ['new_device', 'arp_anomaly'].includes(t.category)).length,
      trackers: threats.filter((t) => t.category === 'tracker').length,
    };
  }, [threats]);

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
      ? 'seg-posture-critical'
      : summary.threat_level === 'ELEVATED'
      ? 'seg-posture-elevated'
      : 'seg-posture-normal';

  const postureText =
    summary.threat_level === 'CRITICAL'
      ? 'RED ALERT // INTRUSION'
      : summary.threat_level === 'ELEVATED'
      ? 'YELLOW ALERT // ELEVATED'
      : 'CONDITION GREEN // ICE ONLINE';

  return (
    <>
      <MatrixRainCanvas enabled={rainEnabled} />
      <div className="scanlines" aria-hidden="true" />

      <div className="lcars-shell">
        {/* TOP LCARS ELBOW + COMMAND BAR */}
        <header className="lcars-top">
          <div className="lcars-elbow-top">
            <span className="lcars-elbow-code mono">LCARS 47 // GIBSON-SOC</span>
            <span className="lcars-elbow-title">NETSENTINEL</span>
          </div>

          <div className="lcars-header-bar">
            <div className={`lcars-seg ${postureClass}`}>
              <span className="live-dot" style={{ marginRight: 8 }} />
              {postureText}
            </div>

            <div className="lcars-seg seg-dns mono">
              DNS :: {overview?.host_ip || 'INITIALIZING...'}
            </div>

            <div className="lcars-seg seg-canary mono">
              TRAPS: {trapsArmed}/4 ARMED
            </div>

            <div className="seg-spacer mono">
              SD {getStardate()} · {clock} · {wsConnected ? 'UPLINK LIVE' : 'SYNCING'}
            </div>

            <button
              type="button"
              className="lcars-btn btn-lcars-violet"
              onClick={() => setRainEnabled((v) => !v)}
            >
              {rainEnabled ? 'MATRIX: ON' : 'MATRIX: OFF'}
            </button>

            <button
              type="button"
              className={`lcars-btn ${
                !adguard.reachable
                  ? 'btn-lcars-outline'
                  : adguard.protection_enabled
                  ? 'btn-lcars-green'
                  : 'btn-lcars-amber'
              }`}
              disabled={!adguard.reachable || busyAction}
              onClick={handleProtectionToggle}
            >
              {!adguard.reachable
                ? 'DNS OFFLINE'
                : adguard.protection_enabled
                ? 'SHIELD ACTIVE · PAUSE 5M'
                : 'SHIELD PAUSED · RESUME'}
            </button>
          </div>
        </header>

        {/* MAIN 4-ZONE LCARS x GIBSON WORKSPACE */}
        <main className="lcars-body">
          {/* COL 1: LCARS TACTILE FILTER SPINE + VECTOR RADAR */}
          <aside className="lcars-spine" aria-label="Tactical Filters">
            <button
              type="button"
              className={`spine-filter spine-c1 ${filterMode === 'all' ? 'active' : ''}`}
              onClick={() => setFilterMode('all')}
            >
              <span>ALL INTERCEPTS</span>
              <span className="spine-count mono">{counts.all}</span>
            </button>
            <button
              type="button"
              className={`spine-filter spine-c2 ${filterMode === 'critical' ? 'active' : ''}`}
              onClick={() => setFilterMode('critical')}
            >
              <span>RED / CANARY</span>
              <span className="spine-count mono">{counts.critical}</span>
            </button>
            <button
              type="button"
              className={`spine-filter spine-c3 ${filterMode === 'malware' ? 'active' : ''}`}
              onClick={() => setFilterMode('malware')}
            >
              <span>MALWARE / C2</span>
              <span className="spine-count mono">{counts.malware}</span>
            </button>
            <button
              type="button"
              className={`spine-filter spine-c4 ${filterMode === 'devices' ? 'active' : ''}`}
              onClick={() => setFilterMode('devices')}
            >
              <span>ROGUE NODES</span>
              <span className="spine-count mono">{counts.devices}</span>
            </button>
            <button
              type="button"
              className={`spine-filter spine-c5 ${filterMode === 'trackers' ? 'active' : ''}`}
              onClick={() => setFilterMode('trackers')}
            >
              <span>TRACKERS</span>
              <span className="spine-count mono">{counts.trackers}</span>
            </button>

            <div className="spine-radar-box">
              <div className="radar-title mono">
                <span>TACTICAL SWEEP</span>
                <span>360°</span>
              </div>
              <TacticalRadar
                threatLevel={summary.threat_level}
                threatCount={counts.critical + counts.malware}
                deviceCount={summary.active_devices}
              />
              <div className="radar-footer mono">
                <span>SEC-GRID: OK</span>
                <span>{summary.active_devices} NODES</span>
              </div>
            </div>
          </aside>

          {/* COL 2: MATRIX TELEMETRY READOUTS + 24H SPECTRUM */}
          <section className="telemetry-col" aria-label="System Metrics">
            <div className="kpi-tile kpi-green">
              <span className="kpi-lbl">THREATS NEUTRALIZED (24H)</span>
              <span className="kpi-val mono" style={{ color: 'var(--matrix-green)' }}>
                {summary.blocked_24h}
              </span>
              <span className="kpi-sub mono">
                {adguard.num_dns_queries.toLocaleString()} TOTAL DNS QUERIES
              </span>
            </div>

            <div className="kpi-tile kpi-red">
              <span className="kpi-lbl">CANARY TRAP TRIGGERS</span>
              <span
                className="kpi-val mono"
                style={{
                  color:
                    summary.canary_hits_24h > 0 ? 'var(--red-alert)' : 'var(--lcars-cyan)',
                }}
              >
                {summary.canary_hits_24h}
              </span>
              <span className="kpi-sub mono">SSH·TELNET·HTTP-CAM·SMB</span>
            </div>

            <div className="kpi-tile kpi-violet">
              <span className="kpi-lbl">SUBNET NODES DETECTED</span>
              <span className="kpi-val mono" style={{ color: 'var(--lcars-violet)' }}>
                {summary.active_devices}
              </span>
              <span className="kpi-sub mono">
                {summary.untrusted_devices} UNVERIFIED / NEW
              </span>
            </div>

            <div className="kpi-tile kpi-amber">
              <span className="kpi-lbl">DNS RESOLVER LATENCY</span>
              <span className="kpi-val mono" style={{ color: 'var(--lcars-gold)' }}>
                {adguard.avg_processing_time_ms}
                <span style={{ fontSize: 15 }}>ms</span>
              </span>
              <span className="kpi-sub mono">
                {adguard.reachable ? 'ADGUARD DoH :: ONLINE' : 'WAITING ON ADGUARD'}
              </span>
            </div>

            <div className="spectrum-panel">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="kpi-lbl" style={{ color: 'var(--lcars-gold)' }}>
                  24H THREAT SPECTRUM
                </span>
                <span className="mono" style={{ fontSize: 10, color: 'var(--matrix-green)' }}>
                  HOURLY
                </span>
              </div>
              <div className="spectrum-bars" aria-label="24 hour threat spectrum">
                {(summary.hourly_activity || []).map((val, idx) => (
                  <div
                    key={idx}
                    className="spec-bar"
                    title={`T-${24 - idx}h: ${val} intercept(s)`}
                    style={{ height: `${Math.max(8, Math.round((val / maxSpark) * 100))}%` }}
                  />
                ))}
              </div>
            </div>
          </section>

          {/* COL 3: CENTER LIVE INTERCEPT STREAM */}
          <section className="cyber-panel" aria-label="Live Threat Stream">
            <div className="cyber-panel-head">
              <span className="cyber-panel-title mono">
                // GIBSON INTERCEPT STREAM
                {deviceFilterIp ? ` [FILTER: ${deviceFilterIp}]` : ''}
              </span>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                {deviceFilterIp && (
                  <button
                    type="button"
                    className="lcars-btn btn-lcars-amber"
                    style={{ minHeight: 28, padding: '0 10px', fontSize: 11 }}
                    onClick={() => setDeviceFilterIp('')}
                  >
                    CLEAR NODE FILTER
                  </button>
                )}
                <span className="cyber-panel-sub mono">TAP ENTRY TO INSPECT</span>
              </div>
            </div>

            {filteredThreats.length === 0 ? (
              <div className="hud-idle">
                <div className="hud-ring">
                  <div className="hud-ring-inner mono">ICE OK</div>
                </div>
                <div className="hud-title mono">PERIMETER DEFENSE ARMED · ZERO BREACHES</div>
                <div className="hud-desc">
                  Direct your workstation or router DNS to{' '}
                  <strong className="mono" style={{ color: 'var(--lcars-cyan)' }}>
                    {overview?.host_ip || 'THIS PI IP'}
                  </strong>
                  . Blocked malware, C2 domains, phishing sites, rogue LAN devices, and
                  Canary port probes stream here in real time.
                </div>
                <div className="hud-chips mono">
                  <span className="hud-chip">URLHAUS + THREATFOX</span>
                  <span className="hud-chip">PHISHING ARMY</span>
                  <span className="hud-chip">HAGEZI TIF</span>
                  <span className="hud-chip">4 CANARY DECOYS</span>
                </div>
              </div>
            ) : (
              <div className="scroll-zone">
                {filteredThreats.map((threat) => (
                  <button
                    key={threat.id}
                    type="button"
                    className={`event-card sev-${threat.severity} ${
                      threat.acknowledged ? 'ack' : ''
                    }`}
                    onClick={() => openThreatInspector(threat)}
                  >
                    <div className="event-main">
                      <div className="event-row-top">
                        <span className={`tag tag-${threat.severity}`}>{threat.severity}</span>
                        <span className="tag tag-cat">{threat.category}</span>
                        <span className="event-target mono">{threat.target}</span>
                      </div>
                      <div className="event-reason">{threat.reason}</div>
                    </div>
                    <div className="event-right">
                      <span className="mono" style={{ fontSize: 13, fontWeight: 700, color: 'var(--lcars-cyan)' }}>
                        {threat.device_name || threat.device_ip}
                      </span>
                      <span className="mono" style={{ fontSize: 11, color: 'var(--lcars-gold)' }}>
                        {formatTime(threat.created_at)} · {threat.action_taken.toUpperCase()}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>

          {/* COL 4: RIGHT LAN NODE REGISTRY */}
          <section className="cyber-panel panel-violet" aria-label="LAN Device Watchlist">
            <div className="cyber-panel-head">
              <span className="cyber-panel-title mono">// SUBNET NODE REGISTRY</span>
              <span className="cyber-panel-sub mono">{devices.length} ACTIVE</span>
            </div>

            {devices.length === 0 ? (
              <div className="hud-idle">
                <div className="hud-title mono" style={{ color: 'var(--lcars-violet)', fontSize: 15 }}>
                  SCANNING ARP NEIGHBORS...
                </div>
                <div className="hud-desc">
                  Discovered LAN devices will populate here with MAC vendor identification and
                  one-tap DNS quarantine controls.
                </div>
              </div>
            ) : (
              <div className="scroll-zone">
                {devices.map((dev) => (
                  <button
                    key={dev.mac}
                    type="button"
                    className="node-card"
                    onClick={() => {
                      setSelectedThreat(null);
                      setSelectedDevice(dev);
                    }}
                  >
                    <div>
                      <div className="node-name">
                        {dev.hostname || dev.vendor || dev.ip}
                      </div>
                      <div className="node-sub mono">
                        {dev.ip} :: {dev.mac}
                      </div>
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 4 }}>
                      {dev.quarantined ? (
                        <span className="tag tag-quarantined">QUARANTINED</span>
                      ) : dev.trusted ? (
                        <span className="tag tag-trusted">TRUSTED</span>
                      ) : (
                        <span className="tag tag-HIGH">NEW NODE</span>
                      )}
                      <span className="mono" style={{ fontSize: 11, color: 'var(--lcars-gold)' }}>
                        {dev.blocked_count} BLOCKED
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>
        </main>

        {/* BOTTOM LCARS SWEEP BAR */}
        <footer className="lcars-bottom mono">
          <div className="lcars-elbow-bottom">SYS-47 // RPI4-64</div>
          <div className="lcars-foot-strip">
            <div className="foot-pill fp-green">DNS:53 DoH</div>
            <div className="foot-pill fp-cyan">CANARY: 2222 · 2323 · 8088 · 4450</div>
            <div className="foot-pill fp-amber">SQLITE-WAL</div>
            <div className="foot-pill fp-bar">HACK THE PLANET // DEFEND THE LAN</div>
          </div>
        </footer>
      </div>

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
            <div className="drawer-head">
              <div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 4 }}>
                  <span className={`tag tag-${selectedThreat.severity}`}>
                    {selectedThreat.severity}
                  </span>
                  <span className="tag tag-cat">{selectedThreat.source}</span>
                  <span className="tag tag-LOW">{selectedThreat.category}</span>
                </div>
                <div className="mono" style={{ fontSize: 17, fontWeight: 800, color: '#ffffff', wordBreak: 'break-all' }}>
                  {selectedThreat.target}
                </div>
              </div>
              <button
                type="button"
                className="lcars-btn btn-lcars-amber"
                onClick={() => setSelectedThreat(null)}
              >
                CLOSE
              </button>
            </div>

            <div className="drawer-body">
              <div className="detail-grid">
                <div className="detail-box">
                  <div className="detail-lbl">ORIGIN NODE</div>
                  <div className="detail-val">
                    {selectedThreat.device_name || 'UNKNOWN HOST'}
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: 'var(--lcars-cyan)' }}>
                    {selectedThreat.device_ip}
                    {selectedThreat.device_mac ? ` :: ${selectedThreat.device_mac}` : ''}
                  </div>
                </div>
                <div className="detail-box">
                  <div className="detail-lbl">INTERCEPT TIMESTAMP</div>
                  <div className="detail-val mono">
                    {formatTime(selectedThreat.created_at)}
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: 'var(--matrix-green)' }}>
                    ACTION: {selectedThreat.action_taken.toUpperCase()}
                  </div>
                </div>
              </div>

              <div className="intel-panel">
                <h4>// INTERCEPT TELEMETRY</h4>
                <div style={{ fontSize: 14, lineHeight: 1.45, color: '#ffffff' }}>
                  {selectedThreat.reason}
                </div>
                {selectedThreat.details?.payload_preview && (
                  <div
                    className="mono"
                    style={{
                      marginTop: 8,
                      padding: 8,
                      borderRadius: 6,
                      background: '#03080c',
                      border: '1px solid var(--border-glow)',
                      color: 'var(--matrix-green)',
                      fontSize: 12,
                    }}
                  >
                    PAYLOAD&gt; {selectedThreat.details.payload_preview}
                  </div>
                )}
              </div>

              <div className="intel-panel">
                <h4>// LIVE THREAT INTELLIGENCE (THREATFOX + GEOIP)</h4>
                {intelLoading ? (
                  <div className="mono" style={{ fontSize: 12, color: 'var(--lcars-cyan)' }}>
                    QUERYING EXTERNAL THREAT FEEDS...
                  </div>
                ) : intelData ? (
                  <div className="mono" style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
                    {intelData.threatfox?.matched ? (
                      <div style={{ color: 'var(--red-alert)', fontWeight: 800 }}>
                        THREATFOX HIT: {intelData.threatfox.malware} (
                        {intelData.threatfox.threat_type}, CONFIDENCE{' '}
                        {intelData.threatfox.confidence_level}%)
                      </div>
                    ) : (
                      <div style={{ color: 'var(--matrix-green)' }}>
                        THREATFOX IOC: NO ACTIVE MATCH ({intelData.threatfox?.status || 'clean'})
                      </div>
                    )}
                    {intelData.geo?.country && (
                      <div style={{ color: 'var(--lcars-gold)' }}>
                        GEOIP: {intelData.geo.city ? `${intelData.geo.city}, ` : ''}
                        {intelData.geo.country} :: {intelData.geo.org} (AS{intelData.geo.asn})
                      </div>
                    )}
                    {intelData.geo?.note && (
                      <div style={{ color: 'var(--text-muted)' }}>{intelData.geo.note}</div>
                    )}
                    {intelData.resolved_ips?.length > 0 && (
                      <div style={{ color: 'var(--lcars-cyan)' }}>
                        RESOLVED IPs: {intelData.resolved_ips.join(', ')}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    EXTERNAL ENRICHMENT UNAVAILABLE.
                  </div>
                )}
              </div>

              <div className="intel-panel" style={{ borderColor: 'rgba(204, 153, 255, 0.45)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <h4 style={{ margin: 0, color: 'var(--lcars-violet)' }}>
                    // GEMINI AI TRIAGE ({overview?.gemini_model || 'gemini-3.8-flash'})
                  </h4>
                  <button
                    type="button"
                    className="lcars-btn btn-lcars-violet"
                    style={{ minHeight: 36, fontSize: 12 }}
                    disabled={geminiLoading}
                    onClick={handleExplainGemini}
                  >
                    {geminiLoading ? 'ANALYZING...' : 'EXPLAIN THREAT'}
                  </button>
                </div>
                {geminiResult ? (
                  <div style={{ fontSize: 13, lineHeight: 1.5, color: '#ffffff' }}>
                    <p style={{ margin: '0 0 6px 0' }}>{geminiResult.summary}</p>
                    <p style={{ margin: 0, fontWeight: 800, color: 'var(--matrix-green)' }}>
                      DIRECTIVE: {geminiResult.recommended_action}
                    </p>
                  </div>
                ) : (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    {overview?.gemini_configured
                      ? 'Tap EXPLAIN THREAT for an AI risk breakdown and remediation directive.'
                      : 'Optional: set GEMINI_API_KEY in /etc/netsentinel/.env to enable live AI analysis.'}
                  </div>
                )}
              </div>
            </div>

            <div className="drawer-actions">
              {selectedThreat.source === 'dns' && (
                <>
                  <button
                    type="button"
                    className="lcars-btn btn-lcars-red"
                    disabled={busyAction}
                    onClick={() => handleThreatAction('block')}
                  >
                    BLOCK FOREVER
                  </button>
                  <button
                    type="button"
                    className="lcars-btn btn-lcars-green"
                    disabled={busyAction}
                    onClick={() => handleThreatAction('allow')}
                  >
                    ALLOWLIST DOMAIN
                  </button>
                </>
              )}
              <button
                type="button"
                className="lcars-btn btn-lcars-amber"
                disabled={busyAction}
                onClick={() => handleThreatAction('quarantine')}
              >
                QUARANTINE NODE
              </button>
              <button
                type="button"
                className="lcars-btn btn-lcars-cyan"
                disabled={busyAction}
                onClick={() => handleThreatAction('ack')}
              >
                ACKNOWLEDGE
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
            <div className="drawer-head">
              <div>
                <div style={{ fontSize: 18, fontWeight: 900, color: '#ffffff' }}>
                  {selectedDevice.hostname || selectedDevice.vendor}
                </div>
                <div className="mono" style={{ fontSize: 13, color: 'var(--lcars-cyan)' }}>
                  {selectedDevice.ip} :: {selectedDevice.mac}
                </div>
              </div>
              <button
                type="button"
                className="lcars-btn btn-lcars-amber"
                onClick={() => setSelectedDevice(null)}
              >
                CLOSE
              </button>
            </div>

            <div className="drawer-body">
              <div className="detail-grid">
                <div className="detail-box">
                  <div className="detail-lbl">HARDWARE VENDOR</div>
                  <div className="detail-val">{selectedDevice.vendor}</div>
                </div>
                <div className="detail-box">
                  <div className="detail-lbl">INTERCEPTS BLOCKED</div>
                  <div className="detail-val mono" style={{ color: 'var(--matrix-green)' }}>
                    {selectedDevice.blocked_count}
                  </div>
                </div>
                <div className="detail-box">
                  <div className="detail-lbl">FIRST SEEN</div>
                  <div className="detail-val mono">{formatTime(selectedDevice.first_seen)}</div>
                </div>
                <div className="detail-box">
                  <div className="detail-lbl">LAST SEEN</div>
                  <div className="detail-val mono">{formatTime(selectedDevice.last_seen)}</div>
                </div>
              </div>
            </div>

            <div className="drawer-actions">
              <button
                type="button"
                className="lcars-btn btn-lcars-green"
                disabled={busyAction}
                onClick={() =>
                  handleDeviceAction(
                    selectedDevice,
                    { trusted: !selectedDevice.trusted },
                    selectedDevice.trusted ? 'TRUST REVOKED' : 'NODE MARKED TRUSTED'
                  )
                }
              >
                {selectedDevice.trusted ? 'REVOKE TRUST' : 'MARK TRUSTED'}
              </button>
              <button
                type="button"
                className={`lcars-btn ${selectedDevice.quarantined ? 'btn-lcars-cyan' : 'btn-lcars-red'}`}
                disabled={busyAction}
                onClick={() =>
                  handleDeviceAction(
                    selectedDevice,
                    { quarantined: !selectedDevice.quarantined },
                    selectedDevice.quarantined
                      ? `DNS RESTORED :: ${selectedDevice.ip}`
                      : `DNS QUARANTINED :: ${selectedDevice.ip}`
                  )
                }
              >
                {selectedDevice.quarantined ? 'RELEASE QUARANTINE' : 'QUARANTINE DNS'}
              </button>
              <button
                type="button"
                className="lcars-btn btn-lcars-violet"
                style={{ gridColumn: 'span 2' }}
                onClick={() => {
                  setDeviceFilterIp(selectedDevice.ip);
                  setSelectedDevice(null);
                }}
              >
                FILTER INTERCEPT STREAM TO {selectedDevice.ip}
              </button>
            </div>
          </div>
        </div>
      )}

      {toast && (
        <div className="toast mono" role="status" aria-live="polite">
          {toast}
        </div>
      )}
    </>
  );
}
