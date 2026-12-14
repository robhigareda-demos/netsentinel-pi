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

function formatTapeDateTime(dateObj) {
  const time = dateObj.toLocaleTimeString([], {
    hour12: true,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
  const mm = String(dateObj.getMonth() + 1).padStart(2, '0');
  const dd = String(dateObj.getDate()).padStart(2, '0');
  const yy = String(dateObj.getFullYear()).slice(-2);
  return `${time.replace(' ', '')} - ${mm}/${dd}/${yy}`;
}

/**
 * Gritty 1995 Hackers Electric-Blue Plasma Storm + Matrix Digital Rain Canvas.
 * Pre-renders the procedural plasma cloud once so CPU stays ultra-low on Raspberry Pi 4.
 */
function HackersBackdropCanvas({ rainEnabled }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext('2d');
    if (!ctx) return undefined;

    const width = window.innerWidth || 1920;
    const height = window.innerHeight || 720;
    canvas.width = width;
    canvas.height = height;

    // 1. Pre-render Acid Burn electric-cobalt procedural plasma clouds onto an offscreen canvas
    const plasmaW = 240;
    const plasmaH = 90;
    const off = document.createElement('canvas');
    off.width = plasmaW;
    off.height = plasmaH;
    const octx = off.getContext('2d');
    const img = octx.createImageData(plasmaW, plasmaH);
    const data = img.data;

    for (let y = 0; y < plasmaH; y += 1) {
      for (let x = 0; x < plasmaW; x += 1) {
        const nx = x * 0.065;
        const ny = y * 0.085;
        const v1 = Math.sin(nx * 1.4 + Math.cos(ny * 1.1) * 1.8);
        const v2 = Math.cos(ny * 1.7 - Math.sin(nx * 1.3) * 1.6);
        const v3 = Math.sin((nx + ny) * 1.25 + Math.sin((nx - ny) * 0.9));
        const v4 = Math.sin(Math.sqrt(nx * nx + ny * ny) * 1.5);
        const combined = (v1 + v2 + v3 + v4) * 0.25; // -1..1
        // Create electric veins/ridges like 90s fractal plasma wallpapers
        const ridge = 1 - Math.abs(combined);
        const glow = Math.pow(Math.max(0, ridge), 2.3);
        const grain = ((Math.sin(x * 12.9898 + y * 78.233) * 43758.5453) % 1) * 16;

        const idx = (y * plasmaW + x) * 4;
        data[idx] = Math.min(255, Math.max(0, Math.floor(glow * 34 + grain * 0.4)));
        data[idx + 1] = Math.min(255, Math.max(0, Math.floor(glow * 105 + grain * 0.7)));
        data[idx + 2] = Math.min(255, Math.max(0, Math.floor(18 + glow * 238 + grain)));
        data[idx + 3] = 255;
      }
    }
    octx.putImageData(img, 0, 0);

    // 2. Setup Matrix Rain trails
    const fontSize = 15;
    const columns = Math.floor(width / fontSize);
    const drops = Array.from({ length: columns }, () => Math.floor(Math.random() * 48));
    const glyphs = '01アイウエオカキクケコサシスセソタチツテトナニヌネノABCDEF9742#$%';

    let animId = 0;
    let lastFrame = 0;
    let tick = 0;

    // Draw initial crisp plasma frame immediately
    ctx.imageSmoothingEnabled = true;
    ctx.drawImage(off, 0, 0, width, height);

    const draw = (ts) => {
      animId = window.requestAnimationFrame(draw);
      if (ts - lastFrame < 62) return; // ~16 FPS keeps Pi 4 cool
      lastFrame = ts;
      tick += 0.025;

      // Subtle breathing electric-blue plasma drift
      ctx.globalAlpha = 0.22;
      const shiftX = Math.sin(tick) * 18;
      const shiftY = Math.cos(tick * 0.7) * 10;
      ctx.drawImage(off, shiftX - 24, shiftY - 14, width + 48, height + 28);

      // Darken slightly for crisp foreground readability
      ctx.globalAlpha = 1;
      ctx.fillStyle = 'rgba(2, 5, 18, 0.20)';
      ctx.fillRect(0, 0, width, height);

      if (rainEnabled) {
        ctx.font = `bold ${fontSize}px monospace`;
        for (let i = 0; i < drops.length; i += 1) {
          const ch = glyphs[Math.floor(Math.random() * glyphs.length)];
          const x = i * fontSize;
          const y = drops[i] * fontSize;
          const roll = Math.random();
          ctx.fillStyle =
            roll > 0.95
              ? 'rgba(232, 220, 56, 0.78)'
              : roll > 0.7
              ? 'rgba(0, 229, 255, 0.45)'
              : 'rgba(0, 255, 102, 0.52)';
          ctx.fillText(ch, x, y);

          if (y > height && Math.random() > 0.972) {
            drops[i] = 0;
          }
          drops[i] += 1;
        }
      }
    };

    animId = window.requestAnimationFrame(draw);
    return () => window.cancelAnimationFrame(animId);
  }, [rainEnabled]);

  return <canvas ref={canvasRef} className="backdrop-canvas" aria-hidden="true" />;
}

/** 1995 Hackers Wireframe Vector Sweep Radar (~18 FPS) */
function TacticalRadar({ threatLevel, threatCount, deviceCount }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;
    const ctx = canvas.getContext('2d');
    if (!ctx) return undefined;

    const size = 174;
    const cx = size / 2;
    const cy = size / 2;
    const r = 76;
    let angle = 0;
    let animId = 0;
    let lastTs = 0;

    const blips = Array.from({ length: Math.min(12, Math.max(4, deviceCount + threatCount)) }, (_, idx) => ({
      dist: 16 + ((idx * 19) % 52),
      theta: (idx * 1.41) % (Math.PI * 2),
      hostile: idx < Math.min(4, threatCount),
    }));

    const render = (ts) => {
      animId = window.requestAnimationFrame(render);
      if (ts - lastTs < 55) return;
      lastTs = ts;

      angle = (angle + 0.065) % (Math.PI * 2);
      ctx.clearRect(0, 0, size, size);

      const primary =
        threatLevel === 'CRITICAL'
          ? '#ff3529'
          : threatLevel === 'ELEVATED'
          ? '#e8dc38'
          : '#00ff66';

      // Diamond + concentric rings (Acid Burn geometry)
      ctx.strokeStyle = 'rgba(214, 40, 30, 0.55)';
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.moveTo(cx, cy - r);
      ctx.lineTo(cx + r, cy);
      ctx.lineTo(cx, cy + r);
      ctx.lineTo(cx - r, cy);
      ctx.closePath();
      ctx.stroke();

      ctx.strokeStyle = 'rgba(0, 229, 255, 0.30)';
      ctx.lineWidth = 1;
      [0.35, 0.7].forEach((scale) => {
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
      ctx.arc(cx, cy, r - 2, angle - 0.58, angle);
      ctx.closePath();
      ctx.fillStyle =
        threatLevel === 'CRITICAL'
          ? 'rgba(255, 53, 41, 0.28)'
          : 'rgba(232, 220, 56, 0.20)';
      ctx.fill();
      ctx.restore();

      // Sweep arm
      ctx.strokeStyle = primary;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(angle) * (r - 2), cy + Math.sin(angle) * (r - 2));
      ctx.stroke();

      // Blips
      blips.forEach((b) => {
        const bx = cx + Math.cos(b.theta) * b.dist;
        const by = cy + Math.sin(b.theta) * b.dist;
        ctx.beginPath();
        ctx.arc(bx, by, b.hostile ? 4.2 : 2.8, 0, Math.PI * 2);
        ctx.fillStyle = b.hostile ? '#ff3529' : '#e8dc38';
        ctx.fill();
      });
    };

    animId = window.requestAnimationFrame(render);
    return () => window.cancelAnimationFrame(animId);
  }, [threatLevel, threatCount, deviceCount]);

  return <canvas ref={canvasRef} width={174} height={174} className="radar-canvas" aria-hidden="true" />;
}

/** Acid Burn Hazard Flame Diamond Emblem with Animated Crimson Equalizer Edge */
function AcidHazardEmblem() {
  const eqBars = [14, 28, 18, 42, 24, 52, 34, 48, 22, 38, 16, 44, 30, 20, 36, 12];
  return (
    <div className="acid-emblem-wrap" aria-hidden="true">
      <svg viewBox="0 0 280 280" className="acid-diamond-svg">
        <defs>
          <pattern id="acid-raster" width="6" height="4" patternUnits="userSpaceOnUse">
            <rect width="6" height="2" fill="#e8dc38" />
            <rect y="2" width="6" height="2" fill="#9c931f" />
          </pattern>
        </defs>
        {/* Outer Crimson Hazard Diamond */}
        <polygon
          points="140,12 268,140 140,268 12,140"
          fill="rgba(3, 9, 28, 0.72)"
          stroke="#d6281e"
          strokeWidth="12"
          strokeLinejoin="round"
        />
        <polygon
          points="140,24 256,140 140,256 24,140"
          fill="none"
          stroke="#ff5c4d"
          strokeWidth="1.5"
          strokeDasharray="6 4"
        />

        {/* Stylized Acid-Yellow Striped Flame / Firewall Core */}
        <path
          d="M140 52 C156 80 128 96 144 122 C158 106 168 92 174 74 C194 102 186 132 170 148 C184 142 192 128 198 114 C208 144 196 184 166 200 L114 200 C84 184 74 146 88 116 C96 132 106 140 116 142 C102 118 110 82 140 52 Z"
          fill="url(#acid-raster)"
          stroke="#050a18"
          strokeWidth="3"
        />
        <rect x="92" y="208" width="96" height="10" fill="url(#acid-raster)" />

        {/* Animated Crimson Equalizer Bars along bottom-right diamond slope */}
        <g transform="translate(148, 232) rotate(-45)">
          {eqBars.map((len, i) => (
            <rect
              key={i}
              x={i * 7}
              y={-len}
              width="4"
              height={len}
              fill="#ff3529"
              className="acid-eq-bar"
              style={{
                transformOrigin: `${i * 7 + 2}px 0px`,
                animationDelay: `${(i * 0.11).toFixed(2)}s`,
              }}
            />
          ))}
        </g>
      </svg>
    </div>
  );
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
  const [nowDate, setNowDate] = useState(() => new Date());

  const showToast = useCallback((msg) => {
    setToast(msg);
    window.setTimeout(() => setToast(''), 3400);
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => setNowDate(new Date()), 1000);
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
      // Live status indicator reflects backend connectivity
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
        showToast(`EXPUNGED :: ${selectedThreat.target}`);
      } else if (kind === 'allow') {
        await api.allowDomain(selectedThreat.target, selectedThreat.id);
        showToast(`ALLOWLISTED :: ${selectedThreat.target}`);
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
      ? 'posture-critical'
      : summary.threat_level === 'ELEVATED'
      ? 'posture-elevated'
      : 'posture-normal';

  const postureText =
    summary.threat_level === 'CRITICAL'
      ? 'BREACH // EXPUNGE INTRUDER'
      : summary.threat_level === 'ELEVATED'
      ? 'WARNING // ANOMALY DETECTED'
      : 'DOMAIN SECURE // ICE ARMED';

  const tickerText =
    `[ DNS:53 DoH :: CLOUDFLARE 1.1.1.2 + QUAD9 9.9.9.9 ]   ` +
    `[ CANARY DECOYS :: SSH:2222 · TELNET:2323 · IPCAM:8088 · SMB:4450 ]   ` +
    `[ THREAT FEEDS :: URLHAUS · PHISHING ARMY · HAGEZI TIF · OISD · NOCOIN ]   ` +
    `[ U HAVE TREAD UPON MY DOMAIN :: HACK THE PLANET // DEFEND THE LAN ]   `;

  return (
    <>
      <HackersBackdropCanvas rainEnabled={rainEnabled} />
      <div className="grunge-vignette" aria-hidden="true" />
      <div className="crt-scanlines" aria-hidden="true" />

      <div className="console-shell">
        {/* TOP HEADER + ACID BURN METALLIC TAPE */}
        <header className="cmd-top">
          <div className="brand-sweep">
            <span className="brand-kicker">GIBSON-OPS // RPI4</span>
            <span className="brand-name">NETSENTINEL</span>
          </div>

          <div className="top-bar-right">
            <div className="top-controls-row">
              <div className={`hud-pill ${postureClass}`}>
                <span className="pulse-dot" />
                {postureText}
              </div>

              <div className="hud-pill pill-dns">
                DNS :: {overview?.host_ip || 'DETECTING...'}
              </div>

              <div className="hud-pill pill-traps">
                TRAPS {trapsArmed}/4
              </div>

              <div className="pill-banner">
                <span>U HAVE TREAD UPON MY DOMAIN &amp; MUST NOW SUFFER</span>
                <span style={{ color: wsConnected ? 'var(--matrix-green)' : 'var(--hazard-red-bright)' }}>
                  {wsConnected ? '● LINK LIVE' : '● SYNCING'}
                </span>
              </div>

              <button
                type="button"
                className="cmd-btn btn-yellow"
                onClick={() => setRainEnabled((v) => !v)}
              >
                {rainEnabled ? 'RAIN: ON' : 'RAIN: OFF'}
              </button>

              <button
                type="button"
                className={`cmd-btn ${
                  !adguard.reachable
                    ? 'btn-ghost'
                    : adguard.protection_enabled
                    ? 'btn-green'
                    : 'btn-red'
                }`}
                disabled={!adguard.reachable || busyAction}
                onClick={handleProtectionToggle}
              >
                {!adguard.reachable
                  ? 'DNS OFFLINE'
                  : adguard.protection_enabled
                  ? 'ICE ACTIVE · PAUSE 5M'
                  : 'ICE PAUSED · RESUME'}
              </button>
            </div>

            <div className="acid-tape">
              <span>
                [ {formatTapeDateTime(nowDate)} ] // NODE: {overview?.host_ip || 'LOCALHOST'} // PORT 53 SINKHOLE + ARP WATCHDOG
                <span className="cursor-block" />
              </span>
              <span>
                QUERIES: {adguard.num_dns_queries.toLocaleString()} · BLOCKED: {summary.blocked_24h} · NODES: {summary.active_devices}
              </span>
            </div>
          </div>
        </header>

        {/* MAIN 4-COLUMN GRITTY WORKSPACE */}
        <main className="cmd-body">
          {/* COL 1: BRACKETED FILTER SPINE + VECTOR RADAR */}
          <aside className="spine-col" aria-label="Tactical Filters">
            <button
              type="button"
              className={`spine-tab tab-all ${filterMode === 'all' ? 'active' : ''}`}
              onClick={() => setFilterMode('all')}
            >
              <span>[ ALL INTERCEPTS</span>
              <span className="tab-count">{counts.all}</span>
            </button>
            <button
              type="button"
              className={`spine-tab tab-crit ${filterMode === 'critical' ? 'active' : ''}`}
              onClick={() => setFilterMode('critical')}
            >
              <span>[ CANARY / CRIT</span>
              <span className="tab-count">{counts.critical}</span>
            </button>
            <button
              type="button"
              className={`spine-tab tab-mal ${filterMode === 'malware' ? 'active' : ''}`}
              onClick={() => setFilterMode('malware')}
            >
              <span>[ MALWARE / C2</span>
              <span className="tab-count">{counts.malware}</span>
            </button>
            <button
              type="button"
              className={`spine-tab tab-rogue ${filterMode === 'devices' ? 'active' : ''}`}
              onClick={() => setFilterMode('devices')}
            >
              <span>[ ROGUE NODES</span>
              <span className="tab-count">{counts.devices}</span>
            </button>
            <button
              type="button"
              className={`spine-tab tab-track ${filterMode === 'trackers' ? 'active' : ''}`}
              onClick={() => setFilterMode('trackers')}
            >
              <span>[ TRACKERS</span>
              <span className="tab-count">{counts.trackers}</span>
            </button>

            <div className="radar-shell">
              <div className="radar-head">
                <span>&gt; VECTOR SWEEP</span>
                <span>360°</span>
              </div>
              <TacticalRadar
                threatLevel={summary.threat_level}
                threatCount={counts.critical + counts.malware}
                deviceCount={summary.active_devices}
              />
              <div className="radar-foot">
                <span>GRID: ARMED</span>
                <span>{summary.active_devices} NODES</span>
              </div>
            </div>
          </aside>

          {/* COL 2: TELEMETRY READOUTS + ANIMATED CRIMSON EQUALIZER */}
          <section className="metrics-col" aria-label="System Metrics">
            <div className="metric-box m-green">
              <span className="metric-lbl">&gt; EXPUNGED (24H)</span>
              <span className="metric-num" style={{ color: 'var(--matrix-green)' }}>
                {summary.blocked_24h}
              </span>
              <span className="metric-sub">
                {adguard.num_dns_queries.toLocaleString()} DNS PACKETS INSPECTED
              </span>
            </div>

            <div className="metric-box m-red">
              <span className="metric-lbl">&gt; CANARY TRAP HITS</span>
              <span
                className="metric-num"
                style={{
                  color:
                    summary.canary_hits_24h > 0 ? 'var(--hazard-red-bright)' : 'var(--acid-yellow)',
                }}
              >
                {summary.canary_hits_24h}
              </span>
              <span className="metric-sub">SSH · TELNET · IPCAM · SMB</span>
            </div>

            <div className="metric-box">
              <span className="metric-lbl">&gt; LAN NODES MAPPED</span>
              <span className="metric-num" style={{ color: 'var(--cyber-cyan)' }}>
                {summary.active_devices}
              </span>
              <span className="metric-sub">
                {summary.untrusted_devices} UNVERIFIED / NEW
              </span>
            </div>

            <div className="metric-box m-yellow">
              <span className="metric-lbl">&gt; DNS RESOLVE TIME</span>
              <span className="metric-num" style={{ color: 'var(--acid-yellow)' }}>
                {adguard.avg_processing_time_ms}
                <span style={{ fontSize: 15 }}>ms</span>
              </span>
              <span className="metric-sub">
                {adguard.reachable ? 'ADGUARD DoH :: LOCKED' : 'WAITING ON ADGUARD'}
              </span>
            </div>

            <div className="eq-panel">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="metric-lbl" style={{ color: 'var(--acid-yellow)' }}>
                  &gt; 24H THREAT EQ
                </span>
                <span style={{ fontSize: 10, color: 'var(--hazard-red-bright)', fontWeight: 900 }}>
                  LIVE SPECTRUM
                </span>
              </div>
              <div className="eq-bars" aria-label="24 hour threat equalizer">
                {(summary.hourly_activity || []).map((val, idx) => (
                  <div
                    key={idx}
                    className="eq-bar"
                    title={`T-${24 - idx}h: ${val} intercept(s)`}
                    style={{
                      height: `${Math.max(16, Math.round((val / maxSpark) * 100))}%`,
                      animationDelay: `${(idx * 0.13).toFixed(2)}s`,
                    }}
                  />
                ))}
              </div>
            </div>
          </section>

          {/* COL 3: CENTER INTERCEPT MONITOR + ACID BURN HAZARD EMBLEM */}
          <section className="grunge-panel" aria-label="Live Threat Stream">
            <div className="grunge-head">
              <span className="grunge-title">
                &gt; DOMAIN INTERCEPT STREAM
                {deviceFilterIp ? ` [NODE: ${deviceFilterIp}]` : ''}
              </span>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                {deviceFilterIp && (
                  <button
                    type="button"
                    className="cmd-btn btn-yellow"
                    style={{ minHeight: 26, padding: '0 10px', fontSize: 10 }}
                    onClick={() => setDeviceFilterIp('')}
                  >
                    CLEAR NODE
                  </button>
                )}
                <span className="grunge-sub">[ TAP ROW TO INSPECT ]</span>
              </div>
            </div>

            {filteredThreats.length === 0 ? (
              <div className="acid-idle">
                <div className="acid-tagline">
                  LEAVE B4 U R EXPUNGED // PERIMETER ICE ACTIVE
                </div>
                <AcidHazardEmblem />
                <div className="acid-desc">
                  Set your computer or router DNS to{' '}
                  <strong style={{ color: 'var(--acid-yellow)' }}>
                    {overview?.host_ip || 'THIS PI IP'}
                  </strong>
                  . Malware domains, C2 beacons, phishing hosts, unknown LAN devices, and
                  Canary port probes stream live here—tap any intercept to investigate or expunge.
                </div>
                <div className="acid-chips">
                  <span className="acid-chip">URLHAUS + THREATFOX</span>
                  <span className="acid-chip">PHISHING ARMY</span>
                  <span className="acid-chip">HAGEZI TIF</span>
                  <span className="acid-chip">4 CANARY TRAPS</span>
                </div>
              </div>
            ) : (
              <div className="scroll-zone">
                {filteredThreats.map((threat) => (
                  <button
                    key={threat.id}
                    type="button"
                    className={`threat-row sev-${threat.severity} ${
                      threat.acknowledged ? 'ack' : ''
                    }`}
                    onClick={() => openThreatInspector(threat)}
                  >
                    <div className="t-main">
                      <div className="t-top">
                        <span className={`tag tag-${threat.severity}`}>{threat.severity}</span>
                        <span className="tag tag-cat">{threat.category}</span>
                        <span className="t-target">{threat.target}</span>
                      </div>
                      <div className="t-reason">{threat.reason}</div>
                    </div>
                    <div className="t-right">
                      <span style={{ fontSize: 13, fontWeight: 800, color: 'var(--cyber-cyan)' }}>
                        {threat.device_name || threat.device_ip}
                      </span>
                      <span style={{ fontSize: 11, color: 'var(--acid-yellow)' }}>
                        {formatTime(threat.created_at)} · {threat.action_taken.toUpperCase()}
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>

          {/* COL 4: RIGHT SUBNET NODE REGISTRY */}
          <section className="grunge-panel panel-nodes" aria-label="LAN Device Watchlist">
            <div className="grunge-head">
              <span className="grunge-title">&gt; SUBNET NODE REGISTRY</span>
              <span className="grunge-sub">{devices.length} DETECTED</span>
            </div>

            {devices.length === 0 ? (
              <div className="acid-idle">
                <div className="acid-tagline" style={{ fontSize: 14 }}>
                  &gt; MAPPING ARP NEIGHBORS...
                </div>
                <div className="acid-desc">
                  Active LAN hosts populate automatically with MAC vendor lookup, blocked-hit
                  counters, and one-tap DNS quarantine.
                </div>
              </div>
            ) : (
              <div className="scroll-zone">
                {devices.map((dev) => (
                  <button
                    key={dev.mac}
                    type="button"
                    className="node-row"
                    onClick={() => {
                      setSelectedThreat(null);
                      setSelectedDevice(dev);
                    }}
                  >
                    <div>
                      <div className="node-name">
                        &gt; {dev.hostname || dev.vendor || dev.ip}
                      </div>
                      <div className="node-sub">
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
                      <span style={{ fontSize: 11, color: 'var(--acid-yellow)' }}>
                        {dev.blocked_count} BLOCKED
                      </span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>
        </main>

        {/* BOTTOM INDUSTRIAL METALLIC TICKER */}
        <footer className="cmd-bottom">
          <div className="bottom-stub">
            <span>&gt; NETSENTINEL</span>
            <span>RPI4-64</span>
          </div>
          <div className="ticker-track">
            <div className="ticker-inner">
              {tickerText}
              {tickerText}
            </div>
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
                <div style={{ fontSize: 17, fontWeight: 900, color: '#ffffff', wordBreak: 'break-all' }}>
                  {selectedThreat.target}
                </div>
              </div>
              <button
                type="button"
                className="cmd-btn btn-yellow"
                onClick={() => setSelectedThreat(null)}
              >
                CLOSE
              </button>
            </div>

            <div className="drawer-body">
              <div className="detail-grid">
                <div className="detail-box">
                  <div className="detail-lbl">&gt; ORIGIN NODE</div>
                  <div className="detail-val">
                    {selectedThreat.device_name || 'UNKNOWN HOST'}
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--cyber-cyan)' }}>
                    {selectedThreat.device_ip}
                    {selectedThreat.device_mac ? ` :: ${selectedThreat.device_mac}` : ''}
                  </div>
                </div>
                <div className="detail-box">
                  <div className="detail-lbl">&gt; INTERCEPT TIME</div>
                  <div className="detail-val">{formatTime(selectedThreat.created_at)}</div>
                  <div style={{ fontSize: 12, color: 'var(--matrix-green)' }}>
                    STATUS: {selectedThreat.action_taken.toUpperCase()}
                  </div>
                </div>
              </div>

              <div className="intel-panel">
                <h4>&gt; INTERCEPT TELEMETRY</h4>
                <div style={{ fontSize: 13, lineHeight: 1.5, color: '#ffffff' }}>
                  {selectedThreat.reason}
                </div>
                {selectedThreat.details?.payload_preview && (
                  <div
                    style={{
                      marginTop: 8,
                      padding: 8,
                      borderRadius: 4,
                      background: '#020510',
                      border: '1px solid var(--hazard-red)',
                      color: 'var(--matrix-green)',
                      fontSize: 12,
                    }}
                  >
                    PAYLOAD&gt; {selectedThreat.details.payload_preview}
                  </div>
                )}
              </div>

              <div className="intel-panel">
                <h4>&gt; LIVE THREAT INTELLIGENCE (THREATFOX + GEOIP)</h4>
                {intelLoading ? (
                  <div style={{ fontSize: 12, color: 'var(--cyber-cyan)' }}>
                    QUERYING EXTERNAL THREAT FEEDS...
                  </div>
                ) : intelData ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
                    {intelData.threatfox?.matched ? (
                      <div style={{ color: 'var(--hazard-red-bright)', fontWeight: 900 }}>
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
                      <div style={{ color: 'var(--acid-yellow)' }}>
                        GEOIP: {intelData.geo.city ? `${intelData.geo.city}, ` : ''}
                        {intelData.geo.country} :: {intelData.geo.org} (AS{intelData.geo.asn})
                      </div>
                    )}
                    {intelData.geo?.note && (
                      <div style={{ color: 'var(--text-muted)' }}>{intelData.geo.note}</div>
                    )}
                    {intelData.resolved_ips?.length > 0 && (
                      <div style={{ color: 'var(--cyber-cyan)' }}>
                        RESOLVED IPs: {intelData.resolved_ips.join(', ')}
                      </div>
                    )}
                  </div>
                ) : (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    EXTERNAL ENRICHMENT UNAVAILABLE.
                  </div>
                )}
              </div>

              <div className="intel-panel" style={{ borderColor: 'var(--border-yellow)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <h4 style={{ margin: 0, color: 'var(--acid-yellow)' }}>
                    &gt; GEMINI AI TRIAGE ({overview?.gemini_model || 'gemini-3.8-flash'})
                  </h4>
                  <button
                    type="button"
                    className="cmd-btn btn-yellow"
                    style={{ minHeight: 34, fontSize: 11 }}
                    disabled={geminiLoading}
                    onClick={handleExplainGemini}
                  >
                    {geminiLoading ? 'ANALYZING...' : 'EXPLAIN THREAT'}
                  </button>
                </div>
                {geminiResult ? (
                  <div style={{ fontSize: 13, lineHeight: 1.5, color: '#ffffff' }}>
                    <p style={{ margin: '0 0 6px 0' }}>{geminiResult.summary}</p>
                    <p style={{ margin: 0, fontWeight: 900, color: 'var(--matrix-green)' }}>
                      DIRECTIVE: {geminiResult.recommended_action}
                    </p>
                  </div>
                ) : (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    {overview?.gemini_configured
                      ? 'Tap EXPLAIN THREAT for an AI risk summary and remediation directive.'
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
                    className="cmd-btn btn-red"
                    style={{ minHeight: 46 }}
                    disabled={busyAction}
                    onClick={() => handleThreatAction('block')}
                  >
                    EXPUNGE / BLOCK FOREVER
                  </button>
                  <button
                    type="button"
                    className="cmd-btn btn-green"
                    style={{ minHeight: 46 }}
                    disabled={busyAction}
                    onClick={() => handleThreatAction('allow')}
                  >
                    ALLOWLIST DOMAIN
                  </button>
                </>
              )}
              <button
                type="button"
                className="cmd-btn btn-yellow"
                style={{ minHeight: 46 }}
                disabled={busyAction}
                onClick={() => handleThreatAction('quarantine')}
              >
                QUARANTINE NODE
              </button>
              <button
                type="button"
                className="cmd-btn btn-cyan"
                style={{ minHeight: 46 }}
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
                  &gt; {selectedDevice.hostname || selectedDevice.vendor}
                </div>
                <div style={{ fontSize: 13, color: 'var(--cyber-cyan)' }}>
                  {selectedDevice.ip} :: {selectedDevice.mac}
                </div>
              </div>
              <button
                type="button"
                className="cmd-btn btn-yellow"
                onClick={() => setSelectedDevice(null)}
              >
                CLOSE
              </button>
            </div>

            <div className="drawer-body">
              <div className="detail-grid">
                <div className="detail-box">
                  <div className="detail-lbl">&gt; HARDWARE VENDOR</div>
                  <div className="detail-val">{selectedDevice.vendor}</div>
                </div>
                <div className="detail-box">
                  <div className="detail-lbl">&gt; INTERCEPTS BLOCKED</div>
                  <div className="detail-val" style={{ color: 'var(--matrix-green)' }}>
                    {selectedDevice.blocked_count}
                  </div>
                </div>
                <div className="detail-box">
                  <div className="detail-lbl">&gt; FIRST SEEN</div>
                  <div className="detail-val">{formatTime(selectedDevice.first_seen)}</div>
                </div>
                <div className="detail-box">
                  <div className="detail-lbl">&gt; LAST SEEN</div>
                  <div className="detail-val">{formatTime(selectedDevice.last_seen)}</div>
                </div>
              </div>
            </div>

            <div className="drawer-actions">
              <button
                type="button"
                className="cmd-btn btn-green"
                style={{ minHeight: 46 }}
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
                className={`cmd-btn ${selectedDevice.quarantined ? 'btn-cyan' : 'btn-red'}`}
                style={{ minHeight: 46 }}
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
                className="cmd-btn btn-yellow"
                style={{ gridColumn: 'span 2', minHeight: 46 }}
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
        <div className="toast" role="status" aria-live="polite">
          {toast}
        </div>
      )}
    </>
  );
}
