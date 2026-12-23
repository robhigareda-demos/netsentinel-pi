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

function formatDuration(totalSec) {
  if (totalSec === null || totalSec === undefined) return 'N/A';
  const s = Math.max(0, Math.floor(totalSec));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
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
 * Enables reliable finger-drag and mouse-emulated USB touchscreen scrolling
 * inside Chromium kiosk containers while preserving crisp tap-to-inspect clicks.
 */
function useTouchDragScroll() {
  const ref = useRef(null);
  const state = useRef({
    active: false,
    pointerId: null,
    startY: 0,
    startScrollTop: 0,
    dragged: false,
  });

  const onPointerDown = useCallback((e) => {
    const el = ref.current;
    if (!el || (e.pointerType === 'mouse' && e.button !== 0)) return;
    state.current = {
      active: true,
      pointerId: e.pointerId,
      startY: e.clientY,
      startScrollTop: el.scrollTop,
      dragged: false,
    };
  }, []);

  const onPointerMove = useCallback((e) => {
    const el = ref.current;
    const st = state.current;
    if (!el || !st.active || st.pointerId !== e.pointerId) return;
    const dy = e.clientY - st.startY;
    if (!st.dragged && Math.abs(dy) > 8) {
      st.dragged = true;
      try {
        el.setPointerCapture(e.pointerId);
      } catch {
        // Ignore if pointer capture is unavailable
      }
    }
    if (st.dragged) {
      el.scrollTop = st.startScrollTop - dy;
    }
  }, []);

  const finish = useCallback((e) => {
    const el = ref.current;
    const st = state.current;
    if (!st.active || st.pointerId !== e.pointerId) return;
    st.active = false;
    st.pointerId = null;
    if (el && st.dragged) {
      try {
        el.releasePointerCapture(e.pointerId);
      } catch {
        // Ignore
      }
    }
  }, []);

  const onClickCapture = useCallback((e) => {
    if (state.current.dragged) {
      e.stopPropagation();
      e.preventDefault();
      state.current.dragged = false;
    }
  }, []);

  const scrollStep = useCallback((deltaPx) => {
    const el = ref.current;
    if (!el) return;
    el.scrollBy({ top: deltaPx, behavior: 'smooth' });
  }, []);

  return {
    ref,
    scrollStep,
    bind: {
      onPointerDown,
      onPointerMove,
      onPointerUp: finish,
      onPointerCancel: finish,
      onClickCapture,
    },
  };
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
  const [groupAlerts, setGroupAlerts] = useState(true);
  const [selectedThreat, setSelectedThreat] = useState(null);
  const [selectedDevice, setSelectedDevice] = useState(null);
  const [intelData, setIntelData] = useState(null);
  const [intelLoading, setIntelLoading] = useState(false);
  const [geminiResult, setGeminiResult] = useState(null);
  const [geminiLoading, setGeminiLoading] = useState(false);
  const [briefingOpen, setBriefingOpen] = useState(false);
  const [socTab, setSocTab] = useState('agent');
  const [briefingResult, setBriefingResult] = useState(null);
  const [briefingLoading, setBriefingLoading] = useState(false);
  const [agentMessages, setAgentMessages] = useState([
    {
      role: 'assistant',
      text: 'NetSentinel AI SOC Agent online. I have live visibility into your DNS shield, behavioral anomalies, Toxic Combinations, ARP devices, and 7 Canary traps. Ask anything or tap a quick prompt below.',
      suggested_query: '',
      follow_ups: [
        'What needs my attention right now?',
        'Explain any Toxic Combinations',
        'Which device is the noisiest today?',
      ],
    },
  ]);
  const [agentInput, setAgentInput] = useState('');
  const [agentLoading, setAgentLoading] = useState(false);
  const [siemOpen, setSiemOpen] = useState(false);
  const [siemTab, setSiemTab] = useState('hunt');
  const [siemPresets, setSiemPresets] = useState([]);
  const [siemQuery, setSiemQuery] = useState('-cat:tracker last:24h');
  const [siemResult, setSiemResult] = useState(null);
  const [siemLoading, setSiemLoading] = useState(false);
  const [toxicCombos, setToxicCombos] = useState([]);
  const [toxicLoading, setToxicLoading] = useState(false);
  const [trapsOpen, setTrapsOpen] = useState(false);
  const [cliOpen, setCliOpen] = useState(false);
  const [cliInput, setCliInput] = useState('');
  const [cliBusy, setCliBusy] = useState(false);
  const [cliHistory, setCliHistory] = useState([]);
  const [cliHistIdx, setCliHistIdx] = useState(-1);
  const [cliLog, setCliLog] = useState([
    {
      command: 'banner',
      ok: true,
      output:
        'NETSENTINEL ZERO-TRUST SOC CLI v1.0 — ALLOWLISTED SANDBOXED COMMAND CONSOLE\n' +
        "Type 'help' for available commands, Tab to autocomplete, Up/Down for history.",
    },
  ]);
  const cliInputRef = useRef(null);
  const cliLogRef = useRef(null);
  const [adminOpen, setAdminOpen] = useState(false);
  const [adminStatus, setAdminStatus] = useState({
    authenticated: false,
    pin_configured: false,
    locked_seconds: 0,
  });
  const [adminCredential, setAdminCredential] = useState('');
  const [adminError, setAdminError] = useState('');
  const [adminTab, setAdminTab] = useState('system');
  const [adminDiag, setAdminDiag] = useState(null);
  const [adminLoading, setAdminLoading] = useState(false);
  const [deviceAudit, setDeviceAudit] = useState(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [deviceNickname, setDeviceNickname] = useState('');
  const [busyAction, setBusyAction] = useState(false);
  const [toast, setToast] = useState('');
  const [nowDate, setNowDate] = useState(() => new Date());

  const threatScroll = useTouchDragScroll();
  const deviceScroll = useTouchDragScroll();
  const drawerScroll = useTouchDragScroll();
  const deviceDrawerScroll = useTouchDragScroll();
  const briefingDrawerScroll = useTouchDragScroll();
  const siemDrawerScroll = useTouchDragScroll();
  const trapsDrawerScroll = useTouchDragScroll();
  const adminDrawerScroll = useTouchDragScroll();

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
        } else if (msg.type === 'auto_quarantine' && msg.payload) {
          setOverview((cur) =>
            cur
              ? {
                  ...cur,
                  canary_auto_quarantine: Boolean(msg.payload.canary_auto_quarantine),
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
      if (res.explanation?.usage) {
        setOverview((cur) => (cur ? { ...cur, gemini_usage: res.explanation.usage } : cur));
      }
    } catch (err) {
      showToast(`AI TRIAGE ERROR: ${err.message}`);
    } finally {
      setGeminiLoading(false);
    }
  };

  const handleRunSocBriefing = async () => {
    setBriefingLoading(true);
    try {
      const res = await api.runSocBriefing();
      setBriefingResult(res.briefing || null);
      if (res.briefing?.usage) {
        setOverview((cur) => (cur ? { ...cur, gemini_usage: res.briefing.usage } : cur));
      }
    } catch (err) {
      showToast(`BRIEFING ERROR: ${err.message}`);
    } finally {
      setBriefingLoading(false);
    }
  };

  const handleAuditDevice = async (device) => {
    setAuditLoading(true);
    setDeviceAudit(null);
    try {
      const res = await api.auditDevice(device.mac);
      setDeviceAudit(res.audit || null);
      showToast(`PORT AUDIT COMPLETE :: ${res.audit?.grade || 'DONE'}`);
    } catch (err) {
      showToast(`AUDIT ERROR: ${err.message}`);
    } finally {
      setAuditLoading(false);
    }
  };

  const handleAutoQuarantineToggle = async () => {
    const nextVal = !Boolean(overview?.canary_auto_quarantine);
    setBusyAction(true);
    try {
      await api.toggleAutoQuarantine(nextVal);
      showToast(
        nextVal
          ? 'CANARY AUTO-QUARANTINE ARMED (TRAPS ONLY)'
          : 'CANARY AUTO-QUARANTINE DISARMED'
      );
      await refreshAll();
    } catch (err) {
      showToast(`TOGGLE FAILED: ${err.message}`);
    } finally {
      setBusyAction(false);
    }
  };

  const loadAdminDiagnostics = useCallback(async () => {
    setAdminLoading(true);
    try {
      const diag = await api.getAdminDiagnostics();
      setAdminDiag(diag);
      setAdminStatus((prev) => ({ ...prev, authenticated: true }));
      setAdminError('');
    } catch (err) {
      setAdminDiag(null);
      setAdminStatus((prev) => ({ ...prev, authenticated: false }));
      setAdminError(err.message);
    } finally {
      setAdminLoading(false);
    }
  }, []);

  const openCliFlyout = useCallback(async () => {
    setSelectedThreat(null);
    setSelectedDevice(null);
    setBriefingOpen(false);
    setSiemOpen(false);
    setTrapsOpen(false);
    setAdminOpen(false);
    setAdminError('');
    setCliOpen(true);
    try {
      const st = await api.getAdminStatus();
      setAdminStatus(st);
    } catch {
      setAdminStatus({ authenticated: false, pin_configured: false, locked_seconds: 0 });
    }
  }, []);

  useEffect(() => {
    if (cliOpen && adminStatus.authenticated) {
      window.setTimeout(() => {
        if (cliInputRef.current) cliInputRef.current.focus();
      }, 60);
    }
  }, [cliOpen, adminStatus.authenticated]);

  useEffect(() => {
    if (cliLogRef.current) {
      cliLogRef.current.scrollTop = cliLogRef.current.scrollHeight;
    }
  }, [cliLog, cliOpen]);

  const handleRunCliCommand = async (overrideCmd = null) => {
    const cmd = (overrideCmd !== null ? overrideCmd : cliInput).trim();
    if (!cmd || cliBusy) return;
    if (overrideCmd === null) setCliInput('');
    setCliHistory((prev) => [cmd, ...prev.filter((c) => c !== cmd)].slice(0, 50));
    setCliHistIdx(-1);
    setCliBusy(true);
    try {
      const res = await api.runAdminCli(cmd);
      if (res.action === 'clear') {
        setCliLog([]);
      } else if (res.action === 'lock') {
        await handleAdminLogout();
      } else {
        setCliLog((prev) => [
          ...prev.slice(-60),
          { command: cmd, ok: Boolean(res.ok), output: res.output || '' },
        ]);
      }
      if (res.refresh_ui) {
        await refreshAll();
      }
    } catch (err) {
      if (String(err.message).toLowerCase().includes('auth')) {
        setAdminStatus((prev) => ({ ...prev, authenticated: false }));
      }
      setCliLog((prev) => [
        ...prev.slice(-60),
        { command: cmd, ok: false, output: `ERROR: ${err.message}` },
      ]);
    } finally {
      setCliBusy(false);
      window.setTimeout(() => {
        if (cliInputRef.current) cliInputRef.current.focus();
      }, 20);
    }
  };

  const handleCliKeyDown = (e) => {
    const cliVerbs = [
      'help', 'status', 'health', 'devices', 'rename', 'trust', 'untrust',
      'quarantine', 'unquarantine', 'audit', 'allow', 'block', 'rules',
      'hunt', 'toxic', 'traps', 'intel', 'ack', 'shield', 'routes', 'ifaces',
      'ping', 'prune', 'ask', 'clear', 'lock',
    ];
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (cliHistory.length === 0) return;
      const nextIdx = Math.min(cliHistory.length - 1, cliHistIdx + 1);
      setCliHistIdx(nextIdx);
      setCliInput(cliHistory[nextIdx]);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (cliHistIdx <= 0) {
        setCliHistIdx(-1);
        setCliInput('');
      } else {
        const nextIdx = cliHistIdx - 1;
        setCliHistIdx(nextIdx);
        setCliInput(cliHistory[nextIdx]);
      }
    } else if (e.key === 'Tab') {
      e.preventDefault();
      const val = cliInput.trim().toLowerCase();
      if (!val || val.includes(' ')) return;
      const match = cliVerbs.find((v) => v.startsWith(val));
      if (match) setCliInput(`${match} `);
    }
  };

  const openAdminPortal = useCallback(async () => {
    setSelectedThreat(null);
    setSelectedDevice(null);
    setBriefingOpen(false);
    setTrapsOpen(false);
    setAdminError('');
    setAdminOpen(true);
    try {
      const st = await api.getAdminStatus();
      setAdminStatus(st);
      if (st.authenticated) {
        await loadAdminDiagnostics();
      } else {
        setAdminDiag(null);
      }
    } catch {
      setAdminStatus({ authenticated: false, pin_configured: false, locked_seconds: 0 });
    }
  }, [loadAdminDiagnostics]);

  const handleAdminLogin = async (e) => {
    if (e) e.preventDefault();
    if (!adminCredential.trim()) return;
    setAdminLoading(true);
    setAdminError('');
    try {
      await api.adminLogin(adminCredential.trim());
      setAdminCredential('');
      showToast('ADMIN SESSION UNLOCKED');
      await loadAdminDiagnostics();
    } catch (err) {
      setAdminError(err.message);
      try {
        const st = await api.getAdminStatus();
        setAdminStatus(st);
      } catch {
        // Ignore
      }
    } finally {
      setAdminLoading(false);
    }
  };

  const handleAdminLogout = async () => {
    try {
      await api.adminLogout();
    } catch {
      // Ignore
    }
    setAdminDiag(null);
    setAdminCredential('');
    setAdminStatus((prev) => ({ ...prev, authenticated: false }));
    showToast('ADMIN PORTAL LOCKED');
  };

  const handleAdminPrune = async () => {
    setBusyAction(true);
    try {
      const res = await api.adminPruneDb();
      showToast(`DB PRUNED (${res.pruned_threats} ROWS) & WAL CHECKPOINTED`);
      await loadAdminDiagnostics();
    } catch (err) {
      showToast(`PRUNE FAILED: ${err.message}`);
    } finally {
      setBusyAction(false);
    }
  };

  const handleAdminResetGateway = async () => {
    setBusyAction(true);
    try {
      await api.adminResetGatewayPin();
      showToast('GATEWAY MAC PIN CLEARED (RE-PINNING NEXT POLL)');
      await loadAdminDiagnostics();
      await refreshAll();
    } catch (err) {
      showToast(`RESET FAILED: ${err.message}`);
    } finally {
      setBusyAction(false);
    }
  };

  const runSiemSearch = useCallback(async (queryText) => {
    setSiemLoading(true);
    try {
      const res = await api.searchSiem(queryText, 150);
      setSiemResult(res);
    } catch (err) {
      showToast(`SIEM SEARCH ERROR: ${err.message}`);
    } finally {
      setSiemLoading(false);
    }
  }, [showToast]);

  const loadToxicCombinations = useCallback(async () => {
    setToxicLoading(true);
    try {
      const res = await api.getToxicCombinations(24);
      setToxicCombos(res.combinations || []);
    } catch {
      setToxicCombos([]);
    } finally {
      setToxicLoading(false);
    }
  }, []);

  const openSiemFlyout = useCallback(
    async (initialTab = 'hunt', initialQuery = null) => {
      setSelectedThreat(null);
      setSelectedDevice(null);
      setBriefingOpen(false);
      setTrapsOpen(false);
      setAdminOpen(false);
      setSiemTab(initialTab);
      setSiemOpen(true);
      const qToRun = initialQuery !== null ? initialQuery : siemQuery;
      if (initialQuery !== null) setSiemQuery(initialQuery);
      try {
        if (siemPresets.length === 0) {
          const p = await api.getSiemPresets();
          setSiemPresets(p.presets || []);
        }
      } catch {
        // Ignore
      }
      await Promise.all([runSiemSearch(qToRun), loadToxicCombinations()]);
    },
    [siemQuery, siemPresets.length, runSiemSearch, loadToxicCombinations]
  );

  const handleSendAgentMessage = async (overrideText = null) => {
    const text = (overrideText !== null ? overrideText : agentInput).trim();
    if (!text || agentLoading) return;
    const historyForApi = agentMessages.slice(-6).map((m) => ({ role: m.role, text: m.text }));
    setAgentMessages((prev) => [...prev, { role: 'user', text }]);
    if (overrideText === null) setAgentInput('');
    setAgentLoading(true);
    try {
      const res = await api.chatSocAgent(text, historyForApi);
      const ag = res.agent || {};
      if (ag.usage) {
        setOverview((cur) => (cur ? { ...cur, gemini_usage: ag.usage } : cur));
      }
      setAgentMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: ag.reply || 'No response received.',
          suggested_query: ag.suggested_query || '',
          follow_ups: ag.follow_ups || [],
          model: ag.model || overview?.gemini_model,
        },
      ]);
    } catch (err) {
      setAgentMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: `SOC Agent error: ${err.message}`,
          suggested_query: '',
          follow_ups: [],
        },
      ]);
    } finally {
      setAgentLoading(false);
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
        if ((selectedThreat.merged_hits || selectedThreat.hit_count || 1) > 1) {
          await api.ackThreatGroup({
            source: selectedThreat.source,
            category: selectedThreat.category,
            device_ip: selectedThreat.device_ip,
            target: selectedThreat.target,
            acknowledged: true,
          });
          showToast('MERGED ALERT GROUP ACKNOWLEDGED');
        } else {
          await api.acknowledgeThreat(selectedThreat.id, true);
          showToast('ALERT ACKNOWLEDGED');
        }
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
    const malCats = [
      'malware',
      'phishing',
      'cryptojacking',
      'dns_tunnel',
      'dga_burst',
      'c2_beacon',
      'suspicious_tld',
      'doh_bypass',
    ];
    const devCats = ['new_device', 'arp_anomaly', 'arp_spoof', 'gateway_scan'];
    return {
      all: threats.length,
      critical: threats.filter(
        (t) => t.severity === 'CRITICAL' || (t.source === 'canary' && t.category !== 'gateway_scan')
      ).length,
      malware: threats.filter((t) => malCats.includes(t.category)).length,
      devices: threats.filter((t) => devCats.includes(t.category)).length,
      trackers: threats.filter((t) => t.category === 'tracker').length,
    };
  }, [threats]);

  const filteredThreats = useMemo(() => {
    const malCats = [
      'malware',
      'phishing',
      'cryptojacking',
      'dns_tunnel',
      'dga_burst',
      'c2_beacon',
      'suspicious_tld',
      'doh_bypass',
    ];
    const devCats = ['new_device', 'arp_anomaly', 'arp_spoof', 'gateway_scan'];
    const base = threats.filter((t) => {
      if (deviceFilterIp && t.device_ip !== deviceFilterIp) return false;
      if (filterMode === 'critical')
        return t.severity === 'CRITICAL' || (t.source === 'canary' && t.category !== 'gateway_scan');
      if (filterMode === 'malware') return malCats.includes(t.category);
      if (filterMode === 'devices') return devCats.includes(t.category);
      if (filterMode === 'trackers') return t.category === 'tracker';
      return true;
    });

    if (!groupAlerts) {
      return base.map((t) => ({ ...t, merged_hits: t.hit_count || 1, merged_rows: 1 }));
    }

    // Merge repeated findings with same (source, category, device_ip, target) into 1 compact row
    const map = new Map();
    for (const t of base) {
      const key = `${t.source}|${t.category}|${t.device_ip}|${t.target}`;
      const hits = t.hit_count || 1;
      if (!map.has(key)) {
        map.set(key, {
          ...t,
          merged_hits: hits,
          merged_rows: 1,
          all_ack: Boolean(t.acknowledged),
        });
      } else {
        const cur = map.get(key);
        cur.merged_hits += hits;
        cur.merged_rows += 1;
        cur.all_ack = cur.all_ack && Boolean(t.acknowledged);
        cur.acknowledged = cur.all_ack;
        if ((t.created_at || 0) > (cur.created_at || 0)) {
          cur.created_at = t.created_at;
          cur.id = t.id;
        }
      }
    }
    return Array.from(map.values());
  }, [threats, filterMode, deviceFilterIp, groupAlerts]);

  const adguard = overview?.adguard || {
    reachable: false,
    protection_enabled: false,
    num_dns_queries: 0,
    avg_processing_time_ms: 0,
  };
  const allTraps = overview?.canary_traps || [];
  const trapsArmed = allTraps.filter((t) => t.status === 'listening').length;
  const totalTraps = Math.max(7, allTraps.length);
  const geminiUsage = overview?.gemini_usage || {
    calls_today: 0,
    max_daily_calls: 25,
    remaining: 25,
  };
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
    `[ 7 CANARY DECOYS :: SSH:2222 · TELNET:2323 · IPCAM:8088 · SMB:4450 · RDP:3389 · MQTT:1883 · REDIS:6379 ]   ` +
    `[ PASSIVE DETECTORS :: DGA BURST · DNS TUNNELING · C2 BEACON · DoH BYPASS · GATEWAY ARP PIN ]   ` +
    `[ MANUAL-ONLY GEMINI AI :: ZERO AUTO-BILLING // DETECT-FIRST ZERO FALSE BLOCKS ]   `;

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
              <button
                type="button"
                className={`hud-pill ${postureClass} pill-interactive`}
                title="Click to open NetSentinel SOC CLI Terminal"
                aria-label="Open NetSentinel SOC CLI Terminal"
                onClick={openCliFlyout}
              >
                <span className="pulse-dot" />
                {postureText} &gt;_
              </button>

              <div className="hud-pill pill-dns">
                DNS :: {overview?.host_ip || 'DETECTING...'}
              </div>

              <button
                type="button"
                className="hud-pill pill-traps pill-interactive"
                aria-label="Inspect Canary Decoy Traps"
                onClick={() => {
                  setSelectedThreat(null);
                  setSelectedDevice(null);
                  setBriefingOpen(false);
                  setAdminOpen(false);
                  setTrapsOpen(true);
                }}
              >
                TRAPS {trapsArmed}/{totalTraps} ▾
              </button>

              <div className="pill-banner">
                <span>U HAVE TREAD UPON MY DOMAIN &amp; MUST NOW SUFFER</span>
                <span style={{ color: wsConnected ? 'var(--matrix-green)' : 'var(--hazard-red-bright)' }}>
                  {wsConnected ? '● LINK LIVE' : '● SYNCING'}
                </span>
              </div>

              <button
                type="button"
                className={`cmd-btn ${
                  (overview?.toxic_combinations_count || 0) > 0 ? 'btn-red' : 'btn-cyan'
                }`}
                onClick={() =>
                  openSiemFlyout(
                    (overview?.toxic_combinations_count || 0) > 0 ? 'toxic' : 'hunt'
                  )
                }
              >
                SIEM HUNT
                {(overview?.toxic_combinations_count || 0) > 0
                  ? ` · ${overview.toxic_combinations_count} TOXIC`
                  : ''}
              </button>

              <button
                type="button"
                className="cmd-btn btn-yellow"
                onClick={() => {
                  setSelectedThreat(null);
                  setSelectedDevice(null);
                  setTrapsOpen(false);
                  setAdminOpen(false);
                  setSiemOpen(false);
                  setSocTab('agent');
                  setBriefingOpen(true);
                }}
              >
                AI AGENT · {geminiUsage.calls_today}/{geminiUsage.max_daily_calls}
              </button>

              <button
                type="button"
                className={`cmd-btn ${adminStatus.authenticated ? 'btn-green' : 'btn-ghost'}`}
                onClick={openAdminPortal}
              >
                {adminStatus.authenticated ? 'ADMIN [OPEN]' : 'ADMIN'}
              </button>

              <button
                type="button"
                className="cmd-btn btn-ghost"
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
                [ {formatTapeDateTime(nowDate)} ] // NODE: {overview?.host_ip || 'LOCALHOST'} //{' '}
                {overview?.pinned_gateway_mac
                  ? `GW ${overview.gateway_ip} PINNED`
                  : 'ARP + DGA/BEACON WATCHDOG'}{' '}
                // AUTO-QUAR: {overview?.canary_auto_quarantine ? 'ON' : 'OFF'}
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
              <span className="metric-sub">SSH · TELNET · CAM · SMB · RDP · MQTT · REDIS</span>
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
                <button
                  type="button"
                  className={`cmd-btn ${groupAlerts ? 'btn-green' : 'btn-ghost'}`}
                  style={{ minHeight: 26, padding: '0 10px', fontSize: 10 }}
                  onClick={() => setGroupAlerts((v) => !v)}
                >
                  {groupAlerts ? 'MERGED' : 'RAW'}
                </button>
                <div className="scroll-controls">
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll intercepts up"
                    onClick={() => threatScroll.scrollStep(-260)}
                  >
                    ▲
                  </button>
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll intercepts down"
                    onClick={() => threatScroll.scrollStep(260)}
                  >
                    ▼
                  </button>
                </div>
                <span className="grunge-sub">[ DRAG OR TAP ]</span>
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
                  <span className="acid-chip">DGA + C2 BEACON</span>
                  <span className="acid-chip">GATEWAY ARP PIN</span>
                  <span className="acid-chip">7 CANARY TRAPS</span>
                </div>
              </div>
            ) : (
              <div className="scroll-zone" ref={threatScroll.ref} {...threatScroll.bind}>
                {filteredThreats.map((threat) => (
                  <div
                    key={threat.id}
                    role="button"
                    tabIndex={0}
                    className={`threat-row sev-${threat.severity} ${
                      threat.acknowledged ? 'ack' : ''
                    }`}
                    onClick={() => openThreatInspector(threat)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        openThreatInspector(threat);
                      }
                    }}
                  >
                    <div className="t-main">
                      <div className="t-top">
                        <span className={`tag tag-${threat.severity}`}>{threat.severity}</span>
                        <span className="tag tag-cat">{threat.category}</span>
                        {(threat.merged_hits || threat.hit_count || 1) > 1 && (
                          <span className="hit-badge">
                            ×{threat.merged_hits || threat.hit_count}
                          </span>
                        )}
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
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* COL 4: RIGHT SUBNET NODE REGISTRY */}
          <section className="grunge-panel panel-nodes" aria-label="LAN Device Watchlist">
            <div className="grunge-head">
              <span className="grunge-title">&gt; SUBNET NODE REGISTRY</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div className="scroll-controls">
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll devices up"
                    onClick={() => deviceScroll.scrollStep(-220)}
                  >
                    ▲
                  </button>
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll devices down"
                    onClick={() => deviceScroll.scrollStep(220)}
                  >
                    ▼
                  </button>
                </div>
                <span className="grunge-sub">{devices.length} DETECTED</span>
              </div>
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
              <div className="scroll-zone" ref={deviceScroll.ref} {...deviceScroll.bind}>
                {devices.map((dev) => (
                  <div
                    key={dev.mac}
                    role="button"
                    tabIndex={0}
                    className="node-row"
                    onClick={() => {
                      setSelectedThreat(null);
                      setDeviceAudit(dev.last_audit?.grade ? dev.last_audit : null);
                      setDeviceNickname(dev.hostname || '');
                      setSelectedDevice(dev);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedThreat(null);
                        setDeviceAudit(dev.last_audit?.grade ? dev.last_audit : null);
                        setDeviceNickname(dev.hostname || '');
                        setSelectedDevice(dev);
                      }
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
                  </div>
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
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div className="scroll-controls">
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll details up"
                    onClick={() => drawerScroll.scrollStep(-200)}
                  >
                    ▲
                  </button>
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll details down"
                    onClick={() => drawerScroll.scrollStep(200)}
                  >
                    ▼
                  </button>
                </div>
                <button
                  type="button"
                  className="cmd-btn btn-yellow"
                  onClick={() => setSelectedThreat(null)}
                >
                  CLOSE
                </button>
              </div>
            </div>

            <div className="drawer-body" ref={drawerScroll.ref} {...drawerScroll.bind}>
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
                    {(selectedThreat.merged_hits || selectedThreat.hit_count || 1) > 1
                      ? ` · ×${selectedThreat.merged_hits || selectedThreat.hit_count} HITS`
                      : ''}
                  </div>
                </div>
              </div>

              <div className="intel-panel">
                <h4>&gt; INTERCEPT TELEMETRY</h4>
                <div style={{ fontSize: 13, lineHeight: 1.5, color: '#ffffff' }}>
                  {selectedThreat.reason}
                </div>
                {selectedThreat.details?.http_meta && (
                  <div
                    style={{
                      marginTop: 8,
                      padding: 8,
                      borderRadius: 4,
                      background: '#020818',
                      border: '1px solid var(--border-cobalt)',
                      fontSize: 12,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 4,
                    }}
                  >
                    <div style={{ color: 'var(--acid-yellow)', fontWeight: 800 }}>
                      HTTP&gt; {selectedThreat.details.http_meta.method}{' '}
                      {selectedThreat.details.http_meta.path}
                    </div>
                    {selectedThreat.details.http_meta.user_agent && (
                      <div style={{ color: 'var(--cyber-cyan)' }}>
                        USER-AGENT: {selectedThreat.details.http_meta.user_agent}
                      </div>
                    )}
                    {(selectedThreat.details.http_meta.x_forwarded_for ||
                      selectedThreat.details.http_meta.x_real_ip) && (
                      <div style={{ color: 'var(--hazard-red-bright)', fontWeight: 900 }}>
                        ORIGIN HEADER:{' '}
                        {selectedThreat.details.http_meta.x_forwarded_for ||
                          selectedThreat.details.http_meta.x_real_ip}
                      </div>
                    )}
                  </div>
                )}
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
                <h4>&gt; LIVE THREAT INTELLIGENCE (THREATFOX + RDAP + GEOIP + ABUSEIPDB)</h4>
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
                    {intelData.rdap?.registered_at && (
                      <div
                        style={{
                          color: intelData.rdap.newly_registered
                            ? 'var(--hazard-red-bright)'
                            : 'var(--cyber-cyan)',
                          fontWeight: intelData.rdap.newly_registered ? 900 : 700,
                        }}
                      >
                        RDAP DOMAIN AGE: REGISTERED {intelData.rdap.registered_at} (
                        {intelData.rdap.age_days}D OLD
                        {intelData.rdap.newly_registered ? ' :: NEWLY REGISTERED!' : ''})
                      </div>
                    )}
                    {intelData.geo?.country && (
                      <div style={{ color: 'var(--acid-yellow)' }}>
                        GEOIP: {intelData.geo.city ? `${intelData.geo.city}, ` : ''}
                        {intelData.geo.country} :: {intelData.geo.org} (AS{intelData.geo.asn})
                      </div>
                    )}
                    {intelData.abuseipdb?.abuse_confidence_score !== undefined && (
                      <div
                        style={{
                          color:
                            intelData.abuseipdb.abuse_confidence_score >= 50
                              ? 'var(--hazard-red-bright)'
                              : 'var(--acid-yellow)',
                          fontWeight: 800,
                        }}
                      >
                        ABUSEIPDB: SCORE {intelData.abuseipdb.abuse_confidence_score}% (
                        {intelData.abuseipdb.total_reports} REPORTS
                        {intelData.abuseipdb.usage_type ? ` · ${intelData.abuseipdb.usage_type}` : ''})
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
                  <div>
                    <h4 style={{ margin: 0, color: 'var(--acid-yellow)' }}>
                      &gt; GEMINI AI TRIAGE ({overview?.gemini_model || 'gemini-3.8-flash'})
                    </h4>
                    <div style={{ fontSize: 10, color: 'var(--text-muted)', marginTop: 2 }}>
                      MANUAL ONLY · TODAY: {geminiUsage.calls_today}/{geminiUsage.max_daily_calls} CALLS
                    </div>
                  </div>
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
              {(selectedThreat.source === 'dns' || selectedThreat.source === 'dns_ai') && (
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
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div className="scroll-controls">
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll device details up"
                    onClick={() => deviceDrawerScroll.scrollStep(-200)}
                  >
                    ▲
                  </button>
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll device details down"
                    onClick={() => deviceDrawerScroll.scrollStep(200)}
                  >
                    ▼
                  </button>
                </div>
                <button
                  type="button"
                  className="cmd-btn btn-yellow"
                  onClick={() => setSelectedDevice(null)}
                >
                  CLOSE
                </button>
              </div>
            </div>

            <div className="drawer-body" ref={deviceDrawerScroll.ref} {...deviceDrawerScroll.bind}>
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

              <form
                className="intel-panel"
                onSubmit={(e) => {
                  e.preventDefault();
                  handleDeviceAction(
                    selectedDevice,
                    { hostname: deviceNickname.trim() },
                    `NODE LABELED :: ${deviceNickname.trim() || 'CLEARED'}`
                  );
                }}
              >
                <h4>&gt; CUSTOM DEVICE LABEL (GREAT FOR PRIVATE / RANDOMIZED MACs)</h4>
                <div className="siem-search-row">
                  <input
                    type="text"
                    className="siem-input"
                    value={deviceNickname}
                    onChange={(e) => setDeviceNickname(e.target.value)}
                    placeholder="e.g. Rob's iPhone, Living Room TV, Garage Camera..."
                    maxLength={64}
                  />
                  <button
                    type="submit"
                    className="cmd-btn btn-yellow"
                    style={{ minHeight: 42 }}
                    disabled={busyAction}
                  >
                    SAVE NAME
                  </button>
                </div>
              </form>

              <div className="intel-panel">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <h4 style={{ margin: 0 }}>&gt; LAN PORT HYGIENE AUDIT (OPT-IN)</h4>
                  <button
                    type="button"
                    className="cmd-btn btn-cyan"
                    style={{ minHeight: 34, fontSize: 11 }}
                    disabled={auditLoading}
                    onClick={() => handleAuditDevice(selectedDevice)}
                  >
                    {auditLoading ? 'SCANNING...' : 'AUDIT PORTS'}
                  </button>
                </div>
                {deviceAudit ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
                    <div
                      style={{
                        fontWeight: 900,
                        color:
                          deviceAudit.grade === 'EXPOSED'
                            ? 'var(--hazard-red-bright)'
                            : deviceAudit.grade === 'REVIEW'
                            ? 'var(--acid-yellow)'
                            : 'var(--matrix-green)',
                      }}
                    >
                      HYGIENE GRADE: {deviceAudit.grade} ({deviceAudit.open_ports.length}/
                      {deviceAudit.ports_checked} RISKY PORTS OPEN)
                    </div>
                    {deviceAudit.open_ports.length === 0 ? (
                      <div style={{ color: 'var(--matrix-green)' }}>
                        No risky LAN services (Telnet, FTP, RTSP, SMB, RDP, VNC, MQTT) exposed.
                      </div>
                    ) : (
                      deviceAudit.open_ports.map((p) => (
                        <div key={p.port} style={{ color: '#ffffff' }}>
                          <span className={`tag tag-${p.risk}`} style={{ marginRight: 8 }}>
                            {p.risk}
                          </span>
                          TCP :{p.port} — {p.service}
                        </div>
                      ))
                    )}
                  </div>
                ) : (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    Tap AUDIT PORTS to check this LAN device for exposed Telnet, FTP, RTSP cameras,
                    SMB, RDP, VNC, or unencrypted MQTT (never blocks traffic).
                  </div>
                )}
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

      {/* UNIFIED LIVE GEMINI SOC AGENT + 24H BRIEFING & DEFENSE CONTROLS DRAWER */}
      {briefingOpen && (
        <div
          className="drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Gemini AI SOC Agent and Briefing"
          onClick={() => setBriefingOpen(false)}
        >
          <div className="drawer drawer-wide" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div>
                <div style={{ fontSize: 18, fontWeight: 900, color: 'var(--acid-yellow)' }}>
                  &gt; GEMINI AI SOC AGENT &amp; DEFENSE MATRIX
                </div>
                <div style={{ fontSize: 12, color: 'var(--cyber-cyan)' }}>
                  MANUAL-ONLY ({overview?.gemini_model || 'gemini-3.8-flash'} /{' '}
                  {overview?.gemini_briefing_model || 'gemini-4-carbon'}) · BUDGET:{' '}
                  {geminiUsage.calls_today}/{geminiUsage.max_daily_calls} TODAY
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div className="scroll-controls">
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll AI SOC up"
                    onClick={() => briefingDrawerScroll.scrollStep(-220)}
                  >
                    ▲
                  </button>
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll AI SOC down"
                    onClick={() => briefingDrawerScroll.scrollStep(220)}
                  >
                    ▼
                  </button>
                </div>
                <button
                  type="button"
                  className="cmd-btn btn-yellow"
                  onClick={() => setBriefingOpen(false)}
                >
                  CLOSE
                </button>
              </div>
            </div>

            <div className="admin-tabs" style={{ gridTemplateColumns: '1fr 1fr' }}>
              <button
                type="button"
                className={`admin-tab ${socTab === 'agent' ? 'active' : ''}`}
                onClick={() => setSocTab('agent')}
              >
                LIVE GEMINI SOC AGENT (CHAT)
              </button>
              <button
                type="button"
                className={`admin-tab ${socTab === 'briefing' ? 'active' : ''}`}
                onClick={() => setSocTab('briefing')}
              >
                24H BRIEFING &amp; DEFENSE CONTROLS
              </button>
            </div>

            {socTab === 'agent' ? (
              <>
                <div className="drawer-body" ref={briefingDrawerScroll.ref} {...briefingDrawerScroll.bind}>
                  <div className="chat-quick-chips">
                    {[
                      'What needs my attention right now?',
                      'Explain any Toxic Combinations',
                      'Which device is the noisiest today?',
                      'Check for Canary hits or DoH bypasses',
                      'Give me a quick hardening checklist',
                    ].map((qp) => (
                      <button
                        key={qp}
                        type="button"
                        className="quick-chip"
                        disabled={agentLoading}
                        onClick={() => handleSendAgentMessage(qp)}
                      >
                        {qp}
                      </button>
                    ))}
                  </div>

                  <div className="agent-chat-log">
                    {agentMessages.map((msg, idx) => (
                      <div
                        key={idx}
                        className={`chat-bubble ${msg.role === 'user' ? 'chat-user' : 'chat-ai'}`}
                      >
                        <div
                          style={{
                            fontSize: 10,
                            fontWeight: 900,
                            color: msg.role === 'user' ? 'var(--cyber-cyan)' : 'var(--acid-yellow)',
                            letterSpacing: '0.08em',
                          }}
                        >
                          {msg.role === 'user'
                            ? '> OPERATOR'
                            : `> NETSENTINEL AI${msg.model ? ` (${msg.model})` : ''}`}
                        </div>
                        <div style={{ whiteSpace: 'pre-wrap' }}>{msg.text}</div>
                        {msg.suggested_query && (
                          <div>
                            <button
                              type="button"
                              className="cmd-btn btn-cyan"
                              style={{ minHeight: 30, fontSize: 11, padding: '0 12px' }}
                              onClick={() => openSiemFlyout('hunt', msg.suggested_query)}
                            >
                              RUN IN SIEM HUNT: {msg.suggested_query}
                            </button>
                          </div>
                        )}
                        {msg.follow_ups && msg.follow_ups.length > 0 && (
                          <div className="chat-quick-chips">
                            {msg.follow_ups.map((fup, j) => (
                              <button
                                key={j}
                                type="button"
                                className="quick-chip"
                                disabled={agentLoading}
                                onClick={() => handleSendAgentMessage(fup)}
                              >
                                {fup}
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                    {agentLoading && (
                      <div className="chat-bubble chat-ai" style={{ color: 'var(--cyber-cyan)' }}>
                        &gt; ANALYZING LIVE TELEMETRY WITH GEMINI...
                      </div>
                    )}
                  </div>
                </div>

                <form
                  className="chat-composer"
                  onSubmit={(e) => {
                    e.preventDefault();
                    handleSendAgentMessage();
                  }}
                >
                  <input
                    type="text"
                    className="siem-input"
                    value={agentInput}
                    onChange={(e) => setAgentInput(e.target.value)}
                    placeholder="Ask Gemini SOC Agent about any IP, domain, device, or alert..."
                    disabled={agentLoading}
                  />
                  <button
                    type="submit"
                    className="cmd-btn btn-green"
                    style={{ minHeight: 42 }}
                    disabled={agentLoading || !agentInput.trim()}
                  >
                    SEND
                  </button>
                </form>
              </>
            ) : (
            <div className="drawer-body" ref={briefingDrawerScroll.ref} {...briefingDrawerScroll.bind}>
              <div className="intel-panel" style={{ borderColor: 'var(--border-yellow)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <h4 style={{ margin: 0, color: 'var(--acid-yellow)' }}>
                    &gt; 24H EXECUTIVE AI BRIEFING (ON-DEMAND ONLY)
                  </h4>
                  <button
                    type="button"
                    className="cmd-btn btn-yellow"
                    style={{ minHeight: 34, fontSize: 11 }}
                    disabled={briefingLoading}
                    onClick={handleRunSocBriefing}
                  >
                    {briefingLoading ? 'GENERATING...' : 'RUN AI BRIEFING'}
                  </button>
                </div>
                {briefingResult ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                      <span
                        className="tag tag-LOW"
                        style={{ fontSize: 22, padding: '6px 14px', fontWeight: 900 }}
                      >
                        GRADE: {briefingResult.grade}
                      </span>
                      <span style={{ fontSize: 15, fontWeight: 900, color: '#ffffff' }}>
                        {briefingResult.headline}
                      </span>
                    </div>
                    <div style={{ fontSize: 13, lineHeight: 1.5, color: '#e8f4ff' }}>
                      {briefingResult.summary}
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                      {(briefingResult.top_actions || []).map((act, i) => (
                        <div key={i} style={{ fontSize: 12, color: 'var(--matrix-green)', fontWeight: 700 }}>
                          {i + 1}. {act}
                        </div>
                      ))}
                    </div>
                  </div>
                ) : (
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    No automatic Gemini calls ever run in the background. Tap RUN AI BRIEFING to
                    analyze your last 24 hours of DNS, behavioral anomalies, ARP, and Canary telemetry.
                  </div>
                )}
              </div>

              <div className="intel-panel">
                <h4>&gt; ACTIVE PERIMETER SENSORS (ZERO FALSE-BLOCK MODE)</h4>
                <div className="detail-grid" style={{ marginBottom: 8 }}>
                  <div className="detail-box">
                    <div className="detail-lbl">&gt; GATEWAY ARP PIN</div>
                    <div className="detail-val" style={{ fontSize: 13 }}>
                      {overview?.gateway_ip || 'DETECTING'}
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--matrix-green)' }}>
                      {overview?.pinned_gateway_mac || 'PINNING ON NEXT POLL'}
                    </div>
                  </div>
                  <div className="detail-box">
                    <div className="detail-lbl">&gt; WEBHOOK PUSH</div>
                    <div className="detail-val" style={{ fontSize: 13 }}>
                      {overview?.webhook_configured ? 'ARMED (HTTPS)' : 'NOT SET'}
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      CRITICAL/HIGH ALERTS ONLY
                    </div>
                  </div>
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {allTraps.map((t) => (
                    <span
                      key={`${t.service}-${t.port}`}
                      className={`tag ${t.status === 'listening' ? 'tag-trusted' : 'tag-CRITICAL'}`}
                    >
                      {t.service} :{t.port}
                    </span>
                  ))}
                </div>
              </div>

              <div className="intel-panel" style={{ borderColor: 'var(--border-red)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
                  <div>
                    <h4 style={{ margin: 0, color: 'var(--hazard-red-bright)' }}>
                      &gt; CANARY AUTO-QUARANTINE (OPT-IN)
                    </h4>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                      When ON, any LAN host that probes a decoy Canary port is immediately DNS-quarantined
                      (never quarantines router gateway or Pi; DNS anomalies stay alert-only).
                    </div>
                  </div>
                  <button
                    type="button"
                    className={`cmd-btn ${overview?.canary_auto_quarantine ? 'btn-red' : 'btn-ghost'}`}
                    disabled={busyAction}
                    onClick={handleAutoQuarantineToggle}
                  >
                    {overview?.canary_auto_quarantine ? 'AUTO-QUAR: ON' : 'AUTO-QUAR: OFF'}
                  </button>
                </div>
              </div>
            </div>
            )}
          </div>
        </div>
      )}

      {/* SECURITY ONION SIEM HUNT & WIZ TOXIC COMBINATIONS FLYOUT DRAWER */}
      {siemOpen && (
        <div
          className="drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="SIEM Hunt and Toxic Combinations"
          onClick={() => setSiemOpen(false)}
        >
          <div className="drawer drawer-wide" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div>
                <div style={{ fontSize: 18, fontWeight: 900, color: 'var(--acid-yellow)' }}>
                  &gt; SIEM HUNT &amp; TOXIC COMBINATIONS
                </div>
                <div style={{ fontSize: 12, color: 'var(--cyber-cyan)' }}>
                  SECURITY ONION STRUCTURED HUNT · WIZ MULTI-FACTOR ATTACK PATHS
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div className="scroll-controls">
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll SIEM up"
                    onClick={() => siemDrawerScroll.scrollStep(-220)}
                  >
                    ▲
                  </button>
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll SIEM down"
                    onClick={() => siemDrawerScroll.scrollStep(220)}
                  >
                    ▼
                  </button>
                </div>
                <button
                  type="button"
                  className="cmd-btn btn-yellow"
                  onClick={() => setSiemOpen(false)}
                >
                  CLOSE
                </button>
              </div>
            </div>

            <div className="admin-tabs" style={{ gridTemplateColumns: '1fr 1fr' }}>
              <button
                type="button"
                className={`admin-tab ${siemTab === 'hunt' ? 'active' : ''}`}
                onClick={() => setSiemTab('hunt')}
              >
                SIEM HUNT QUERIES
              </button>
              <button
                type="button"
                className={`admin-tab ${siemTab === 'toxic' ? 'active' : ''}`}
                onClick={() => {
                  setSiemTab('toxic');
                  loadToxicCombinations();
                }}
              >
                TOXIC COMBINATIONS ({toxicCombos.length})
              </button>
            </div>

            <div className="drawer-body" ref={siemDrawerScroll.ref} {...siemDrawerScroll.bind}>
              {siemTab === 'hunt' ? (
                <>
                  <form
                    className="siem-search-row"
                    onSubmit={(e) => {
                      e.preventDefault();
                      runSiemSearch(siemQuery);
                    }}
                  >
                    <input
                      type="text"
                      className="siem-input"
                      value={siemQuery}
                      onChange={(e) => setSiemQuery(e.target.value)}
                      placeholder="e.g. sev:high -cat:tracker ip:192.168.1.50 last:24h min_hits:3"
                    />
                    <button
                      type="submit"
                      className="cmd-btn btn-green"
                      style={{ minHeight: 42 }}
                      disabled={siemLoading}
                    >
                      {siemLoading ? 'HUNTING...' : 'RUN HUNT'}
                    </button>
                    <button
                      type="button"
                      className="cmd-btn btn-ghost"
                      style={{ minHeight: 42 }}
                      onClick={() => {
                        setSiemQuery('');
                        runSiemSearch('');
                      }}
                    >
                      CLR
                    </button>
                  </form>

                  <div className="intel-panel">
                    <h4>&gt; COMMON SIEM HUNT PRESETS (1-TAP)</h4>
                    <div className="preset-grid">
                      {siemPresets.map((preset) => (
                        <button
                          key={preset.id}
                          type="button"
                          className="preset-btn"
                          onClick={() => {
                            setSiemQuery(preset.query);
                            runSiemSearch(preset.query);
                          }}
                        >
                          <span className="preset-name">{preset.label}</span>
                          <span className="preset-q">{preset.query}</span>
                        </button>
                      ))}
                    </div>
                  </div>

                  {siemResult && (
                    <>
                      <div className="intel-panel" style={{ borderColor: 'var(--border-yellow)' }}>
                        <h4>
                          &gt; HUNT AGGREGATIONS ({siemResult.total_rows} ROWS ·{' '}
                          {siemResult.total_hits} TOTAL HITS)
                        </h4>
                        <div className="detail-grid">
                          <div>
                            <div className="detail-lbl" style={{ marginBottom: 4 }}>
                              TOP TARGETS
                            </div>
                            {(siemResult.aggregations?.top_targets || []).length === 0 ? (
                              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>None</div>
                            ) : (
                              siemResult.aggregations.top_targets.map((tg, i) => (
                                <div className="admin-row" key={i} style={{ fontSize: 11 }}>
                                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                    {tg.target}
                                  </span>
                                  <span className="hit-badge">×{tg.hits}</span>
                                </div>
                              ))
                            )}
                          </div>
                          <div>
                            <div className="detail-lbl" style={{ marginBottom: 4 }}>
                              TOP TALKERS
                            </div>
                            {(siemResult.aggregations?.top_devices || []).length === 0 ? (
                              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>None</div>
                            ) : (
                              siemResult.aggregations.top_devices.map((dv, i) => (
                                <div className="admin-row" key={i} style={{ fontSize: 11 }}>
                                  <span>{dv.device_name || dv.device_ip}</span>
                                  <span className="hit-badge">×{dv.hits}</span>
                                </div>
                              ))
                            )}
                          </div>
                        </div>
                      </div>

                      <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                        {(siemResult.threats || []).length === 0 ? (
                          <div className="intel-panel" style={{ fontSize: 12, color: 'var(--matrix-green)' }}>
                            Zero matching events for query: {siemResult.query || '(all)'}
                          </div>
                        ) : (
                          siemResult.threats.map((threat) => (
                            <div
                              key={threat.id}
                              role="button"
                              tabIndex={0}
                              className={`threat-row sev-${threat.severity} ${
                                threat.acknowledged ? 'ack' : ''
                              }`}
                              onClick={() => {
                                setSiemOpen(false);
                                openThreatInspector(threat);
                              }}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter' || e.key === ' ') {
                                  e.preventDefault();
                                  setSiemOpen(false);
                                  openThreatInspector(threat);
                                }
                              }}
                            >
                              <div className="t-main">
                                <div className="t-top">
                                  <span className={`tag tag-${threat.severity}`}>
                                    {threat.severity}
                                  </span>
                                  <span className="tag tag-cat">{threat.category}</span>
                                  {(threat.hit_count || 1) > 1 && (
                                    <span className="hit-badge">×{threat.hit_count}</span>
                                  )}
                                  <span className="t-target">{threat.target}</span>
                                </div>
                                <div className="t-reason">{threat.reason}</div>
                              </div>
                              <div className="t-right">
                                <span style={{ fontSize: 12, fontWeight: 800, color: 'var(--cyber-cyan)' }}>
                                  {threat.device_name || threat.device_ip}
                                </span>
                                <span style={{ fontSize: 10, color: 'var(--acid-yellow)' }}>
                                  {formatTime(threat.last_seen || threat.created_at)}
                                </span>
                              </div>
                            </div>
                          ))
                        )}
                      </div>
                    </>
                  )}
                </>
              ) : (
                <>
                  <div className="intel-panel" style={{ borderColor: 'var(--border-yellow)' }}>
                    <div style={{ fontSize: 12, color: '#e8f4ff', lineHeight: 1.45 }}>
                      <strong style={{ color: 'var(--acid-yellow)' }}>
                        Wiz-Style Toxic Combinations
                      </strong>{' '}
                      correlate multiple independent risk signals on the same LAN device (Canary
                      lateral movement + C2/DGA anomalies + DoH evasion + exposed ports + untrusted
                      MACs + ARP spoofing) to surface real attack paths.
                    </div>
                  </div>

                  {toxicLoading ? (
                    <div style={{ fontSize: 12, color: 'var(--cyber-cyan)' }}>
                      CORRELATING MULTI-FACTOR ATTACK PATHS...
                    </div>
                  ) : toxicCombos.length === 0 ? (
                    <div className="intel-panel" style={{ borderColor: 'var(--matrix-green)' }}>
                      <div style={{ fontSize: 14, fontWeight: 900, color: 'var(--matrix-green)' }}>
                        ZERO TOXIC COMBINATIONS DETECTED (24H)
                      </div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4 }}>
                        No single LAN device currently exhibits multi-factor attack-path correlation.
                        Run on-demand Port Audits on IoT devices to enrich attack-surface scoring.
                      </div>
                    </div>
                  ) : (
                    toxicCombos.map((tc) => (
                      <div key={tc.id} className={`combo-card combo-${tc.severity}`}>
                        <div className="trap-head">
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <span className={`tag tag-${tc.severity}`}>{tc.severity}</span>
                            <span className="tag tag-cat">{tc.rule_id}</span>
                            <span className="trap-title">{tc.title}</span>
                          </div>
                          <span className="hit-badge">RISK {tc.risk_score}/100</span>
                        </div>
                        <div style={{ fontSize: 12, color: 'var(--cyber-cyan)', fontWeight: 800 }}>
                          ASSET: {tc.device_name} ({tc.device_ip}
                          {tc.device_mac ? ` :: ${tc.device_mac}` : ''}) · {tc.event_count} HITS
                        </div>
                        <div className="combo-factors">
                          {(tc.factors || []).map((f, i) => (
                            <span key={i} className="factor-chip">
                              + {f}
                            </span>
                          ))}
                        </div>
                        <div style={{ fontSize: 12, color: 'var(--matrix-green)', fontWeight: 700 }}>
                          DIRECTIVE: {tc.remediation}
                        </div>
                        <div style={{ display: 'flex', gap: 8 }}>
                          <button
                            type="button"
                            className="cmd-btn btn-cyan"
                            style={{ minHeight: 34, fontSize: 11 }}
                            onClick={() => openSiemFlyout('hunt', `ip:${tc.device_ip} last:24h`)}
                          >
                            HUNT THIS NODE
                          </button>
                          <button
                            type="button"
                            className="cmd-btn btn-yellow"
                            style={{ minHeight: 34, fontSize: 11 }}
                            onClick={() => {
                              setSiemOpen(false);
                              setSocTab('agent');
                              setBriefingOpen(true);
                              handleSendAgentMessage(
                                `Investigate Toxic Combination ${tc.rule_id} (${tc.title}) on ${tc.device_name} (${tc.device_ip}).`
                              );
                            }}
                          >
                            ASK GEMINI AGENT
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* CANARY DECOY TRAPS INSPECTOR DRAWER */}
      {trapsOpen && (
        <div
          className="drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Canary Decoy Traps"
          onClick={() => setTrapsOpen(false)}
        >
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div>
                <div style={{ fontSize: 18, fontWeight: 900, color: 'var(--acid-yellow)' }}>
                  &gt; LAN CANARY DECOY TRAPS ({trapsArmed}/{totalTraps} ARMED)
                </div>
                <div style={{ fontSize: 12, color: 'var(--cyber-cyan)' }}>
                  ZERO-FALSE-POSITIVE INTRUSION HONEYPOTS · HOST {overview?.host_ip || 'LOCAL'}
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div className="scroll-controls">
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll traps up"
                    onClick={() => trapsDrawerScroll.scrollStep(-200)}
                  >
                    ▲
                  </button>
                  <button
                    type="button"
                    className="scroll-step-btn"
                    aria-label="Scroll traps down"
                    onClick={() => trapsDrawerScroll.scrollStep(200)}
                  >
                    ▼
                  </button>
                </div>
                <button
                  type="button"
                  className="cmd-btn btn-yellow"
                  onClick={() => setTrapsOpen(false)}
                >
                  CLOSE
                </button>
              </div>
            </div>

            <div className="drawer-body" ref={trapsDrawerScroll.ref} {...trapsDrawerScroll.bind}>
              <div className="intel-panel" style={{ borderColor: 'var(--border-yellow)' }}>
                <div style={{ fontSize: 12, color: '#e8f4ff', lineHeight: 1.5 }}>
                  Every decoy below listens strictly on your internal LAN. No legitimate home
                  device should ever connect to these ports—any probe immediately triggers a{' '}
                  <strong style={{ color: 'var(--hazard-red-bright)' }}>CRITICAL</strong> alert.
                </div>
              </div>

              {allTraps.map((trap) => {
                const isListening = trap.status === 'listening';
                const hasHits = (trap.hits_total || 0) > 0;
                return (
                  <div
                    key={`${trap.service}-${trap.port}`}
                    className={`trap-card ${
                      !isListening ? 'trap-error' : hasHits ? 'trap-hit' : ''
                    }`}
                  >
                    <div className="trap-head">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span className="trap-title">{trap.service}</span>
                        <span className="tag tag-cat">
                          {trap.protocol || 'TCP'} :{trap.port}
                        </span>
                      </div>
                      <span className={`tag ${isListening ? 'tag-trusted' : 'tag-CRITICAL'}`}>
                        {isListening ? 'LISTENING' : 'OFFLINE'}
                      </span>
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)', lineHeight: 1.4 }}>
                      {trap.description || 'Low-interaction LAN lateral-movement decoy listener.'}
                    </div>
                    <div className="trap-meta">
                      <span>BANNER: {trap.banner_preview || 'Silent TCP'}</span>
                      <span
                        style={{
                          color: hasHits ? 'var(--hazard-red-bright)' : 'var(--matrix-green)',
                          fontWeight: 900,
                        }}
                      >
                        HITS: {trap.hits_24h || 0} (24H) / {trap.hits_total || 0} TOTAL
                      </span>
                      {trap.last_hit_at && (
                        <span style={{ color: 'var(--acid-yellow)' }}>
                          LAST: {formatTime(trap.last_hit_at)} ({trap.last_source_ip})
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="drawer-actions">
              <button
                type="button"
                className={`cmd-btn ${overview?.canary_auto_quarantine ? 'btn-red' : 'btn-ghost'}`}
                style={{ minHeight: 44 }}
                disabled={busyAction}
                onClick={handleAutoQuarantineToggle}
              >
                {overview?.canary_auto_quarantine
                  ? 'AUTO-QUARANTINE: ON'
                  : 'AUTO-QUARANTINE: OFF'}
              </button>
              <button
                type="button"
                className="cmd-btn btn-yellow"
                style={{ minHeight: 44 }}
                onClick={() => {
                  setFilterMode('critical');
                  setTrapsOpen(false);
                }}
              >
                FILTER STREAM TO CANARY HITS
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ZERO-TRUST AUTHENTICATED ADMIN PORTAL DRAWER */}
      {adminOpen && (
        <div
          className="drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Authenticated Admin Portal"
          onClick={() => setAdminOpen(false)}
        >
          <div className="drawer drawer-wide" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div>
                <div style={{ fontSize: 18, fontWeight: 900, color: 'var(--acid-yellow)' }}>
                  &gt; NETSENTINEL BACKEND ADMIN PORTAL
                </div>
                <div style={{ fontSize: 12, color: 'var(--cyber-cyan)' }}>
                  {adminStatus.authenticated
                    ? 'STEP-UP SESSION ACTIVE (HttpOnly HMAC · 30M TTL)'
                    : 'ZERO-TRUST AUTHENTICATION REQUIRED'}
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                {adminStatus.authenticated && (
                  <>
                    <div className="scroll-controls">
                      <button
                        type="button"
                        className="scroll-step-btn"
                        aria-label="Scroll admin up"
                        onClick={() => adminDrawerScroll.scrollStep(-220)}
                      >
                        ▲
                      </button>
                      <button
                        type="button"
                        className="scroll-step-btn"
                        aria-label="Scroll admin down"
                        onClick={() => adminDrawerScroll.scrollStep(220)}
                      >
                        ▼
                      </button>
                    </div>
                    <button
                      type="button"
                      className="cmd-btn btn-cyan"
                      disabled={adminLoading}
                      onClick={loadAdminDiagnostics}
                    >
                      {adminLoading ? 'SYNC...' : 'REFRESH'}
                    </button>
                    <button
                      type="button"
                      className="cmd-btn btn-red"
                      onClick={handleAdminLogout}
                    >
                      LOCK
                    </button>
                  </>
                )}
                <button
                  type="button"
                  className="cmd-btn btn-yellow"
                  onClick={() => setAdminOpen(false)}
                >
                  CLOSE
                </button>
              </div>
            </div>

            {!adminStatus.authenticated ? (
              <div className="drawer-body" ref={adminDrawerScroll.ref} {...adminDrawerScroll.bind}>
                <form className="admin-auth-box" onSubmit={handleAdminLogin}>
                  <div style={{ fontSize: 13, fontWeight: 900, color: 'var(--acid-yellow)' }}>
                    &gt; ENTER ADMIN PIN OR NETSENTINEL_API_TOKEN
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', lineHeight: 1.45 }}>
                    Protected by constant-time HMAC verification and a 5-attempt / 15-minute
                    lockout.{' '}
                    {adminStatus.pin_configured
                      ? 'Use the touch keypad below for your Admin PIN or enter your API token.'
                      : 'Tip: Set NETSENTINEL_ADMIN_PIN (6+ digits) in /etc/netsentinel/.env for quick touchscreen unlock, or paste NETSENTINEL_API_TOKEN.'}
                  </div>

                  <input
                    type="password"
                    className="admin-input"
                    value={adminCredential}
                    onChange={(e) => setAdminCredential(e.target.value)}
                    placeholder={
                      adminStatus.pin_configured
                        ? 'ENTER ADMIN PIN OR API TOKEN...'
                        : 'ENTER NETSENTINEL_API_TOKEN...'
                    }
                    autoComplete="off"
                  />

                  {adminError && (
                    <div
                      style={{
                        padding: '8px 10px',
                        borderRadius: 4,
                        background: 'rgba(255, 53, 41, 0.2)',
                        border: '1px solid var(--hazard-red-bright)',
                        color: '#ffd1cd',
                        fontSize: 12,
                        fontWeight: 800,
                      }}
                    >
                      {adminError}
                    </div>
                  )}

                  {adminStatus.locked_seconds > 0 && (
                    <div style={{ fontSize: 12, color: 'var(--hazard-red-bright)', fontWeight: 900 }}>
                      LOCKED FOR {adminStatus.locked_seconds}s DUE TO FAILED ATTEMPTS
                    </div>
                  )}

                  <div className="admin-keypad" aria-label="Touch Admin PIN Keypad">
                    {['1', '2', '3', '4', '5', '6', '7', '8', '9', 'CLR', '0', '⌫'].map((k) => (
                      <button
                        key={k}
                        type="button"
                        className="keypad-btn"
                        onClick={() => {
                          if (k === 'CLR') setAdminCredential('');
                          else if (k === '⌫') setAdminCredential((v) => v.slice(0, -1));
                          else setAdminCredential((v) => v + k);
                        }}
                      >
                        {k}
                      </button>
                    ))}
                  </div>

                  <button
                    type="submit"
                    className="cmd-btn btn-green"
                    style={{ minHeight: 48, fontSize: 14 }}
                    disabled={adminLoading || !adminCredential.trim() || adminStatus.locked_seconds > 0}
                  >
                    {adminLoading ? 'VERIFYING...' : 'UNLOCK ADMIN PORTAL'}
                  </button>
                </form>
              </div>
            ) : (
              <>
                <div className="admin-tabs">
                  <button
                    type="button"
                    className={`admin-tab ${adminTab === 'system' ? 'active' : ''}`}
                    onClick={() => setAdminTab('system')}
                  >
                    SYSTEM &amp; DB
                  </button>
                  <button
                    type="button"
                    className={`admin-tab ${adminTab === 'services' ? 'active' : ''}`}
                    onClick={() => setAdminTab('services')}
                  >
                    SERVICES &amp; SECRETS
                  </button>
                  <button
                    type="button"
                    className={`admin-tab ${adminTab === 'logs' ? 'active' : ''}`}
                    onClick={() => setAdminTab('logs')}
                  >
                    LIVE LOGS ({adminDiag?.recent_logs?.length || 0})
                  </button>
                </div>

                <div className="drawer-body" ref={adminDrawerScroll.ref} {...adminDrawerScroll.bind}>
                  {!adminDiag ? (
                    <div style={{ fontSize: 13, color: 'var(--cyber-cyan)' }}>
                      LOADING BACKEND DIAGNOSTICS...
                    </div>
                  ) : adminTab === 'system' ? (
                    <>
                      <div className="detail-grid">
                        <div className="detail-box">
                          <div className="detail-lbl">&gt; PI 4 CPU TEMP &amp; LOAD</div>
                          <div
                            className="detail-val"
                            style={{
                              color:
                                (adminDiag.system.cpu_temp_c || 0) >= 72
                                  ? 'var(--hazard-red-bright)'
                                  : 'var(--matrix-green)',
                            }}
                          >
                            {adminDiag.system.cpu_temp_c !== null
                              ? `${adminDiag.system.cpu_temp_c} °C`
                              : 'N/A (NON-PI)'}
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--cyber-cyan)' }}>
                            LOAD:{' '}
                            {adminDiag.system.load_avg?.length
                              ? adminDiag.system.load_avg.join(' / ')
                              : 'N/A'}
                          </div>
                        </div>

                        <div className="detail-box">
                          <div className="detail-lbl">&gt; MEMORY (RAM)</div>
                          <div className="detail-val">
                            {adminDiag.system.memory?.available
                              ? `${adminDiag.system.memory.used_mb} / ${adminDiag.system.memory.total_mb} MB (${adminDiag.system.memory.used_pct}%)`
                              : 'N/A'}
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                            {adminDiag.system.hostname} · {adminDiag.system.arch}
                          </div>
                        </div>

                        <div className="detail-box">
                          <div className="detail-lbl">&gt; SD CARD / DISK</div>
                          <div className="detail-val">
                            {adminDiag.system.disk.used_gb} / {adminDiag.system.disk.total_gb} GB (
                            {adminDiag.system.disk.used_pct}%)
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--matrix-green)' }}>
                            FREE: {adminDiag.system.disk.free_gb} GB
                          </div>
                        </div>

                        <div className="detail-box">
                          <div className="detail-lbl">&gt; UPTIME</div>
                          <div className="detail-val">
                            SVC: {formatDuration(adminDiag.system.service_uptime_seconds)}
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--cyber-cyan)' }}>
                            HOST: {formatDuration(adminDiag.system.host_uptime_seconds)}
                          </div>
                        </div>
                      </div>

                      <div className="intel-panel">
                        <h4>&gt; SQLITE WAL PERSISTENCE &amp; NETWORK</h4>
                        <div className="admin-row">
                          <span>DATABASE PATH</span>
                          <span style={{ color: 'var(--cyber-cyan)' }}>
                            {adminDiag.database.db_path}
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>DB / WAL SIZE</span>
                          <span style={{ color: 'var(--acid-yellow)' }}>
                            {adminDiag.system.db_file_kb} KB / WAL {adminDiag.system.db_wal_kb} KB
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>ROW COUNTS</span>
                          <span>
                            {adminDiag.database.threats_rows} THREATS ·{' '}
                            {adminDiag.database.devices_rows} DEVICES ·{' '}
                            {adminDiag.database.intel_cache_rows} INTEL CACHE
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>RETENTION &amp; POLLING</span>
                          <span>
                            {adminDiag.network.retention_days}D RETENTION · DNS{' '}
                            {adminDiag.network.dns_poll_seconds}s · ARP{' '}
                            {adminDiag.network.arp_poll_seconds}s
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>GATEWAY ARP PIN</span>
                          <span style={{ color: 'var(--matrix-green)' }}>
                            {adminDiag.network.gateway_ip || 'N/A'} ::{' '}
                            {adminDiag.network.pinned_gateway_mac || 'UNPINNED'}
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>RUNTIME &amp; LIVE WS CLIENTS</span>
                          <span>
                            Python {adminDiag.system.python_version} ·{' '}
                            {adminDiag.network.ws_clients} SOCKET(S)
                          </span>
                        </div>
                      </div>

                      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                        <button
                          type="button"
                          className="cmd-btn btn-yellow"
                          style={{ minHeight: 44 }}
                          disabled={busyAction}
                          onClick={handleAdminPrune}
                        >
                          PRUNE &amp; CHECKPOINT DB
                        </button>
                        <button
                          type="button"
                          className="cmd-btn btn-cyan"
                          style={{ minHeight: 44 }}
                          disabled={busyAction}
                          onClick={handleAdminResetGateway}
                        >
                          RE-PIN GATEWAY MAC
                        </button>
                      </div>
                    </>
                  ) : adminTab === 'services' ? (
                    <>
                      <div className="intel-panel">
                        <h4>
                          &gt; ADGUARD HOME ({adminDiag.adguard.version || 'OFFLINE'}) ·{' '}
                          {adminDiag.adguard.user_rules_count} CUSTOM RULES
                        </h4>
                        {(adminDiag.adguard.filters || []).map((flt, idx) => (
                          <div className="admin-row" key={idx}>
                            <span>{flt.name}</span>
                            <span style={{ color: flt.enabled ? 'var(--matrix-green)' : 'var(--text-muted)' }}>
                              {flt.enabled ? `${flt.rules_count.toLocaleString()} RULES` : 'DISABLED'}
                            </span>
                          </div>
                        ))}
                        <div className="admin-row">
                          <span>QUARANTINED CLIENT IPs</span>
                          <span style={{ color: 'var(--hazard-red-bright)' }}>
                            {adminDiag.adguard.disallowed_clients?.length
                              ? adminDiag.adguard.disallowed_clients.join(', ')
                              : 'NONE'}
                          </span>
                        </div>
                      </div>

                      <div className="intel-panel" style={{ borderColor: 'var(--border-yellow)' }}>
                        <h4>&gt; SECRETS &amp; INTEGRATIONS AUDIT (REDACTED — ZERO RAW SECRETS)</h4>
                        <div className="admin-row">
                          <span>GEMINI AI MODE</span>
                          <span style={{ color: 'var(--matrix-green)' }}>
                            {adminDiag.gemini.mode} ({adminDiag.gemini.model} /{' '}
                            {adminDiag.gemini.briefing_model})
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>GEMINI DAILY BUDGET</span>
                          <span style={{ color: 'var(--acid-yellow)' }}>
                            {adminDiag.gemini.calls_today} / {adminDiag.gemini.max_daily_calls}{' '}
                            (MANUAL ONLY)
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>GEMINI_API_KEY</span>
                          <span>
                            {adminDiag.secrets_audit.gemini_api_key.preview} (len{' '}
                            {adminDiag.secrets_audit.gemini_api_key.length})
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>NETSENTINEL_API_TOKEN</span>
                          <span>
                            {adminDiag.secrets_audit.api_token.preview} (len{' '}
                            {adminDiag.secrets_audit.api_token.length})
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>NETSENTINEL_ADMIN_PIN</span>
                          <span
                            style={{
                              color: adminDiag.secrets_audit.admin_pin.configured
                                ? 'var(--matrix-green)'
                                : 'var(--acid-yellow)',
                            }}
                          >
                            {adminDiag.secrets_audit.admin_pin.configured
                              ? `CONFIGURED (${adminDiag.secrets_audit.admin_pin.length} CHARS)`
                              : 'NOT SET (API TOKEN ONLY)'}
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>ADGUARD_PASSWORD</span>
                          <span>
                            {adminDiag.secrets_audit.adguard_password.preview} (len{' '}
                            {adminDiag.secrets_audit.adguard_password.length})
                          </span>
                        </div>
                        <div className="admin-row">
                          <span>ABUSEIPDB_API_KEY</span>
                          <span>{adminDiag.secrets_audit.abuseipdb_api_key.preview}</span>
                        </div>
                        <div className="admin-row">
                          <span>WEBHOOK PUSH TARGET</span>
                          <span style={{ color: 'var(--cyber-cyan)' }}>
                            {adminDiag.secrets_audit.webhook}
                          </span>
                        </div>
                      </div>
                    </>
                  ) : (
                    <div className="intel-panel">
                      <h4>&gt; RECENT BACKEND STRUCTURED LOGS (NEWEST FIRST)</h4>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                        {(adminDiag.recent_logs || []).length === 0 ? (
                          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                            No backend log entries captured yet since service start.
                          </div>
                        ) : (
                          adminDiag.recent_logs.map((entry, idx) => (
                            <div key={idx} className={`log-line lvl-${entry.level}`}>
                              <span style={{ color: 'var(--text-muted)' }}>
                                [{formatTime(entry.ts)}] [{entry.level}] [{entry.logger}]
                              </span>{' '}
                              {entry.message}
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* ZERO-TRUST IN-APP SOC CLI FLYOUT TERMINAL (OPENED VIA POSTURE PILL) */}
      {cliOpen && (
        <div
          className="drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="NetSentinel SOC CLI Terminal"
          onClick={() => setCliOpen(false)}
        >
          <div className="drawer drawer-wide" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div>
                <div style={{ fontSize: 18, fontWeight: 900, color: 'var(--matrix-green)' }}>
                  &gt;_ NETSENTINEL SOC CLI CONSOLE
                </div>
                <div style={{ fontSize: 12, color: 'var(--cyber-cyan)' }}>
                  {adminStatus.authenticated
                    ? 'ALLOWLISTED ZERO-TRUST CLI · AUDIT LOGGED · KEYBOARD & MOUSE READY'
                    : 'STEP-UP ADMIN AUTHENTICATION REQUIRED TO UNLOCK CLI'}
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                {adminStatus.authenticated && (
                  <>
                    <button
                      type="button"
                      className="cmd-btn btn-ghost"
                      onClick={() => setCliLog([])}
                    >
                      CLEAR
                    </button>
                    <button
                      type="button"
                      className="cmd-btn btn-red"
                      onClick={handleAdminLogout}
                    >
                      LOCK
                    </button>
                  </>
                )}
                <button
                  type="button"
                  className="cmd-btn btn-yellow"
                  onClick={() => setCliOpen(false)}
                >
                  CLOSE
                </button>
              </div>
            </div>

            {!adminStatus.authenticated ? (
              <div className="drawer-body">
                <form className="admin-auth-box" onSubmit={handleAdminLogin}>
                  <div style={{ fontSize: 13, fontWeight: 900, color: 'var(--acid-yellow)' }}>
                    &gt; UNLOCK SOC CLI WITH ADMIN PIN OR API TOKEN
                  </div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', lineHeight: 1.45 }}>
                    Uses your 30-minute step-up Admin session (shared with Admin Portal, 5-attempt
                    lockout). Zero arbitrary shell execution—strictly allowlisted SOC commands.
                  </div>
                  <input
                    type="password"
                    className="admin-input"
                    value={adminCredential}
                    onChange={(e) => setAdminCredential(e.target.value)}
                    placeholder={
                      adminStatus.pin_configured
                        ? 'ENTER ADMIN PIN OR API TOKEN...'
                        : 'ENTER NETSENTINEL_API_TOKEN...'
                    }
                    autoComplete="off"
                    autoFocus
                  />
                  {adminError && (
                    <div
                      style={{
                        padding: '8px 10px',
                        borderRadius: 4,
                        background: 'rgba(255, 53, 41, 0.2)',
                        border: '1px solid var(--hazard-red-bright)',
                        color: '#ffd1cd',
                        fontSize: 12,
                        fontWeight: 800,
                      }}
                    >
                      {adminError}
                    </div>
                  )}
                  <div className="admin-keypad" aria-label="Touch CLI PIN Keypad">
                    {['1', '2', '3', '4', '5', '6', '7', '8', '9', 'CLR', '0', '⌫'].map((k) => (
                      <button
                        key={k}
                        type="button"
                        className="keypad-btn"
                        onClick={() => {
                          if (k === 'CLR') setAdminCredential('');
                          else if (k === '⌫') setAdminCredential((v) => v.slice(0, -1));
                          else setAdminCredential((v) => v + k);
                        }}
                      >
                        {k}
                      </button>
                    ))}
                  </div>
                  <button
                    type="submit"
                    className="cmd-btn btn-green"
                    style={{ minHeight: 46, fontSize: 14 }}
                    disabled={adminLoading || !adminCredential.trim() || adminStatus.locked_seconds > 0}
                  >
                    {adminLoading ? 'VERIFYING...' : 'UNLOCK SOC CLI'}
                  </button>
                </form>
              </div>
            ) : (
              <>
                <div
                  style={{
                    padding: '8px 14px',
                    background: '#030917',
                    borderBottom: '1px solid var(--border-cobalt)',
                  }}
                >
                  <div className="chat-quick-chips">
                    {[
                      'help',
                      'status',
                      'devices',
                      'toxic',
                      'hunt -cat:tracker last:24h',
                      'rules',
                      'traps',
                      'routes',
                      'ifaces',
                    ].map((quickCmd) => (
                      <button
                        key={quickCmd}
                        type="button"
                        className="quick-chip"
                        disabled={cliBusy}
                        onClick={() => handleRunCliCommand(quickCmd)}
                      >
                        {quickCmd}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="cli-terminal" ref={cliLogRef}>
                  {cliLog.map((entry, idx) => (
                    <div className="cli-entry" key={idx}>
                      {entry.command !== 'banner' && (
                        <div className="cli-cmd-line">
                          <span className="cli-prompt-tag">netsentinel@pi:~$</span>
                          {entry.command}
                        </div>
                      )}
                      {entry.output && (
                        <pre className={`cli-output ${entry.ok ? '' : 'cli-err'}`}>
                          {entry.output}
                        </pre>
                      )}
                    </div>
                  ))}
                  {cliBusy && (
                    <div style={{ color: 'var(--cyber-cyan)', fontSize: 12 }}>
                      executing command...
                    </div>
                  )}
                </div>

                <form
                  className="cli-input-bar"
                  onSubmit={(e) => {
                    e.preventDefault();
                    handleRunCliCommand();
                  }}
                >
                  <span style={{ color: 'var(--matrix-green)', fontWeight: 900, fontSize: 13 }}>
                    netsentinel@pi:~$
                  </span>
                  <input
                    ref={cliInputRef}
                    type="text"
                    className="cli-input"
                    value={cliInput}
                    onChange={(e) => setCliInput(e.target.value)}
                    onKeyDown={handleCliKeyDown}
                    placeholder="Type command (help, status, devices, allow lesmills.com, hunt -cat:tracker, ask ...)"
                    disabled={cliBusy}
                    autoComplete="off"
                    spellCheck={false}
                  />
                  <button
                    type="submit"
                    className="cmd-btn btn-green"
                    style={{ minHeight: 40 }}
                    disabled={cliBusy || !cliInput.trim()}
                  >
                    RUN
                  </button>
                </form>
              </>
            )}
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
