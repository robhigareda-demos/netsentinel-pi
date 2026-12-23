/**
 * Real API & WebSocket client for NetSentinel FastAPI backend.
 * Uses same-origin HttpOnly kiosk session cookie (set on loopback GET /api/overview).
 */

async function request(path, options = {}) {
  const res = await fetch(path, {
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  });

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const errBody = await res.json();
      if (errBody && errBody.detail) detail = String(errBody.detail);
    } catch {
      // Ignore non-JSON error body
    }
    throw new Error(detail);
  }
  return res.json();
}

export const api = {
  getOverview: () => request('/api/overview'),
  getThreats: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/api/threats${suffix}`);
  },
  getThreatIntel: (threatId) => request(`/api/threats/${threatId}/intel`),
  explainThreat: (threatId) =>
    request(`/api/threats/${threatId}/explain`, { method: 'POST' }),
  acknowledgeThreat: (threatId, acknowledged = true) =>
    request(`/api/threats/${threatId}`, {
      method: 'PATCH',
      body: JSON.stringify({ acknowledged }),
    }),
  ackThreatGroup: ({ source, category, device_ip, target, acknowledged = true }) =>
    request('/api/threats/ack-group', {
      method: 'POST',
      body: JSON.stringify({ source, category, device_ip, target, acknowledged }),
    }),
  getToxicCombinations: (windowHours = 24) =>
    request(`/api/toxic-combinations?window_hours=${windowHours}`),
  getSiemPresets: () => request('/api/siem/presets'),
  searchSiem: (q = '', limit = 120) => {
    const qs = new URLSearchParams({ q, limit: String(limit) });
    return request(`/api/siem/search?${qs.toString()}`);
  },
  chatSocAgent: (message, history = []) =>
    request('/api/soc/agent', {
      method: 'POST',
      body: JSON.stringify({ message, history }),
    }),
  blockDomain: (domain, threatId) =>
    request('/api/actions/block-domain', {
      method: 'POST',
      body: JSON.stringify({ domain, threat_id: threatId }),
    }),
  allowDomain: (domain, threatId) =>
    request('/api/actions/allow-domain', {
      method: 'POST',
      body: JSON.stringify({ domain, threat_id: threatId }),
    }),
  toggleProtection: (enabled, pauseMinutes = 5) =>
    request('/api/actions/protection', {
      method: 'POST',
      body: JSON.stringify({ enabled, pause_minutes: pauseMinutes }),
    }),
  toggleAutoQuarantine: (enabled) =>
    request('/api/actions/auto-quarantine', {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    }),
  runSocBriefing: () =>
    request('/api/soc/briefing', {
      method: 'POST',
    }),
  getDevices: () => request('/api/devices'),
  updateDevice: (mac, patch) =>
    request(`/api/devices/${encodeURIComponent(mac)}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),
  auditDevice: (mac) =>
    request(`/api/devices/${encodeURIComponent(mac)}/audit`, {
      method: 'POST',
    }),
  getAdminStatus: () => request('/api/admin/status'),
  adminLogin: (credential) =>
    request('/api/admin/login', {
      method: 'POST',
      body: JSON.stringify({ credential }),
    }),
  adminLogout: () => request('/api/admin/logout', { method: 'POST' }),
  getAdminDiagnostics: () => request('/api/admin/diagnostics'),
  adminPruneDb: () => request('/api/admin/prune', { method: 'POST' }),
  adminResetGatewayPin: () => request('/api/admin/reset-gateway-pin', { method: 'POST' }),
  runAdminCli: (command) =>
    request('/api/admin/cli', {
      method: 'POST',
      body: JSON.stringify({ command }),
    }),
};

export function connectLiveSocket(onMessage, onStatusChange) {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = `${proto}//${window.location.host}/ws/live`;
  let socket = null;
  let reconnectTimer = null;
  let closedByUser = false;

  const open = () => {
    socket = new WebSocket(url);
    socket.onopen = () => onStatusChange(true);
    socket.onmessage = (evt) => {
      try {
        onMessage(JSON.parse(evt.data));
      } catch {
        // Ignore malformed frame
      }
    };
    socket.onclose = () => {
      onStatusChange(false);
      if (!closedByUser) {
        reconnectTimer = window.setTimeout(open, 3000);
      }
    };
    socket.onerror = () => {
      socket.close();
    };
  };

  open();

  return () => {
    closedByUser = true;
    if (reconnectTimer) window.clearTimeout(reconnectTimer);
    if (socket) socket.close();
  };
}
