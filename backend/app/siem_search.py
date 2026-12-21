"""Security Onion-inspired SIEM Hunt query parser, saved presets, and parameterized search."""

from __future__ import annotations

import re
import shlex
import time
from typing import Any

from .database import Database
from .security import sanitize_text

DURATION_RE = re.compile(r"^(\d+)([mhd])$", re.IGNORECASE)

SIEM_PRESETS: list[dict[str, str]] = [
    {
        "id": "unack_critical",
        "label": "Unacknowledged Critical & Canary",
        "query": "sev:critical ack:false last:24h",
        "description": "High-priority unacknowledged threats and Canary intrusions from the last 24 hours.",
    },
    {
        "id": "real_threats_no_trackers",
        "label": "Real Threats (Exclude Trackers)",
        "query": "-cat:tracker last:24h",
        "description": "Hides ad/analytics tracker noise so malware, phishing, anomalies, and Canaries stand out.",
    },
    {
        "id": "behavioral_ai",
        "label": "Behavioral Anomalies (DGA / C2 / Tunnel)",
        "query": "src:dns_ai last:24h",
        "description": "Passive zero-day DNS detections: C2 beaconing, DGA NXDOMAIN bursts, and tunneling.",
    },
    {
        "id": "doh_bypass",
        "label": "DoH / DNS Shield Bypass Attempts",
        "query": "cat:doh_bypass last:7d",
        "description": "Devices attempting encrypted DNS-over-HTTPS or Private Relay bypasses.",
    },
    {
        "id": "rogue_arp",
        "label": "Rogue Devices & ARP Spoofing",
        "query": "src:arp last:7d",
        "description": "Unrecognized MAC joins, IP-to-MAC shifts, and gateway ARP spoof alerts.",
    },
    {
        "id": "noisy_repeaters",
        "label": "High-Volume Repeat Offenders (5+ Hits)",
        "query": "min_hits:5 last:24h",
        "description": "Coalesced noisy domains or beacons firing repeatedly from the same host.",
    },
    {
        "id": "canary_all",
        "label": "All Canary Honeypot Hits (30d)",
        "query": "src:canary -cat:gateway_scan last:30d",
        "description": "Every non-gateway LAN lateral movement probe captured by the 7 decoy traps.",
    },
    {
        "id": "gateway_scans",
        "label": "Router / Gateway LAN Fingerprinting",
        "query": "cat:gateway_scan last:7d",
        "description": "ISP router ActiveArmor / Smart Home Manager port checks against Canary ports.",
    },
]


def _parse_duration_seconds(token: str) -> int | None:
    match = DURATION_RE.match(token.strip())
    if not match:
        return None
    amount = int(match.group(1))
    unit = match.group(2).lower()
    mult = {"m": 60, "h": 3600, "d": 86400}[unit]
    return max(60, min(amount * mult, 365 * 86400))


def execute_siem_search(db: Database, raw_query: str, limit: int = 120) -> dict[str, Any]:
    """Parse a Security Onion-style query string into strictly parameterized SQLite filters."""
    clean_q = sanitize_text(raw_query or "", 280)
    try:
        tokens = shlex.split(clean_q)
    except ValueError:
        tokens = clean_q.split()

    clauses: list[str] = ["1=1"]
    params: list[Any] = []
    negate_next = False
    now = int(time.time())

    for tok in tokens:
        if tok.upper() == "NOT":
            negate_next = True
            continue
        if tok.upper() == "AND":
            continue

        negated = negate_next
        negate_next = False
        if tok.startswith("-") and len(tok) > 1:
            negated = not negated
            tok = tok[1:]

        if ":" in tok:
            field_raw, val_raw = tok.split(":", 1)
            field = field_raw.strip().lower()
            val = val_raw.strip()
            if not val:
                continue

            if field in {"sev", "severity"}:
                op = "!=" if negated else "="
                clauses.append(f"UPPER(severity) {op} ?")
                params.append(val.upper())
            elif field in {"cat", "category"}:
                op = "!=" if negated else "="
                clauses.append(f"LOWER(category) {op} ?")
                params.append(val.lower())
            elif field in {"src", "source"}:
                op = "!=" if negated else "="
                clauses.append(f"LOWER(source) {op} ?")
                params.append(val.lower())
            elif field in {"ip", "device_ip"}:
                op = "NOT LIKE" if negated else "LIKE"
                clauses.append(f"device_ip {op} ?")
                params.append(f"%{val}%")
            elif field in {"device", "host"}:
                if negated:
                    clauses.append("(LOWER(device_name) NOT LIKE ? AND device_ip NOT LIKE ?)")
                else:
                    clauses.append("(LOWER(device_name) LIKE ? OR device_ip LIKE ?)")
                params.extend([f"%{val.lower()}%", f"%{val}%"])
            elif field in {"target", "domain"}:
                op = "NOT LIKE" if negated else "LIKE"
                clauses.append(f"LOWER(target) {op} ?")
                params.append(f"%{val.lower()}%")
            elif field == "reason":
                op = "NOT LIKE" if negated else "LIKE"
                clauses.append(f"LOWER(reason) {op} ?")
                params.append(f"%{val.lower()}%")
            elif field == "action":
                op = "!=" if negated else "="
                clauses.append(f"LOWER(action_taken) {op} ?")
                params.append(val.lower())
            elif field in {"ack", "acknowledged"}:
                want_ack = 1 if val.lower() in {"1", "true", "yes"} else 0
                if negated:
                    want_ack = 0 if want_ack else 1
                clauses.append("acknowledged = ?")
                params.append(want_ack)
            elif field == "min_hits":
                try:
                    min_h = max(1, int(val))
                    clauses.append("COALESCE(hit_count, 1) >= ?")
                    params.append(min_h)
                except ValueError:
                    continue
            elif field in {"last", "since"}:
                sec = _parse_duration_seconds(val)
                if sec is not None:
                    clauses.append("COALESCE(NULLIF(last_seen, 0), created_at) >= ?")
                    params.append(now - sec)
            else:
                # Unknown field prefix: treat safely as free-text match
                like_val = f"%{tok.lower()}%"
                clauses.append("(LOWER(target) LIKE ? OR LOWER(reason) LIKE ?)")
                params.extend([like_val, like_val])
        else:
            like_val = f"%{tok.lower()}%"
            if negated:
                clauses.append(
                    "(LOWER(target) NOT LIKE ? AND LOWER(reason) NOT LIKE ? "
                    "AND LOWER(device_name) NOT LIKE ? AND device_ip NOT LIKE ?)"
                )
            else:
                clauses.append(
                    "(LOWER(target) LIKE ? OR LOWER(reason) LIKE ? "
                    "OR LOWER(device_name) LIKE ? OR device_ip LIKE ?)"
                )
            params.extend([like_val, like_val, like_val, like_val])

    where_sql = " AND ".join(clauses)
    bounded_limit = max(1, min(limit, 300))

    rows_sql = (
        "SELECT * FROM threats WHERE "
        + where_sql
        + " ORDER BY COALESCE(NULLIF(last_seen, 0), created_at) DESC, id DESC LIMIT ?"
    )
    top_targets_sql = (
        "SELECT target, category, severity, COALESCE(SUM(COALESCE(hit_count, 1)), 0) AS hits "
        "FROM threats WHERE "
        + where_sql
        + " GROUP BY target, category, severity ORDER BY hits DESC LIMIT 6"
    )
    top_devices_sql = (
        "SELECT device_ip, MAX(device_name) AS device_name, "
        "COALESCE(SUM(COALESCE(hit_count, 1)), 0) AS hits "
        "FROM threats WHERE "
        + where_sql
        + " GROUP BY device_ip ORDER BY hits DESC LIMIT 6"
    )
    by_sev_sql = (
        "SELECT severity, COALESCE(SUM(COALESCE(hit_count, 1)), 0) AS hits "
        "FROM threats WHERE "
        + where_sql
        + " GROUP BY severity"
    )
    totals_sql = (
        "SELECT COUNT(*) AS row_cnt, COALESCE(SUM(COALESCE(hit_count, 1)), 0) AS hit_cnt "
        "FROM threats WHERE "
        + where_sql
    )

    with db._lock:
        rows = db._conn.execute(rows_sql, [*params, bounded_limit]).fetchall()
        top_targets = db._conn.execute(top_targets_sql, params).fetchall()
        top_devices = db._conn.execute(top_devices_sql, params).fetchall()
        by_sev = db._conn.execute(by_sev_sql, params).fetchall()
        totals = db._conn.execute(totals_sql, params).fetchone()

    threats = [db._row_to_threat(r) for r in rows]
    return {
        "query": clean_q,
        "total_rows": int(totals["row_cnt"]) if totals else len(threats),
        "total_hits": int(totals["hit_cnt"]) if totals else sum(t["hit_count"] for t in threats),
        "threats": threats,
        "aggregations": {
            "top_targets": [dict(r) for r in top_targets],
            "top_devices": [dict(r) for r in top_devices],
            "by_severity": {str(r["severity"]): int(r["hits"]) for r in by_sev},
        },
    }
