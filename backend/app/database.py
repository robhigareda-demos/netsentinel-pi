"""Parameterized SQLite persistence layer for threats, devices, and intel cache."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key TEXT UNIQUE,
    created_at INTEGER NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    source TEXT NOT NULL,
    device_ip TEXT NOT NULL,
    device_mac TEXT DEFAULT '',
    device_name TEXT DEFAULT '',
    target TEXT NOT NULL,
    reason TEXT NOT NULL,
    action_taken TEXT NOT NULL DEFAULT 'blocked',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_threats_created_at ON threats(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats(severity);
CREATE INDEX IF NOT EXISTS idx_threats_device_ip ON threats(device_ip);

CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    hostname TEXT DEFAULT '',
    vendor TEXT DEFAULT 'Unknown Vendor',
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    trusted INTEGER NOT NULL DEFAULT 0,
    quarantined INTEGER NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    total_queries INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip);

CREATE TABLE IF NOT EXISTS intel_cache (
    indicator TEXT PRIMARY KEY,
    indicator_type TEXT NOT NULL,
    fetched_at INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kv_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class Database:
    """Thread-safe SQLite wrapper using strictly parameterized SQL queries."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def record_threat(
        self,
        *,
        dedup_key: str,
        severity: str,
        category: str,
        source: str,
        device_ip: str,
        target: str,
        reason: str,
        device_mac: str = "",
        device_name: str = "",
        action_taken: str = "blocked",
        details: Optional[dict[str, Any]] = None,
        created_at: Optional[int] = None,
    ) -> Optional[dict[str, Any]]:
        """Insert a threat event if dedup_key is unseen. Returns inserted row or None."""
        now = created_at or int(time.time())
        details_json = json.dumps(details or {}, ensure_ascii=True)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO threats (
                    dedup_key, created_at, severity, category, source,
                    device_ip, device_mac, device_name, target, reason,
                    action_taken, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dedup_key,
                    now,
                    severity,
                    category,
                    source,
                    device_ip,
                    device_mac,
                    device_name,
                    target,
                    reason,
                    action_taken,
                    details_json,
                ),
            )
            if cur.rowcount == 0:
                return None
            row_id = cur.lastrowid
            if device_mac:
                self._conn.execute(
                    "UPDATE devices SET blocked_count = blocked_count + 1 WHERE mac = ?",
                    (device_mac,),
                )
            elif device_ip:
                self._conn.execute(
                    "UPDATE devices SET blocked_count = blocked_count + 1 WHERE ip = ?",
                    (device_ip,),
                )
            self._conn.commit()
            return self.get_threat(int(row_id))

    def get_threat(self, threat_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM threats WHERE id = ?",
                (threat_id,),
            ).fetchone()
            return self._row_to_threat(row) if row else None

    def list_threats(
        self,
        *,
        limit: int = 80,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        device_ip: Optional[str] = None,
        include_acknowledged: bool = True,
    ) -> list[dict[str, Any]]:
        clauses = ["1=1"]
        params: list[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if category:
            clauses.append("category = ?")
            params.append(category.lower())
        if device_ip:
            clauses.append("device_ip = ?")
            params.append(device_ip)
        if not include_acknowledged:
            clauses.append("acknowledged = 0")

        bounded_limit = max(1, min(limit, 500))
        query = (
            "SELECT * FROM threats WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at DESC, id DESC LIMIT ?"
        )
        params.append(bounded_limit)
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
            return [self._row_to_threat(r) for r in rows]

    def update_threat_state(
        self,
        threat_id: int,
        *,
        acknowledged: Optional[bool] = None,
        action_taken: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        ack_val = (1 if acknowledged else 0) if acknowledged is not None else None
        if ack_val is None and action_taken is None:
            return self.get_threat(threat_id)
        with self._lock:
            self._conn.execute(
                """
                UPDATE threats
                SET acknowledged = COALESCE(?, acknowledged),
                    action_taken = COALESCE(?, action_taken)
                WHERE id = ?
                """,
                (ack_val, action_taken, threat_id),
            )
            self._conn.commit()
            return self.get_threat(threat_id)

    def upsert_device(
        self,
        *,
        mac: str,
        ip: str,
        vendor: str = "Unknown Vendor",
        hostname: str = "",
        seen_at: Optional[int] = None,
    ) -> tuple[dict[str, Any], bool, Optional[str]]:
        """
        Insert or update a LAN device.
        Returns (device_dict, is_new_device, previous_ip_if_changed).
        """
        now = seen_at or int(time.time())
        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?",
                (mac,),
            ).fetchone()
            if existing is None:
                self._conn.execute(
                    """
                    INSERT INTO devices (mac, ip, hostname, vendor, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (mac, ip, hostname, vendor, now, now),
                )
                self._conn.commit()
                created = self._conn.execute(
                    "SELECT * FROM devices WHERE mac = ?", (mac,)
                ).fetchone()
                return dict(created), True, None

            prev_ip = str(existing["ip"]) if existing["ip"] != ip else None
            effective_hostname = hostname or str(existing["hostname"] or "")
            effective_vendor = (
                vendor
                if vendor and vendor != "Unknown Vendor"
                else str(existing["vendor"] or "Unknown Vendor")
            )
            self._conn.execute(
                """
                UPDATE devices
                SET ip = ?, hostname = ?, vendor = ?, last_seen = ?
                WHERE mac = ?
                """,
                (ip, effective_hostname, effective_vendor, now, mac),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (mac,)
            ).fetchone()
            return dict(updated), False, prev_ip

    def list_devices(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM devices
                ORDER BY quarantined DESC, trusted ASC, blocked_count DESC, last_seen DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_device_by_ip(self, ip: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM devices WHERE ip = ? ORDER BY last_seen DESC LIMIT 1",
                (ip,),
            ).fetchone()
            return dict(row) if row else None

    def get_device_by_mac(self, mac: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?",
                (mac,),
            ).fetchone()
            return dict(row) if row else None

    def update_device_flags(
        self,
        mac: str,
        *,
        trusted: Optional[bool] = None,
        quarantined: Optional[bool] = None,
        hostname: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        trusted_val = (1 if trusted else 0) if trusted is not None else None
        quarantined_val = (1 if quarantined else 0) if quarantined is not None else None
        if trusted_val is None and quarantined_val is None and hostname is None:
            return self.get_device_by_mac(mac)
        with self._lock:
            self._conn.execute(
                """
                UPDATE devices
                SET trusted = COALESCE(?, trusted),
                    quarantined = COALESCE(?, quarantined),
                    hostname = COALESCE(?, hostname)
                WHERE mac = ?
                """,
                (trusted_val, quarantined_val, hostname, mac),
            )
            self._conn.commit()
            return self.get_device_by_mac(mac)

    def get_summary_metrics(self) -> dict[str, Any]:
        now = int(time.time())
        cutoff_24h = now - 86400
        with self._lock:
            total_24h = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM threats WHERE created_at >= ?",
                    (cutoff_24h,),
                ).fetchone()[0]
            )
            critical_unack = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM threats WHERE severity = 'CRITICAL' AND acknowledged = 0"
                ).fetchone()[0]
            )
            high_unack = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM threats WHERE severity = 'HIGH' AND acknowledged = 0"
                ).fetchone()[0]
            )
            canary_24h = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM threats WHERE source = 'canary' AND created_at >= ?",
                    (cutoff_24h,),
                ).fetchone()[0]
            )
            device_count = int(
                self._conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            )
            untrusted_devices = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM devices WHERE trusted = 0"
                ).fetchone()[0]
            )
            # 24 hourly buckets for live sparkline
            hourly_rows = self._conn.execute(
                """
                SELECT CAST((created_at - ?) / 3600 AS INTEGER) AS bucket, COUNT(*) AS cnt
                FROM threats
                WHERE created_at >= ?
                GROUP BY bucket
                """,
                (cutoff_24h, cutoff_24h),
            ).fetchall()

        buckets = [0] * 24
        for row in hourly_rows:
            idx = int(row["bucket"])
            if 0 <= idx < 24:
                buckets[idx] = int(row["cnt"])

        if critical_unack > 0:
            threat_level = "CRITICAL"
        elif high_unack > 0:
            threat_level = "ELEVATED"
        else:
            threat_level = "NORMAL"

        return {
            "threat_level": threat_level,
            "blocked_24h": total_24h,
            "critical_unacknowledged": critical_unack,
            "high_unacknowledged": high_unack,
            "canary_hits_24h": canary_24h,
            "active_devices": device_count,
            "untrusted_devices": untrusted_devices,
            "hourly_activity": buckets,
        }

    def get_cached_intel(self, indicator: str, max_age_seconds: int = 21600) -> Optional[dict[str, Any]]:
        cutoff = int(time.time()) - max_age_seconds
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, fetched_at FROM intel_cache WHERE indicator = ? AND fetched_at >= ?",
                (indicator, cutoff),
            ).fetchone()
            if not row:
                return None
            return json.loads(str(row["payload_json"]))

    def save_cached_intel(self, indicator: str, indicator_type: str, payload: dict[str, Any]) -> None:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO intel_cache (indicator, indicator_type, fetched_at, payload_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(indicator) DO UPDATE SET
                    indicator_type = excluded.indicator_type,
                    fetched_at = excluded.fetched_at,
                    payload_json = excluded.payload_json
                """,
                (indicator, indicator_type, now, json.dumps(payload, ensure_ascii=True)),
            )
            self._conn.commit()

    def get_state(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM kv_state WHERE key = ?", (key,)
            ).fetchone()
            return str(row["value"]) if row else default

    def set_state(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO kv_state (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )
            self._conn.commit()

    @staticmethod
    def _row_to_threat(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        try:
            item["details"] = json.loads(item.pop("details_json", "{}") or "{}")
        except json.JSONDecodeError:
            item["details"] = {}
        item["acknowledged"] = bool(item.get("acknowledged"))
        return item
