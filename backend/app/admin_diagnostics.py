"""Read-only host telemetry & in-memory structured log buffer for the authenticated Admin Portal."""

from __future__ import annotations

import logging
import os
import platform
import shutil
import socket
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .security import sanitize_text

logger = logging.getLogger("netsentinel.admin")


class InMemoryLogRingHandler(logging.Handler):
    """Thread-safe bounded ring buffer capturing recent NetSentinel backend log records."""

    def __init__(self, maxlen: int = 80) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self._entries: deque[dict[str, Any]] = deque(maxlen=maxlen)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            entry = {
                "ts": int(record.created),
                "level": record.levelname,
                "logger": record.name,
                "message": sanitize_text(record.getMessage(), 280),
            }
            with self._lock:
                self._entries.append(entry)
        except Exception:
            self.handleError(record)

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._entries)
        return list(reversed(items[-max(1, min(limit, 80)) :]))


def _read_cpu_temp_c() -> float | None:
    thermal = Path("/sys/class/thermal/thermal_zone0/temp")
    if not thermal.is_file():
        return None
    try:
        raw = int(thermal.read_text(encoding="utf-8").strip())
        return round(raw / 1000.0, 1)
    except (OSError, ValueError) as exc:
        logger.debug("Unable to read CPU thermal zone: %s", exc)
        return None


def _read_meminfo_mb() -> dict[str, Any]:
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return {"available": False}
    try:
        vals: dict[str, int] = {}
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                vals[parts[0][:-1]] = int(parts[1])
        total_kb = vals.get("MemTotal", 0)
        avail_kb = vals.get("MemAvailable", vals.get("MemFree", 0))
        used_kb = max(0, total_kb - avail_kb)
        pct = round((used_kb / total_kb) * 100.0, 1) if total_kb > 0 else 0.0
        return {
            "available": True,
            "total_mb": round(total_kb / 1024.0, 1),
            "used_mb": round(used_kb / 1024.0, 1),
            "free_mb": round(avail_kb / 1024.0, 1),
            "used_pct": pct,
        }
    except (OSError, ValueError) as exc:
        logger.debug("Unable to read /proc/meminfo: %s", exc)
        return {"available": False}


def _read_host_uptime_seconds() -> int | None:
    uptime_file = Path("/proc/uptime")
    if not uptime_file.is_file():
        return None
    try:
        first = uptime_file.read_text(encoding="utf-8").split()[0]
        return int(float(first))
    except (OSError, ValueError, IndexError) as exc:
        logger.debug("Unable to read /proc/uptime: %s", exc)
        return None


def collect_system_health(started_at: float, db_path: Path) -> dict[str, Any]:
    """Collect real Pi 4 / host hardware, OS, disk, and SQLite footprint metrics (no shells)."""
    try:
        disk = shutil.disk_usage(str(db_path.parent if db_path.parent.exists() else Path.cwd()))
        disk_info = {
            "total_gb": round(disk.total / (1024**3), 2),
            "used_gb": round(disk.used / (1024**3), 2),
            "free_gb": round(disk.free / (1024**3), 2),
            "used_pct": round((disk.used / disk.total) * 100.0, 1) if disk.total > 0 else 0.0,
        }
    except OSError as exc:
        logger.debug("Disk usage check failed: %s", exc)
        disk_info = {"total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0, "used_pct": 0.0}

    load_avg: list[float] = []
    if hasattr(os, "getloadavg"):
        try:
            load_avg = [round(v, 2) for v in os.getloadavg()]
        except OSError as exc:
            logger.debug("getloadavg failed: %s", exc)

    db_bytes = db_path.stat().st_size if db_path.is_file() else 0
    wal_path = Path(f"{db_path}-wal")
    wal_bytes = wal_path.stat().st_size if wal_path.is_file() else 0

    return {
        "hostname": socket.gethostname(),
        "platform": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "python_version": platform.python_version(),
        "cpu_temp_c": _read_cpu_temp_c(),
        "load_avg": load_avg,
        "memory": _read_meminfo_mb(),
        "disk": disk_info,
        "host_uptime_seconds": _read_host_uptime_seconds(),
        "service_uptime_seconds": max(0, int(time.time() - started_at)),
        "db_file_kb": round(db_bytes / 1024.0, 1),
        "db_wal_kb": round(wal_bytes / 1024.0, 1),
    }


def mask_webhook_host(webhook_url: str) -> str:
    """Return only the scheme + hostname of a webhook URL so secret path tokens are never exposed."""
    if not webhook_url:
        return "NOT CONFIGURED"
    parsed = urlparse(webhook_url)
    if not parsed.hostname:
        return "CONFIGURED"
    return f"{parsed.scheme}://{parsed.hostname}/***"
