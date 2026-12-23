"""Real AdGuard Home REST API client with bounded timeouts and rule management."""

from __future__ import annotations

import logging
from typing import Any, Optional

import httpx

from .config import Settings
from .security import validate_domain, validate_ip

logger = logging.getLogger("netsentinel.adguard")

BLOCKED_REASONS = {
    "FilteredBlackList",
    "FilteredSafeBrowsing",
    "FilteredParental",
    "FilteredBlockedService",
    "FilteredInvalid",
}


def classify_dns_threat(reason: str, filter_name: str, domain: str = "") -> tuple[str, str]:
    """Map AdGuard Home block reason + filter list name to (severity, category).

    Deliberately classifies from `reason` and `filter_name` (the threat-intel list) rather than
    substring-matching `domain` so legitimate vendor brand names (e.g., `telemetry.malwarebytes.com`
    blocked by OISD) are never falsely escalated to CRITICAL malware.
    """
    _ = domain  # Kept for signature compatibility
    low = f"{reason} {filter_name}".lower()
    if any(
        k in low
        for k in (
            "safebrowsing",
            "urlhaus",
            "threatfox",
            "malware",
            "hagezi",
            "threat intelligence",
            "tif",
            "c2",
            "ransom",
            "botnet",
        )
    ):
        return "CRITICAL", "malware"
    if any(k in low for k in ("phish", "scam", "fraud")):
        return "HIGH", "phishing"
    if any(k in low for k in ("coin", "miner", "crypto")):
        return "HIGH", "cryptojacking"
    if "blockedservice" in low or "quarantine" in low or "parental" in low:
        return "MEDIUM", "policy"
    return "LOW", "tracker"


class AdGuardClient:
    """Async client for local AdGuard Home Control API."""

    def __init__(self, settings: Settings) -> None:
        self._base_url = settings.adguard_url
        self._auth = (
            (settings.adguard_username, settings.adguard_password)
            if settings.adguard_password
            else None
        )
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            auth=self._auth,
            timeout=httpx.Timeout(5.0, connect=2.5),
            follow_redirects=False,
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def get_status(self) -> dict[str, Any]:
        try:
            resp = await self._client.get("/control/status")
            resp.raise_for_status()
            data = resp.json()
            return {
                "reachable": True,
                "protection_enabled": bool(data.get("protection_enabled", False)),
                "running": bool(data.get("running", False)),
                "dns_port": int(data.get("dns_port", 53)),
                "version": str(data.get("version", "")),
            }
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("AdGuard status unavailable: %s", exc)
            return {
                "reachable": False,
                "protection_enabled": False,
                "running": False,
                "dns_port": 53,
                "version": "",
                "error": str(exc),
            }

    async def get_stats(self) -> dict[str, Any]:
        try:
            resp = await self._client.get("/control/stats")
            resp.raise_for_status()
            data = resp.json()
            return {
                "reachable": True,
                "num_dns_queries": int(data.get("num_dns_queries", 0)),
                "num_blocked_filtering": int(data.get("num_blocked_filtering", 0)),
                "num_replaced_safebrowsing": int(data.get("num_replaced_safebrowsing", 0)),
                "avg_processing_time_ms": round(float(data.get("avg_processing_time", 0.0)) * 1000.0, 2),
            }
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("AdGuard stats unavailable: %s", exc)
            return {
                "reachable": False,
                "num_dns_queries": 0,
                "num_blocked_filtering": 0,
                "num_replaced_safebrowsing": 0,
                "avg_processing_time_ms": 0.0,
            }

    async def get_filter_map(self) -> dict[int, str]:
        try:
            resp = await self._client.get("/control/filtering/status")
            resp.raise_for_status()
            data = resp.json()
            mapping: dict[int, str] = {}
            for flt in data.get("filters") or []:
                fid = flt.get("id")
                if fid is not None:
                    mapping[int(fid)] = str(flt.get("name") or f"Filter {fid}")
            return mapping
        except (httpx.HTTPError, ValueError):
            return {}

    async def get_blocked_queries(self, limit: int = 100) -> list[dict[str, Any]]:
        """Fetch recent blocked DNS queries from AdGuard Home querylog."""
        try:
            resp = await self._client.get(
                "/control/querylog",
                params={"limit": max(10, min(limit, 500)), "response_status": "filtered"},
            )
            resp.raise_for_status()
            payload = resp.json()
            return list(payload.get("data") or [])
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("AdGuard querylog unavailable: %s", exc)
            return []

    async def get_recent_queries(self, limit: int = 120) -> list[dict[str, Any]]:
        """Fetch recent all-status DNS queries for passive behavioral anomaly inspection."""
        try:
            resp = await self._client.get(
                "/control/querylog",
                params={"limit": max(10, min(limit, 500))},
            )
            resp.raise_for_status()
            payload = resp.json()
            return list(payload.get("data") or [])
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("AdGuard full querylog unavailable: %s", exc)
            return []

    async def set_protection(self, enabled: bool, duration_ms: Optional[int] = None) -> dict[str, Any]:
        body: dict[str, Any] = {"enabled": enabled}
        if not enabled and duration_ms and duration_ms > 0:
            body["duration"] = int(duration_ms)
        resp = await self._client.post("/control/protection", json=body)
        resp.raise_for_status()
        return {"enabled": enabled, "duration_ms": duration_ms}

    async def add_custom_rule(self, domain: str, allow: bool = False) -> dict[str, Any]:
        """Add an AdGuard custom filtering rule (`||domain^` or `@@||domain^`)."""
        clean_domain = validate_domain(domain)
        rule = f"@@||{clean_domain}^" if allow else f"||{clean_domain}^"
        opposite = f"||{clean_domain}^" if allow else f"@@||{clean_domain}^"

        status_resp = await self._client.get("/control/filtering/status")
        status_resp.raise_for_status()
        existing: list[str] = list(status_resp.json().get("user_rules") or [])
        updated = [r for r in existing if r.strip() not in {rule, opposite}]
        updated.append(rule)

        set_resp = await self._client.post(
            "/control/filtering/set_rules",
            json={"rules": updated},
        )
        set_resp.raise_for_status()
        return {"domain": clean_domain, "rule": rule, "total_user_rules": len(updated)}

    async def set_client_quarantine(self, client_ip: str, quarantined: bool) -> dict[str, Any]:
        """Block or restore DNS resolution for a specific LAN client IP via AdGuard access list."""
        clean_ip = validate_ip(client_ip)
        list_resp = await self._client.get("/control/access/list")
        list_resp.raise_for_status()
        data = list_resp.json()
        allowed = list(data.get("allowed_clients") or [])
        disallowed = list(data.get("disallowed_clients") or [])
        blocked_hosts = list(data.get("blocked_hosts") or [])

        if quarantined and clean_ip not in disallowed:
            disallowed.append(clean_ip)
        elif not quarantined and clean_ip in disallowed:
            disallowed = [ip for ip in disallowed if ip != clean_ip]

        set_resp = await self._client.post(
            "/control/access/set",
            json={
                "allowed_clients": allowed,
                "disallowed_clients": disallowed,
                "blocked_hosts": blocked_hosts,
            },
        )
        set_resp.raise_for_status()
        return {"client_ip": clean_ip, "quarantined": quarantined}

    async def get_admin_summary(self) -> dict[str, Any]:
        """Fetch AdGuard filtering lists, custom rules count, and quarantined clients for Admin Portal."""
        summary: dict[str, Any] = {
            "filters": [],
            "user_rules": [],
            "user_rules_count": 0,
            "disallowed_clients": [],
        }
        try:
            flt_resp = await self._client.get("/control/filtering/status")
            if flt_resp.status_code == 200:
                flt_data = flt_resp.json()
                summary["filters"] = [
                    {
                        "name": str(f.get("name") or f"Filter {f.get('id')}"),
                        "enabled": bool(f.get("enabled", False)),
                        "rules_count": int(f.get("rules_count") or 0),
                    }
                    for f in (flt_data.get("filters") or [])
                ]
                rules_list = [str(r) for r in (flt_data.get("user_rules") or []) if str(r).strip()]
                summary["user_rules"] = rules_list
                summary["user_rules_count"] = len(rules_list)
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("AdGuard filtering status unavailable for admin: %s", exc)

        try:
            acc_resp = await self._client.get("/control/access/list")
            if acc_resp.status_code == 200:
                acc_data = acc_resp.json()
                summary["disallowed_clients"] = list(acc_data.get("disallowed_clients") or [])
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("AdGuard access list unavailable for admin: %s", exc)

        return summary
