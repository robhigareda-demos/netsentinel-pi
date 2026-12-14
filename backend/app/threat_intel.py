"""Live threat-intelligence enrichment with strict SSRF protection and SQLite caching."""

from __future__ import annotations

import logging
import socket
from typing import Any

import httpx

from .config import Settings
from .database import Database
from .security import is_public_ip, validate_domain, validate_ip

logger = logging.getLogger("netsentinel.intel")


class ThreatIntelService:
    """Enriches domains and public IPs using real public APIs with bounded timeouts."""

    def __init__(self, settings: Settings, db: Database) -> None:
        self._settings = settings
        self._db = db
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(6.0, connect=3.0),
            follow_redirects=False,
            headers={"User-Agent": "NetSentinel-Pi-SOC/1.0"},
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def enrich_indicator(self, indicator: str) -> dict[str, Any]:
        """Enrich a domain or IPv4/IPv6 address and cache the result."""
        raw = indicator.strip()
        indicator_type = "domain"
        target_ip = ""

        try:
            clean_ip = validate_ip(raw)
            indicator_type = "ip"
            canonical = clean_ip
            target_ip = clean_ip
        except ValueError:
            canonical = validate_domain(raw)

        cached = self._db.get_cached_intel(canonical)
        if cached is not None:
            return {**cached, "cached": True}

        result: dict[str, Any] = {
            "indicator": canonical,
            "indicator_type": indicator_type,
            "resolved_ips": [],
            "geo": {},
            "threatfox": {},
            "abuseipdb": {},
            "cached": False,
        }

        if indicator_type == "domain":
            try:
                infos = socket.getaddrinfo(canonical, None, proto=socket.IPPROTO_TCP)
                ips = sorted({str(info[4][0]) for info in infos})
                result["resolved_ips"] = ips[:6]
                for ip in ips:
                    if is_public_ip(ip):
                        target_ip = ip
                        break
            except OSError:
                result["resolved_ips"] = []

        # Query ThreatFox public IOC API for exact domain/IP match
        result["threatfox"] = await self._query_threatfox(canonical)

        # GeoIP + ASN lookup ONLY for globally routable public IPs (SSRF guard)
        if target_ip and is_public_ip(target_ip):
            result["geo"] = await self._query_geoip(target_ip)
            if self._settings.abuseipdb_api_key:
                result["abuseipdb"] = await self._query_abuseipdb(target_ip)
        elif indicator_type == "ip":
            result["geo"] = {"note": "Private/LAN IP address (not queried externally)."}

        self._db.save_cached_intel(canonical, indicator_type, result)
        return result

    async def _query_threatfox(self, ioc: str) -> dict[str, Any]:
        try:
            resp = await self._client.post(
                "https://threatfox-api.abuse.ch/api/v1/",
                json={"query": "search_ioc", "search_term": ioc},
            )
            if resp.status_code != 200:
                return {"status": f"http_{resp.status_code}"}
            payload = resp.json()
            status_val = str(payload.get("query_status", "unknown"))
            data = payload.get("data")
            if status_val == "ok" and isinstance(data, list) and data:
                top = data[0]
                return {
                    "matched": True,
                    "malware": str(top.get("malware_printable") or top.get("malware") or ""),
                    "threat_type": str(top.get("threat_type_desc") or top.get("threat_type") or ""),
                    "confidence_level": int(top.get("confidence_level") or 0),
                    "first_seen": str(top.get("first_seen") or ""),
                    "tags": list(top.get("tags") or [])[:6],
                }
            return {"matched": False, "status": status_val}
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("ThreatFox lookup failed for %s: %s", ioc, exc)
            return {"matched": False, "status": "unavailable"}

    async def _query_geoip(self, public_ip: str) -> dict[str, Any]:
        if not is_public_ip(public_ip):
            return {}
        try:
            resp = await self._client.get(f"https://ipwho.is/{public_ip}")
            if resp.status_code != 200:
                return {}
            data = resp.json()
            if not data.get("success", False):
                return {}
            conn = data.get("connection") or {}
            return {
                "ip": public_ip,
                "country": str(data.get("country") or ""),
                "country_code": str(data.get("country_code") or ""),
                "city": str(data.get("city") or ""),
                "org": str(conn.get("org") or conn.get("isp") or ""),
                "asn": str(conn.get("asn") or ""),
            }
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("GeoIP lookup failed for %s: %s", public_ip, exc)
            return {}

    async def _query_abuseipdb(self, public_ip: str) -> dict[str, Any]:
        if not is_public_ip(public_ip) or not self._settings.abuseipdb_api_key:
            return {}
        try:
            resp = await self._client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": public_ip, "maxAgeInDays": "90"},
                headers={"Key": self._settings.abuseipdb_api_key, "Accept": "application/json"},
            )
            if resp.status_code != 200:
                return {}
            data = (resp.json().get("data")) or {}
            return {
                "abuse_confidence_score": int(data.get("abuseConfidenceScore") or 0),
                "total_reports": int(data.get("totalReports") or 0),
                "usage_type": str(data.get("usageType") or ""),
            }
        except (httpx.HTTPError, ValueError):
            return {}
