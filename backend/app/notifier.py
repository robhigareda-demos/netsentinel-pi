"""Optional HTTPS-only SSRF-guarded webhook notifier for CRITICAL/HIGH alerts.

Never invokes Gemini or external AI APIs; sends concise local alert payloads to ntfy, Discord,
Slack, or generic HTTPS webhooks when NETSENTINEL_WEBHOOK_URL is configured.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from typing import Any
from urllib.parse import urlparse

import httpx

from .config import Settings
from .security import is_public_ip, sanitize_text, validate_domain

logger = logging.getLogger("netsentinel.notifier")


def validate_webhook_url(raw_url: str) -> str:
    """Validate that webhook URL is HTTPS and targets a public domain/IP (SSRF guard)."""
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Webhook URL must use https:// with a valid public hostname.")
    host = parsed.hostname.strip().lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("Webhook URL cannot target loopback or local hostnames.")
    # Allow public IP or valid public domain name
    try:
        validate_domain(host)
    except ValueError:
        if not is_public_ip(host):
            raise ValueError("Webhook URL must target a public domain or public IP.")
    return cleaned


class WebhookNotifier:
    """Sends non-blocking HTTPS notifications for high-severity NetSentinel alerts."""

    def __init__(self, settings: Settings) -> None:
        self._url = ""
        if settings.webhook_url:
            try:
                self._url = validate_webhook_url(settings.webhook_url)
            except ValueError as exc:
                logger.warning("Ignoring invalid NETSENTINEL_WEBHOOK_URL: %s", exc)
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(4.0, connect=2.0),
            follow_redirects=False,
            headers={"User-Agent": "NetSentinel-Pi-SOC/1.0"},
        )

    @property
    def is_configured(self) -> bool:
        return bool(self._url)

    async def close(self) -> None:
        await self._client.aclose()

    async def notify_threat(self, threat: dict[str, Any]) -> bool:
        """Push a CRITICAL or HIGH alert to the configured HTTPS webhook."""
        if not self._url:
            return False
        severity = str(threat.get("severity", "")).upper()
        if severity not in {"CRITICAL", "HIGH"}:
            return False

        target = sanitize_text(str(threat.get("target", "")), 140)
        reason = sanitize_text(str(threat.get("reason", "")), 220)
        device = sanitize_text(
            str(threat.get("device_name") or threat.get("device_ip") or "unknown"), 64
        )
        category = sanitize_text(str(threat.get("category", "")), 32)
        summary_line = f"[NetSentinel {severity}] {category}: {target} ({device}) — {reason}"

        host = (urlparse(self._url).hostname or "").lower()
        # DNS-rebinding SSRF guard: ensure every resolved IP for the webhook host is globally public
        try:
            loop = asyncio.get_running_loop()
            infos = await asyncio.wait_for(
                loop.run_in_executor(
                    None, lambda: socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
                ),
                timeout=2.0,
            )
            resolved_ips = {str(info[4][0]) for info in infos}
            if not resolved_ips or not all(is_public_ip(ip) for ip in resolved_ips):
                logger.warning("Blocked webhook call to non-public resolved IP for host %s", host)
                return False
        except (OSError, asyncio.TimeoutError) as exc:
            logger.debug("Webhook DNS check failed for %s: %s", host, exc)
            return False

        try:
            if "ntfy.sh" in host:
                resp = await self._client.post(
                    self._url,
                    content=summary_line.encode("utf-8"),
                    headers={
                        "Title": f"NetSentinel {severity}: {category}",
                        "Priority": "5" if severity == "CRITICAL" else "4",
                    },
                )
            elif "discord.com" in host or "discordapp.com" in host:
                resp = await self._client.post(self._url, json={"content": summary_line})
            elif "hooks.slack.com" in host:
                resp = await self._client.post(self._url, json={"text": summary_line})
            else:
                resp = await self._client.post(
                    self._url,
                    json={
                        "service": "netsentinel-pi",
                        "severity": severity,
                        "category": category,
                        "device": device,
                        "target": target,
                        "reason": reason,
                        "message": summary_line,
                    },
                )
            return 200 <= resp.status_code < 300
        except httpx.HTTPError as exc:
            logger.debug("Webhook notification failed: %s", exc)
            return False
