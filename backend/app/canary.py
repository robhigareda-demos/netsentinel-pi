"""Async TCP LAN Canary honeypot traps for zero-false-positive intrusion detection."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Awaitable, Callable

from .config import Settings
from .security import sanitize_text

logger = logging.getLogger("netsentinel.canary")

CanaryCallback = Callable[[dict[str, Any]], Awaitable[None]]


class CanaryService:
    """Listens on low-interaction decoy ports and alerts immediately on any LAN probe."""

    def __init__(self, settings: Settings, on_hit: CanaryCallback) -> None:
        self._settings = settings
        self._on_hit = on_hit
        self._servers: list[asyncio.AbstractServer] = []
        self._active_traps: list[dict[str, Any]] = []

    @property
    def active_traps(self) -> list[dict[str, Any]]:
        return list(self._active_traps)

    async def start(self) -> None:
        if not self._settings.canary_enabled:
            logger.info("Canary traps disabled by configuration.")
            return

        trap_specs = [
            ("SSH Decoy", self._settings.canary_ssh_port, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"),
            ("Telnet Decoy", self._settings.canary_telnet_port, b"\r\nRouterOS Login: "),
            (
                "IP-Cam HTTP Decoy",
                self._settings.canary_http_port,
                (
                    b"HTTP/1.1 401 Unauthorized\r\n"
                    b'WWW-Authenticate: Basic realm="IP-Camera Admin"\r\n'
                    b"Content-Length: 12\r\nConnection: close\r\n\r\nUnauthorized"
                ),
            ),
            ("SMB Decoy", self._settings.canary_smb_port, b""),
        ]

        for name, port, banner in trap_specs:
            try:
                server = await asyncio.start_server(
                    self._make_handler(name, port, banner),
                    host=self._settings.canary_bind,
                    port=port,
                )
                self._servers.append(server)
                self._active_traps.append({"service": name, "port": port, "status": "listening"})
                logger.info("Canary trap listening: %s on %s:%d", name, self._settings.canary_bind, port)
            except OSError as exc:
                logger.warning("Could not bind canary trap %s on port %d: %s", name, port, exc)
                self._active_traps.append({"service": name, "port": port, "status": f"error: {exc}"})

    async def stop(self) -> None:
        for server in self._servers:
            server.close()
            try:
                await server.wait_closed()
            except OSError as exc:
                logger.debug("Canary server close warning: %s", exc)
        self._servers.clear()

    def _make_handler(self, service_name: str, port: int, banner: bytes):
        async def handle_client(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            peer = writer.get_extra_info("peername")
            peer_ip = str(peer[0]) if peer else "unknown"
            peer_port = int(peer[1]) if peer and len(peer) > 1 else 0
            payload_preview = ""
            try:
                if banner and service_name != "IP-Cam HTTP Decoy":
                    writer.write(banner)
                    await asyncio.wait_for(writer.drain(), timeout=2.0)

                try:
                    raw = await asyncio.wait_for(reader.read(512), timeout=2.5)
                    if raw:
                        payload_preview = sanitize_text(raw.decode("utf-8", errors="replace"), 180)
                except asyncio.TimeoutError:
                    logger.debug("Canary %s:%d client %s sent no payload before timeout", service_name, port, peer_ip)

                if banner and service_name == "IP-Cam HTTP Decoy":
                    writer.write(banner)
                    await asyncio.wait_for(writer.drain(), timeout=2.0)
            except OSError as exc:
                logger.debug("Canary %s:%d socket error from %s: %s", service_name, port, peer_ip, exc)
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except OSError as exc:
                    logger.debug("Canary %s:%d close error: %s", service_name, port, exc)

            event = {
                "service": service_name,
                "port": port,
                "peer_ip": peer_ip,
                "peer_port": peer_port,
                "payload_preview": payload_preview,
                "timestamp": int(time.time()),
            }
            logger.warning("CANARY HIT: %s:%d probed by %s", service_name, port, peer_ip)
            await self._on_hit(event)

        return handle_client
