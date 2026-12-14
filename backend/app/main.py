"""NetSentinel Home SOC FastAPI application, background monitors, and WebSocket hub."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .adguard_client import AdGuardClient, classify_dns_threat
from .arp_watchdog import detect_local_ip, lookup_vendor, read_arp_neighbors, resolve_hostname
from .canary import CanaryService
from .config import Settings, load_settings
from .database import Database
from .gemini_triage import GeminiTriageService
from .security import (
    SESSION_COOKIE_NAME,
    derive_session_token,
    is_loopback_client,
    sanitize_text,
    validate_domain,
    validate_ip,
    validate_mac,
    verify_api_auth,
)
from .threat_intel import ThreatIntelService

logging.basicConfig(
    level=logging.INFO,
    format='{"ts":"%(asctime)s","severity":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}',
)
logger = logging.getLogger("netsentinel.app")


class WebSocketHub:
    """Broadcasts live threat and status events to connected kiosk browsers."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def broadcast(self, event_type: str, payload: dict[str, Any]) -> None:
        if not self._connections:
            return
        message = {"type": event_type, "payload": payload, "ts": int(time.time())}
        stale: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await asyncio.wait_for(ws.send_json(message), timeout=2.0)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self._connections.discard(ws)


class DomainActionRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=253)
    threat_id: Optional[int] = None


class ProtectionToggleRequest(BaseModel):
    enabled: bool
    pause_minutes: Optional[int] = Field(default=5, ge=1, le=60)


class DeviceUpdateRequest(BaseModel):
    trusted: Optional[bool] = None
    quarantined: Optional[bool] = None
    hostname: Optional[str] = Field(default=None, max_length=64)


class ThreatAckRequest(BaseModel):
    acknowledged: bool = True


def create_app(settings: Optional[Settings] = None, enable_background: bool = True) -> FastAPI:
    cfg = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = Database(cfg.db_path)
        adguard = AdGuardClient(cfg)
        intel = ThreatIntelService(cfg, db)
        gemini = GeminiTriageService(cfg)
        hub = WebSocketHub()

        app.state.settings = cfg
        app.state.db = db
        app.state.adguard = adguard
        app.state.intel = intel
        app.state.gemini = gemini
        app.state.hub = hub
        app.state.host_ip = detect_local_ip()

        async def handle_canary_hit(event: dict[str, Any]) -> None:
            peer_ip = str(event.get("peer_ip", "unknown"))
            device = db.get_device_by_ip(peer_ip)
            mac = str(device["mac"]) if device else ""
            device_name = str(device.get("hostname") or device.get("vendor") or "") if device else ""
            service = str(event["service"])
            port = int(event["port"])
            dedup = f"canary:{peer_ip}:{port}:{int(event['timestamp']) // 5}"
            recorded = db.record_threat(
                dedup_key=dedup,
                severity="CRITICAL",
                category="canary",
                source="canary",
                device_ip=peer_ip,
                device_mac=mac,
                device_name=device_name,
                target=f"{service} (:{port})",
                reason=f"Unauthorized LAN probe against {service} decoy on TCP port {port}",
                action_taken="trapped",
                details={
                    "service": service,
                    "port": port,
                    "peer_port": event.get("peer_port", 0),
                    "payload_preview": event.get("payload_preview", ""),
                },
            )
            if recorded:
                await hub.broadcast("threat", recorded)
                await hub.broadcast("summary", db.get_summary_metrics())

        canary = CanaryService(cfg, handle_canary_hit)
        app.state.canary = canary

        tasks: list[asyncio.Task[Any]] = []
        if enable_background:
            await canary.start()
            tasks.append(asyncio.create_task(_dns_poll_loop(app)))
            tasks.append(asyncio.create_task(_arp_poll_loop(app)))

        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            await canary.stop()
            await adguard.close()
            await intel.close()
            db.close()

    app = FastAPI(title="NetSentinel Home SOC", version="1.0.0", lifespan=lifespan)

    allowed_origins = [
        f"http://127.0.0.1:{cfg.port}",
        f"http://localhost:{cfg.port}",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.get("/api/health")
    async def health(request: Request) -> dict[str, Any]:
        adguard_status = await request.app.state.adguard.get_status()
        return {
            "status": "ok",
            "host_ip": request.app.state.host_ip,
            "adguard_reachable": adguard_status["reachable"],
            "protection_enabled": adguard_status["protection_enabled"],
            "canary_traps": request.app.state.canary.active_traps,
            "gemini_configured": request.app.state.gemini.is_configured,
            "gemini_model": request.app.state.gemini.model_id,
        }

    @app.get("/api/overview")
    async def overview(request: Request) -> JSONResponse:
        db: Database = request.app.state.db
        adguard: AdGuardClient = request.app.state.adguard
        adguard_status, adguard_stats = await asyncio.gather(
            adguard.get_status(), adguard.get_stats()
        )
        payload = {
            "host_ip": request.app.state.host_ip,
            "summary": db.get_summary_metrics(),
            "adguard": {**adguard_status, **adguard_stats},
            "canary_traps": request.app.state.canary.active_traps,
            "gemini_configured": request.app.state.gemini.is_configured,
            "gemini_model": request.app.state.gemini.model_id,
            "server_time": int(time.time()),
        }
        response = JSONResponse(content=payload)
        if is_loopback_client(request):
            response.set_cookie(
                key=SESSION_COOKIE_NAME,
                value=derive_session_token(request.app.state.settings.api_token),
                httponly=True,
                samesite="strict",
                secure=False,
                path="/",
            )
        return response

    @app.get("/api/threats")
    async def list_threats(
        request: Request,
        limit: int = Query(default=80, ge=1, le=500),
        severity: Optional[str] = Query(default=None),
        category: Optional[str] = Query(default=None),
        device_ip: Optional[str] = Query(default=None),
    ) -> dict[str, Any]:
        clean_ip: Optional[str] = None
        if device_ip:
            try:
                clean_ip = validate_ip(device_ip)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        items = request.app.state.db.list_threats(
            limit=limit, severity=severity, category=category, device_ip=clean_ip
        )
        return {"threats": items, "count": len(items)}

    @app.get("/api/threats/{threat_id}")
    async def get_threat(request: Request, threat_id: int) -> dict[str, Any]:
        threat = request.app.state.db.get_threat(threat_id)
        if not threat:
            raise HTTPException(status_code=404, detail="Threat event not found.")
        return threat

    @app.get("/api/threats/{threat_id}/intel")
    async def enrich_threat(request: Request, threat_id: int) -> dict[str, Any]:
        threat = request.app.state.db.get_threat(threat_id)
        if not threat:
            raise HTTPException(status_code=404, detail="Threat event not found.")
        target = str(threat["target"])
        # For canary or ARP alerts, enrich the source device IP; for DNS alerts, enrich domain
        indicator = str(threat["device_ip"]) if threat["source"] in {"canary", "arp"} else target
        try:
            intel_data = await request.app.state.intel.enrich_indicator(indicator)
        except ValueError as exc:
            intel_data = {"indicator": indicator, "note": str(exc), "geo": {}, "threatfox": {}}
        return {"threat_id": threat_id, "intel": intel_data}

    @app.post("/api/threats/{threat_id}/explain", dependencies=[Depends(verify_api_auth)])
    async def explain_threat(request: Request, threat_id: int) -> dict[str, Any]:
        threat = request.app.state.db.get_threat(threat_id)
        if not threat:
            raise HTTPException(status_code=404, detail="Threat event not found.")
        indicator = (
            str(threat["device_ip"])
            if threat["source"] in {"canary", "arp"}
            else str(threat["target"])
        )
        try:
            intel_data = await request.app.state.intel.enrich_indicator(indicator)
        except ValueError:
            intel_data = {}
        explanation = await request.app.state.gemini.explain_threat(threat, intel_data)
        return {"threat_id": threat_id, "explanation": explanation}

    @app.patch("/api/threats/{threat_id}", dependencies=[Depends(verify_api_auth)])
    async def acknowledge_threat(
        request: Request, threat_id: int, body: ThreatAckRequest
    ) -> dict[str, Any]:
        updated = request.app.state.db.update_threat_state(
            threat_id, acknowledged=body.acknowledged
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Threat event not found.")
        await request.app.state.hub.broadcast("threat_updated", updated)
        await request.app.state.hub.broadcast("summary", request.app.state.db.get_summary_metrics())
        return updated

    @app.post("/api/actions/block-domain", dependencies=[Depends(verify_api_auth)])
    async def block_domain(request: Request, body: DomainActionRequest) -> dict[str, Any]:
        try:
            clean_domain = validate_domain(body.domain)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            res = await request.app.state.adguard.add_custom_rule(clean_domain, allow=False)
        except Exception as exc:
            raise HTTPException(
                status_code=502, detail=f"AdGuard Home rule update failed: {exc}"
            ) from exc
        if body.threat_id:
            request.app.state.db.update_threat_state(
                body.threat_id, action_taken="blocked_permanent", acknowledged=True
            )
        return {"status": "blocked", **res}

    @app.post("/api/actions/allow-domain", dependencies=[Depends(verify_api_auth)])
    async def allow_domain(request: Request, body: DomainActionRequest) -> dict[str, Any]:
        try:
            clean_domain = validate_domain(body.domain)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        try:
            res = await request.app.state.adguard.add_custom_rule(clean_domain, allow=True)
        except Exception as exc:
            raise HTTPException(
                status_code=502, detail=f"AdGuard Home allowlist update failed: {exc}"
            ) from exc
        if body.threat_id:
            request.app.state.db.update_threat_state(
                body.threat_id, action_taken="allowlisted", acknowledged=True
            )
        return {"status": "allowlisted", **res}

    @app.post("/api/actions/protection", dependencies=[Depends(verify_api_auth)])
    async def toggle_protection(
        request: Request, body: ProtectionToggleRequest
    ) -> dict[str, Any]:
        duration_ms = (body.pause_minutes or 5) * 60 * 1000 if not body.enabled else None
        try:
            res = await request.app.state.adguard.set_protection(
                enabled=body.enabled, duration_ms=duration_ms
            )
        except Exception as exc:
            raise HTTPException(
                status_code=502, detail=f"AdGuard Home protection toggle failed: {exc}"
            ) from exc
        await request.app.state.hub.broadcast("protection", res)
        return res

    @app.get("/api/devices")
    async def list_devices(request: Request) -> dict[str, Any]:
        devices = request.app.state.db.list_devices()
        return {"devices": devices, "count": len(devices)}

    @app.patch("/api/devices/{mac}", dependencies=[Depends(verify_api_auth)])
    async def update_device(
        request: Request, mac: str, body: DeviceUpdateRequest
    ) -> dict[str, Any]:
        try:
            clean_mac = validate_mac(mac)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        existing = request.app.state.db.get_device_by_mac(clean_mac)
        if not existing:
            raise HTTPException(status_code=404, detail="Device not found.")

        if body.quarantined is not None:
            try:
                await request.app.state.adguard.set_client_quarantine(
                    str(existing["ip"]), body.quarantined
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=502, detail=f"AdGuard Home client quarantine failed: {exc}"
                ) from exc

        clean_name = sanitize_text(body.hostname, 64) if body.hostname is not None else None
        updated = request.app.state.db.update_device_flags(
            clean_mac,
            trusted=body.trusted,
            quarantined=body.quarantined,
            hostname=clean_name,
        )
        if updated:
            await request.app.state.hub.broadcast("device_updated", updated)
        return updated or existing

    @app.websocket("/ws/live")
    async def ws_live(websocket: WebSocket) -> None:
        hub: WebSocketHub = websocket.app.state.hub
        await hub.connect(websocket)
        try:
            await websocket.send_json(
                {
                    "type": "summary",
                    "payload": websocket.app.state.db.get_summary_metrics(),
                    "ts": int(time.time()),
                }
            )
            while True:
                # Keepalive receive loop (ignores client pings)
                await websocket.receive_text()
        except WebSocketDisconnect:
            hub.disconnect(websocket)
        except Exception:
            hub.disconnect(websocket)

    # Serve pre-built React kiosk frontend when present
    dist_dir = cfg.frontend_dist
    assets_dir = dist_dir / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(request: Request, full_path: str):
        if full_path.startswith("api/") or full_path.startswith("ws/"):
            raise HTTPException(status_code=404, detail="Endpoint not found.")
        index_html = dist_dir / "index.html"
        if not index_html.is_file():
            return JSONResponse(
                status_code=200,
                content={
                    "service": "NetSentinel Home SOC API",
                    "ui_status": "Frontend not built yet. Run `npm run build` in frontend/.",
                },
            )
        response = FileResponse(str(index_html))
        if is_loopback_client(request):
            response.set_cookie(
                key=SESSION_COOKIE_NAME,
                value=derive_session_token(request.app.state.settings.api_token),
                httponly=True,
                samesite="strict",
                secure=False,
                path="/",
            )
        return response

    return app


async def _dns_poll_loop(app: FastAPI) -> None:
    """Continuously poll AdGuard Home filtered querylog and record new threat events."""
    db: Database = app.state.db
    adguard: AdGuardClient = app.state.adguard
    hub: WebSocketHub = app.state.hub
    interval: int = app.state.settings.dns_poll_seconds
    filter_map: dict[int, str] = {}
    last_filter_refresh = 0.0

    while True:
        try:
            now = time.time()
            if now - last_filter_refresh > 300:
                filter_map = await adguard.get_filter_map()
                last_filter_refresh = now

            entries = await adguard.get_blocked_queries(limit=80)
            new_events = False
            for item in reversed(entries):
                question = item.get("question") or {}
                domain = sanitize_text(str(question.get("name") or ""), 253).lower().rstrip(".")
                client_ip = sanitize_text(str(item.get("client") or ""), 45)
                reason = sanitize_text(str(item.get("reason") or "FilteredBlackList"), 64)
                ts_raw = str(item.get("time") or "")
                rules = item.get("rules") or []
                filter_id = rules[0].get("filter_list_id") if rules else item.get("filterId")
                filter_name = filter_map.get(int(filter_id), "DNS Blocklist") if filter_id is not None else "DNS Blocklist"
                rule_text = sanitize_text(str(rules[0].get("text") if rules else item.get("rule") or ""), 120)

                if not domain or not client_ip:
                    continue

                severity, category = classify_dns_threat(reason, filter_name, domain)
                dedup = hashlib.sha256(f"dns:{ts_raw}:{client_ip}:{domain}".encode("utf-8")).hexdigest()[:32]

                device = db.get_device_by_ip(client_ip)
                mac = str(device["mac"]) if device else ""
                client_info = item.get("client_info") or {}
                device_name = sanitize_text(
                    str(
                        client_info.get("name")
                        or (device.get("hostname") if device else "")
                        or (device.get("vendor") if device else "")
                        or ""
                    ),
                    64,
                )

                recorded = db.record_threat(
                    dedup_key=dedup,
                    severity=severity,
                    category=category,
                    source="dns",
                    device_ip=client_ip,
                    device_mac=mac,
                    device_name=device_name,
                    target=domain,
                    reason=f"Blocked by {filter_name} ({reason})",
                    action_taken="blocked",
                    details={
                        "filter_name": filter_name,
                        "rule": rule_text,
                        "query_type": sanitize_text(str(question.get("type") or "A"), 16),
                        "adguard_time": ts_raw,
                    },
                )
                if recorded:
                    new_events = True
                    await hub.broadcast("threat", recorded)

            if new_events:
                await hub.broadcast("summary", db.get_summary_metrics())
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("DNS poll loop error: %s", exc)

        await asyncio.sleep(interval)


async def _arp_poll_loop(app: FastAPI) -> None:
    """Continuously scan LAN ARP neighbors to discover devices and detect rogues/MAC shifts."""
    db: Database = app.state.db
    hub: WebSocketHub = app.state.hub
    interval: int = app.state.settings.arp_poll_seconds
    baseline_done = db.get_state("arp_baseline_complete") == "1"

    while True:
        try:
            app.state.host_ip = detect_local_ip()
            neighbors = await read_arp_neighbors()
            changed = False

            for entry in neighbors:
                ip = entry["ip"]
                mac = entry["mac"]
                vendor = entry.get("vendor") or lookup_vendor(mac)
                hostname = await resolve_hostname(ip)

                # Detect if another MAC already owns this IP (potential ARP conflict / spoof)
                ip_owner = db.get_device_by_ip(ip)
                if baseline_done and ip_owner and str(ip_owner["mac"]) != mac:
                    dedup = f"arp-conflict:{ip}:{mac}:{int(time.time()) // 300}"
                    conflict = db.record_threat(
                        dedup_key=dedup,
                        severity="HIGH",
                        category="arp_anomaly",
                        source="arp",
                        device_ip=ip,
                        device_mac=mac,
                        device_name=hostname or vendor,
                        target=f"IP {ip} MAC shift",
                        reason=f"IP {ip} changed MAC from {ip_owner['mac']} to {mac} ({vendor})",
                        action_taken="alerted",
                        details={"previous_mac": ip_owner["mac"], "new_mac": mac, "vendor": vendor},
                    )
                    if conflict:
                        await hub.broadcast("threat", conflict)

                device, is_new, _prev_ip = db.upsert_device(
                    mac=mac, ip=ip, vendor=vendor, hostname=hostname
                )
                if is_new:
                    changed = True
                    if baseline_done:
                        dedup = f"new-device:{mac}"
                        alert = db.record_threat(
                            dedup_key=dedup,
                            severity="HIGH",
                            category="new_device",
                            source="arp",
                            device_ip=ip,
                            device_mac=mac,
                            device_name=hostname or vendor,
                            target=f"{hostname or vendor} ({mac})",
                            reason=f"New unrecognized device joined LAN at {ip} ({vendor})",
                            action_taken="detected",
                            details={"mac": mac, "vendor": vendor, "hostname": hostname},
                        )
                        if alert:
                            await hub.broadcast("threat", alert)
                    else:
                        # Mark initial baseline devices as trusted automatically on first boot
                        db.update_device_flags(mac, trusted=True)

            if not baseline_done and neighbors:
                db.set_state("arp_baseline_complete", "1")
                baseline_done = True
                changed = True

            if changed:
                await hub.broadcast("devices", {"devices": db.list_devices()})
                await hub.broadcast("summary", db.get_summary_metrics())
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("ARP poll loop error: %s", exc)

        await asyncio.sleep(interval)


app = create_app()
