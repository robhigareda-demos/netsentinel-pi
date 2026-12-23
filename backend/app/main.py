"""NetSentinel Home SOC FastAPI application, background monitors, and WebSocket hub."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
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
from .admin_diagnostics import (
    InMemoryLogRingHandler,
    collect_system_health,
    mask_webhook_host,
)
from .arp_watchdog import (
    audit_lan_device_ports,
    detect_all_gateway_ips,
    detect_default_gateway_ip,
    detect_local_ip,
    discover_ssdp_devices,
    is_private_lan_ip,
    lookup_vendor,
    lookup_vendor_enriched,
    read_arp_neighbors,
    resolve_hostname,
)
from .canary import CanaryService
from .config import Settings, load_settings
from .database import Database
from .dns_analyzer import DnsBehaviorAnalyzer
from .gemini_triage import GeminiTriageService
from .notifier import WebhookNotifier
from .siem_search import SIEM_PRESETS, execute_siem_search
from .soc_cli import execute_soc_cli
from .toxic_combos import evaluate_toxic_combinations
from .security import (
    ADMIN_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    AdminRateLimiter,
    create_admin_session_token,
    derive_session_token,
    is_loopback_client,
    mask_secret_fingerprint,
    sanitize_text,
    validate_domain,
    validate_ip,
    validate_mac,
    verify_admin_auth,
    verify_admin_credential,
    verify_admin_session_token,
    verify_api_auth,
    verify_read_access,
    is_loopback_host,
)
from .threat_intel import ThreatIntelService

logging.basicConfig(
    level=logging.INFO,
    format='{"ts":"%(asctime)s","severity":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}',
)
logger = logging.getLogger("netsentinel.app")

_LOG_RING = InMemoryLogRingHandler(maxlen=80)
_NS_LOGGER = logging.getLogger("netsentinel")
if not any(isinstance(h, InMemoryLogRingHandler) for h in _NS_LOGGER.handlers):
    _NS_LOGGER.addHandler(_LOG_RING)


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


class AutoQuarantineRequest(BaseModel):
    enabled: bool


class AdminLoginRequest(BaseModel):
    credential: str = Field(..., min_length=1, max_length=256)


class AdminCliRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=320)


class GroupAckRequest(BaseModel):
    source: str = Field(..., min_length=1, max_length=32)
    category: str = Field(..., min_length=1, max_length=32)
    device_ip: str = Field(..., min_length=1, max_length=45)
    target: str = Field(..., min_length=1, max_length=253)
    acknowledged: bool = True


class AgentChatTurn(BaseModel):
    role: str = Field(..., max_length=16)
    text: str = Field(..., max_length=600)


class AgentChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=600)
    history: list[AgentChatTurn] = Field(default_factory=list, max_length=12)


def _enrich_canary_traps(app: FastAPI) -> list[dict[str, Any]]:
    stats_by_port = app.state.db.get_canary_trap_stats()
    enriched: list[dict[str, Any]] = []
    for trap in app.state.canary.active_traps:
        port = int(trap.get("port") or 0)
        st = stats_by_port.get(port, {})
        enriched.append(
            {
                **trap,
                "hits_total": int(st.get("hits_total", 0)),
                "hits_24h": int(st.get("hits_24h", 0)),
                "last_hit_at": st.get("last_hit_at"),
                "last_source_ip": str(st.get("last_source_ip", "")),
            }
        )
    return enriched


def create_app(settings: Optional[Settings] = None, enable_background: bool = True) -> FastAPI:
    cfg = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = Database(cfg.db_path)
        adguard = AdGuardClient(cfg)
        intel = ThreatIntelService(cfg, db)
        gemini = GeminiTriageService(cfg, db=db)
        notifier = WebhookNotifier(cfg)
        dns_analyzer = DnsBehaviorAnalyzer()
        hub = WebSocketHub()

        saved_aq = db.get_state("canary_auto_quarantine", "")
        auto_quarantine = (
            saved_aq == "1" if saved_aq in {"0", "1"} else cfg.canary_auto_quarantine
        )

        app.state.settings = cfg
        app.state.db = db
        app.state.adguard = adguard
        app.state.intel = intel
        app.state.gemini = gemini
        app.state.notifier = notifier
        app.state.dns_analyzer = dns_analyzer
        app.state.hub = hub
        app.state.host_ip = detect_local_ip()
        app.state.gateway_ips = detect_all_gateway_ips()
        app.state.gateway_ip = next(iter(app.state.gateway_ips.values()), "") or detect_default_gateway_ip()
        app.state.canary_auto_quarantine = auto_quarantine
        app.state.started_at = time.time()
        app.state.admin_limiter = AdminRateLimiter(max_attempts=5, lockout_seconds=900)

        async def handle_canary_hit(event: dict[str, Any]) -> None:
            peer_ip = str(event.get("peer_ip", "unknown"))
            service = str(event["service"])
            port = int(event["port"])
            known_gateways = set(app.state.gateway_ips.values())
            if app.state.gateway_ip:
                known_gateways.add(app.state.gateway_ip)
            is_gateway = bool(peer_ip in known_gateways)

            if is_gateway and cfg.canary_ignore_gateway:
                logger.info(
                    "Ignored gateway LAN probe from %s against %s (:%d)",
                    peer_ip,
                    service,
                    port,
                )
                return

            device = db.get_device_by_ip(peer_ip)
            mac = str(device["mac"]) if device else ""
            device_name = str(device.get("hostname") or device.get("vendor") or "") if device else ""
            dedup = f"canary:{peer_ip}:{port}:{int(event['timestamp']) // 5}"
            action_taken = "trapped"
            severity = "CRITICAL"
            category = "canary"
            reason = f"Unauthorized LAN probe against {service} on TCP port {port}"

            if is_gateway and cfg.canary_downgrade_gateway:
                severity = "MEDIUM"
                category = "gateway_scan"
                action_taken = "logged_gw_scan"
                reason = (
                    f"Router/Gateway LAN port scan against {service} (:{port}) — "
                    "typical ISP router fingerprinting (e.g. ActiveArmor/Smart Home Manager); "
                    "verify no port-forward exists."
                )

            # Optional opt-in auto-quarantine (OFF by default; never quarantines Pi or router gateways)
            if (
                not is_gateway
                and app.state.canary_auto_quarantine
                and is_private_lan_ip(peer_ip)
                and peer_ip != app.state.host_ip
                and peer_ip not in known_gateways
            ):
                try:
                    await adguard.set_client_quarantine(peer_ip, True)
                    action_taken = "auto_quarantined"
                    if mac:
                        updated_dev = db.update_device_flags(mac, quarantined=True)
                        if updated_dev:
                            await hub.broadcast("device_updated", updated_dev)
                except Exception as exc:
                    logger.warning("Auto-quarantine failed for %s: %s", peer_ip, exc)

            details: dict[str, Any] = {
                "service": service,
                "port": port,
                "peer_port": event.get("peer_port", 0),
                "payload_preview": event.get("payload_preview", ""),
                "is_gateway_probe": is_gateway,
            }
            if event.get("http_meta"):
                details["http_meta"] = event["http_meta"]

            recorded = db.record_threat(
                dedup_key=dedup,
                severity=severity,
                category=category,
                source="canary",
                device_ip=peer_ip,
                device_mac=mac,
                device_name=device_name,
                target=f"{service} (:{port})",
                reason=reason,
                action_taken=action_taken,
                details=details,
            )
            if recorded:
                ev_type = "threat_updated" if recorded.get("coalesced") else "threat"
                await hub.broadcast(ev_type, recorded)
                await hub.broadcast("summary", db.get_summary_metrics())
                if severity in {"CRITICAL", "HIGH"} and not recorded.get("coalesced"):
                    await notifier.notify_threat(recorded)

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
            await notifier.close()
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

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "connect-src 'self' ws: wss:; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/api/health")
    async def health(request: Request) -> dict[str, Any]:
        adguard_status = await request.app.state.adguard.get_status()
        return {
            "status": "ok",
            "host_ip": request.app.state.host_ip,
            "gateway_ip": request.app.state.gateway_ip,
            "adguard_reachable": adguard_status["reachable"],
            "protection_enabled": adguard_status["protection_enabled"],
            "canary_traps": _enrich_canary_traps(request.app),
            "canary_auto_quarantine": request.app.state.canary_auto_quarantine,
            "webhook_configured": request.app.state.notifier.is_configured,
            "gemini_configured": request.app.state.gemini.is_configured,
            "gemini_model": request.app.state.gemini.model_id,
            "gemini_briefing_model": request.app.state.gemini.briefing_model_id,
            "gemini_usage": request.app.state.gemini.usage_status(),
            "admin_pin_configured": len(request.app.state.settings.admin_pin.strip()) >= 4,
        }

    @app.get("/api/overview", dependencies=[Depends(verify_read_access)])
    async def overview(request: Request) -> JSONResponse:
        db: Database = request.app.state.db
        adguard: AdGuardClient = request.app.state.adguard
        adguard_status, adguard_stats = await asyncio.gather(
            adguard.get_status(), adguard.get_stats()
        )
        payload = {
            "host_ip": request.app.state.host_ip,
            "gateway_ip": request.app.state.gateway_ip,
            "pinned_gateway_mac": db.get_state("pinned_gateway_mac", ""),
            "summary": db.get_summary_metrics(),
            "adguard": {**adguard_status, **adguard_stats},
            "canary_traps": _enrich_canary_traps(request.app),
            "canary_auto_quarantine": request.app.state.canary_auto_quarantine,
            "webhook_configured": request.app.state.notifier.is_configured,
            "gemini_configured": request.app.state.gemini.is_configured,
            "gemini_model": request.app.state.gemini.model_id,
            "gemini_briefing_model": request.app.state.gemini.briefing_model_id,
            "gemini_usage": request.app.state.gemini.usage_status(),
            "admin_pin_configured": len(request.app.state.settings.admin_pin.strip()) >= 4,
            "toxic_combinations_count": len(evaluate_toxic_combinations(db)),
            "server_time": int(time.time()),
        }
        response = JSONResponse(content=payload)
        if is_loopback_client(request):
            response.set_cookie(
                key=SESSION_COOKIE_NAME,
                value=derive_session_token(request.app.state.settings.api_token),
                httponly=True,
                samesite="strict",
                secure=(request.url.scheme == "https"),
                path="/",
            )
        return response

    @app.get("/api/threats", dependencies=[Depends(verify_read_access)])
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

    @app.get("/api/threats/{threat_id}", dependencies=[Depends(verify_read_access)])
    async def get_threat(request: Request, threat_id: int) -> dict[str, Any]:
        threat = request.app.state.db.get_threat(threat_id)
        if not threat:
            raise HTTPException(status_code=404, detail="Threat event not found.")
        return threat

    @app.get("/api/threats/{threat_id}/intel", dependencies=[Depends(verify_read_access)])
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
            logger.warning("AdGuard Home block rule update failed for %s: %s", clean_domain, exc)
            raise HTTPException(
                status_code=502, detail="AdGuard Home rule update failed."
            ) from exc
        if body.threat_id:
            updated = request.app.state.db.update_threat_state(
                body.threat_id, action_taken="blocked_permanent", acknowledged=True
            )
            if updated:
                await request.app.state.hub.broadcast("threat_updated", updated)
                await request.app.state.hub.broadcast(
                    "summary", request.app.state.db.get_summary_metrics()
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
            logger.warning("AdGuard Home allowlist update failed for %s: %s", clean_domain, exc)
            raise HTTPException(
                status_code=502, detail="AdGuard Home allowlist update failed."
            ) from exc
        if body.threat_id:
            updated = request.app.state.db.update_threat_state(
                body.threat_id, action_taken="allowlisted", acknowledged=True
            )
            if updated:
                await request.app.state.hub.broadcast("threat_updated", updated)
                await request.app.state.hub.broadcast(
                    "summary", request.app.state.db.get_summary_metrics()
                )
        return {"status": "allowlisted", **res}

    @app.post("/api/actions/auto-quarantine", dependencies=[Depends(verify_api_auth)])
    async def toggle_auto_quarantine(
        request: Request, body: AutoQuarantineRequest
    ) -> dict[str, Any]:
        request.app.state.canary_auto_quarantine = body.enabled
        request.app.state.db.set_state("canary_auto_quarantine", "1" if body.enabled else "0")
        payload = {"canary_auto_quarantine": body.enabled}
        await request.app.state.hub.broadcast("auto_quarantine", payload)
        return payload

    @app.post("/api/soc/briefing", dependencies=[Depends(verify_api_auth)])
    async def run_soc_briefing(request: Request) -> dict[str, Any]:
        db: Database = request.app.state.db
        context = db.get_briefing_context()
        context["toxic_combinations"] = evaluate_toxic_combinations(db)[:8]
        briefing = await request.app.state.gemini.generate_soc_briefing(context)
        return {"briefing": briefing}

    @app.get("/api/toxic-combinations", dependencies=[Depends(verify_read_access)])
    async def list_toxic_combinations(
        request: Request,
        window_hours: int = Query(default=24, ge=1, le=168),
    ) -> dict[str, Any]:
        combos = evaluate_toxic_combinations(request.app.state.db, window_hours=window_hours)
        return {"combinations": combos, "count": len(combos), "window_hours": window_hours}

    @app.get("/api/siem/presets", dependencies=[Depends(verify_read_access)])
    async def list_siem_presets() -> dict[str, Any]:
        return {"presets": SIEM_PRESETS}

    @app.get("/api/siem/search", dependencies=[Depends(verify_read_access)])
    async def search_siem(
        request: Request,
        q: str = Query(default="", max_length=280),
        limit: int = Query(default=120, ge=1, le=300),
    ) -> dict[str, Any]:
        return execute_siem_search(request.app.state.db, q, limit=limit)

    @app.post("/api/threats/ack-group", dependencies=[Depends(verify_api_auth)])
    async def acknowledge_threat_group(
        request: Request, body: GroupAckRequest
    ) -> dict[str, Any]:
        updated_cnt = request.app.state.db.acknowledge_group(
            source=body.source,
            category=body.category,
            device_ip=body.device_ip,
            target=body.target,
            acknowledged=body.acknowledged,
        )
        await request.app.state.hub.broadcast(
            "summary", request.app.state.db.get_summary_metrics()
        )
        return {"status": "ok", "updated": updated_cnt}

    @app.post("/api/soc/agent", dependencies=[Depends(verify_api_auth)])
    async def soc_agent_chat(
        request: Request, body: AgentChatRequest
    ) -> dict[str, Any]:
        db: Database = request.app.state.db
        adguard_status, adguard_stats = await asyncio.gather(
            request.app.state.adguard.get_status(),
            request.app.state.adguard.get_stats(),
        )
        # Pull targeted SIEM matches if user mentions specific IP/domain/keyword tokens
        matched_events = execute_siem_search(db, body.message, limit=12)["threats"]
        live_context = {
            "host_ip": request.app.state.host_ip,
            "gateway_ip": request.app.state.gateway_ip,
            "pinned_gateway_mac": db.get_state("pinned_gateway_mac", ""),
            "adguard": {
                "reachable": adguard_status.get("reachable"),
                "protection_enabled": adguard_status.get("protection_enabled"),
                "num_dns_queries": adguard_stats.get("num_dns_queries", 0),
                "num_blocked_filtering": adguard_stats.get("num_blocked_filtering", 0),
            },
            "briefing_24h": db.get_briefing_context(),
            "toxic_combinations": evaluate_toxic_combinations(db)[:8],
            "canary_traps": _enrich_canary_traps(request.app),
            "recent_coalesced_threats": [
                {
                    "id": t["id"],
                    "severity": t["severity"],
                    "category": t["category"],
                    "source": t["source"],
                    "device_ip": t["device_ip"],
                    "device_name": t["device_name"],
                    "target": t["target"],
                    "reason": t["reason"],
                    "hit_count": t["hit_count"],
                    "acknowledged": t["acknowledged"],
                }
                for t in db.list_threats(limit=15)
            ],
            "query_matched_events": [
                {
                    "severity": t["severity"],
                    "category": t["category"],
                    "device_ip": t["device_ip"],
                    "device_name": t["device_name"],
                    "target": t["target"],
                    "hit_count": t["hit_count"],
                    "reason": t["reason"],
                }
                for t in matched_events[:8]
            ],
        }
        result = await request.app.state.gemini.chat_soc_agent(
            message=body.message,
            history=[{"role": h.role, "text": h.text} for h in body.history],
            live_context=live_context,
        )
        return {"agent": result}

    @app.get("/api/admin/status")
    async def admin_status(request: Request) -> dict[str, Any]:
        cfg_local: Settings = request.app.state.settings
        client_host = request.client.host if request.client and request.client.host else "unknown"
        admin_cookie = request.cookies.get(ADMIN_COOKIE_NAME)
        is_authed = verify_admin_session_token(admin_cookie, cfg_local.api_token)
        locked_sec = request.app.state.admin_limiter.check_locked(client_host)
        return {
            "authenticated": is_authed,
            "pin_configured": len(cfg_local.admin_pin.strip()) >= 4,
            "locked_seconds": locked_sec,
            "session_ttl_seconds": cfg_local.admin_session_ttl_seconds,
        }

    @app.post("/api/admin/login")
    async def admin_login(request: Request, body: AdminLoginRequest) -> JSONResponse:
        cfg_local: Settings = request.app.state.settings
        limiter: AdminRateLimiter = request.app.state.admin_limiter
        client_host = request.client.host if request.client and request.client.host else "unknown"

        locked_sec = limiter.check_locked(client_host)
        if locked_sec > 0:
            raise HTTPException(
                status_code=429,
                detail=f"Admin login temporarily locked for {locked_sec}s after failed attempts.",
            )

        if not verify_admin_credential(
            body.credential, api_token=cfg_local.api_token, admin_pin=cfg_local.admin_pin
        ):
            remaining = limiter.record_failure(client_host)
            logger.warning(
                "Failed admin login attempt from %s (%d attempts remaining)",
                client_host,
                remaining,
            )
            raise HTTPException(
                status_code=401,
                detail=(
                    f"Invalid Admin PIN or API Token ({remaining} attempts remaining)."
                    if remaining > 0
                    else "Too many failed attempts. Admin login locked for 15 minutes."
                ),
            )

        limiter.record_success(client_host)
        logger.info("Admin portal session unlocked by %s", client_host)
        token_cookie = create_admin_session_token(
            cfg_local.api_token, ttl_seconds=cfg_local.admin_session_ttl_seconds
        )
        response = JSONResponse(
            content={
                "authenticated": True,
                "session_ttl_seconds": cfg_local.admin_session_ttl_seconds,
            }
        )
        response.set_cookie(
            key=ADMIN_COOKIE_NAME,
            value=token_cookie,
            max_age=cfg_local.admin_session_ttl_seconds,
            httponly=True,
            samesite="strict",
            secure=(request.url.scheme == "https"),
            path="/api/admin",
        )
        return response

    @app.post("/api/admin/logout")
    async def admin_logout() -> JSONResponse:
        response = JSONResponse(content={"authenticated": False})
        response.delete_cookie(key=ADMIN_COOKIE_NAME, path="/api/admin")
        return response

    @app.get("/api/admin/diagnostics", dependencies=[Depends(verify_admin_auth)])
    async def admin_diagnostics(request: Request) -> dict[str, Any]:
        cfg_local: Settings = request.app.state.settings
        db: Database = request.app.state.db
        adguard: AdGuardClient = request.app.state.adguard
        adguard_status, adguard_stats, adguard_admin = await asyncio.gather(
            adguard.get_status(),
            adguard.get_stats(),
            adguard.get_admin_summary(),
        )
        return {
            "system": collect_system_health(request.app.state.started_at, cfg_local.db_path),
            "network": {
                "bind_host": cfg_local.host,
                "bind_port": cfg_local.port,
                "host_ip": request.app.state.host_ip,
                "gateway_ip": request.app.state.gateway_ip,
                "pinned_gateway_mac": db.get_state("pinned_gateway_mac", ""),
                "ws_clients": len(request.app.state.hub._connections),
                "dns_poll_seconds": cfg_local.dns_poll_seconds,
                "arp_poll_seconds": cfg_local.arp_poll_seconds,
                "retention_days": cfg_local.retention_days,
            },
            "database": db.get_admin_db_stats(),
            "adguard": {
                **adguard_status,
                **adguard_stats,
                **adguard_admin,
            },
            "canary": {
                "enabled": cfg_local.canary_enabled,
                "bind": cfg_local.canary_bind,
                "auto_quarantine": request.app.state.canary_auto_quarantine,
                "traps": _enrich_canary_traps(request.app),
            },
            "gemini": request.app.state.gemini.usage_status(),
            "secrets_audit": {
                "api_token": mask_secret_fingerprint(cfg_local.api_token),
                "admin_pin": {
                    "configured": len(cfg_local.admin_pin.strip()) >= 4,
                    "length": len(cfg_local.admin_pin.strip()),
                },
                "gemini_api_key": mask_secret_fingerprint(cfg_local.gemini_api_key),
                "abuseipdb_api_key": mask_secret_fingerprint(cfg_local.abuseipdb_api_key),
                "adguard_password": mask_secret_fingerprint(cfg_local.adguard_password),
                "webhook": mask_webhook_host(cfg_local.webhook_url),
            },
            "recent_logs": _LOG_RING.recent(limit=50),
            "server_time": int(time.time()),
        }

    @app.post("/api/admin/prune", dependencies=[Depends(verify_admin_auth)])
    async def admin_prune_db(request: Request) -> dict[str, Any]:
        db: Database = request.app.state.db
        retention = request.app.state.settings.retention_days
        pruned = db.prune_old_records(retention)
        db.checkpoint_wal()
        logger.info("Admin triggered DB prune (%d rows removed) & WAL checkpoint", pruned)
        return {"status": "ok", "pruned_threats": pruned, "retention_days": retention}

    @app.post("/api/admin/reset-gateway-pin", dependencies=[Depends(verify_admin_auth)])
    async def admin_reset_gateway_pin(request: Request) -> dict[str, Any]:
        request.app.state.db.set_state("pinned_gateway_mac", "")
        logger.info("Admin cleared pinned gateway MAC; will re-pin on next ARP poll")
        return {"status": "ok", "pinned_gateway_mac": ""}

    @app.post("/api/admin/cli", dependencies=[Depends(verify_admin_auth)])
    async def admin_cli_exec(request: Request, body: AdminCliRequest) -> dict[str, Any]:
        client_host = request.client.host if request.client and request.client.host else "local"
        return await execute_soc_cli(request.app, body.command, actor=client_host)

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
            logger.warning("AdGuard Home protection toggle failed: %s", exc)
            raise HTTPException(
                status_code=502, detail="AdGuard Home protection toggle failed."
            ) from exc
        await request.app.state.hub.broadcast("protection", res)
        return res

    @app.get("/api/devices", dependencies=[Depends(verify_read_access)])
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
                logger.warning("AdGuard Home client quarantine failed for %s: %s", existing["ip"], exc)
                raise HTTPException(
                    status_code=502, detail="AdGuard Home client quarantine failed."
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

    @app.post("/api/devices/{mac}/audit", dependencies=[Depends(verify_api_auth)])
    async def audit_device(request: Request, mac: str) -> dict[str, Any]:
        try:
            clean_mac = validate_mac(mac)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        existing = request.app.state.db.get_device_by_mac(clean_mac)
        if not existing:
            raise HTTPException(status_code=404, detail="Device not found.")
        try:
            audit = await audit_lan_device_ports(str(existing["ip"]))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        request.app.state.db.save_device_audit(clean_mac, audit)
        updated_dev = request.app.state.db.get_device_by_mac(clean_mac)
        if updated_dev:
            await request.app.state.hub.broadcast("device_updated", updated_dev)
        return {"mac": clean_mac, "audit": audit}

    @app.websocket("/ws/live")
    async def ws_live(websocket: WebSocket) -> None:
        # CSWSH protection: validate Origin header and require auth when bound off loopback
        origin = websocket.headers.get("origin", "").strip()
        if origin and origin not in allowed_origins:
            await websocket.close(code=1008)
            return
        cfg_ws: Settings = websocket.app.state.settings
        client_host = websocket.client.host if websocket.client and websocket.client.host else ""
        if not is_loopback_host(cfg_ws.host) and not is_loopback_host(client_host):
            cookie_val = websocket.cookies.get(SESSION_COOKIE_NAME)
            admin_cookie = websocket.cookies.get(ADMIN_COOKIE_NAME)
            if not (
                (
                    cookie_val
                    and hmac.compare_digest(cookie_val, derive_session_token(cfg_ws.api_token))
                )
                or verify_admin_session_token(admin_cookie, cfg_ws.api_token)
            ):
                await websocket.close(code=1008)
                return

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
                secure=(request.url.scheme == "https"),
                path="/",
            )
        return response

    return app


async def _dns_poll_loop(app: FastAPI) -> None:
    """Poll AdGuard Home blocked queries AND passively analyze allowed queries for anomalies."""
    db: Database = app.state.db
    adguard: AdGuardClient = app.state.adguard
    hub: WebSocketHub = app.state.hub
    notifier: WebhookNotifier = app.state.notifier
    analyzer: DnsBehaviorAnalyzer = app.state.dns_analyzer
    interval: int = app.state.settings.dns_poll_seconds
    filter_map: dict[int, str] = {}
    last_filter_refresh = 0.0

    while True:
        try:
            now = time.time()
            if now - last_filter_refresh > 300:
                filter_map = await adguard.get_filter_map()
                last_filter_refresh = now

            entries, recent_entries = await asyncio.gather(
                adguard.get_blocked_queries(limit=80),
                adguard.get_recent_queries(limit=120),
            )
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
                    ev_type = "threat_updated" if recorded.get("coalesced") else "threat"
                    await hub.broadcast(ev_type, recorded)
                    if severity in {"CRITICAL", "HIGH"} and not recorded.get("coalesced"):
                        await notifier.notify_threat(recorded)

            # Passive behavioral analysis on allowed/NXDOMAIN queries (detect-only, never blocks)
            for item in reversed(recent_entries):
                reason = str(item.get("reason") or "")
                if reason.startswith("Filtered"):
                    continue
                question = item.get("question") or {}
                domain = sanitize_text(str(question.get("name") or ""), 253).lower().rstrip(".")
                client_ip = sanitize_text(str(item.get("client") or ""), 45)
                if not domain or not client_ip:
                    continue
                qtype = sanitize_text(str(question.get("type") or "A"), 16)
                status_code = sanitize_text(str(item.get("status") or "NOERROR"), 24)
                ts_raw = str(item.get("time") or "")

                anomalies = analyzer.analyze_query(
                    client_ip=client_ip,
                    domain=domain,
                    query_type=qtype,
                    status_code=status_code,
                    ts_raw=ts_raw,
                )
                if not anomalies:
                    continue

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
                for alert_spec in anomalies:
                    recorded = db.record_threat(
                        dedup_key=str(alert_spec["dedup_key"]),
                        severity=str(alert_spec["severity"]),
                        category=str(alert_spec["category"]),
                        source=str(alert_spec["source"]),
                        device_ip=client_ip,
                        device_mac=mac,
                        device_name=device_name,
                        target=str(alert_spec["target"]),
                        reason=str(alert_spec["reason"]),
                        action_taken=str(alert_spec["action_taken"]),
                        details=dict(alert_spec.get("details") or {}),
                    )
                    if recorded:
                        new_events = True
                        ev_type = "threat_updated" if recorded.get("coalesced") else "threat"
                        await hub.broadcast(ev_type, recorded)
                        if recorded["severity"] in {"CRITICAL", "HIGH"} and not recorded.get("coalesced"):
                            await notifier.notify_threat(recorded)

            if new_events:
                await hub.broadcast("summary", db.get_summary_metrics())
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("DNS poll loop error: %s", exc)

        await asyncio.sleep(interval)


async def _arp_poll_loop(app: FastAPI) -> None:
    """Continuously scan LAN ARP neighbors, pin gateway MAC, enrich via SSDP, and prune DB."""
    db: Database = app.state.db
    hub: WebSocketHub = app.state.hub
    notifier: WebhookNotifier = app.state.notifier
    interval: int = app.state.settings.arp_poll_seconds
    retention_days: int = app.state.settings.retention_days
    baseline_done = db.get_state("arp_baseline_complete") == "1"
    last_ssdp_scan = 0.0
    last_db_prune = 0.0
    last_vendor_backfill = 0.0
    ssdp_names: dict[str, str] = {}

    while True:
        try:
            now = time.time()
            app.state.host_ip = detect_local_ip()
            gw_map = detect_all_gateway_ips()
            if gw_map:
                app.state.gateway_ips = gw_map
                app.state.gateway_ip = next(iter(gw_map.values()), "")
            gateway_ip = app.state.gateway_ip

            if now - last_ssdp_scan > 600:
                ssdp_names = await discover_ssdp_devices()
                last_ssdp_scan = now

            if now - last_db_prune > 21600:
                pruned = db.prune_old_records(retention_days)
                if pruned:
                    logger.info("Pruned %d old threat records (>%dd retention)", pruned, retention_days)
                last_db_prune = now

            # Auto-backfill any pre-existing "Unknown Vendor" devices using IEEE OUI / LAA / cached lookup
            if now - last_vendor_backfill > 300:
                backfilled = False
                for existing_dev in db.list_devices():
                    if str(existing_dev.get("vendor") or "") == "Unknown Vendor":
                        resolved_v = await lookup_vendor_enriched(str(existing_dev["mac"]), db=db)
                        if resolved_v and resolved_v != "Unknown Vendor":
                            db.upsert_device(
                                mac=str(existing_dev["mac"]),
                                ip=str(existing_dev["ip"]),
                                vendor=resolved_v,
                                hostname=str(existing_dev.get("hostname") or ""),
                                seen_at=int(existing_dev.get("last_seen") or now),
                            )
                            backfilled = True
                if backfilled:
                    await hub.broadcast("devices", {"devices": db.list_devices()})
                last_vendor_backfill = now

            neighbors = await read_arp_neighbors()
            changed = False
            gw_ip_to_iface = {gip: iface for iface, gip in gw_map.items()}

            for entry in neighbors:
                ip = entry["ip"]
                mac = entry["mac"]
                vendor = await lookup_vendor_enriched(mac, db=db)
                hostname = await resolve_hostname(ip)
                if not hostname and ip in ssdp_names:
                    hostname = ssdp_names[ip]

                # Multi-Interface Gateway ARP Spoofing / MITM Pinning Defense (eth0/wlan0/wlan1)
                matched_gw_iface = gw_ip_to_iface.get(ip)
                if matched_gw_iface or (gateway_ip and ip == gateway_ip):
                    pin_key = (
                        f"pinned_gateway_mac:{matched_gw_iface}"
                        if matched_gw_iface and ip != gateway_ip
                        else "pinned_gateway_mac"
                    )
                    pinned_gw_mac = db.get_state(pin_key, "")
                    if not pinned_gw_mac:
                        db.set_state(pin_key, mac)
                        pinned_gw_mac = mac
                    elif pinned_gw_mac != mac:
                        dedup = f"gw-spoof:{ip}:{mac}:{int(now) // 300}"
                        spoof = db.record_threat(
                            dedup_key=dedup,
                            severity="CRITICAL",
                            category="arp_spoof",
                            source="arp",
                            device_ip=ip,
                            device_mac=mac,
                            device_name=hostname or vendor or "SPOOFED GATEWAY",
                            target=f"GATEWAY {ip} ARP SPOOF",
                            reason=(
                                f"Possible LAN MITM attack: gateway {ip} MAC changed from "
                                f"pinned {pinned_gw_mac} to {mac} ({vendor})"
                            ),
                            action_taken="alerted",
                            details={
                                "gateway_ip": ip,
                                "iface": matched_gw_iface or "",
                                "pinned_mac": pinned_gw_mac,
                                "rogue_mac": mac,
                                "vendor": vendor,
                            },
                        )
                        if spoof:
                            await hub.broadcast("threat", spoof)
                            await hub.broadcast("summary", db.get_summary_metrics())
                            await notifier.notify_threat(spoof)

                # Detect if another MAC already owns this IP (potential ARP conflict / spoof)
                ip_owner = db.get_device_by_ip(ip)
                if baseline_done and ip_owner and str(ip_owner["mac"]) != mac:
                    dedup = f"arp-conflict:{ip}:{mac}:{int(now) // 300}"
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
                        await notifier.notify_threat(conflict)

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
                            await notifier.notify_threat(alert)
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
