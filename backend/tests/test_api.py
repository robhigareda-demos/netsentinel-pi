"""Automated security, parser, persistence, and API tests for NetSentinel."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.adguard_client import classify_dns_threat
from app.arp_watchdog import (
    audit_lan_device_ports,
    is_locally_administered_mac,
    is_private_lan_ip,
    lookup_vendor,
    parse_ip_neigh_output,
    parse_oui_txt,
    parse_proc_net_arp,
    parse_proc_net_route_gateway,
    parse_proc_net_route_gateways,
    parse_windows_arp_output,
)
from app.canary import CanaryService, parse_http_probe_metadata
from app.config import Settings, validate_gemini_model_id
from app.database import Database
from app.dns_analyzer import DnsBehaviorAnalyzer, extract_registrable_domain, is_safe_benign_domain
from app.gemini_triage import GeminiTriageService
from app.main import create_app
from app.notifier import validate_webhook_url
from app.security import is_public_ip, validate_domain, validate_ip, validate_mac
from app.siem_search import execute_siem_search
from app.toxic_combos import evaluate_toxic_combinations


def test_gemini_model_guard_blocks_legacy_models() -> None:
    prefix = "gemini-"
    for suffix in ("1.0-pro", "1.5-flash", "2.0-flash", "2.5-pro", "3.0-pro", "3.1-pro", "pro"):
        with pytest.raises(ValueError):
            validate_gemini_model_id(prefix + suffix)

    assert validate_gemini_model_id("gemini-3.8-flash") == "gemini-3.8-flash"
    assert validate_gemini_model_id("gemini-4-carbon") == "gemini-4-carbon"


def test_gemini_triage_auth_mode_detection() -> None:
    vertex_key = "AQ." + "sample_vertex_express_key_value"
    svc_vertex_key = GeminiTriageService(
        Settings(gemini_api_key=f'"{vertex_key}"', gemini_model_id="gemini-3.8-flash")
    )
    assert svc_vertex_key.is_configured is True
    assert svc_vertex_key.mode == "vertexai-api-key"

    studio_key = "AIza" + "SampleStudioKeyValue"
    svc_studio = GeminiTriageService(
        Settings(gemini_api_key=studio_key, gemini_model_id="gemini-3.8-flash")
    )
    assert svc_studio.is_configured is True
    assert svc_studio.mode == "gemini-api-key"

    svc_adc = GeminiTriageService(
        Settings(
            gemini_api_key="",
            gemini_use_vertexai=True,
            google_cloud_project="demo-project",
            gemini_model_id="gemini-4-carbon",
        )
    )
    assert svc_adc.is_configured is True
    assert svc_adc.mode == "vertexai:demo-project"


def test_ssrf_and_input_validators() -> None:
    assert is_public_ip("1.1.1.1") is True
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("192.168.1.10") is False
    assert is_public_ip("10.0.0.5") is False

    assert validate_domain("Malware.Example.COM.") == "malware.example.com"
    with pytest.raises(ValueError):
        validate_domain("bad domain; rm -rf /")

    assert validate_ip("192.168.1.42") == "192.168.1.42"
    with pytest.raises(ValueError):
        validate_ip("999.999.999.999")

    assert validate_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    with pytest.raises(ValueError):
        validate_mac("not-a-mac")


def test_arp_parsers() -> None:
    proc_sample = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.1      0x1         0x2         18:e8:29:aa:bb:cc     *        eth0\n"
        "192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0\n"
    )
    rows = parse_proc_net_arp(proc_sample)
    assert len(rows) == 1
    assert rows[0]["ip"] == "192.168.1.1"
    assert rows[0]["vendor"] == "Ubiquiti"

    neigh_sample = (
        "192.168.1.25 dev eth0 lladdr dc:a6:32:11:22:33 REACHABLE\n"
        "192.168.1.26 dev eth0 lladdr aa:bb:cc:dd:ee:ff FAILED\n"
    )
    neigh_rows = parse_ip_neigh_output(neigh_sample)
    assert len(neigh_rows) == 1
    assert neigh_rows[0]["vendor"] == "Raspberry Pi"

    win_sample = "  192.168.1.50          3c-22-fb-01-02-03     dynamic\n"
    win_rows = parse_windows_arp_output(win_sample)
    assert len(win_rows) == 1
    assert win_rows[0]["vendor"] == "Apple"


def test_database_and_api_auth(tmp_path: Path) -> None:
    db_file = tmp_path / "test.db"
    token = "test-install-secret-token-value-1234567890"
    settings = Settings(
        db_path=db_file,
        api_token=token,
        canary_enabled=False,
        gemini_api_key="",
        gemini_model_id="gemini-3.8-flash",
    )
    app = create_app(settings=settings, enable_background=False)

    with TestClient(app) as client:
        # Insert a real threat event into SQLite
        db: Database = app.state.db
        db.upsert_device(mac="3c:22:fb:01:02:03", ip="192.168.1.50", vendor="Apple", hostname="macbook")
        recorded = db.record_threat(
            dedup_key="dns-test-1",
            severity="CRITICAL",
            category="malware",
            source="dns",
            device_ip="192.168.1.50",
            device_mac="3c:22:fb:01:02:03",
            device_name="macbook",
            target="bad-c2.example.org",
            reason="Blocked by URLhaus",
        )
        assert recorded is not None
        threat_id = int(recorded["id"])

        # Health & threats read endpoints succeed
        health_resp = client.get("/api/health")
        assert health_resp.status_code == 200
        assert health_resp.json()["status"] == "ok"

        threats_resp = client.get("/api/threats")
        assert threats_resp.status_code == 200
        assert threats_resp.json()["count"] == 1

        # Mutating endpoint rejects unauthenticated caller
        unauth = client.patch(f"/api/threats/{threat_id}", json={"acknowledged": True})
        assert unauth.status_code == 401

        # Mutating endpoint succeeds with valid Bearer token
        authed = client.patch(
            f"/api/threats/{threat_id}",
            json={"acknowledged": True},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert authed.status_code == 200
        assert authed.json()["acknowledged"] is True

        # Gemini explain gracefully reports unconfigured when GEMINI_API_KEY is absent
        explain = client.post(
            f"/api/threats/{threat_id}/explain",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert explain.status_code == 200
        assert explain.json()["explanation"]["configured"] is False


def test_live_canary_listener(tmp_path: Path) -> None:
    async def run_canary_check() -> list[dict]:
        hits: list[dict] = []

        async def on_hit(ev: dict) -> None:
            hits.append(ev)

        settings = Settings(
            db_path=tmp_path / "canary.db",
            canary_enabled=True,
            canary_bind="127.0.0.1",
            canary_ssh_port=0,
            canary_telnet_port=0,
            canary_http_port=0,
            canary_smb_port=0,
        )
        svc = CanaryService(settings, on_hit)
        await svc.start()
        try:
            # Find bound ephemeral port of the first active server
            sock = svc._servers[0].sockets[0]
            port = sock.getsockname()[1]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            banner = await asyncio.wait_for(reader.readline(), timeout=2.0)
            assert b"SSH-2.0" in banner
            writer.write(b"SSH-2.0-ScannerTest\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            await asyncio.sleep(0.15)
        finally:
            await svc.stop()
        return hits

    hits = asyncio.run(run_canary_check())
    assert len(hits) == 1
    assert hits[0]["peer_ip"] == "127.0.0.1"
    assert "ScannerTest" in hits[0]["payload_preview"]


def test_dns_behavioral_analyzer_detect_only() -> None:
    analyzer = DnsBehaviorAnalyzer()
    assert extract_registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert is_safe_benign_domain("d12345abcdef.cloudfront.net") is True

    # Benign CDN with long random label must NEVER alert
    assert (
        analyzer.analyze_query(
            client_ip="192.168.1.50",
            domain="x9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5.cloudfront.net",
            ts_raw="t1",
            now_ts=1000.0,
        )
        == []
    )

    # DoH bypass visibility alert (detect-only)
    doh = analyzer.analyze_query(
        client_ip="192.168.1.50",
        domain="dns.google",
        ts_raw="t2",
        now_ts=1005.0,
    )
    assert len(doh) == 1
    assert doh[0]["category"] == "doh_bypass"
    assert doh[0]["action_taken"] == "detected"

    # DNS tunneling long high-entropy subdomain on non-CDN domain
    tunnel = analyzer.analyze_query(
        client_ip="192.168.1.50",
        domain="a9z8x7c6v5b4n3m2q1w0e9r8t7y6u5i4o3p2l1k0j9h8g7f6d5s4.evil-exfil.example",
        query_type="TXT",
        ts_raw="t3",
        now_ts=1010.0,
    )
    assert any(a["category"] == "dns_tunnel" for a in tunnel)

    # DGA NXDOMAIN burst (>=4 distinct high-entropy domains in 10m)
    dga_alerts = []
    for idx, dom in enumerate(
        (
            "xkq9z7m4p2w8v3b6.example",
            "qw7z9x4c2v8b6n3m.example",
            "z8x3c9v4b2n7m5k1.example",
            "m9n4b8v2c7x3z6k5.example",
        )
    ):
        dga_alerts.extend(
            analyzer.analyze_query(
                client_ip="192.168.1.66",
                domain=dom,
                status_code="NXDOMAIN",
                ts_raw=f"dga-{idx}",
                now_ts=2000.0 + idx * 5,
            )
        )
    assert any(a["category"] == "dga_burst" for a in dga_alerts)

    # Periodic C2 beaconing (exact 120s interval over 16+ minutes)
    beacon_alerts = []
    for i in range(9):
        beacon_alerts.extend(
            analyzer.analyze_query(
                client_ip="192.168.1.77",
                domain="sync-node-44.untrusted-c2.example",
                ts_raw=f"b-{i}",
                now_ts=5000.0 + i * 120.0,
            )
        )
    assert any(a["category"] == "c2_beacon" for a in beacon_alerts)


def test_gateway_route_parser_private_lan_and_webhook_guards(tmp_path: Path) -> None:
    route_sample = (
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    )
    assert parse_proc_net_route_gateway(route_sample) == "192.168.1.1"

    assert is_private_lan_ip("192.168.1.10") is True
    assert is_private_lan_ip("127.0.0.1") is False
    assert is_private_lan_ip("8.8.8.8") is False
    assert is_private_lan_ip("169.254.169.254") is False

    # Port hygiene auditor must reject non-LAN IPs
    with pytest.raises(ValueError):
        asyncio.run(audit_lan_device_ports("8.8.8.8"))
    with pytest.raises(ValueError):
        asyncio.run(audit_lan_device_ports("127.0.0.1"))

    # Webhook URL SSRF guard
    assert validate_webhook_url("https://ntfy.sh/my-home-soc-topic").startswith("https://")
    for bad in (
        "http://ntfy.sh/insecure",
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://pi-device.local/hook",
    ):
        with pytest.raises(ValueError):
            validate_webhook_url(bad)


def test_gemini_daily_budget_guard_and_soc_endpoints(tmp_path: Path) -> None:
    db = Database(tmp_path / "budget.db")
    key = "AQ." + "sample_vertex_budget_key"
    settings = Settings(
        db_path=tmp_path / "budget.db",
        api_token="budget-test-token-1234567890",
        canary_enabled=False,
        gemini_api_key=key,
        gemini_max_daily_calls=1,
    )
    svc = GeminiTriageService(settings, db=db)
    # Simulate 1 call already used today — next call must be blocked locally without network I/O
    svc._record_call()
    assert svc.usage_status()["remaining"] == 0
    res = asyncio.run(svc.generate_soc_briefing({"summary": {}}))
    assert res["budget_exceeded"] is True
    db.close()

    # Verify new endpoints require auth and toggle auto-quarantine cleanly
    app = create_app(settings=settings, enable_background=False)
    with TestClient(app) as client:
        assert client.post("/api/actions/auto-quarantine", json={"enabled": True}).status_code == 401
        resp = client.post(
            "/api/actions/auto-quarantine",
            json={"enabled": True},
            headers={"Authorization": f"Bearer {settings.api_token}"},
        )
        assert resp.status_code == 200
        assert resp.json()["canary_auto_quarantine"] is True

        ov = client.get("/api/overview").json()
        assert ov["canary_auto_quarantine"] is True
        assert ov["gemini_usage"]["manual_only"] is True
        assert ov["gemini_usage"]["max_daily_calls"] == 1


def test_admin_portal_step_up_auth_lockout_and_secret_redaction(tmp_path: Path) -> None:
    secret_token = "super-secret-api-token-value-9876543210"
    secret_pin = "847291"
    secret_gemini = "AQ.SecretVertexKeyDoNotLeakAnywhere1234567890"
    settings = Settings(
        db_path=tmp_path / "admin.db",
        api_token=secret_token,
        admin_pin=secret_pin,
        canary_enabled=False,
        gemini_api_key=secret_gemini,
        adguard_password="SuperSecretAdguardPassword99!",
    )
    app = create_app(settings=settings, enable_background=False)

    with TestClient(app) as client:
        # 1. Standard kiosk cookie from /api/overview MUST NOT unlock /api/admin/diagnostics
        ov = client.get("/api/overview")
        assert ov.status_code == 200
        assert client.get("/api/admin/diagnostics").status_code == 401
        assert client.post("/api/admin/prune").status_code == 401
        assert client.post("/api/admin/reset-gateway-pin").status_code == 401

        # 2. Valid Admin PIN login issues HttpOnly admin session cookie and unlocks diagnostics
        login_ok = client.post("/api/admin/login", json={"credential": secret_pin})
        assert login_ok.status_code == 200
        assert login_ok.json()["authenticated"] is True

        diag_resp = client.get("/api/admin/diagnostics")
        assert diag_resp.status_code == 200
        diag_text = diag_resp.text
        # Zero raw secrets may ever appear in diagnostics output
        assert secret_token not in diag_text
        assert secret_pin not in diag_text
        assert secret_gemini not in diag_text
        assert "SuperSecretAdguardPassword99!" not in diag_text
        diag = diag_resp.json()
        assert diag["secrets_audit"]["gemini_api_key"]["configured"] is True
        assert diag["secrets_audit"]["admin_pin"]["configured"] is True
        assert "system" in diag and "database" in diag and "recent_logs" in diag

        # 3. Admin maintenance endpoints succeed while authenticated
        assert client.post("/api/admin/prune").status_code == 200
        assert client.post("/api/admin/reset-gateway-pin").status_code == 200

        # 4. Logout revokes admin session immediately
        assert client.post("/api/admin/logout").status_code == 200
        assert client.get("/api/admin/diagnostics").status_code == 401

        # 5. Brute-force lockout after 5 wrong attempts returns HTTP 429
        for _ in range(5):
            bad = client.post("/api/admin/login", json={"credential": "000000"})
            assert bad.status_code == 401
        locked = client.post("/api/admin/login", json={"credential": secret_pin})
        assert locked.status_code == 429

        # 6. Bearer API token still works for headless API admin access
        bearer_diag = client.get(
            "/api/admin/diagnostics",
            headers={"Authorization": f"Bearer {secret_token}"},
        )
        assert bearer_diag.status_code == 200
        assert bearer_diag.headers.get("x-frame-options") == "DENY"
        assert bearer_diag.headers.get("x-content-type-options") == "nosniff"
        assert "default-src 'self'" in (bearer_diag.headers.get("content-security-policy") or "")
        assert bearer_diag.headers.get("cache-control") == "no-store"


def test_remote_lan_bind_requires_auth_on_read_endpoints(tmp_path: Path) -> None:
    token = "remote-lan-auth-secret-token-1234567890"
    settings = Settings(
        host="0.0.0.0",
        db_path=tmp_path / "remote.db",
        api_token=token,
        canary_enabled=False,
    )
    app = create_app(settings=settings, enable_background=False)
    with TestClient(app) as client:
        assert client.get("/api/overview").status_code == 401
        assert client.get("/api/threats").status_code == 401
        assert client.get("/api/devices").status_code == 401
        assert (
            client.get("/api/threats", headers={"Authorization": f"Bearer {token}"}).status_code
            == 200
        )


def test_http_canary_header_parser_and_dedup_no_id_burn(tmp_path: Path) -> None:
    raw_http = (
        "GET /login.cgi HTTP/1.1\r\n"
        "Host: 192.168.1.10:8088\r\n"
        "User-Agent: ISP-HomeScanner/2.1\r\n"
        "X-Forwarded-For: 203.0.113.42\r\n\r\n"
    )
    meta = parse_http_probe_metadata(raw_http)
    assert meta["method"] == "GET"
    assert meta["path"] == "/login.cgi"
    assert meta["user_agent"] == "ISP-HomeScanner/2.1"
    assert meta["x_forwarded_for"] == "203.0.113.42"
    assert parse_http_probe_metadata("SSH-2.0-Scanner") == {}

    db = Database(tmp_path / "dedup.db")
    first = db.record_threat(
        dedup_key="same-key",
        severity="LOW",
        category="tracker",
        source="dns",
        device_ip="192.168.1.10",
        target="ad.example",
        reason="Blocked",
    )
    assert first is not None
    # Repeated inserts of the same dedup_key must return None and NOT burn AUTOINCREMENT IDs
    for _ in range(10):
        assert (
            db.record_threat(
                dedup_key="same-key",
                severity="LOW",
                category="tracker",
                source="dns",
                device_ip="192.168.1.10",
                target="ad.example",
                reason="Blocked",
            )
            is None
        )
    second = db.record_threat(
        dedup_key="second-key",
        severity="LOW",
        category="tracker",
        source="dns",
        device_ip="192.168.1.10",
        target="ad2.example",
        reason="Blocked",
    )
    assert second is not None
    assert int(second["id"]) == int(first["id"]) + 1
    db.close()


def test_classifier_fix_coalescing_toxic_combos_siem_search_and_agent(tmp_path: Path) -> None:
    # 1. Brand names containing 'malware' (e.g. malwarebytes.com) blocked by OISD must be LOW/tracker
    assert classify_dns_threat(
        "FilteredBlackList", "OISD Basic Blocklist", "mbam-c-5-8-1.telemetry.malwarebytes.com"
    ) == ("LOW", "tracker")
    assert classify_dns_threat(
        "FilteredBlackList", "URLhaus Malicious URL Blocklist", "bad.example"
    ) == ("CRITICAL", "malware")
    assert classify_dns_threat(
        "FilteredBlackList", "Phishing Army Extended", "login-fake.example"
    ) == ("HIGH", "phishing")

    # 2. Alert coalescing merges repeated identical alerts into 1 row with hit_count=5
    db_file = tmp_path / "siem.db"
    token = "siem-agent-test-token-1234567890"
    settings = Settings(
        db_path=db_file,
        api_token=token,
        canary_enabled=False,
        gemini_api_key="AQ." + "sample_vertex_agent_key",
        gemini_max_daily_calls=1,
    )
    app = create_app(settings=settings, enable_background=False)
    with TestClient(app) as client:
        db: Database = app.state.db
        db.upsert_device(
            mac="b4:e6:2d:01:02:03",
            ip="192.168.1.42",
            vendor="Espressif IoT",
            hostname="garage-cam",
        )
        db.save_device_audit(
            "b4:e6:2d:01:02:03",
            {
                "ip": "192.168.1.42",
                "grade": "EXPOSED",
                "open_ports": [{"port": 23, "service": "Telnet", "risk": "CRITICAL"}],
                "ports_checked": 10,
            },
        )
        for i in range(5):
            db.record_threat(
                dedup_key=f"mbam-retry-{i}",
                severity="LOW",
                category="tracker",
                source="dns",
                device_ip="192.168.1.42",
                device_mac="b4:e6:2d:01:02:03",
                device_name="garage-cam",
                target="mbam-c-5-8-1.telemetry.malwarebytes.com",
                reason="Blocked by OISD Basic Blocklist",
            )
        threats = db.list_threats(limit=20)
        assert len(threats) == 1
        assert threats[0]["hit_count"] == 5
        assert db.get_summary_metrics()["blocked_24h"] == 5

        # Add a Canary hit + C2 beacon + malware block on the same untrusted exposed device
        db.record_threat(
            dedup_key="canary-hit-1",
            severity="CRITICAL",
            category="canary",
            source="canary",
            device_ip="192.168.1.42",
            device_mac="b4:e6:2d:01:02:03",
            device_name="garage-cam",
            target="SSH Decoy (:2222)",
            reason="Unauthorized LAN probe against SSH Decoy on TCP port 2222",
            action_taken="trapped",
        )
        db.record_threat(
            dedup_key="mal-1",
            severity="CRITICAL",
            category="malware",
            source="dns",
            device_ip="192.168.1.42",
            target="c2-dropper.example",
            reason="Blocked by URLhaus",
        )
        db.record_threat(
            dedup_key="c2-1",
            severity="HIGH",
            category="c2_beacon",
            source="dns_ai",
            device_ip="192.168.1.42",
            target="c2-dropper.example",
            reason="Periodic beaconing detected",
            action_taken="detected",
        )

        # 3. Toxic Combinations engine surfaces TC-01 & TC-02 & TC-05
        tc_resp = client.get("/api/toxic-combinations")
        assert tc_resp.status_code == 200
        rule_ids = {c["rule_id"] for c in tc_resp.json()["combinations"]}
        assert "TC-01" in rule_ids
        assert "TC-02" in rule_ids
        assert "TC-05" in rule_ids

        # 4. Security Onion SIEM search filters, exclusions, min_hits & SQLi safety
        no_track = client.get("/api/siem/search", params={"q": "-cat:tracker last:24h"}).json()
        assert all(t["category"] != "tracker" for t in no_track["threats"])
        assert no_track["total_rows"] == 3

        noisy = client.get("/api/siem/search", params={"q": "min_hits:5"}).json()
        assert noisy["total_rows"] == 1
        assert noisy["threats"][0]["hit_count"] == 5

        sqli_safe = execute_siem_search(db, "target:\"'; DROP TABLE threats; --\"")
        assert sqli_safe["total_rows"] == 0
        assert len(db.list_threats(limit=20)) == 4

        # 5. Group acknowledge clears merged alerts
        ack_resp = client.post(
            "/api/threats/ack-group",
            json={
                "source": "dns",
                "category": "tracker",
                "device_ip": "192.168.1.42",
                "target": "mbam-c-5-8-1.telemetry.malwarebytes.com",
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        assert ack_resp.status_code == 200
        assert ack_resp.json()["updated"] == 1

        # 6. Gemini SOC Agent requires auth and enforces daily budget cap
        assert client.post("/api/soc/agent", json={"message": "Status?"}).status_code == 401
        app.state.gemini._record_call()
        agent_resp = client.post(
            "/api/soc/agent",
            json={"message": "What needs attention?", "history": []},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert agent_resp.status_code == 200
        assert agent_resp.json()["agent"]["budget_exceeded"] is True


def test_ieee_oui_parser_laa_detection_and_multi_gateway_routes() -> None:
    # Private / Randomized MACs (bit 0x02 set on first octet: x2, x6, xa, xe)
    assert is_locally_administered_mac("aa:89:c7:11:22:33") is True
    assert is_locally_administered_mac("86:02:9c:44:55:66") is True
    assert is_locally_administered_mac("10:7c:61:11:22:33") is False
    assert lookup_vendor("aa:89:c7:11:22:33") == "Private / Randomized MAC"
    assert lookup_vendor("10:7c:61:11:22:33") == "ASUS"

    oui_sample = (
        "10-7C-61   (hex)\t\tASUSTek COMPUTER INC.\n"
        "8C-86-DD   (hex)\t\tTP-Link Corporation Limited\n"
        "44-61-32   (hex)\t\tecobee inc\n"
    )
    parsed = parse_oui_txt(oui_sample)
    assert parsed["10:7c:61"] == "ASUSTek COMPUTER"
    assert parsed["8c:86:dd"] == "TP-Link"
    assert parsed["44:61:32"] == "ecobee"

    multi_route = (
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "wlan0\t00000000\t0144A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
        "wlan1\t00000000\t0100A8C0\t0003\t0\t0\t700\t00000000\t0\t0\t0\n"
    )
    gws = parse_proc_net_route_gateways(multi_route)
    assert gws == {"eth0": "192.168.1.1", "wlan0": "192.168.68.1", "wlan1": "192.168.0.1"}


def test_soc_cli_step_up_auth_allowlist_and_injection_blocks(tmp_path: Path) -> None:
    token = "cli-security-test-token-1234567890"
    pin = "739152"
    settings = Settings(
        db_path=tmp_path / "cli.db",
        api_token=token,
        admin_pin=pin,
        canary_enabled=False,
    )
    app = create_app(settings=settings, enable_background=False)
    with TestClient(app) as client:
        # 1. Standard kiosk cookie MUST NOT unlock /api/admin/cli
        client.get("/api/overview")
        assert client.post("/api/admin/cli", json={"command": "status"}).status_code == 401

        # 2. Unlock via Admin PIN
        assert client.post("/api/admin/login", json={"credential": pin}).status_code == 200

        # 3. Arbitrary OS commands / shell injections / SSRF ping targets MUST be blocked
        for bad_cmd in (
            "cat /etc/shadow",
            "bash -c id",
            "rm -rf /",
            "ping 127.0.0.1",
            "ping 169.254.169.254",
            "ping bad;id",
        ):
            r = client.post("/api/admin/cli", json={"command": bad_cmd})
            assert r.status_code == 200
            assert r.json()["ok"] is False

        # 4. Seed a device & threat and verify allowlisted CLI commands work cleanly
        db: Database = app.state.db
        db.upsert_device(mac="10:7c:61:aa:bb:cc", ip="192.168.1.50", vendor="ASUS", hostname="")
        db.record_threat(
            dedup_key="cli-t-1",
            severity="HIGH",
            category="phishing",
            source="dns",
            device_ip="192.168.1.50",
            target="fake-login.example",
            reason="Blocked by Phishing Army",
        )

        assert client.post("/api/admin/cli", json={"command": "help"}).json()["ok"] is True
        devs_out = client.post("/api/admin/cli", json={"command": "devices"}).json()
        assert devs_out["ok"] is True and "192.168.1.50" in devs_out["output"]

        ren = client.post("/api/admin/cli", json={"command": "rename 192.168.1.50 Office-PC"}).json()
        assert ren["ok"] is True and ren["refresh_ui"] is True
        assert db.get_device_by_ip("192.168.1.50")["hostname"] == "Office-PC"

        hunt = client.post("/api/admin/cli", json={"command": "hunt sev:high"}).json()
        assert hunt["ok"] is True and "fake-login.example" in hunt["output"]

        ack = client.post("/api/admin/cli", json={"command": "ack all"}).json()
        assert ack["ok"] is True and "Acknowledged 1" in ack["output"]
