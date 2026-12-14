"""Automated security, parser, persistence, and API tests for NetSentinel."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.arp_watchdog import parse_ip_neigh_output, parse_proc_net_arp, parse_windows_arp_output
from app.canary import CanaryService
from app.config import Settings, validate_gemini_model_id
from app.database import Database
from app.main import create_app
from app.security import is_public_ip, validate_domain, validate_ip, validate_mac


def test_gemini_model_guard_blocks_legacy_models() -> None:
    prefix = "gemini-"
    for suffix in ("1.0-pro", "1.5-flash", "2.0-flash", "2.5-pro", "3.0-pro", "3.1-pro", "pro"):
        with pytest.raises(ValueError):
            validate_gemini_model_id(prefix + suffix)

    assert validate_gemini_model_id("gemini-3.8-flash") == "gemini-3.8-flash"
    assert validate_gemini_model_id("gemini-4-carbon") == "gemini-4-carbon"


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
