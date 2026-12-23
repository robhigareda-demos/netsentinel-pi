"""Zero-Trust, strictly allowlisted SOC CLI command engine for the authenticated in-app terminal.

Security guarantees:
- Strictly protected behind `verify_admin_auth` (Admin PIN / API Token step-up session).
- NEVER invokes a system shell (`shell=True` is forbidden) and NEVER executes arbitrary OS commands.
- Every command is dispatched through an explicit Python allowlist with strict IP/MAC/domain validation
  and structured audit logging.
"""

from __future__ import annotations

import asyncio
import logging
import platform
import shlex
import time
from typing import Any

from fastapi import FastAPI

from .admin_diagnostics import collect_system_health
from .arp_watchdog import audit_lan_device_ports, is_private_lan_ip
from .security import is_public_ip, sanitize_text, validate_domain, validate_ip, validate_mac
from .siem_search import execute_siem_search
from .toxic_combos import evaluate_toxic_combinations

logger = logging.getLogger("netsentinel.cli")

HELP_TEXT = """NETSENTINEL SOC CLI — ALLOWLISTED COMMANDS (ZERO-TRUST SANDBOXED)
------------------------------------------------------------------
  status | health            Live posture, IPs, gateways, AdGuard, CPU/RAM/disk
  devices                    List all discovered LAN nodes (IP, MAC, vendor, name)
  rename <ip|mac> <label>    Set a custom nickname for a LAN device
  trust <ip|mac>             Mark a LAN device as trusted
  untrust <ip|mac>           Revoke trust on a LAN device
  quarantine <ip|mac>        Isolate a device's DNS via AdGuard Home
  unquarantine <ip|mac>      Restore DNS resolution for a quarantined device
  audit <ip|mac>             Run on-demand LAN port hygiene scan on a device
  allow <domain>             Permanently allowlist a domain (@@||domain^)
  block <domain>             Permanently block/expunge a domain (||domain^)
  rules                      List active AdGuard Home custom allow/block rules
  hunt [query]               Run Security Onion SIEM search (e.g. hunt -cat:tracker last:24h)
  toxic                      Show active Wiz-style Toxic Combinations
  traps                      List all 7 LAN Canary decoys & hit counters
  intel <domain|ip>          Run ThreatFox + RDAP domain age + GeoIP lookup
  ack <id|all>               Acknowledge one threat ID or all unacknowledged alerts
  shield <on|pause [min]>    Re-engage or pause AdGuard DNS shield (1-60m)
  routes | ifaces            Show active IPv4 routes or network interfaces (eth0/wlan0/wlan1)
  ping <ip|domain>           Safe 3-packet reachability test (strictly validated target)
  prune                      Prune expired DB records & checkpoint SQLite WAL
  ask <question>             Query live Gemini SOC Agent (manual-only, uses daily budget)
  clear                      Clear terminal screen
  lock                       Lock Admin CLI session immediately"""


def _resolve_device(app: FastAPI, identifier: str) -> dict[str, Any] | None:
    db = app.state.db
    ident = identifier.strip()
    try:
        clean_mac = validate_mac(ident)
        return db.get_device_by_mac(clean_mac)
    except ValueError:
        logger.debug("CLI device lookup '%s' is not a MAC; trying IP", ident)
    try:
        clean_ip = validate_ip(ident)
        return db.get_device_by_ip(clean_ip)
    except ValueError:
        logger.debug("CLI device lookup '%s' is not an IP; trying hostname", ident)
    low = ident.lower()
    for dev in db.list_devices():
        if str(dev.get("hostname") or "").lower() == low:
            return dev
    return None


async def _run_readonly_exec(argv: list[str], timeout: float = 6.0) -> str:
    """Execute a fixed read-only diagnostic binary with shell=False and bounded timeout."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        text = stdout.decode("utf-8", errors="replace").strip()
        lines = text.splitlines()[:40]
        return "\n".join(lines) if lines else "(no output)"
    except asyncio.TimeoutError:
        return "Command timed out."
    except OSError as exc:
        return f"Utility unavailable on this host: {exc}"


async def execute_soc_cli(app: FastAPI, raw_command: str, actor: str = "admin") -> dict[str, Any]:
    """Parse and run one allowlisted SOC CLI command cleanly."""
    clean_cmd = sanitize_text(raw_command, 320)
    if not clean_cmd:
        return {"ok": True, "command": "", "output": "", "refresh_ui": False}

    try:
        tokens = shlex.split(clean_cmd)
    except ValueError as exc:
        return {"ok": False, "command": clean_cmd, "output": f"Parse error: {exc}", "refresh_ui": False}

    if not tokens:
        return {"ok": True, "command": "", "output": "", "refresh_ui": False}

    verb = tokens[0].lower()
    args = tokens[1:]
    logger.info("SOC CLI [%s]: %s", actor, clean_cmd)

    db = app.state.db
    adguard = app.state.adguard
    hub = app.state.hub

    if verb in {"help", "?", "commands"}:
        return {"ok": True, "command": clean_cmd, "output": HELP_TEXT, "refresh_ui": False}

    if verb == "clear":
        return {"ok": True, "command": clean_cmd, "output": "", "action": "clear", "refresh_ui": False}

    if verb in {"lock", "logout", "exit"}:
        return {"ok": True, "command": clean_cmd, "output": "Locking Admin CLI session...", "action": "lock", "refresh_ui": False}

    if verb in {"status", "health"}:
        ag_st, ag_stats = await asyncio.gather(adguard.get_status(), adguard.get_stats())
        summary = db.get_summary_metrics()
        sys_h = collect_system_health(app.state.started_at, app.state.settings.db_path)
        combos = evaluate_toxic_combinations(db)
        traps = app.state.canary.active_traps
        armed = sum(1 for t in traps if t.get("status") == "listening")
        gws = app.state.gateway_ips or ({"primary": app.state.gateway_ip} if app.state.gateway_ip else {})
        gw_str = ", ".join(f"{k}={v}" for k, v in gws.items()) or "detecting"
        usage = app.state.gemini.usage_status()
        temp_str = f"{sys_h['cpu_temp_c']}°C" if sys_h.get("cpu_temp_c") is not None else "N/A"
        mem = sys_h.get("memory") or {}
        mem_str = f"{mem['used_mb']}/{mem['total_mb']} MB ({mem['used_pct']}%)" if mem.get("available") else "N/A"
        lines = [
            f"POSTURE          : {summary['threat_level']}  |  TOXIC COMBINATIONS: {len(combos)}",
            f"HOST IP          : {app.state.host_ip}  |  GATEWAYS: {gw_str}",
            f"ADGUARD HOME     : {'ONLINE' if ag_st['reachable'] else 'OFFLINE'} ({ag_st.get('version') or 'n/a'}) | SHIELD: {'ACTIVE' if ag_st['protection_enabled'] else 'PAUSED'}",
            f"DNS TELEMETRY    : {ag_stats['num_dns_queries']:,} queries | {summary['blocked_24h']} blocked (24h) | {ag_stats['avg_processing_time_ms']} ms avg",
            f"CANARY DECOYS    : {armed}/{len(traps)} listening | AUTO-QUARANTINE: {'ON' if app.state.canary_auto_quarantine else 'OFF'}",
            f"LAN NODES        : {summary['active_devices']} mapped ({summary['untrusted_devices']} untrusted)",
            f"GEMINI AI        : {usage['mode']} ({usage['calls_today']}/{usage['max_daily_calls']} calls today, manual-only)",
            f"PI 4 HARDWARE    : Temp {temp_str} | RAM {mem_str} | Disk {sys_h['disk']['used_gb']}/{sys_h['disk']['total_gb']} GB ({sys_h['disk']['used_pct']}%)",
        ]
        return {"ok": True, "command": clean_cmd, "output": "\n".join(lines), "refresh_ui": False}

    if verb == "devices":
        devs = db.list_devices()
        if not devs:
            return {"ok": True, "command": clean_cmd, "output": "No LAN devices discovered yet.", "refresh_ui": False}
        lines = [f"{'IP':<16} {'MAC':<18} {'STATE':<11} {'BLK':<5} {'VENDOR / LABEL'}"]
        lines.append("-" * 82)
        for d in devs:
            state = "QUARANTINE" if d.get("quarantined") else ("TRUSTED" if d.get("trusted") else "NEW/UNVER")
            label = d.get("hostname") or "-"
            vendor = d.get("vendor") or "Unknown Vendor"
            lines.append(
                f"{str(d['ip']):<16} {str(d['mac']):<18} {state:<11} {int(d.get('blocked_count') or 0):<5} {vendor} [{label}]"
            )
        return {"ok": True, "command": clean_cmd, "output": "\n".join(lines), "refresh_ui": False}

    if verb == "rename":
        if len(args) < 2:
            return {"ok": False, "command": clean_cmd, "output": "Usage: rename <ip|mac> <new-label>", "refresh_ui": False}
        dev = _resolve_device(app, args[0])
        if not dev:
            return {"ok": False, "command": clean_cmd, "output": f"Device not found: {args[0]}", "refresh_ui": False}
        new_name = sanitize_text(" ".join(args[1:]), 64)
        updated = db.update_device_flags(str(dev["mac"]), hostname=new_name)
        if updated:
            await hub.broadcast("device_updated", updated)
        return {
            "ok": True,
            "command": clean_cmd,
            "output": f"Labeled {dev['ip']} ({dev['mac']}) -> '{new_name}'",
            "refresh_ui": True,
        }

    if verb in {"trust", "untrust"}:
        if not args:
            return {"ok": False, "command": clean_cmd, "output": f"Usage: {verb} <ip|mac>", "refresh_ui": False}
        dev = _resolve_device(app, args[0])
        if not dev:
            return {"ok": False, "command": clean_cmd, "output": f"Device not found: {args[0]}", "refresh_ui": False}
        want_trust = verb == "trust"
        updated = db.update_device_flags(str(dev["mac"]), trusted=want_trust)
        if updated:
            await hub.broadcast("device_updated", updated)
        return {
            "ok": True,
            "command": clean_cmd,
            "output": f"{dev['ip']} ({dev['mac']}) marked {'TRUSTED' if want_trust else 'UNTRUSTED'}.",
            "refresh_ui": True,
        }

    if verb in {"quarantine", "unquarantine"}:
        if not args:
            return {"ok": False, "command": clean_cmd, "output": f"Usage: {verb} <ip|mac>", "refresh_ui": False}
        dev = _resolve_device(app, args[0])
        if not dev:
            return {"ok": False, "command": clean_cmd, "output": f"Device not found: {args[0]}", "refresh_ui": False}
        target_ip = str(dev["ip"])
        want_q = verb == "quarantine"
        known_gws = set(app.state.gateway_ips.values()) | ({app.state.gateway_ip} if app.state.gateway_ip else set())
        if want_q and (target_ip == app.state.host_ip or target_ip in known_gws):
            return {
                "ok": False,
                "command": clean_cmd,
                "output": f"Safety block: refusing to quarantine NetSentinel host or router gateway ({target_ip}).",
                "refresh_ui": False,
            }
        try:
            await adguard.set_client_quarantine(target_ip, want_q)
        except Exception as exc:
            logger.warning("CLI quarantine toggle failed for %s: %s", target_ip, exc)
            return {"ok": False, "command": clean_cmd, "output": "AdGuard Home quarantine update failed.", "refresh_ui": False}
        updated = db.update_device_flags(str(dev["mac"]), quarantined=want_q)
        if updated:
            await hub.broadcast("device_updated", updated)
        return {
            "ok": True,
            "command": clean_cmd,
            "output": f"DNS {'QUARANTINED' if want_q else 'RESTORED'} for {target_ip} ({dev['mac']}).",
            "refresh_ui": True,
        }

    if verb == "audit":
        if not args:
            return {"ok": False, "command": clean_cmd, "output": "Usage: audit <ip|mac>", "refresh_ui": False}
        dev = _resolve_device(app, args[0])
        target_ip = str(dev["ip"]) if dev else args[0]
        try:
            res = await audit_lan_device_ports(target_ip)
        except ValueError as exc:
            return {"ok": False, "command": clean_cmd, "output": str(exc), "refresh_ui": False}
        if dev:
            db.save_device_audit(str(dev["mac"]), res)
        lines = [f"PORT HYGIENE AUDIT :: {res['ip']} -> GRADE: {res['grade']} ({len(res['open_ports'])}/{res['ports_checked']} open)"]
        if not res["open_ports"]:
            lines.append("  No risky LAN services exposed (FTP, Telnet, RTSP, SMB, RDP, VNC, MQTT).")
        else:
            for p in res["open_ports"]:
                lines.append(f"  [{p['risk']:<8}] TCP :{p['port']}  {p['service']}")
        return {"ok": True, "command": clean_cmd, "output": "\n".join(lines), "refresh_ui": True}

    if verb in {"allow", "block"}:
        if not args:
            return {"ok": False, "command": clean_cmd, "output": f"Usage: {verb} <domain>", "refresh_ui": False}
        try:
            clean_dom = validate_domain(args[0])
        except ValueError as exc:
            return {"ok": False, "command": clean_cmd, "output": str(exc), "refresh_ui": False}
        try:
            res = await adguard.add_custom_rule(clean_dom, allow=(verb == "allow"))
        except Exception as exc:
            logger.warning("CLI %s rule failed for %s: %s", verb, clean_dom, exc)
            return {"ok": False, "command": clean_cmd, "output": "AdGuard Home rule update failed.", "refresh_ui": False}
        return {
            "ok": True,
            "command": clean_cmd,
            "output": f"Rule applied in AdGuard Home: {res['rule']} (total custom rules: {res['total_user_rules']})",
            "refresh_ui": True,
        }

    if verb == "rules":
        ag_adm = await adguard.get_admin_summary()
        rules_list = ag_adm.get("user_rules") or []
        if not rules_list:
            return {"ok": True, "command": clean_cmd, "output": "No custom AdGuard Home user rules configured.", "refresh_ui": False}
        lines = [f"ACTIVE ADGUARD CUSTOM RULES ({len(rules_list)}):"] + [f"  {r}" for r in rules_list[:60]]
        return {"ok": True, "command": clean_cmd, "output": "\n".join(lines), "refresh_ui": False}

    if verb in {"hunt", "threats", "search"}:
        query_str = " ".join(args)
        res = execute_siem_search(db, query_str, limit=20)
        lines = [f"SIEM HUNT [{res['query'] or '*'}] -> {res['total_rows']} rows ({res['total_hits']} total hits)"]
        lines.append("-" * 82)
        for t in res["threats"][:18]:
            hits = f"x{t['hit_count']}" if t["hit_count"] > 1 else "x1"
            ack_mark = "ACK" if t["acknowledged"] else "NEW"
            lines.append(
                f"#{t['id']:<6} [{t['severity']:<8}] [{t['category']:<12}] {hits:<5} {ack_mark}  {t['device_ip']:<15} {t['target']}"
            )
        if not res["threats"]:
            lines.append("  (zero matching events)")
        return {"ok": True, "command": clean_cmd, "output": "\n".join(lines), "refresh_ui": False}

    if verb == "toxic":
        combos = evaluate_toxic_combinations(db)
        if not combos:
            return {"ok": True, "command": clean_cmd, "output": "ZERO Toxic Combinations detected in the last 24h.", "refresh_ui": False}
        lines = [f"ACTIVE TOXIC COMBINATIONS ({len(combos)}):"]
        for c in combos:
            lines.append(f"  [{c['severity']}] {c['rule_id']} ({c['risk_score']}/100) {c['title']} -> {c['device_name']} ({c['device_ip']})")
            for f in c["factors"]:
                lines.append(f"      + {f}")
            lines.append(f"      -> {c['remediation']}")
        return {"ok": True, "command": clean_cmd, "output": "\n".join(lines), "refresh_ui": False}

    if verb == "traps":
        stats_by_port = db.get_canary_trap_stats()
        lines = [f"{'DECOY SERVICE':<20} {'PORT':<8} {'STATUS':<12} {'24H/TOT':<10} {'BANNER'}"]
        lines.append("-" * 78)
        for t in app.state.canary.active_traps:
            port = int(t.get("port") or 0)
            st = stats_by_port.get(port, {})
            hits_str = f"{st.get('hits_24h', 0)}/{st.get('hits_total', 0)}"
            lines.append(
                f"{str(t['service']):<20} :{port:<7} {str(t['status'])[:11]:<12} {hits_str:<10} {t.get('banner_preview', '')}"
            )
        return {"ok": True, "command": clean_cmd, "output": "\n".join(lines), "refresh_ui": False}

    if verb == "intel":
        if not args:
            return {"ok": False, "command": clean_cmd, "output": "Usage: intel <domain|ip>", "refresh_ui": False}
        try:
            data = await app.state.intel.enrich_indicator(args[0])
        except ValueError as exc:
            return {"ok": False, "command": clean_cmd, "output": str(exc), "refresh_ui": False}
        lines = [f"THREAT INTEL :: {data['indicator']} ({data['indicator_type']}) [cached={data.get('cached', False)}]"]
        tf = data.get("threatfox") or {}
        lines.append(
            f"  ThreatFox : {'HIT - ' + str(tf.get('malware')) if tf.get('matched') else 'Clean (' + str(tf.get('status', 'no_match')) + ')'}"
        )
        rdap = data.get("rdap") or {}
        if rdap.get("registered_at"):
            flag = " [NEWLY REGISTERED!]" if rdap.get("newly_registered") else ""
            lines.append(f"  RDAP Age  : Registered {rdap['registered_at']} ({rdap['age_days']}d old){flag}")
        geo = data.get("geo") or {}
        if geo.get("country"):
            lines.append(f"  GeoIP     : {geo.get('city', '')}, {geo['country']} | {geo.get('org', '')} (AS{geo.get('asn', '')})")
        elif geo.get("note"):
            lines.append(f"  GeoIP     : {geo['note']}")
        if data.get("resolved_ips"):
            lines.append(f"  DNS IPs   : {', '.join(data['resolved_ips'])}")
        return {"ok": True, "command": clean_cmd, "output": "\n".join(lines), "refresh_ui": False}

    if verb == "ack":
        if not args:
            return {"ok": False, "command": clean_cmd, "output": "Usage: ack <threat_id|all>", "refresh_ui": False}
        if args[0].lower() == "all":
            cnt = db.acknowledge_all_threats()
            await hub.broadcast("summary", db.get_summary_metrics())
            return {"ok": True, "command": clean_cmd, "output": f"Acknowledged {cnt} unacknowledged alert(s).", "refresh_ui": True}
        try:
            tid = int(args[0])
        except ValueError:
            return {"ok": False, "command": clean_cmd, "output": "Invalid threat ID. Use numeric ID or 'all'.", "refresh_ui": False}
        updated = db.update_threat_state(tid, acknowledged=True)
        if not updated:
            return {"ok": False, "command": clean_cmd, "output": f"Threat #{tid} not found.", "refresh_ui": False}
        await hub.broadcast("threat_updated", updated)
        await hub.broadcast("summary", db.get_summary_metrics())
        return {"ok": True, "command": clean_cmd, "output": f"Threat #{tid} acknowledged.", "refresh_ui": True}

    if verb == "shield":
        if not args or args[0].lower() not in {"on", "resume", "pause", "off"}:
            return {"ok": False, "command": clean_cmd, "output": "Usage: shield on | shield pause [minutes]", "refresh_ui": False}
        enable = args[0].lower() in {"on", "resume"}
        mins = 5
        if not enable and len(args) >= 2:
            try:
                mins = max(1, min(60, int(args[1])))
            except ValueError:
                return {"ok": False, "command": clean_cmd, "output": "Pause minutes must be an integer 1-60.", "refresh_ui": False}
        try:
            res = await adguard.set_protection(enabled=enable, duration_ms=None if enable else mins * 60 * 1000)
        except Exception as exc:
            logger.warning("CLI shield toggle failed: %s", exc)
            return {"ok": False, "command": clean_cmd, "output": "AdGuard Home protection toggle failed.", "refresh_ui": False}
        await hub.broadcast("protection", res)
        return {
            "ok": True,
            "command": clean_cmd,
            "output": "DNS Shield RE-ENGAGED." if enable else f"DNS Shield PAUSED for {mins} minute(s).",
            "refresh_ui": True,
        }

    if verb == "prune":
        pruned = db.prune_old_records(app.state.settings.retention_days)
        db.checkpoint_wal()
        return {
            "ok": True,
            "command": clean_cmd,
            "output": f"Pruned {pruned} expired threat row(s) and checkpointed SQLite WAL.",
            "refresh_ui": True,
        }

    if verb in {"routes", "ifaces"}:
        if platform.system().lower() == "linux":
            argv = ["ip", "-4", "route", "show"] if verb == "routes" else ["ip", "-4", "-br", "addr", "show"]
            out = await _run_readonly_exec(argv, timeout=4.0)
            return {"ok": True, "command": clean_cmd, "output": out, "refresh_ui": False}
        gws = app.state.gateway_ips or {}
        return {
            "ok": True,
            "command": clean_cmd,
            "output": f"Host IP: {app.state.host_ip}\nGateways: {gws or app.state.gateway_ip or 'N/A'}",
            "refresh_ui": False,
        }

    if verb == "ping":
        if not args:
            return {"ok": False, "command": clean_cmd, "output": "Usage: ping <ip|domain>", "refresh_ui": False}
        raw_target = args[0].strip()
        target = ""
        try:
            target = validate_ip(raw_target)
            if not (is_private_lan_ip(target) or is_public_ip(target)):
                return {"ok": False, "command": clean_cmd, "output": "Ping blocked for loopback/link-local/reserved IP.", "refresh_ui": False}
        except ValueError:
            try:
                target = validate_domain(raw_target)
            except ValueError as exc:
                return {"ok": False, "command": clean_cmd, "output": str(exc), "refresh_ui": False}
        if platform.system().lower() == "windows":
            argv = ["ping", "-n", "3", "-w", "1500", target]
        else:
            argv = ["ping", "-c", "3", "-W", "2", target]
        out = await _run_readonly_exec(argv, timeout=8.0)
        return {"ok": True, "command": clean_cmd, "output": out, "refresh_ui": False}

    if verb == "ask":
        question = " ".join(args).strip()
        if not question:
            return {"ok": False, "command": clean_cmd, "output": "Usage: ask <your security question>", "refresh_ui": False}
        live_ctx = {
            "host_ip": app.state.host_ip,
            "gateway_ips": app.state.gateway_ips,
            "briefing_24h": db.get_briefing_context(),
            "toxic_combinations": evaluate_toxic_combinations(db)[:6],
            "recent_threats": db.list_threats(limit=12),
        }
        res = await app.state.gemini.chat_soc_agent(message=question, history=[], live_context=live_ctx)
        lines = [f"[GEMINI {res.get('model', '')}] {res.get('reply', '')}"]
        if res.get("suggested_query"):
            lines.append(f"Suggested hunt -> hunt {res['suggested_query']}")
        usage = res.get("usage") or {}
        if usage:
            lines.append(f"(AI budget: {usage.get('calls_today', 0)}/{usage.get('max_daily_calls', 25)} today)")
        return {"ok": True, "command": clean_cmd, "output": "\n".join(lines), "refresh_ui": True}

    return {
        "ok": False,
        "command": clean_cmd,
        "output": f"Unknown command '{verb}'. Type 'help' to list allowlisted SOC CLI commands.",
        "refresh_ui": False,
    }
