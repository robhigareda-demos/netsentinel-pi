"""Wiz-inspired Toxic Combinations correlation engine for Home LAN SOC.

Correlates multiple simultaneous risk factors on the same LAN asset (Canary lateral movement,
C2/DGA/tunneling anomalies, malware/phishing blocks, DoH evasion, untrusted rogue MACs,
exposed LAN ports, and ARP spoofing) to surface real attack paths instead of isolated noise.
"""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

from .database import Database

MALWARE_CATS = frozenset({"malware", "phishing", "cryptojacking"})
BEHAVIORAL_CATS = frozenset({"c2_beacon", "dga_burst", "dns_tunnel"})


def evaluate_toxic_combinations(db: Database, window_hours: int = 24) -> list[dict[str, Any]]:
    """Compute live multi-factor Toxic Combinations from real SQLite devices and threats."""
    cutoff = int(time.time()) - max(1, window_hours) * 3600
    devices = db.list_devices()
    recent_threats = [
        t for t in db.list_threats(limit=500) if int(t.get("last_seen") or t.get("created_at") or 0) >= cutoff
    ]

    dev_by_ip: dict[str, dict[str, Any]] = {str(d["ip"]): d for d in devices if d.get("ip")}
    threats_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for t in recent_threats:
        ip = str(t.get("device_ip") or "")
        if ip:
            threats_by_ip[ip].append(t)

    combos: list[dict[str, Any]] = []
    all_ips = set(dev_by_ip.keys()) | set(threats_by_ip.keys())

    for ip in sorted(all_ips):
        dev = dev_by_ip.get(ip) or {}
        events = threats_by_ip.get(ip) or []
        if not events and not dev:
            continue

        mac = str(dev.get("mac") or (events[0].get("device_mac") if events else "") or "")
        name = str(
            dev.get("hostname")
            or dev.get("vendor")
            or (events[0].get("device_name") if events else "")
            or ip
        )
        untrusted = bool(dev) and not bool(dev.get("trusted"))
        quarantined = bool(dev.get("quarantined"))
        audit = dev.get("last_audit") if isinstance(dev.get("last_audit"), dict) else {}
        audit_grade = str(audit.get("grade") or "")
        open_ports = list(audit.get("open_ports") or [])

        cats = {str(e.get("category") or "") for e in events}
        unack_events = [e for e in events if not e.get("acknowledged")]
        total_hits = sum(int(e.get("hit_count") or 1) for e in events)

        has_canary = any(
            e.get("source") == "canary" and e.get("category") != "gateway_scan" for e in events
        )
        has_malware = bool(cats & MALWARE_CATS)
        has_behavioral = bool(cats & BEHAVIORAL_CATS)
        has_doh = "doh_bypass" in cats
        has_arp_spoof = bool(cats & {"arp_spoof", "arp_anomaly"})
        has_exposed_ports = audit_grade == "EXPOSED" and len(open_ports) > 0

        # TC-01: Active Lateral Movement (Canary Hit) + Secondary Risk Factor
        if has_canary and (untrusted or has_malware or has_behavioral or has_exposed_ports or has_doh):
            factors = ["Tripped LAN Canary Decoy Trap"]
            if untrusted:
                factors.append("Unverified / Untrusted LAN Node")
            if has_malware:
                factors.append("Malware/Phishing DNS Blocks")
            if has_behavioral:
                factors.append("C2 Beacon / DGA / Tunneling Behavior")
            if has_doh:
                factors.append("DoH DNS-Shield Bypass Attempt")
            if has_exposed_ports:
                ports_txt = ", ".join(f":{p['port']} ({p['service']})" for p in open_ports[:3])
                factors.append(f"Exposed Risky Ports ({ports_txt})")
            combos.append(
                {
                    "id": f"TC-01:{ip}",
                    "rule_id": "TC-01",
                    "severity": "CRITICAL",
                    "risk_score": 98,
                    "title": "Active Lateral Movement Chain",
                    "device_ip": ip,
                    "device_mac": mac,
                    "device_name": name,
                    "quarantined": quarantined,
                    "event_count": total_hits,
                    "factors": factors,
                    "remediation": (
                        "Quarantine this device immediately via 1-tap DNS quarantine and inspect "
                        "it offline for compromise or unauthorized access."
                    ),
                }
            )

        # TC-02: Compromised Endpoint C2 Chain (Malware/Phishing + Behavioral C2/DGA/Tunnel)
        if has_malware and has_behavioral:
            mal_targets = sorted(
                {str(e["target"]) for e in events if str(e.get("category")) in MALWARE_CATS}
            )[:2]
            beh_cats = sorted(cats & BEHAVIORAL_CATS)
            combos.append(
                {
                    "id": f"TC-02:{ip}",
                    "rule_id": "TC-02",
                    "severity": "CRITICAL",
                    "risk_score": 94,
                    "title": "Suspected C2 Infection & Anomaly Chain",
                    "device_ip": ip,
                    "device_mac": mac,
                    "device_name": name,
                    "quarantined": quarantined,
                    "event_count": total_hits,
                    "factors": [
                        f"Threat-List Block ({', '.join(mal_targets)})",
                        f"Behavioral Anomaly ({', '.join(beh_cats)})",
                    ]
                    + (["Unverified Node"] if untrusted else []),
                    "remediation": (
                        "Run an endpoint malware scan on this host, inspect the C2/DGA target in "
                        "Threat Inspector, and consider temporary DNS quarantine."
                    ),
                }
            )

        # TC-03: Evasion + Active Threat (DoH Bypass + Malware/Behavioral)
        if has_doh and (has_malware or has_behavioral):
            combos.append(
                {
                    "id": f"TC-03:{ip}",
                    "rule_id": "TC-03",
                    "severity": "HIGH",
                    "risk_score": 86,
                    "title": "DNS Shield Evasion + Threat Telemetry",
                    "device_ip": ip,
                    "device_mac": mac,
                    "device_name": name,
                    "quarantined": quarantined,
                    "event_count": total_hits,
                    "factors": [
                        "Queried Encrypted DoH / Relay Bypass Host",
                        "Concurrent Malware or Behavioral DNS Alerts",
                    ],
                    "remediation": (
                        "Disable browser/app Secure DNS override on this device so NetSentinel "
                        "retains full visibility over its outbound lookups."
                    ),
                }
            )

        # TC-04: Rogue Untrusted Device Generating High/Critical Threats
        high_crit_unack = [e for e in unack_events if e.get("severity") in {"CRITICAL", "HIGH"}]
        if untrusted and high_crit_unack and not has_canary:
            combos.append(
                {
                    "id": f"TC-04:{ip}",
                    "rule_id": "TC-04",
                    "severity": "HIGH",
                    "risk_score": 82,
                    "title": "Rogue Unverified Node With Active Alerts",
                    "device_ip": ip,
                    "device_mac": mac,
                    "device_name": name,
                    "quarantined": quarantined,
                    "event_count": total_hits,
                    "factors": [
                        "Unrecognized / Untrusted MAC Address on LAN",
                        f"{len(high_crit_unack)} Unacknowledged HIGH/CRITICAL Alert(s)",
                    ],
                    "remediation": (
                        "Verify physical ownership of this device. If unrecognized, quarantine its "
                        "DNS and rotate your Wi-Fi passphrase."
                    ),
                }
            )

        # TC-05: Exposed Risky LAN Services + Active Threats or Untrusted Node
        if has_exposed_ports and (untrusted or has_malware or has_behavioral or len(events) >= 3):
            ports_txt = ", ".join(f":{p['port']} ({p['service']})" for p in open_ports[:4])
            combos.append(
                {
                    "id": f"TC-05:{ip}",
                    "rule_id": "TC-05",
                    "severity": "HIGH",
                    "risk_score": 78,
                    "title": "Exposed LAN Attack Surface + Alert Activity",
                    "device_ip": ip,
                    "device_mac": mac,
                    "device_name": name,
                    "quarantined": quarantined,
                    "event_count": total_hits,
                    "factors": [
                        f"Port Hygiene EXPOSED ({ports_txt})",
                        f"{total_hits} Threat/Policy Intercepts (24h)"
                        if events
                        else "Untrusted LAN Device",
                    ],
                    "remediation": (
                        "Disable unused Telnet/FTP/RTSP/RDP services on this device or isolate it "
                        "onto a guest/IoT VLAN."
                    ),
                }
            )

        # TC-06: Active ARP Spoofing / MITM Anomaly
        if has_arp_spoof:
            combos.append(
                {
                    "id": f"TC-06:{ip}",
                    "rule_id": "TC-06",
                    "severity": "CRITICAL",
                    "risk_score": 95,
                    "title": "Layer-2 ARP Spoofing / MITM Risk",
                    "device_ip": ip,
                    "device_mac": mac,
                    "device_name": name,
                    "quarantined": quarantined,
                    "event_count": total_hits,
                    "factors": [
                        "Gateway MAC Change or IP-to-MAC Spoof Conflict Detected",
                        f"{len(unack_events)} Unacknowledged Event(s) on Host",
                    ],
                    "remediation": (
                        "Confirm whether your router or a network adapter was replaced. If not, "
                        "investigate for an active ARP-spoofing host on your LAN immediately."
                    ),
                }
            )

    combos.sort(key=lambda c: (-int(c["risk_score"]), -int(c["event_count"]), c["device_ip"]))
    return combos
