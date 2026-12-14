"""LAN device discovery, OUI vendor lookup, and ARP anomaly watchdog."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import platform
import re
import socket
from pathlib import Path
from typing import Any

from .security import sanitize_text, validate_ip, validate_mac

logger = logging.getLogger("netsentinel.arp")

# Compact built-in OUI prefix catalog for common home/IoT manufacturers
OUI_PREFIXES: dict[str, str] = {
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "2c:cf:67": "Raspberry Pi",
    "3c:22:fb": "Apple",
    "a4:83:e7": "Apple",
    "f0:18:98": "Apple",
    "d0:03:4b": "Apple",
    "00:1a:11": "Google",
    "f4:f5:d8": "Google Nest",
    "54:60:09": "Google",
    "68:37:e9": "Amazon",
    "fc:65:de": "Amazon Echo",
    "44:65:0d": "Amazon",
    "00:17:88": "Philips Hue",
    "b4:e6:2d": "Espressif IoT",
    "24:6f:28": "Espressif IoT",
    "ec:fa:bc": "Espressif IoT",
    "7c:2e:bd": "Google",
    "00:0c:29": "VMware",
    "00:15:5d": "Microsoft Hyper-V",
    "70:85:c2": "ASRock",
    "d8:bb:c1": "Intel",
    "00:1b:21": "Intel",
    "ac:bc:32": "Apple",
    "c8:69:cd": "Apple",
    "00:24:e4": "Withings",
    "50:c7:bf": "TP-Link",
    "b0:be:76": "TP-Link",
    "18:e8:29": "Ubiquiti",
    "78:8a:20": "Ubiquiti",
    "74:ac:b9": "Ubiquiti",
    "b4:fb:e4": "Ubiquiti",
    "cc:2d:e0": "Netgear",
    "a0:04:60": "Netgear",
    "c0:56:27": "Belkin / Linksys",
    "00:04:4b": "NVIDIA",
    "b8:ae:ed": "Sonos",
    "00:0e:58": "Sonos",
    "94:9f:3e": "Sonos",
    "ac:63:be": "Ring",
    "34:3e:a4": "Ring",
    "50:14:79": "iRobot",
    "d4:a6:51": "Tuya Smart IoT",
    "10:d5:61": "Tuya Smart IoT",
    "38:f7:3d": "Amazon",
    "e0:d5:5e": "GIGA-BYTE",
    "04:d9:f5": "ASUS",
    "2c:fd:a1": "ASUS",
    "00:e0:4c": "Realtek",
}

WIN_ARP_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)"
)
LINUX_NEIGH_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)"
)


def lookup_vendor(mac: str) -> str:
    prefix = mac.lower()[:8]
    return OUI_PREFIXES.get(prefix, "Unknown Vendor")


def detect_local_ip() -> str:
    """Detect the primary LAN IPv4 address used for outbound routing (no packets sent)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 53))
        return str(sock.getsockname()[0])
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def parse_proc_net_arp(content: str) -> list[dict[str, str]]:
    """Parse Linux `/proc/net/arp` table into validated IP/MAC entries."""
    entries: list[dict[str, str]] = []
    for line in content.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip_raw, _hw, flags, mac_raw = parts[0], parts[1], parts[2], parts[3]
        if flags == "0x0" or mac_raw == "00:00:00:00:00:00":
            continue
        try:
            ip = validate_ip(ip_raw)
            mac = validate_mac(mac_raw)
        except ValueError:
            continue
        entries.append({"ip": ip, "mac": mac, "vendor": lookup_vendor(mac)})
    return entries


def parse_ip_neigh_output(output: str) -> list[dict[str, str]]:
    """Parse Linux `ip -4 neigh show` output."""
    entries: list[dict[str, str]] = []
    for line in output.splitlines():
        match = LINUX_NEIGH_RE.match(line.strip())
        if not match:
            continue
        ip_raw, mac_raw, state = match.groups()
        if state.upper() in {"FAILED", "INCOMPLETE"}:
            continue
        try:
            ip = validate_ip(ip_raw)
            mac = validate_mac(mac_raw)
        except ValueError:
            continue
        entries.append({"ip": ip, "mac": mac, "vendor": lookup_vendor(mac)})
    return entries


def parse_windows_arp_output(output: str) -> list[dict[str, str]]:
    """Parse Windows `arp -a` output for local development testing."""
    entries: list[dict[str, str]] = []
    for line in output.splitlines():
        match = WIN_ARP_LINE_RE.match(line)
        if not match:
            continue
        ip_raw, mac_raw, kind = match.groups()
        if kind.lower() != "dynamic":
            continue
        try:
            ip = validate_ip(ip_raw)
            mac = validate_mac(mac_raw)
        except ValueError:
            continue
        entries.append({"ip": ip, "mac": mac, "vendor": lookup_vendor(mac)})
    return entries


async def read_arp_neighbors() -> list[dict[str, str]]:
    """Read current LAN neighbors using OS-native interfaces without shell execution."""
    proc_arp = Path("/proc/net/arp")
    if proc_arp.is_file():
        try:
            return parse_proc_net_arp(proc_arp.read_text(encoding="utf-8", errors="ignore"))
        except OSError as exc:
            logger.debug("Failed reading /proc/net/arp: %s", exc)

    if platform.system().lower() == "linux":
        try:
            proc = await asyncio.create_subprocess_exec(
                "ip",
                "-4",
                "neigh",
                "show",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            return parse_ip_neigh_output(stdout.decode("utf-8", errors="ignore"))
        except (OSError, asyncio.TimeoutError) as exc:
            logger.debug("Failed running ip neigh: %s", exc)
            return []

    if platform.system().lower() == "windows":
        try:
            proc = await asyncio.create_subprocess_exec(
                "arp",
                "-a",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            return parse_windows_arp_output(stdout.decode("utf-8", errors="ignore"))
        except (OSError, asyncio.TimeoutError) as exc:
            logger.debug("Failed running arp -a: %s", exc)
            return []

    return []


async def resolve_hostname(ip: str) -> str:
    """Best-effort non-blocking reverse DNS lookup for a LAN IP."""
    loop = asyncio.get_running_loop()
    try:
        host, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, ip),
            timeout=1.5,
        )
        return str(host).split(".")[0]
    except (OSError, asyncio.TimeoutError):
        return ""


def parse_proc_net_route_gateway(content: str) -> str:
    """Extract the default IPv4 gateway address from Linux `/proc/net/route`."""
    for line in content.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 3:
            continue
        destination, gateway_hex = parts[1], parts[2]
        if destination != "00000000" or len(gateway_hex) != 8:
            continue
        try:
            octets = [int(gateway_hex[i : i + 2], 16) for i in (6, 4, 2, 0)]
            return validate_ip(".".join(str(o) for o in octets))
        except ValueError:
            continue
    return ""


def detect_default_gateway_ip() -> str:
    """Detect the LAN default gateway IPv4 (for ARP spoofing / MITM pinning)."""
    proc_route = Path("/proc/net/route")
    if proc_route.is_file():
        try:
            gw = parse_proc_net_route_gateway(proc_route.read_text(encoding="utf-8", errors="ignore"))
            if gw:
                return gw
        except OSError as exc:
            logger.debug("Failed reading /proc/net/route: %s", exc)
    return ""


def is_private_lan_ip(ip_str: str) -> bool:
    """Return True strictly for RFC1918 private IPv4 LAN addresses (blocks WAN, loopback, link-local)."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return (
            addr.version == 4
            and addr.is_private
            and not addr.is_loopback
            and not addr.is_link_local
            and not addr.is_multicast
            and not addr.is_unspecified
        )
    except ValueError:
        return False


LAN_HYGIENE_PORTS: tuple[tuple[int, str, str], ...] = (
    (21, "FTP", "HIGH"),
    (22, "SSH", "LOW"),
    (23, "Telnet", "CRITICAL"),
    (80, "HTTP Admin", "MEDIUM"),
    (445, "SMB File Share", "MEDIUM"),
    (554, "RTSP Camera Stream", "HIGH"),
    (1883, "Unencrypted MQTT", "MEDIUM"),
    (3389, "RDP Remote Desktop", "HIGH"),
    (5900, "VNC Remote Screen", "HIGH"),
    (8080, "Alt HTTP / Web UI", "LOW"),
)


async def audit_lan_device_ports(ip: str) -> dict[str, Any]:
    """On-demand lightweight TCP hygiene check against a single private LAN device."""
    clean_ip = validate_ip(ip)
    if not is_private_lan_ip(clean_ip):
        raise ValueError("Port hygiene audit is restricted strictly to private LAN IPs.")

    async def _probe(port: int, service: str, risk: str) -> dict[str, Any] | None:
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(clean_ip, port),
                timeout=0.55,
            )
            writer.close()
            try:
                await writer.wait_closed()
            except OSError as exc:
                logger.debug("Port audit socket close warning on %s:%d: %s", clean_ip, port, exc)
            return {"port": port, "service": service, "risk": risk}
        except (OSError, asyncio.TimeoutError):
            return None

    results = await asyncio.gather(
        *[_probe(port, service, risk) for port, service, risk in LAN_HYGIENE_PORTS]
    )
    open_ports = [r for r in results if r is not None]

    risks = {p["risk"] for p in open_ports}
    if "CRITICAL" in risks or "HIGH" in risks:
        grade = "EXPOSED"
    elif "MEDIUM" in risks:
        grade = "REVIEW"
    else:
        grade = "CLEAN"

    return {
        "ip": clean_ip,
        "grade": grade,
        "open_ports": open_ports,
        "ports_checked": len(LAN_HYGIENE_PORTS),
    }


def _ssdp_discover_sync(timeout_sec: float = 1.0) -> dict[str, str]:
    """Send a single local-LAN SSDP M-SEARCH to identify friendly UPnP device server strings."""
    found: dict[str, str] = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(0.25)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.sendto(msg, ("239.255.255.250", 1900))
        import time as _time

        end_at = _time.monotonic() + timeout_sec
        while _time.monotonic() < end_at:
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            sender_ip = str(addr[0])
            if not is_private_lan_ip(sender_ip) or sender_ip in found:
                continue
            text = data.decode("utf-8", errors="ignore")
            for line in text.splitlines():
                if line.lower().startswith("server:"):
                    srv = sanitize_text(line.split(":", 1)[1].strip(), 48)
                    if srv:
                        found[sender_ip] = srv
                    break
    except OSError:
        return found
    finally:
        sock.close()
    return found


async def discover_ssdp_devices() -> dict[str, str]:
    """Non-blocking SSDP discovery returning {ip: server_fingerprint} for LAN devices."""
    loop = asyncio.get_running_loop()
    try:
        return await asyncio.wait_for(
            loop.run_in_executor(None, _ssdp_discover_sync, 1.0),
            timeout=2.5,
        )
    except (OSError, asyncio.TimeoutError):
        return {}
