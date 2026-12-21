"""LAN device discovery, OUI vendor lookup, and ARP anomaly watchdog."""

from __future__ import annotations

import asyncio
import csv
import ipaddress
import logging
import platform
import re
import socket
from pathlib import Path
from typing import Any, Optional

import httpx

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
    "10:7c:61": "ASUS",
    "2c:fd:a1": "ASUS",
    "00:e0:4c": "Realtek",
    "00:e0:4d": "Internet Initiative / Realtek",
    "8c:86:dd": "TP-Link",
    "d8:d8:e5": "Humax / AT&T Gateway",
    "44:61:32": "ecobee",
    "68:7f:f0": "Spectrum / Sercomm",
    "00:03:7f": "Qualcomm Atheros",
}

OUI_HEX_LINE_RE = re.compile(r"^([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$")
OUI_BASE16_LINE_RE = re.compile(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+)$")
OUI_TAB_LINE_RE = re.compile(r"^([0-9A-Fa-f]{6})\s+(.+)$")
VENDOR_SUFFIX_RE = re.compile(
    r",?\s*\b(?:Inc\.?|Incorporated|Corp\.?|Corporation|Co\.?,?\s*Ltd\.?|Ltd\.?|Limited|LLC|GmbH|S\.A\.?|Pte\.?|Technologies|Technology|Electronics|Systems)\b\.?$",
    re.IGNORECASE,
)

_SYSTEM_OUI_CACHE: Optional[dict[str, str]] = None

SYSTEM_OUI_PATHS: tuple[Path, ...] = (
    Path("/usr/share/ieee-data/oui.txt"),
    Path("/usr/share/misc/oui.txt"),
    Path("/usr/share/ieee-data/oui.csv"),
    Path("/usr/share/arp-scan/ieee-oui.txt"),
)


def _clean_vendor_name(raw: str) -> str:
    cleaned = sanitize_text(raw, 64).strip().strip('"').strip(",")
    # Strip up to two trailing corporate legal suffixes for crisp 1920x720 card display
    for _ in range(2):
        shortened = VENDOR_SUFFIX_RE.sub("", cleaned).strip().rstrip(",").strip()
        if shortened and len(shortened) >= 2 and shortened != cleaned:
            cleaned = shortened
        else:
            break
    return cleaned or "Unknown Vendor"


def parse_oui_txt(content: str) -> dict[str, str]:
    """Parse IEEE `oui.txt` or `arp-scan` `ieee-oui.txt` into {aa:bb:cc: vendor}."""
    table: dict[str, str] = {}
    for line in content.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = OUI_HEX_LINE_RE.match(s)
        if m:
            prefix = f"{m.group(1)}:{m.group(2)}:{m.group(3)}".lower()
            table[prefix] = _clean_vendor_name(m.group(4))
            continue
        m2 = OUI_BASE16_LINE_RE.match(s)
        if m2:
            h = m2.group(1).lower()
            prefix = f"{h[0:2]}:{h[2:4]}:{h[4:6]}"
            table.setdefault(prefix, _clean_vendor_name(m2.group(2)))
            continue
        m3 = OUI_TAB_LINE_RE.match(s)
        if m3 and "\t" in line:
            h = m3.group(1).lower()
            prefix = f"{h[0:2]}:{h[2:4]}:{h[4:6]}"
            table.setdefault(prefix, _clean_vendor_name(m3.group(2)))
    return table


def _load_system_oui_database() -> dict[str, str]:
    """Load the full offline 38,000+ IEEE OUI database once from Linux `ieee-data` when installed."""
    global _SYSTEM_OUI_CACHE
    if _SYSTEM_OUI_CACHE is not None:
        return _SYSTEM_OUI_CACHE

    loaded: dict[str, str] = {}
    for path in SYSTEM_OUI_PATHS:
        if not path.is_file():
            continue
        try:
            if path.suffix.lower() == ".csv":
                with path.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
                    reader = csv.DictReader(fh)
                    for row in reader:
                        assign = (row.get("Assignment") or "").strip().lower()
                        org = (row.get("Organization Name") or "").strip()
                        if len(assign) == 6 and org:
                            prefix = f"{assign[0:2]}:{assign[2:4]}:{assign[4:6]}"
                            loaded[prefix] = _clean_vendor_name(org)
            else:
                loaded = parse_oui_txt(path.read_text(encoding="utf-8", errors="ignore"))
            if loaded:
                logger.info("Loaded %d IEEE OUI vendor prefixes from %s", len(loaded), path)
                break
        except OSError as exc:
            logger.debug("Could not read OUI file %s: %s", path, exc)

    _SYSTEM_OUI_CACHE = loaded
    return loaded


def is_locally_administered_mac(mac: str) -> bool:
    """Return True if the MAC is a locally administered / randomized private address (bit 0x02)."""
    try:
        first_octet = int(mac.strip()[:2], 16)
        return bool(first_octet & 0x02) and not bool(first_octet & 0x01)
    except ValueError:
        return False


WIN_ARP_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)"
)
LINUX_NEIGH_RE = re.compile(
    r"^(\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+(\S+)\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)"
)


def lookup_vendor(mac: str) -> str:
    prefix = mac.strip().lower().replace("-", ":")[:8]
    if is_locally_administered_mac(prefix):
        return "Private / Randomized MAC"
    sys_db = _load_system_oui_database()
    if prefix in sys_db:
        return sys_db[prefix]
    if prefix in OUI_PREFIXES:
        return OUI_PREFIXES[prefix]
    return "Unknown Vendor"


async def lookup_vendor_enriched(mac: str, db: Any = None) -> str:
    """Resolve vendor via LAA check -> offline IEEE OUI DB -> privacy-safe cached OUI-prefix API."""
    local = lookup_vendor(mac)
    if local != "Unknown Vendor":
        return local

    prefix = mac.strip().lower().replace("-", ":")[:8]
    oui_hex = prefix.replace(":", "")
    if len(oui_hex) != 6:
        return "Unknown Vendor"

    cache_key = f"oui:{oui_hex}"
    if db is not None:
        cached = db.get_cached_intel(cache_key, max_age_seconds=30 * 86400)
        if cached and cached.get("vendor"):
            return str(cached["vendor"])

    # Privacy-safe: send ONLY the 6-hex-char OUI prefix, never the full device MAC
    vendor = "Unknown Vendor"
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(3.5, connect=2.0),
            follow_redirects=False,
            headers={"User-Agent": "NetSentinel-Pi-SOC/1.0"},
        ) as client:
            resp = await client.get(f"https://api.maclookup.app/v2/macs/{oui_hex}")
            if resp.status_code == 200:
                data = resp.json()
                company = str(data.get("company") or "").strip()
                if data.get("found") and company:
                    vendor = _clean_vendor_name(company)
    except (httpx.HTTPError, ValueError) as exc:
        logger.debug("Online OUI lookup failed for %s: %s", oui_hex, exc)

    if db is not None:
        db.save_cached_intel(cache_key, "oui", {"vendor": vendor})
    return vendor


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
    """Parse Linux `/proc/net/arp` table into validated IP/MAC/interface entries."""
    entries: list[dict[str, str]] = []
    for line in content.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip_raw, _hw, flags, mac_raw = parts[0], parts[1], parts[2], parts[3]
        iface = sanitize_text(parts[5], 24) if len(parts) >= 6 else ""
        if flags == "0x0" or mac_raw == "00:00:00:00:00:00":
            continue
        try:
            ip = validate_ip(ip_raw)
            mac = validate_mac(mac_raw)
        except ValueError:
            continue
        entries.append({"ip": ip, "mac": mac, "vendor": lookup_vendor(mac), "iface": iface})
    return entries


def parse_ip_neigh_output(output: str) -> list[dict[str, str]]:
    """Parse Linux `ip -4 neigh show` output."""
    entries: list[dict[str, str]] = []
    for line in output.splitlines():
        match = LINUX_NEIGH_RE.match(line.strip())
        if not match:
            continue
        ip_raw, iface_raw, mac_raw, state = match.groups()
        if state.upper() in {"FAILED", "INCOMPLETE"}:
            continue
        try:
            ip = validate_ip(ip_raw)
            mac = validate_mac(mac_raw)
        except ValueError:
            continue
        entries.append(
            {
                "ip": ip,
                "mac": mac,
                "vendor": lookup_vendor(mac),
                "iface": sanitize_text(iface_raw, 24),
            }
        )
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
    """Best-effort non-blocking reverse DNS + Avahi mDNS lookup for a LAN IP."""
    loop = asyncio.get_running_loop()
    try:
        host, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, ip),
            timeout=1.5,
        )
        short = str(host).split(".")[0].strip()
        if short:
            return sanitize_text(short, 64)
    except (OSError, asyncio.TimeoutError) as exc:
        logger.debug("rDNS lookup missed for %s: %s", ip, exc)

    # Fallback: mDNS (.local) lookup via avahi-resolve-address on Raspberry Pi OS if installed
    if platform.system().lower() == "linux":
        try:
            proc = await asyncio.create_subprocess_exec(
                "avahi-resolve-address",
                "-4",
                ip,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=1.2)
            out = stdout.decode("utf-8", errors="ignore").strip()
            parts = out.split()
            if len(parts) >= 2:
                return sanitize_text(parts[1].removesuffix(".local").split(".")[0], 64)
        except (OSError, asyncio.TimeoutError) as exc:
            logger.debug("avahi-resolve-address unavailable for %s: %s", ip, exc)
    return ""


def parse_proc_net_route_gateways(content: str) -> dict[str, str]:
    """Extract all default IPv4 gateways per interface from Linux `/proc/net/route`."""
    gateways: dict[str, str] = {}
    for line in content.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 3:
            continue
        iface, destination, gateway_hex = parts[0], parts[1], parts[2]
        if destination != "00000000" or len(gateway_hex) != 8:
            continue
        try:
            octets = [int(gateway_hex[i : i + 2], 16) for i in (6, 4, 2, 0)]
            gw_ip = validate_ip(".".join(str(o) for o in octets))
            gateways[sanitize_text(iface, 24)] = gw_ip
        except ValueError:
            continue
    return gateways


def parse_proc_net_route_gateway(content: str) -> str:
    """Extract the primary default IPv4 gateway address from Linux `/proc/net/route`."""
    gateways = parse_proc_net_route_gateways(content)
    return next(iter(gateways.values()), "")


def detect_all_gateway_ips() -> dict[str, str]:
    """Detect default gateway IPv4 addresses across all active interfaces (eth0/wlan0/wlan1)."""
    proc_route = Path("/proc/net/route")
    if proc_route.is_file():
        try:
            return parse_proc_net_route_gateways(
                proc_route.read_text(encoding="utf-8", errors="ignore")
            )
        except OSError as exc:
            logger.debug("Failed reading /proc/net/route: %s", exc)
    return {}


def detect_default_gateway_ip() -> str:
    """Detect the primary LAN default gateway IPv4 (for ARP spoofing / MITM pinning)."""
    gateways = detect_all_gateway_ips()
    return next(iter(gateways.values()), "")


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
