"""Passive behavioral DNS anomaly engine (DGA, DNS tunneling, C2 beaconing, DoH bypass).

Strictly detect-only: never blocks or alters legitimate LAN traffic.
Zero external AI calls: runs 100% locally in memory with bounded sliding windows for Pi 4.
"""

from __future__ import annotations

import math
import statistics
import time
from collections import defaultdict, deque
from typing import Any, Optional

# Well-known cloud, CDN, OS, telemetry, and local domains excluded from heuristic alerts
# so legitimate household traffic never triggers false-positive noise.
SAFE_SUFFIXES: tuple[str, ...] = (
    "local",
    "lan",
    "home",
    "home.arpa",
    "internal",
    "arpa",
    "amazonaws.com",
    "cloudfront.net",
    "akamaiedge.net",
    "akamaihd.net",
    "akamai.net",
    "edgesuite.net",
    "edgekey.net",
    "fastly.net",
    "fastlylb.net",
    "google.com",
    "googleapis.com",
    "googleusercontent.com",
    "gstatic.com",
    "googlevideo.com",
    "gvt1.com",
    "gvt2.com",
    "youtube.com",
    "ytimg.com",
    "apple.com",
    "icloud.com",
    "icloud-content.com",
    "mzstatic.com",
    "cdn-apple.com",
    "aaplimg.com",
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "live.com",
    "office.com",
    "office365.com",
    "msedge.net",
    "azureedge.net",
    "trafficmanager.net",
    "cloudflare.com",
    "cloudflare.net",
    "github.com",
    "githubusercontent.com",
    "netflix.com",
    "nflxvideo.net",
    "nflxso.net",
    "spotify.com",
    "scdn.co",
    "amazon.com",
    "a2z.com",
    "ssl-images-amazon.com",
    "fbcdn.net",
    "facebook.com",
    "cdninstagram.com",
    "whatsapp.net",
    "tiktokcdn.com",
    "ntp.org",
    "ubuntu.com",
    "debian.org",
    "raspberrypi.org",
    "raspberrypi.com",
    "att.net",
    "attlocal.net",
    "steamstatic.com",
    "steampowered.com",
    "xboxlive.com",
    "playstation.net",
    "nintendo.net",
    "roku.com",
    "ring.com",
    "nest.com",
    "sonos.com",
    "plex.direct",
    "plex.tv",
    "tailscale.com",
    "ui.com",
)

# Public DNS-over-HTTPS / Private Relay bootstrap domains (bypass visibility indicators)
DOH_BYPASS_DOMAINS: frozenset[str] = frozenset(
    {
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "one.one.one.one",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "dns.adguard-dns.com",
        "use-application-dns.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
    }
)

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {"zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "click", "cfd", "sbs", "cyou", "xyz"}
)

VOWELS = frozenset("aeiou")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def extract_registrable_domain(domain: str) -> str:
    """Return the effective second-level domain (e.g. sub.a.example.com -> example.com)."""
    clean = domain.strip().lower().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    # Handle common two-part public suffixes like .co.uk, .com.au
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_safe_benign_domain(domain: str) -> bool:
    """Check whether a domain belongs to a known cloud/CDN/OS/local suffix."""
    clean = domain.strip().lower().rstrip(".")
    if not clean or "." not in clean:
        return True
    if clean.startswith("_") or "._tcp." in clean or "._udp." in clean:
        return True
    for suffix in SAFE_SUFFIXES:
        if clean == suffix or clean.endswith("." + suffix):
            return True
    return False


def looks_like_dga_label(label: str) -> bool:
    """Heuristic check for algorithmically generated domain labels (strict to avoid FPs)."""
    clean = label.lower()
    if len(clean) < 13 or "-" in clean:
        return False
    # Ignore pure hex hashes or UUID-like build identifiers only if short; long random mixes flag
    alpha = [ch for ch in clean if ch.isalpha()]
    digits = sum(1 for ch in clean if ch.isdigit())
    if len(alpha) < 8:
        return False
    entropy = shannon_entropy(clean)
    vowel_ratio = sum(1 for ch in alpha if ch in VOWELS) / max(1, len(alpha))
    digit_ratio = digits / len(clean)
    # Require high entropy AND either very low vowel ratio or strong alphanumeric randomization
    if entropy >= 3.85 and vowel_ratio <= 0.16:
        return True
    if entropy >= 3.95 and digit_ratio >= 0.25 and vowel_ratio <= 0.25:
        return True
    return False


class DnsBehaviorAnalyzer:
    """Stateful sliding-window analyzer for passive DNS threat detection."""

    def __init__(self) -> None:
        # Seen query fingerprints so repeated polls of AdGuard querylog don't double-count
        self._seen_keys: deque[str] = deque(maxlen=6000)
        self._seen_set: set[str] = set()
        # Per-client NXDOMAIN DGA burst tracker: client_ip -> deque[(ts, domain)]
        self._nx_dga_window: dict[str, deque[tuple[float, str]]] = defaultdict(
            lambda: deque(maxlen=40)
        )
        # Per-(client_ip, reg_domain) query timestamps for C2 beaconing detection
        self._beacon_window: dict[tuple[str, str], deque[float]] = defaultdict(
            lambda: deque(maxlen=48)
        )

    def _mark_seen(self, fingerprint: str) -> bool:
        """Return True if newly seen, False if already processed."""
        if fingerprint in self._seen_set:
            return False
        if len(self._seen_keys) == self._seen_keys.maxlen:
            oldest = self._seen_keys.popleft()
            self._seen_set.discard(oldest)
        self._seen_keys.append(fingerprint)
        self._seen_set.add(fingerprint)
        return True

    def analyze_query(
        self,
        *,
        client_ip: str,
        domain: str,
        query_type: str = "A",
        status_code: str = "NOERROR",
        ts_raw: str = "",
        now_ts: Optional[float] = None,
    ) -> list[dict[str, Any]]:
        """Analyze one allowed/NXDOMAIN DNS query and return 0+ alert specifications."""
        clean_domain = domain.strip().lower().rstrip(".")
        clean_ip = client_ip.strip()
        if not clean_domain or not clean_ip or "." not in clean_domain:
            return []

        fingerprint = f"{ts_raw}|{clean_ip}|{clean_domain}|{query_type}|{status_code}"
        if not self._mark_seen(fingerprint):
            return []

        now = float(now_ts if now_ts is not None else time.time())
        alerts: list[dict[str, Any]] = []
        reg_domain = extract_registrable_domain(clean_domain)
        labels = clean_domain.split(".")
        tld = labels[-1]
        qtype = query_type.strip().upper()
        rcode = status_code.strip().upper()

        # 1. DNS-over-HTTPS / Private Relay bypass visibility (detect-only)
        if clean_domain in DOH_BYPASS_DOMAINS:
            alerts.append(
                {
                    "dedup_key": f"doh:{clean_ip}:{clean_domain}:{int(now // 21600)}",
                    "severity": "MEDIUM",
                    "category": "doh_bypass",
                    "source": "dns_ai",
                    "target": clean_domain,
                    "reason": (
                        f"Device queried encrypted DoH/Relay bootstrap host ({clean_domain}); "
                        "may bypass local DNS visibility (detect-only, not blocked)."
                    ),
                    "action_taken": "detected",
                    "details": {"query_type": qtype, "detector": "doh_bypass"},
                }
            )
            return alerts

        # Skip benign cloud/CDN/OS/local domains for heuristic anomaly checks
        if is_safe_benign_domain(clean_domain):
            return alerts

        # 2. DNS Tunneling / Data Exfiltration check (high-entropy long subdomains)
        subdomain_labels = labels[:-2] if len(labels) > 2 else []
        longest_sub = max((len(lbl) for lbl in subdomain_labels), default=0)
        sub_joined = "".join(subdomain_labels)
        sub_entropy = shannon_entropy(sub_joined) if sub_joined else 0.0
        if (longest_sub >= 48 and sub_entropy >= 3.85) or (
            len(clean_domain) >= 95 and qtype in {"TXT", "NULL", "CNAME"} and sub_entropy >= 3.7
        ):
            alerts.append(
                {
                    "dedup_key": f"tunnel:{clean_ip}:{reg_domain}:{int(now // 3600)}",
                    "severity": "HIGH",
                    "category": "dns_tunnel",
                    "source": "dns_ai",
                    "target": clean_domain,
                    "reason": (
                        f"Possible DNS tunneling/exfiltration ({len(clean_domain)} chars, "
                        f"entropy {sub_entropy:.2f}, type {qtype}); alert-only."
                    ),
                    "action_taken": "detected",
                    "details": {
                        "query_type": qtype,
                        "entropy": round(sub_entropy, 2),
                        "longest_label": longest_sub,
                        "detector": "dns_tunnel",
                    },
                }
            )

        # 3. DGA (Domain Generation Algorithm) burst detector
        sld = reg_domain.split(".")[0] if "." in reg_domain else reg_domain
        if looks_like_dga_label(sld):
            bucket = self._nx_dga_window[clean_ip]
            if rcode == "NXDOMAIN":
                bucket.append((now, reg_domain))
                # Prune older than 10 minutes
                while bucket and now - bucket[0][0] > 600:
                    bucket.popleft()
                distinct_domains = {dom for _, dom in bucket}
                if len(distinct_domains) >= 4:
                    alerts.append(
                        {
                            "dedup_key": f"dga:{clean_ip}:{int(now // 1800)}",
                            "severity": "HIGH",
                            "category": "dga_burst",
                            "source": "dns_ai",
                            "target": clean_domain,
                            "reason": (
                                f"DGA-like NXDOMAIN burst: {len(distinct_domains)} random high-entropy "
                                "domains queried in 10m (possible malware beacon)."
                            ),
                            "action_taken": "detected",
                            "details": {
                                "distinct_dga_nxdomains": len(distinct_domains),
                                "sample_domains": sorted(distinct_domains)[:5],
                                "entropy": round(shannon_entropy(sld), 2),
                                "detector": "dga_burst",
                            },
                        }
                    )
            elif tld in HIGH_RISK_TLDS and shannon_entropy(sld) >= 4.0:
                alerts.append(
                    {
                        "dedup_key": f"dga-tld:{clean_ip}:{reg_domain}:{int(now // 86400)}",
                        "severity": "MEDIUM",
                        "category": "suspicious_tld",
                        "source": "dns_ai",
                        "target": clean_domain,
                        "reason": (
                            f"Unusual high-entropy domain on high-risk TLD (.{tld}); "
                            "tap to inspect with RDAP/ThreatFox/Gemini."
                        ),
                        "action_taken": "detected",
                        "details": {
                            "tld": tld,
                            "entropy": round(shannon_entropy(sld), 2),
                            "detector": "suspicious_tld",
                        },
                    }
                )

        # 4. C2 Beaconing / Periodic Callback Detector (strict low-jitter periodicity)
        beacon_key = (clean_ip, reg_domain)
        times = self._beacon_window[beacon_key]
        # Avoid duplicate sub-second bursts (e.g., A + AAAA pairs) skewing interval stats
        if not times or (now - times[-1]) >= 10.0:
            times.append(now)
            while times and (now - times[0]) > 7200:
                times.popleft()
            if len(times) >= 8 and (times[-1] - times[0]) >= 900:
                intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
                mean_iv = statistics.mean(intervals)
                if 30.0 <= mean_iv <= 900.0:
                    std_iv = statistics.pstdev(intervals)
                    cv = std_iv / mean_iv if mean_iv > 0 else 1.0
                    if cv <= 0.12:
                        alerts.append(
                            {
                                "dedup_key": f"beacon:{clean_ip}:{reg_domain}:{int(now // 21600)}",
                                "severity": "HIGH",
                                "category": "c2_beacon",
                                "source": "dns_ai",
                                "target": reg_domain,
                                "reason": (
                                    f"Periodic beaconing pattern: {len(times)} callbacks every "
                                    f"~{int(round(mean_iv))}s (jitter {cv * 100:.1f}%); alert-only."
                                ),
                                "action_taken": "detected",
                                "details": {
                                    "callbacks": len(times),
                                    "mean_interval_sec": round(mean_iv, 1),
                                    "jitter_pct": round(cv * 100.0, 2),
                                    "detector": "c2_beacon",
                                },
                            }
                        )

        return alerts
