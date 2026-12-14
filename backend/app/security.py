"""Security primitives: authentication, input validation, and SSRF protection."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import threading
import time
from typing import Any, Optional

from fastapi import Cookie, Header, HTTPException, Request, status

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
SESSION_COOKIE_NAME = "netsentinel_session"
ADMIN_COOKIE_NAME = "netsentinel_admin_session"


def derive_session_token(api_token: str) -> str:
    """Derive a deterministic kiosk session token using HMAC-SHA256."""
    return hmac.new(
        api_token.encode("utf-8"),
        b"netsentinel-kiosk-session-v1",
        hashlib.sha256,
    ).hexdigest()


def is_loopback_client(request: Request) -> bool:
    client = request.client
    if client is None or not client.host:
        return False
    try:
        addr = ipaddress.ip_address(client.host)
        return addr.is_loopback
    except ValueError:
        return client.host in {"localhost", "127.0.0.1", "::1"}


def verify_api_auth(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    netsentinel_session: Optional[str] = Cookie(default=None),
) -> None:
    """
    Authenticate mutating or privileged requests via either:
      1. `Authorization: Bearer <NETSENTINEL_API_TOKEN>`, or
      2. HttpOnly SameSite=Strict kiosk session cookie issued to loopback clients.
    """
    api_token: str = request.app.state.settings.api_token
    expected_session = derive_session_token(api_token)

    if authorization and authorization.startswith("Bearer "):
        provided = authorization[7:].strip()
        if provided and hmac.compare_digest(provided, api_token):
            return

    if netsentinel_session and hmac.compare_digest(netsentinel_session, expected_session):
        return

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
    )


def create_admin_session_token(api_token: str, ttl_seconds: int = 1800) -> str:
    """Create a time-bounded HMAC-SHA256 admin session token (`<exp>.<sig>`)."""
    expires_at = int(time.time()) + max(60, ttl_seconds)
    msg = f"netsentinel-admin-session-v1:{expires_at}".encode("utf-8")
    sig = hmac.new(api_token.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"{expires_at}.{sig}"


def verify_admin_session_token(cookie_val: Optional[str], api_token: str) -> bool:
    """Verify HMAC signature and expiration of an admin session cookie."""
    if not cookie_val or "." not in cookie_val:
        return False
    exp_str, provided_sig = cookie_val.split(".", 1)
    try:
        expires_at = int(exp_str)
    except ValueError:
        return False
    if int(time.time()) > expires_at:
        return False
    msg = f"netsentinel-admin-session-v1:{expires_at}".encode("utf-8")
    expected_sig = hmac.new(api_token.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided_sig, expected_sig)


def verify_admin_credential(provided: str, *, api_token: str, admin_pin: str) -> bool:
    """Constant-time verification against either NETSENTINEL_API_TOKEN or configured NETSENTINEL_ADMIN_PIN."""
    clean = provided.strip()
    if not clean:
        return False
    if api_token and hmac.compare_digest(clean, api_token):
        return True
    clean_pin = admin_pin.strip()
    if len(clean_pin) >= 4 and hmac.compare_digest(clean, clean_pin):
        return True
    return False


def verify_admin_auth(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    netsentinel_admin_session: Optional[str] = Cookie(default=None),
) -> None:
    """
    Step-up Zero-Trust authentication strictly for `/api/admin/*` routes.
    Rejects the standard kiosk cookie; requires either Bearer API token or explicit admin login cookie.
    """
    api_token: str = request.app.state.settings.api_token

    if authorization and authorization.startswith("Bearer "):
        provided = authorization[7:].strip()
        if provided and hmac.compare_digest(provided, api_token):
            return

    if verify_admin_session_token(netsentinel_admin_session, api_token):
        return

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Admin authentication required.",
    )


def is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def verify_read_access(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    netsentinel_session: Optional[str] = Cookie(default=None),
    netsentinel_admin_session: Optional[str] = Cookie(default=None),
) -> None:
    """
    Allow seamless local kiosk reads when bound to loopback or called from loopback;
    require Bearer token or signed session cookie whenever exposed on a non-loopback interface.
    """
    cfg = request.app.state.settings
    if is_loopback_host(cfg.host) or is_loopback_client(request):
        return
    api_token: str = cfg.api_token
    if authorization and authorization.startswith("Bearer "):
        provided = authorization[7:].strip()
        if provided and hmac.compare_digest(provided, api_token):
            return
    if netsentinel_session and hmac.compare_digest(
        netsentinel_session, derive_session_token(api_token)
    ):
        return
    if verify_admin_session_token(netsentinel_admin_session, api_token):
        return
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required for remote LAN access.",
    )


class AdminRateLimiter:
    """Brute-force protection for Admin login: 5 failed attempts triggers a 15-minute lockout."""

    def __init__(self, max_attempts: int = 5, lockout_seconds: int = 900, max_entries: int = 1024) -> None:
        self._max_attempts = max_attempts
        self._lockout_seconds = lockout_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}
        self._locked_until: dict[str, float] = {}

    def _evict_if_needed(self, now: float) -> None:
        if len(self._failures) > self._max_entries:
            expired = [k for k, v in self._failures.items() if not v or (now - v[-1]) > self._lockout_seconds]
            for k in expired:
                self._failures.pop(k, None)
            if len(self._failures) > self._max_entries:
                self._failures.pop(next(iter(self._failures)), None)
        if len(self._locked_until) > self._max_entries:
            expired = [k for k, until in self._locked_until.items() if until <= now]
            for k in expired:
                self._locked_until.pop(k, None)

    def check_locked(self, client_key: str) -> int:
        """Return remaining lockout seconds (0 if not locked)."""
        now = time.time()
        with self._lock:
            until = self._locked_until.get(client_key, 0.0)
            if until > now:
                return int(until - now) + 1
            if until:
                self._locked_until.pop(client_key, None)
            return 0

    def record_failure(self, client_key: str) -> int:
        """Record a failed attempt and return remaining attempts before lockout."""
        now = time.time()
        window_start = now - self._lockout_seconds
        with self._lock:
            self._evict_if_needed(now)
            recent = [t for t in self._failures.get(client_key, []) if t >= window_start]
            recent.append(now)
            self._failures[client_key] = recent
            if len(recent) >= self._max_attempts:
                self._locked_until[client_key] = now + self._lockout_seconds
                self._failures.pop(client_key, None)
                return 0
            return max(0, self._max_attempts - len(recent))

    def record_success(self, client_key: str) -> None:
        with self._lock:
            self._failures.pop(client_key, None)
            self._locked_until.pop(client_key, None)


def mask_secret_fingerprint(secret: str) -> dict[str, Any]:
    """Return safe redacted metadata for a configured secret (never reveals raw secret)."""
    cleaned = secret.strip().strip('"').strip("'")
    if not cleaned:
        return {"configured": False, "preview": "NOT SET", "length": 0}
    prefix = cleaned[:6] if len(cleaned) >= 10 else cleaned[:2]
    return {"configured": True, "preview": f"{prefix}***", "length": len(cleaned)}


def validate_domain(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(cleaned):
        raise ValueError(f"Invalid domain name: '{domain}'")
    return cleaned


def validate_ip(ip_str: str) -> str:
    cleaned = ip_str.strip()
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{ip_str}'") from exc
    return str(addr)


def validate_mac(mac_str: str) -> str:
    cleaned = mac_str.strip().lower().replace("-", ":")
    if not MAC_RE.match(cleaned):
        raise ValueError(f"Invalid MAC address: '{mac_str}'")
    return cleaned


def is_public_ip(ip_str: str) -> bool:
    """Return True only for globally routable IPs (blocks RFC1918, loopback, link-local, metadata)."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return addr.is_global and not (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )
    except ValueError:
        return False


def sanitize_text(value: str, max_length: int = 240) -> str:
    """Strip control characters and bound string length for safe UI display and storage."""
    cleaned = "".join(ch if (32 <= ord(ch) <= 126) else " " for ch in value)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_length]
