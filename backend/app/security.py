"""Security primitives: authentication, input validation, and SSRF protection."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from typing import Optional

from fastapi import Cookie, Header, HTTPException, Request, status

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
SESSION_COOKIE_NAME = "netsentinel_session"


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
