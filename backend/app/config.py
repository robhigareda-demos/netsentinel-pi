"""Application configuration with environment bindings and Gemini model guards."""

from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

LEGACY_GEMINI_RE = re.compile(
    r"^(?:gemini-(?:1\.0|1\.5|2\.0|2\.5|3\.0|3\.1-pro|pro|pro-vision)|.*-bison)",
    re.IGNORECASE,
)


def validate_gemini_model_id(model_id: str) -> str:
    """Block legacy or deprecated Gemini models (1.0 through 3.1-pro)."""
    cleaned = model_id.strip()
    if not cleaned:
        raise ValueError("GEMINI_MODEL_ID cannot be empty.")
    if LEGACY_GEMINI_RE.match(cleaned):
        raise ValueError(
            f"Unsupported legacy Gemini model '{cleaned}'. "
            "Use a current-generation model such as 'gemini-3.8-flash' or 'gemini-4-carbon'."
        )
    return cleaned


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1, maximum: int = 65535) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    val = int(raw.strip())
    return max(minimum, min(maximum, val))


@dataclass(frozen=True)
class Settings:
    host: str = field(default_factory=lambda: os.getenv("NETSENTINEL_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _env_int("NETSENTINEL_PORT", 8080))
    api_token: str = field(
        default_factory=lambda: os.getenv("NETSENTINEL_API_TOKEN", "").strip()
        or secrets.token_hex(32)
    )
    db_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("NETSENTINEL_DB_PATH", str(Path.cwd() / "netsentinel.db"))
        )
    )
    adguard_url: str = field(
        default_factory=lambda: os.getenv("ADGUARD_URL", "http://127.0.0.1:3000").rstrip("/")
    )
    adguard_username: str = field(
        default_factory=lambda: os.getenv("ADGUARD_USERNAME", "netsentinel")
    )
    adguard_password: str = field(
        default_factory=lambda: os.getenv("ADGUARD_PASSWORD", "")
    )
    canary_enabled: bool = field(
        default_factory=lambda: _env_bool("NETSENTINEL_CANARY_ENABLED", True)
    )
    canary_bind: str = field(
        default_factory=lambda: os.getenv("NETSENTINEL_CANARY_BIND", "0.0.0.0")
    )
    canary_ssh_port: int = field(
        default_factory=lambda: _env_int("NETSENTINEL_CANARY_SSH_PORT", 2222)
    )
    canary_telnet_port: int = field(
        default_factory=lambda: _env_int("NETSENTINEL_CANARY_TELNET_PORT", 2323)
    )
    canary_http_port: int = field(
        default_factory=lambda: _env_int("NETSENTINEL_CANARY_HTTP_PORT", 8088)
    )
    canary_smb_port: int = field(
        default_factory=lambda: _env_int("NETSENTINEL_CANARY_SMB_PORT", 4450)
    )
    dns_poll_seconds: int = field(
        default_factory=lambda: _env_int("NETSENTINEL_DNS_POLL_SECONDS", 5, minimum=2, maximum=300)
    )
    arp_poll_seconds: int = field(
        default_factory=lambda: _env_int("NETSENTINEL_ARP_POLL_SECONDS", 15, minimum=5, maximum=600)
    )
    gemini_api_key: str = field(
        default_factory=lambda: os.getenv("GEMINI_API_KEY", "").strip()
    )
    gemini_model_id: str = field(
        default_factory=lambda: validate_gemini_model_id(
            os.getenv("GEMINI_MODEL_ID", "gemini-3.8-flash")
        )
    )
    abuseipdb_api_key: str = field(
        default_factory=lambda: os.getenv("ABUSEIPDB_API_KEY", "").strip()
    )
    frontend_dist: Path = field(
        default_factory=lambda: Path(
            os.getenv(
                "NETSENTINEL_FRONTEND_DIST",
                str(Path(__file__).resolve().parents[2] / "frontend" / "dist"),
            )
        )
    )


def load_settings() -> Settings:
    return Settings()
