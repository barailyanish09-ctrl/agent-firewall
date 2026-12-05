"""Centralized environment-driven configuration for Agent Firewall."""

from __future__ import annotations

from dataclasses import dataclass
import os


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, minimum: int) -> int:
    if value is None:
        return default
    try:
        parsed = int(value.strip())
    except ValueError:
        return default
    return max(minimum, parsed)


def _parse_float(value: str | None, default: float, minimum: float, maximum: float) -> float:
    if value is None:
        return default
    try:
        parsed = float(value.strip())
    except ValueError:
        return default
    return min(maximum, max(minimum, parsed))


def _parse_csv(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _is_production() -> bool:
    """Detect common production hosts while allowing explicit local demo mode."""
    app_env = (os.getenv("APP_ENV") or "").strip().lower()
    render = _parse_bool(os.getenv("RENDER"), False)
    return app_env in {"prod", "production"} or render


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime security, storage, and policy settings."""

    api_auth_enabled: bool = False
    api_keys: tuple[str, ...] = ()
    admin_api_key: str = ""
    trusted_proxy_cidrs: tuple[str, ...] = ()
    expose_normalized_text: bool = False
    max_request_bytes: int = 65536
    rate_limit_per_min: int = 120
    rate_limit_max_clients: int = 2048
    retention_days: int = 30
    db_path: str | None = None
    block_threshold: float = 0.70
    flag_threshold: float = 0.30
    log_preview_chars: int = 160


def load_settings() -> Settings:
    """Load settings from environment variables with safe defaults."""
    production = _is_production()
    return Settings(
        api_auth_enabled=_parse_bool(os.getenv("API_AUTH_ENABLED"), production),
        api_keys=_parse_csv(os.getenv("API_KEYS")),
        admin_api_key=(os.getenv("ADMIN_API_KEY") or "").strip(),
        trusted_proxy_cidrs=_parse_csv(os.getenv("TRUSTED_PROXY_CIDRS")),
        expose_normalized_text=_parse_bool(os.getenv("EXPOSE_NORMALIZED_TEXT"), False),
        max_request_bytes=_parse_int(os.getenv("MAX_REQUEST_BYTES"), 65536, minimum=512),
        rate_limit_per_min=_parse_int(os.getenv("RATE_LIMIT_PER_MIN"), 120, minimum=1),
        rate_limit_max_clients=_parse_int(
            os.getenv("RATE_LIMIT_MAX_CLIENTS"), 2048, minimum=1
        ),
        retention_days=_parse_int(os.getenv("RETENTION_DAYS"), 30, minimum=1),
        db_path=os.getenv("FIREWALL_DB_PATH") or None,
        block_threshold=_parse_float(os.getenv("BLOCK_THRESHOLD"), 0.70, 0.1, 1.0),
        flag_threshold=_parse_float(os.getenv("FLAG_THRESHOLD"), 0.30, 0.0, 0.99),
        log_preview_chars=_parse_int(os.getenv("LOG_PREVIEW_CHARS"), 160, minimum=32),
    )
