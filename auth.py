"""API key and admin authentication dependencies."""

from __future__ import annotations

import hmac
from fastapi import HTTPException, Request, status

from config import Settings, load_settings


def _get_settings(request: Request) -> Settings:
    app_settings = getattr(request.app.state, "settings", None)
    if isinstance(app_settings, Settings):
        return app_settings
    return load_settings()


def extract_api_key(request: Request) -> str | None:
    """Extract an API key from X-API-Key or Authorization: Bearer headers."""
    x_api_key = request.headers.get("X-API-Key")
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()

    auth_header = request.headers.get("Authorization")
    if auth_header:
        parts = auth_header.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    return None


def _matches_any(candidate: str, allowed_keys: tuple[str, ...]) -> bool:
    matched = False
    for key in allowed_keys:
        if key and hmac.compare_digest(candidate, key):
            matched = True
    return matched


def require_api_key(request: Request) -> str:
    """Verify caller API key when API_AUTH_ENABLED=true."""
    settings = _get_settings(request)
    if not settings.api_auth_enabled:
        return "anonymous"

    allowed = settings.api_keys
    if settings.admin_api_key:
        allowed = (*allowed, settings.admin_api_key)

    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API authentication is enabled, but no API keys are configured.",
        )

    token = extract_api_key(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not _matches_any(token, allowed):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid API key.",
        )
    return "authenticated"


def require_admin_key(request: Request) -> str:
    """Strictly require ADMIN_API_KEY on administrative and retention endpoints."""
    settings = _get_settings(request)
    if not settings.admin_api_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin API key is not configured.",
        )

    token = extract_api_key(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing admin API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not hmac.compare_digest(token, settings.admin_api_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid admin API key.",
        )
    return "admin"
