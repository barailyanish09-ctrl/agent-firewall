"""Security middleware, request limits, rate limiting, and safe error handlers."""

from __future__ import annotations

from collections import deque
import ipaddress
import logging
import math
import threading
import time
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from config import Settings

logger = logging.getLogger("agent_firewall")

SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"strict-origin-when-cross-origin"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
    (
        b"content-security-policy",
        b"default-src 'self'; "
        b"script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
        b"style-src 'self' 'unsafe-inline'; "
        b"img-src 'self' data:; "
        b"connect-src 'self'; "
        b"frame-ancestors 'none'; "
        b"base-uri 'self'; "
        b"form-action 'self'",
    ),
)


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window in-memory rate limiter keyed by client IP."""

    def __init__(
        self, window_seconds: float = 60.0, max_clients: int = 2048
    ) -> None:
        self.window_seconds = window_seconds
        self.max_clients = max(1, max_clients)
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, client_id: str, limit: int) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) for client_id."""
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._buckets.get(client_id)
            if bucket is None:
                if len(self._buckets) >= self.max_clients:
                    # Only sweep on capacity pressure; normal requests stay O(1).
                    for existing_id, existing_bucket in list(self._buckets.items()):
                        while existing_bucket and existing_bucket[0] <= cutoff:
                            existing_bucket.popleft()
                        if not existing_bucket:
                            del self._buckets[existing_id]
                    if len(self._buckets) >= self.max_clients:
                        # Fail closed rather than allocating unbounded per-IP state.
                        return False, max(1, math.ceil(self.window_seconds))
                bucket = deque()
                self._buckets[client_id] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                oldest = bucket[0]
                retry_after = max(1, math.ceil(self.window_seconds - (now - oldest)))
                return False, retry_after

            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all rate-limit tracking buckets."""
        with self._lock:
            self._buckets.clear()


def _extract_client_ip(scope: Scope, trusted_proxy_cidrs: tuple[str, ...] = ()) -> str:
    """Use forwarding metadata only when the direct peer is a configured proxy."""
    client = scope.get("client")
    peer = str(client[0]) if client and client[0] else "unknown"
    try:
        peer_ip = ipaddress.ip_address(peer)
    except ValueError:
        return peer

    trusted_networks = []
    for cidr in trusted_proxy_cidrs:
        try:
            trusted_networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    if not any(peer_ip in network for network in trusted_networks):
        return peer

    headers = dict(scope.get("headers") or ())
    forwarded = headers.get(b"x-forwarded-for")
    if forwarded:
        chain = [item.strip() for item in forwarded.decode("latin-1").split(",")]
        for address in reversed(chain):
            try:
                candidate = ipaddress.ip_address(address)
            except ValueError:
                break
            if not any(candidate in network for network in trusted_networks):
                return str(candidate)
        if chain:
            try:
                return str(ipaddress.ip_address(chain[0]))
            except ValueError:
                pass
    return peer


class SecurityMiddleware:
    """Pure ASGI middleware enforcing payload size limits, rate limits, and security headers."""

    def __init__(
        self,
        app: ASGIApp,
        settings: Settings,
        rate_limiter: SlidingWindowRateLimiter | None = None,
    ) -> None:
        self.app = app
        self.settings = settings
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw_headers = list(message.get("headers") or ())
                existing_names = {name.lower() for name, _ in raw_headers}
                for hdr_name, hdr_val in SECURITY_HEADERS:
                    if hdr_name not in existing_names:
                        raw_headers.append((hdr_name, hdr_val))
                if path.startswith("/v1/") and b"cache-control" not in existing_names:
                    raw_headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": raw_headers}
            await send(message)

        # 1. Rate limiting on API routes (never block /health probes or static dashboard).
        if path.startswith("/v1/"):
            client_ip = _extract_client_ip(scope, self.settings.trusted_proxy_cidrs)
            allowed, retry_after = self.rate_limiter.check(
                client_ip, self.settings.rate_limit_per_min
            )
            if not allowed:
                response = JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Try again later."},
                    headers={"Retry-After": str(retry_after)},
                )
                await response(scope, receive, send_with_security_headers)
                return

        # 2. Strict Content-Length pre-check.
        max_bytes = self.settings.max_request_bytes
        content_lengths = [
            value for name, value in scope.get("headers", ()) if name.lower() == b"content-length"
        ]
        if content_lengths:
            decoded_lengths = [value.decode("latin-1").strip() for value in content_lengths]
            if len(set(decoded_lengths)) != 1 or not decoded_lengths[0].isdigit():
                response = JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header."},
                )
                await response(scope, receive, send_with_security_headers)
                return
            content_length = int(decoded_lengths[0])
            if content_length > max_bytes:
                response = JSONResponse(
                    status_code=413,
                    content={"detail": f"Request payload exceeds {max_bytes} bytes limit."},
                )
                await response(scope, receive, send_with_security_headers)
                return

        # 3. Buffer & enforce size on streaming/chunked bodies as well.
        body_chunks: list[bytes] = []
        total_bytes = 0
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total_bytes += len(chunk)
            if total_bytes > max_bytes:
                response = JSONResponse(
                    status_code=413,
                    content={"detail": f"Request payload exceeds {max_bytes} bytes limit."},
                )
                await response(scope, receive, send_with_security_headers)
                return
            if chunk:
                body_chunks.append(chunk)
            more_body = bool(message.get("more_body", False))

        buffered_body = b"".join(body_chunks)
        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": buffered_body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send_with_security_headers)


def register_exception_handlers(app: FastAPI) -> None:
    """Register privacy-safe JSON error handlers without exposing stack traces."""

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _: Request, exc: RequestValidationError
    ) -> JSONResponse:
        safe_errors: list[dict[str, Any]] = [
            {
                "loc": err.get("loc"),
                "msg": err.get("msg"),
                "type": err.get("type"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={"detail": "Invalid request payload.", "errors": safe_errors},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        _: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled exception while serving request: %s", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error."},
        )
