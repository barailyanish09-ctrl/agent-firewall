"""Exceptions raised by the Agent Firewall Python SDK."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import ScanDecision


class FirewallSDKError(Exception):
    """Base exception for all Agent Firewall SDK errors."""


class FirewallAuthenticationError(FirewallSDKError):
    """Raised when the firewall rejects missing or invalid API credentials (401/403)."""


class FirewallPayloadTooLargeError(FirewallSDKError):
    """Raised when the submitted payload exceeds MAX_REQUEST_BYTES (413)."""


class FirewallRateLimitError(FirewallSDKError):
    """Raised when the caller exceeds RATE_LIMIT_PER_MIN (429)."""

    def __init__(self, message: str, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class FirewallTransportError(FirewallSDKError):
    """Raised on network failures, timeouts, or unexpected 5xx server responses."""


class PromptInjectionBlockedError(FirewallSDKError):
    """Raised by policy helpers when content is blocked (or flagged under strict mode)."""

    def __init__(self, message: str, decision: ScanDecision) -> None:
        super().__init__(message)
        self.decision = decision
