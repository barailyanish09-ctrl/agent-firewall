"""Synchronous and asynchronous HTTP clients for Agent Firewall."""

from __future__ import annotations

import httpx

from .exceptions import (
    FirewallAuthenticationError,
    FirewallPayloadTooLargeError,
    FirewallRateLimitError,
    FirewallSDKError,
    FirewallTransportError,
    PromptInjectionBlockedError,
)
from .models import LogsResponse, ScanDecision, ScanRequest, Verdict


def _build_headers(api_key: str | None) -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    return headers


def _raise_for_http_status(response: httpx.Response) -> None:
    if response.status_code < 400:
        return

    detail = ""
    try:
        payload = response.json()
        if isinstance(payload, dict):
            detail = str(payload.get("detail") or "")
    except ValueError:
        detail = response.text

    msg = detail or f"Firewall API returned HTTP {response.status_code}"
    if response.status_code in (401, 403):
        raise FirewallAuthenticationError(msg)
    if response.status_code == 413:
        raise FirewallPayloadTooLargeError(msg)
    if response.status_code == 429:
        retry_raw = response.headers.get("retry-after")
        retry_after = int(retry_raw) if retry_raw and retry_raw.isdigit() else None
        raise FirewallRateLimitError(msg, retry_after=retry_after)
    if response.status_code >= 500:
        raise FirewallTransportError(msg)
    raise FirewallSDKError(msg)


def enforce_decision(
    decision: ScanDecision,
    *,
    block_on_flag: bool = False,
) -> ScanDecision:
    """Enforce a firewall ScanDecision, raising PromptInjectionBlockedError on BLOCKED."""
    if decision.is_blocked or (block_on_flag and decision.is_flagged):
        raise PromptInjectionBlockedError(
            f"Firewall {decision.effective_decision} content "
            f"(rule={decision.matched_rule}, score={decision.risk_score:.2f}).",
            decision=decision,
        )
    return decision


class FirewallClient:
    """Synchronous client for the AI Agent Prompt-Injection Firewall Proxy."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        api_key: str | None = None,
        timeout: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self._owns_client = client is None
        self._client = client or httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            headers=_build_headers(api_key),
        )

    def __enter__(self) -> FirewallClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def health(self) -> dict[str, str]:
        try:
            resp = self._client.get("/health", headers=_build_headers(self.api_key))
        except httpx.HTTPError as exc:
            raise FirewallTransportError(f"Health check failed: {exc}") from exc
        _raise_for_http_status(resp)
        return dict(resp.json())

    def scan(self, text: str, *, source: str = "tool_output") -> ScanDecision:
        """Scan untrusted text or tool output via POST /v1/scan."""
        payload = ScanRequest(text=text, source=source).model_dump()
        try:
            resp = self._client.post(
                "/v1/scan",
                json=payload,
                headers=_build_headers(self.api_key),
            )
        except httpx.HTTPError as exc:
            raise FirewallTransportError(f"Scan request failed: {exc}") from exc
        _raise_for_http_status(resp)
        return ScanDecision.model_validate(resp.json())

    def enforce(
        self,
        text: str,
        *,
        source: str = "tool_output",
        block_on_flag: bool = False,
    ) -> ScanDecision:
        """Scan content and raise PromptInjectionBlockedError if blocked."""
        decision = self.scan(text, source=source)
        return enforce_decision(decision, block_on_flag=block_on_flag)

    def get_logs(
        self,
        *,
        limit: int = 50,
        verdict: Verdict | None = None,
    ) -> LogsResponse:
        """Retrieve aggregate telemetry and recent threat logs via GET /v1/logs."""
        params: dict[str, str | int] = {"limit": limit}
        if verdict is not None:
            params["verdict"] = verdict
        try:
            resp = self._client.get(
                "/v1/logs",
                params=params,
                headers=_build_headers(self.api_key),
            )
        except httpx.HTTPError as exc:
            raise FirewallTransportError(f"Logs request failed: {exc}") from exc
        _raise_for_http_status(resp)
        return LogsResponse.model_validate(resp.json())


class AsyncFirewallClient:
    """Asynchronous client for the AI Agent Prompt-Injection Firewall Proxy."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        api_key: str | None = None,
        timeout: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            base_url=self.base_url,
            timeout=timeout,
            headers=_build_headers(api_key),
        )

    async def __aenter__(self) -> AsyncFirewallClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def health(self) -> dict[str, str]:
        try:
            resp = await self._client.get("/health", headers=_build_headers(self.api_key))
        except httpx.HTTPError as exc:
            raise FirewallTransportError(f"Health check failed: {exc}") from exc
        _raise_for_http_status(resp)
        return dict(resp.json())

    async def scan(self, text: str, *, source: str = "tool_output") -> ScanDecision:
        """Asynchronously scan untrusted text or tool output via POST /v1/scan."""
        payload = ScanRequest(text=text, source=source).model_dump()
        try:
            resp = await self._client.post(
                "/v1/scan",
                json=payload,
                headers=_build_headers(self.api_key),
            )
        except httpx.HTTPError as exc:
            raise FirewallTransportError(f"Scan request failed: {exc}") from exc
        _raise_for_http_status(resp)
        return ScanDecision.model_validate(resp.json())

    async def enforce(
        self,
        text: str,
        *,
        source: str = "tool_output",
        block_on_flag: bool = False,
    ) -> ScanDecision:
        """Asynchronously scan content and raise PromptInjectionBlockedError if blocked."""
        decision = await self.scan(text, source=source)
        return enforce_decision(decision, block_on_flag=block_on_flag)

    async def get_logs(
        self,
        *,
        limit: int = 50,
        verdict: Verdict | None = None,
    ) -> LogsResponse:
        """Asynchronously retrieve telemetry and recent logs via GET /v1/logs."""
        params: dict[str, str | int] = {"limit": limit}
        if verdict is not None:
            params["verdict"] = verdict
        try:
            resp = await self._client.get(
                "/v1/logs",
                params=params,
                headers=_build_headers(self.api_key),
            )
        except httpx.HTTPError as exc:
            raise FirewallTransportError(f"Logs request failed: {exc}") from exc
        _raise_for_http_status(resp)
        return LogsResponse.model_validate(resp.json())
