"""FastAPI server for the AI Agent Prompt-Injection Firewall Proxy."""

from __future__ import annotations

from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
import uvicorn

from auth import require_admin_key, require_api_key
from config import Settings, load_settings
from database import ScanRepository
from middleware import (
    SecurityMiddleware,
    SlidingWindowRateLimiter,
    register_exception_handlers,
)
from policy import PolicyConfig, evaluate_and_enforce
from scanner import RecommendedAction, Verdict

STATIC_INDEX_PATH = Path(__file__).resolve().parent / "static" / "index.html"


class ScanRequest(BaseModel):
    """Payload submitted for prompt-injection inspection."""

    text: str = Field(..., description="Text or tool output to scan.")
    source: str = Field(
        default="tool_output",
        max_length=100,
        description="Origin channel for the scanned content (e.g. email, webpage, tool_output).",
    )


class ScanResponse(BaseModel):
    """Inspection verdict, policy enforcement details, and sanitized text."""

    verdict: Verdict
    risk_score: float
    matched_rule: str
    matched_rules: list[str]
    sanitized_text: str
    latency_ms: float
    # Additive Milestone 2 & 3 fields
    decision: Verdict
    score_type: str = "heuristic"
    risk_category: str = "none"
    explanation: str = ""
    source: str = "tool_output"
    channel: str = "tool_output"
    recommended_action: RecommendedAction = "ALLOW"
    normalized_text: str | None = None
    trust_tier: str = "untrusted_data"
    can_promote_to_system_prompt: bool = False
    safe_to_execute_tools: bool = True


class StatsSummary(BaseModel):
    """Aggregate firewall metrics across all recorded scans."""

    total_scans: int
    blocked_count: int
    flagged_count: int
    safe_count: int
    avg_latency_ms: float
    max_risk_score: float
    category_counts: dict[str, int] = Field(default_factory=dict)


class ScanLogEntry(BaseModel):
    """Single privacy-minimized persisted scan log entry."""

    id: int
    timestamp: str
    source: str
    input_snippet: str
    content_hash: str = ""
    content_length: int = 0
    risk_score: float
    verdict: Verdict
    risk_category: str = "none"
    matched_rule: str
    matched_rules: list[str] = Field(default_factory=list)
    latency_ms: float


class LogsResponse(BaseModel):
    """Response model for GET /v1/logs."""

    stats: StatsSummary
    logs: list[ScanLogEntry]


class RetentionResponse(BaseModel):
    """Response model for POST /v1/admin/retention."""

    deleted_count: int
    retention_days: int


class AnalyticsResponse(BaseModel):
    """Real database-backed security analytics and optional benchmark summary."""

    summary: dict[str, Any]
    by_decision: dict[str, int]
    by_category: dict[str, int]
    by_channel: dict[str, int]
    latency_buckets: dict[str, int]
    benchmark_summary: dict[str, Any] | None = None


BENCHMARK_RESULTS_PATH = Path(__file__).resolve().parent / "benchmarks" / "results.json"


def _load_benchmark_summary() -> dict[str, Any] | None:
    if not BENCHMARK_RESULTS_PATH.exists():
        return None
    try:
        data = json.loads(BENCHMARK_RESULTS_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure the FastAPI application with security middleware."""
    cfg = settings or load_settings()
    repo = ScanRepository(cfg.db_path)
    rate_limiter = SlidingWindowRateLimiter(max_clients=cfg.rate_limit_max_clients)

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        repo.init()
        application.state.repo = repo
        yield

    application = FastAPI(
        title="AI Agent Prompt-Injection Firewall Proxy",
        version="1.0.0",
        description="Security inspection proxy for normalizing, scoring, enforcing, and logging prompt-injection risks.",
        lifespan=lifespan,
    )
    application.state.settings = cfg
    application.state.repo = repo
    application.state.rate_limiter = rate_limiter

    register_exception_handlers(application)
    application.add_middleware(
        SecurityMiddleware,
        settings=cfg,
        rate_limiter=rate_limiter,
    )

    @application.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        """Serve the single-page Live Visual Security Dashboard."""
        return FileResponse(STATIC_INDEX_PATH)

    @application.get("/health")
    def health_check() -> dict[str, str]:
        """Lightweight readiness endpoint."""
        return {"status": "ok"}

    @application.post(
        "/v1/scan",
        response_model=ScanResponse,
        dependencies=[Depends(require_api_key)],
    )
    def scan_endpoint(payload: ScanRequest) -> ScanResponse:
        """Scan incoming text or tool output through policy enforcement and log to SQLite."""
        policy_cfg = PolicyConfig.from_settings(cfg)
        enforced = evaluate_and_enforce(
            text=payload.text,
            source=payload.source,
            policy=policy_cfg,
        )
        repo.record_scan(
            input_text=payload.text,
            risk_score=enforced.risk_score,
            verdict=enforced.decision,
            matched_rule=enforced.matched_rule,
            latency_ms=enforced.latency_ms,
            source=payload.source,
            sanitized_text=enforced.sanitized_text,
            risk_category=enforced.risk_category,
            matched_rules=enforced.matched_rules,
            preview_chars=cfg.log_preview_chars,
        )
        return ScanResponse(
            verdict=enforced.decision,
            risk_score=enforced.risk_score,
            matched_rule=enforced.matched_rule,
            matched_rules=enforced.matched_rules,
            sanitized_text=enforced.sanitized_text,
            latency_ms=enforced.latency_ms,
            decision=enforced.decision,
            score_type=enforced.score_type,
            risk_category=enforced.risk_category,
            explanation=enforced.explanation,
            source=enforced.source,
            channel=enforced.channel,
            recommended_action=enforced.recommended_action,
            normalized_text=(
                enforced.normalized_text if cfg.expose_normalized_text else None
            ),
            trust_tier=enforced.trust_tier,
            can_promote_to_system_prompt=enforced.can_promote_to_system_prompt,
            safe_to_execute_tools=enforced.safe_to_execute_tools,
        )

    @application.get(
        "/v1/logs",
        response_model=LogsResponse,
        dependencies=[Depends(require_api_key)],
    )
    def logs_endpoint(
        limit: int = Query(default=50, ge=1, le=500),
        verdict: Literal["BLOCKED", "FLAGGED", "SAFE"] | None = Query(default=None),
        category: str | None = Query(default=None, max_length=64),
        search: str | None = Query(default=None, max_length=100),
    ) -> LogsResponse:
        """Return aggregate statistics and recent scan logs."""
        data = repo.query_logs_and_stats(
            limit=limit,
            verdict=verdict,
            category=category,
            search=search,
        )
        return LogsResponse(**data)

    @application.get(
        "/v1/analytics",
        response_model=AnalyticsResponse,
        dependencies=[Depends(require_api_key)],
    )
    def analytics_endpoint() -> AnalyticsResponse:
        """Return analytics derived strictly from persisted SQLite logs and real benchmark files."""
        analytics = repo.query_analytics()
        return AnalyticsResponse(
            **analytics,
            benchmark_summary=_load_benchmark_summary(),
        )

    @application.post(
        "/v1/admin/retention",
        response_model=RetentionResponse,
        dependencies=[Depends(require_admin_key)],
    )
    def run_retention_cleanup(
        days: int | None = Query(default=None, ge=1, le=3650),
    ) -> RetentionResponse:
        """Delete audit records older than RETENTION_DAYS (admin key required)."""
        retention_days = days if days is not None else cfg.retention_days
        deleted = repo.purge_expired(retention_days=retention_days)
        return RetentionResponse(deleted_count=deleted, retention_days=retention_days)

    return application


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=False)
