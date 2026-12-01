"""FastAPI server for the AI Agent Prompt-Injection Firewall Proxy."""

from __future__ import annotations

from contextlib import asynccontextmanager
import os
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
import uvicorn

from database import get_logs_and_stats, init_db, log_scan
from scanner import Verdict, scan_text


class ScanRequest(BaseModel):
    """Payload submitted for prompt-injection inspection."""

    text: str = Field(..., description="Text or tool output to scan.")
    source: str = Field(
        default="tool_output",
        max_length=100,
        description="Origin label for the scanned content (e.g. tool name).",
    )


class ScanResponse(BaseModel):
    """Inspection verdict, matched rule details, and sanitized text."""

    verdict: Verdict
    risk_score: float
    matched_rule: str
    matched_rules: list[str]
    sanitized_text: str
    latency_ms: float


class StatsSummary(BaseModel):
    """Aggregate firewall metrics across all recorded scans."""

    total_scans: int
    blocked_count: int
    flagged_count: int
    safe_count: int
    avg_latency_ms: float
    max_risk_score: float


class ScanLogEntry(BaseModel):
    """Single persisted scan log entry."""

    id: int
    timestamp: str
    source: str
    input_snippet: str
    risk_score: float
    verdict: Verdict
    matched_rule: str
    latency_ms: float


class LogsResponse(BaseModel):
    """Response model for GET /v1/logs."""

    stats: StatsSummary
    logs: list[ScanLogEntry]


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize SQLite schema on application startup."""
    init_db()
    yield


app = FastAPI(
    title="AI Agent Prompt-Injection Firewall Proxy",
    version="0.1.0",
    description="Step 1 firewall proxy for normalizing, scoring, and logging prompt-injection risks.",
    lifespan=lifespan,
)


STATIC_INDEX_PATH = Path(__file__).resolve().parent / "static" / "index.html"


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    """Serve the single-page Live Visual Security Dashboard."""
    return FileResponse(STATIC_INDEX_PATH)


@app.get("/health")
def health_check() -> dict[str, str]:
    """Lightweight readiness endpoint."""
    return {"status": "ok"}


@app.post("/v1/scan", response_model=ScanResponse)
def scan_endpoint(payload: ScanRequest) -> ScanResponse:
    """Scan incoming text or tool output and log the result to SQLite."""
    result = scan_text(payload.text)
    log_scan(
        input_text=payload.text,
        risk_score=result.risk_score,
        verdict=result.verdict,
        matched_rule=result.matched_rule,
        latency_ms=result.latency_ms,
        source=payload.source,
    )
    return ScanResponse(
        verdict=result.verdict,
        risk_score=result.risk_score,
        matched_rule=result.matched_rule,
        matched_rules=result.matched_rules,
        sanitized_text=result.sanitized_text,
        latency_ms=result.latency_ms,
    )


@app.get("/v1/logs", response_model=LogsResponse)
def logs_endpoint(
    limit: int = Query(default=50, ge=1, le=500),
    verdict: Literal["BLOCKED", "FLAGGED", "SAFE"] | None = Query(default=None),
) -> LogsResponse:
    """Return aggregate statistics and recent scan logs."""
    data = get_logs_and_stats(limit=limit, verdict=verdict)
    return LogsResponse(**data)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=False)
