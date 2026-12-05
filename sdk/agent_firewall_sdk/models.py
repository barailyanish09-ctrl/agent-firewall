"""Typed models for the Agent Firewall Python SDK."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Verdict = Literal["BLOCKED", "FLAGGED", "SAFE"]
RecommendedAction = Literal["ALLOW", "REVIEW", "BLOCK"]


class ScanRequest(BaseModel):
    """Request payload sent to POST /v1/scan."""

    text: str
    source: str = "tool_output"


class ScanDecision(BaseModel):
    """Typed inspection and policy enforcement response from POST /v1/scan."""

    verdict: Verdict
    risk_score: float
    matched_rule: str
    matched_rules: list[str] = Field(default_factory=list)
    sanitized_text: str
    latency_ms: float
    decision: Verdict | None = None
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

    @property
    def effective_decision(self) -> Verdict:
        return self.decision or self.verdict

    @property
    def is_blocked(self) -> bool:
        return self.effective_decision == "BLOCKED"

    @property
    def is_flagged(self) -> bool:
        return self.effective_decision == "FLAGGED"

    @property
    def is_safe(self) -> bool:
        return self.effective_decision == "SAFE"


class StatsSummary(BaseModel):
    """Aggregate firewall telemetry returned by GET /v1/logs."""

    total_scans: int
    blocked_count: int
    flagged_count: int
    safe_count: int
    avg_latency_ms: float
    max_risk_score: float
    category_counts: dict[str, int] = Field(default_factory=dict)


class ScanLogEntry(BaseModel):
    """Single privacy-minimized audit entry from GET /v1/logs."""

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
    """Typed response from GET /v1/logs."""

    stats: StatsSummary
    logs: list[ScanLogEntry]
