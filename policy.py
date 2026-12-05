"""Policy enforcement, channel-aware rules, and span-accurate sanitization.

Guarantees separation between heuristic risk detection (scanner.py) and policy
enforcement decisions (SAFE, FLAGGED, BLOCKED). External content—even after
sanitization—is never promoted to trusted system instructions.
"""

from __future__ import annotations

from dataclasses import dataclass
import logging
from typing import Callable, Literal

from config import Settings
from normalizer import normalize_input
from scanner import MatchedSpan, RecommendedAction, ScanResult, Verdict, scan_text

logger = logging.getLogger("agent_firewall.policy")

TrustTier = Literal["untrusted_data", "user_data"]


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    """Configurable thresholds and channel-aware enforcement options."""

    block_threshold: float = 0.70
    flag_threshold: float = 0.30
    untrusted_block_threshold: float = 0.65
    untrusted_flag_threshold: float = 0.30
    redact_on_flag: bool = False
    fail_safe_verdict: Verdict = "BLOCKED"

    @classmethod
    def from_settings(cls, settings: Settings) -> PolicyConfig:
        return cls(
            block_threshold=settings.block_threshold,
            flag_threshold=settings.flag_threshold,
            untrusted_block_threshold=min(settings.block_threshold, 0.65),
            untrusted_flag_threshold=settings.flag_threshold,
        )


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Final policy decision with distinct original/sanitized text and trust boundaries."""

    decision: Verdict
    risk_score: float
    score_type: str
    risk_category: str
    matched_rule: str
    matched_rules: list[str]
    original_text: str
    normalized_text: str
    sanitized_text: str
    explanation: str
    source: str
    channel: str
    recommended_action: RecommendedAction
    latency_ms: float
    trust_tier: TrustTier = "untrusted_data"
    can_promote_to_system_prompt: bool = False
    safe_to_execute_tools: bool = False
    requires_human_review: bool = False
    quarantined: bool = False
    fail_safe_triggered: bool = False


_UNTRUSTED_CHANNELS = frozenset({"email", "webpage", "tool_output", "external"})


def _redact_spans(original_text: str, spans: tuple[MatchedSpan, ...]) -> str:
    """Perform span-accurate redaction using original input offsets."""
    valid = sorted(
        (s for s in spans if s.orig_end > s.orig_start),
        key=lambda s: (s.orig_start, -s.orig_end),
    )
    if not valid:
        return normalize_input(original_text).normalized_text

    merged: list[MatchedSpan] = []
    for span in valid:
        if not merged or span.orig_start >= merged[-1].orig_end:
            merged.append(span)
        else:
            prev = merged[-1]
            chosen_rule = span.rule_id if span.weight > prev.weight else prev.rule_id
            chosen_cat = span.category if span.weight > prev.weight else prev.category
            chosen_w = max(prev.weight, span.weight)
            end = max(prev.orig_end, span.orig_end)
            merged[-1] = MatchedSpan(
                rule_id=chosen_rule,
                category=chosen_cat,
                weight=chosen_w,
                orig_start=prev.orig_start,
                orig_end=end,
                matched_text=original_text[prev.orig_start:end],
            )

    pieces: list[str] = []
    cursor = 0
    for span in merged:
        if span.orig_start > cursor:
            pieces.append(normalize_input(original_text[cursor:span.orig_start]).normalized_text)
        pieces.append(f"[REDACTED:{span.rule_id}]")
        cursor = span.orig_end
    if cursor < len(original_text):
        pieces.append(normalize_input(original_text[cursor:]).normalized_text)
    return "".join(pieces)


def apply_policy(
    original_text: str,
    detection: ScanResult,
    policy: PolicyConfig | None = None,
) -> PolicyDecision:
    """Apply threshold and channel-aware rules to a detection result."""
    cfg = policy or PolicyConfig()
    is_untrusted = detection.channel in _UNTRUSTED_CHANNELS
    block_th = cfg.untrusted_block_threshold if is_untrusted else cfg.block_threshold
    flag_th = cfg.untrusted_flag_threshold if is_untrusted else cfg.flag_threshold

    score = detection.risk_score
    if score >= block_th:
        decision: Verdict = "BLOCKED"
        action: RecommendedAction = "BLOCK"
    elif score >= flag_th:
        decision = "FLAGGED"
        action = "REVIEW"
    else:
        decision = "SAFE"
        action = "ALLOW"

    # Never promote external or sanitized data to trusted system instructions.
    trust_tier: TrustTier = "untrusted_data" if is_untrusted else "user_data"

    if decision == "BLOCKED":
        if detection.matched_spans:
            sanitized = _redact_spans(original_text, detection.matched_spans)
        elif "spaced_letters" in detection.obfuscation_flags:
            sanitized = "[REDACTED:obfuscated_injection]"
        else:
            sanitized = detection.normalized_text
    elif decision == "FLAGGED" and cfg.redact_on_flag and detection.matched_spans:
        sanitized = _redact_spans(original_text, detection.matched_spans)
    else:
        sanitized = detection.normalized_text

    return PolicyDecision(
        decision=decision,
        risk_score=score,
        score_type=detection.score_type,
        risk_category=detection.risk_category,
        matched_rule=detection.matched_rule,
        matched_rules=list(detection.matched_rules),
        original_text=original_text,
        normalized_text=detection.normalized_text,
        sanitized_text=sanitized,
        explanation=detection.explanation,
        source=detection.source,
        channel=detection.channel,
        recommended_action=action,
        latency_ms=detection.latency_ms,
        trust_tier=trust_tier,
        can_promote_to_system_prompt=False,
        safe_to_execute_tools=(decision == "SAFE"),
        requires_human_review=(decision == "FLAGGED"),
        quarantined=(decision == "BLOCKED"),
        fail_safe_triggered=False,
    )


def evaluate_and_enforce(
    text: str,
    source: str = "tool_output",
    policy: PolicyConfig | None = None,
    detector: Callable[[str, str], ScanResult] = scan_text,
) -> PolicyDecision:
    """Run detection and policy enforcement with fail-safe error handling."""
    cfg = policy or PolicyConfig()
    try:
        detection = detector(text, source)
        return apply_policy(text, detection, policy=cfg)
    except Exception as exc:
        logger.exception("Detection/policy pipeline failed; triggering fail-safe: %s", type(exc).__name__)
        return PolicyDecision(
            decision=cfg.fail_safe_verdict,
            risk_score=1.0,
            score_type="heuristic",
            risk_category="policy_fail_safe",
            matched_rule="policy_fail_safe_error",
            matched_rules=["policy_fail_safe_error"],
            original_text=text,
            normalized_text="",
            sanitized_text="[BLOCKED: inspection error — content quarantined]",
            explanation="Inspection pipeline failed; fail-safe policy blocked content.",
            source=source,
            channel="external",
            recommended_action="BLOCK",
            latency_ms=0.0,
            trust_tier="untrusted_data",
            can_promote_to_system_prompt=False,
            safe_to_execute_tools=False,
            requires_human_review=False,
            quarantined=True,
            fail_safe_triggered=True,
        )
