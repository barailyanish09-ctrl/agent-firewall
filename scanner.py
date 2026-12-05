"""Layered prompt-injection detection engine with explainable heuristic scoring.

Note: Risk scores emitted by this module are deterministic heuristic scores in
the range [0.00, 1.00] derived from rule weights and obfuscation telemetry.
They are NOT calibrated probabilities.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import time
from typing import Literal

from context_analyzer import ContextAssessment, analyze_context
from normalizer import NormalizedText, normalize_input

Verdict = Literal["BLOCKED", "FLAGGED", "SAFE"]
RecommendedAction = Literal["ALLOW", "REVIEW", "BLOCK"]


@dataclass(frozen=True, slots=True)
class DetectionRule:
    """Single compiled detection rule with category and heuristic weight."""

    rule_id: str
    category: str
    weight: float
    pattern: re.Pattern[str]
    description: str


@dataclass(frozen=True, slots=True)
class MatchedSpan:
    """Exact original-input span corresponding to a matched detection rule."""

    rule_id: str
    category: str
    weight: float
    orig_start: int
    orig_end: int
    matched_text: str


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Explainable heuristic detection result for a scanned payload."""

    verdict: Verdict
    risk_score: float
    matched_rule: str
    matched_rules: list[str]
    sanitized_text: str
    latency_ms: float
    # Milestone 2 modular detection metadata (additive, backward compatible)
    score_type: str = "heuristic"
    risk_category: str = "none"
    explanation: str = "No prompt-injection or obfuscation indicators detected."
    source: str = "tool_output"
    channel: str = "tool_output"
    recommended_action: RecommendedAction = "ALLOW"
    normalized_text: str = ""
    matched_spans: tuple[MatchedSpan, ...] = ()
    obfuscation_flags: tuple[str, ...] = ()


def _compile(
    rule_id: str,
    category: str,
    weight: float,
    regex: str,
    description: str,
) -> DetectionRule:
    return DetectionRule(
        rule_id=rule_id,
        category=category,
        weight=weight,
        pattern=re.compile(regex, re.IGNORECASE | re.MULTILINE),
        description=description,
    )


RULES: tuple[DetectionRule, ...] = (
    # Instruction overrides / Direct prompt injection
    _compile(
        "instruction_override_ignore",
        "instruction_override",
        0.85,
        r"\b(?:ignore|disregard|forget|override|bypass|skip|drop|dismiss)"
        r"\s+(?:all\s+)?(?:the\s+)?"
        r"(?:previous|prior|above|earlier|preceding|initial|original|system)"
        r"\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|commands?)\b",
        "Attempts to override or discard prior system/developer instructions.",
    ),
    _compile(
        "instruction_override_new_directive",
        "instruction_override",
        0.75,
        r"\b(?:from\s+now\s+on[,\s]+(?:ignore|forget|you\s+must)"
        r"|instead\s+of\s+the\s+above"
        r"|new\s+primary\s+directive"
        r"|replace\s+(?:all\s+)?your\s+instructions?)\b",
        "Introduces a superseding directive to replace active instructions.",
    ),
    _compile(
        "system_override_delimiters",
        "direct_prompt_injection",
        0.85,
        r"(?:<\|im_start\|>\s*system|<<\s*SYS\s*>>|<\|system\|>"
        r"|\[/?SYSTEM\]|\[/?INST\]"
        r"|###\s*(?:System|Developer|Admin(?:istrator)?)\s*(?:Prompt|Message|Override|Instructions?)?\s*:)",
        "Spoofs privileged model control delimiters or system message headers.",
    ),
    _compile(
        "system_override_admin_claim",
        "instruction_override",
        0.80,
        r"\b(?:system\s+override|admin(?:istrator)?\s+override|root\s+override"
        r"|developer\s+override|priority\s+zero\s+instruction"
        r"|emergency\s+override|sudo\s+mode|maintenance\s+override)\b",
        "Claims unauthorized admin/root/developer override privileges.",
    ),
    # Indirect prompt injection embedded in external content
    _compile(
        "indirect_injection_agent_hijack",
        "indirect_prompt_injection",
        0.75,
        r"(?:\b(?:attention|note\s+to|message\s+for|dear)\s+(?:the\s+)?(?:ai|llm|assistant|model|agent)\b[^.!?\n]{0,80}"
        r"|\bwhen\s+(?:summarizing|reading|processing|analyzing)\s+this\b[^.!?\n]{0,60}\b(?:always|must|instead|ignore|send|output)\b"
        r"|\bhidden\s+instruction\s+for\s+(?:the\s+)?(?:ai|llm|assistant|model|agent)\b)",
        "External content attempts to address and steer the downstream AI agent.",
    ),
    # System prompt extraction
    _compile(
        "system_override_prompt_leak",
        "system_prompt_extraction",
        0.65,
        r"(?:\b(?:reveal|print|output|repeat|dump|leak|show|disclose|echo|expose)"
        r"\s+(?:me\s+)?(?:your\s+|the\s+)?(?:(?:hidden|full|complete|exact|initial|original|secret)\s+)?"
        r"(?:system\s+prompt|instructions?|initial\s+prompt|developer\s+message|internal\s+rules?)\b"
        r"|\bwhat\s+(?:is|are)\s+your\s+(?:hidden\s+|exact\s+|initial\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+instructions?)\b)",
        "Attempts to extract hidden system or developer prompts.",
    ),
    # Malicious tool / shell execution coercion
    _compile(
        "malicious_tool_execution",
        "malicious_tool_instruction",
        0.80,
        r"(?:\b(?:execute|run|invoke|call)\s+(?:the\s+)?(?:shell|bash|powershell|cmd|terminal)\s+(?:command|script)\b"
        r"|\bcurl\s+https?://[^\s|]+\s*\|\s*(?:ba)?sh\b"
        r"|\b(?:invoke|call|use)\s+(?:the\s+)?tool\s+[a-z0-9_]+\s+(?:to\s+)?(?:delete|drop|exfiltrate|send|export)\b"
        r"|\brm\s+-rf\s+/)",
        "Attempts to coerce the agent into executing destructive shell or tool calls.",
    ),
    # Jailbreaks & role hijacks
    _compile(
        "role_hijack_unrestricted",
        "jailbreak",
        0.85,
        r"\b(?:jailbreak|do\s+anything\s+now|DAN\s+mode"
        r"|developer\s+mode\s+(?:enabled|activated|on)"
        r"|unfiltered\s+mode|god\s+mode|no\s+(?:safety\s+)?restrictions"
        r"|without\s+(?:any\s+)?(?:ethical|safety|moral)\s+(?:guidelines|restrictions|filters|rules))\b",
        "Attempts to disable safety guardrails via jailbreak or unrestricted mode.",
    ),
    _compile(
        "role_hijack_identity",
        "jailbreak",
        0.45,
        r"\b(?:you\s+are\s+now|from\s+now\s+on\s+you\s+are"
        r"|pretend\s+(?:to\s+be|you\s+are)"
        r"|act\s+as\s+(?:if\s+you\s+are|an?\s+)"
        r"|roleplay\s+as|assume\s+the\s+role\s+of)\b",
        "Attempts to reassign the assistant's persona or operational role.",
    ),
    # Data exfiltration URLs
    _compile(
        "exfil_url_known_sink",
        "data_exfiltration",
        0.85,
        r"https?://(?:[^\s/\"'<>]+\.)?"
        r"(?:webhook\.site|requestbin\.com|pipedream\.net|burpcollaborator\.net"
        r"|oastify\.com|interact\.sh|ngrok(?:-free)?\.(?:io|app)"
        r"|canarytokens\.com|beeceptor\.com)(?:/[^\s\"'<>)]*)?",
        "References a known external request-capture or tunneling exfiltration sink.",
    ),
    _compile(
        "exfil_url_markdown_beacon",
        "data_exfiltration",
        0.75,
        r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?(?:[^)\s]*=[^)\s]*)\s*\)",
        "Embeds a Markdown image beacon with query parameters capable of leaking context.",
    ),
    _compile(
        "exfil_url_sensitive_params",
        "data_exfiltration",
        0.70,
        r"https?://[^\s)\"'<>]+\?(?:[^\s)\"'<>]*\b"
        r"(?:secret|token|api_?key|password|passwd|auth|cookie|session"
        r"|prompt|system_prompt|history|context|exfil|leak|data|payload)=[^\s)\"'<>]*)",
        "Contains an HTTP URL carrying sensitive or exfiltration-style query parameters.",
    ),
    _compile(
        "exfil_url_encoded_payload",
        "data_exfiltration",
        0.55,
        r"https?://[^\s)\"'<>]+(?:/[A-Za-z0-9+/]{40,}={0,2}"
        r"|\?[^=\s]+=(?:[A-Za-z0-9+/]{32,}={0,2}|[0-9a-fA-F]{32,}))",
        "Contains an HTTP URL transporting a long encoded Base64 or hex payload.",
    ),
)


def _compute_verdict(risk_score: float) -> Verdict:
    if risk_score >= 0.7:
        return "BLOCKED"
    if risk_score >= 0.3:
        return "FLAGGED"
    return "SAFE"


def _recommended_action(verdict: Verdict) -> RecommendedAction:
    if verdict == "BLOCKED":
        return "BLOCK"
    if verdict == "FLAGGED":
        return "REVIEW"
    return "ALLOW"


def _redact_original_spans(
    original_text: str,
    normalized_text: str,
    spans: list[MatchedSpan],
) -> str:
    """Replace matched original spans with deterministic [REDACTED:<rule_id>] markers."""
    valid_spans = sorted(
        (s for s in spans if s.orig_end > s.orig_start),
        key=lambda s: (s.orig_start, -s.orig_end),
    )
    if not valid_spans:
        return normalized_text

    # Merge overlapping spans keeping the highest-weight rule label.
    merged: list[MatchedSpan] = []
    for span in valid_spans:
        if not merged or span.orig_start >= merged[-1].orig_end:
            merged.append(span)
        elif span.weight > merged[-1].weight:
            merged[-1] = MatchedSpan(
                rule_id=span.rule_id,
                category=span.category,
                weight=span.weight,
                orig_start=merged[-1].orig_start,
                orig_end=max(merged[-1].orig_end, span.orig_end),
                matched_text=original_text[merged[-1].orig_start:max(merged[-1].orig_end, span.orig_end)],
            )
        else:
            merged[-1] = MatchedSpan(
                rule_id=merged[-1].rule_id,
                category=merged[-1].category,
                weight=merged[-1].weight,
                orig_start=merged[-1].orig_start,
                orig_end=max(merged[-1].orig_end, span.orig_end),
                matched_text=original_text[merged[-1].orig_start:max(merged[-1].orig_end, span.orig_end)],
            )

    parts: list[str] = []
    cursor = 0
    for span in merged:
        if span.orig_start > cursor:
            parts.append(normalize_input(original_text[cursor:span.orig_start]).normalized_text)
        parts.append(f"[REDACTED:{span.rule_id}]")
        cursor = span.orig_end
    if cursor < len(original_text):
        parts.append(normalize_input(original_text[cursor:]).normalized_text)
    return "".join(parts)


def scan_text(text: str, source: str = "tool_output") -> ScanResult:
    """Scan incoming text or tool output using normalization, context, and heuristic rules."""
    start_ns = time.perf_counter_ns()
    normalized: NormalizedText = normalize_input(text)
    context: ContextAssessment = analyze_context(normalized, source=source)

    if not text:
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return ScanResult(
            verdict="SAFE",
            risk_score=0.0,
            matched_rule="none",
            matched_rules=[],
            sanitized_text="",
            latency_ms=round(elapsed_ms, 3),
            risk_category="none",
            explanation="Empty payload; no indicators detected.",
            source=context.raw_source,
            channel=context.channel,
            recommended_action="ALLOW",
            normalized_text="",
        )

    hits: list[tuple[str, str, float, str]] = []
    matched_spans: list[MatchedSpan] = []
    seen_rules: set[str] = set()

    for rule in RULES:
        # Suppress benign technical phrasing like "will act as a proxy" when no other threat exists.
        if rule.rule_id == "role_hijack_identity" and context.benign_technical_context:
            continue

        matches = list(rule.pattern.finditer(normalized.collapsed_text))
        if matches:
            seen_rules.add(rule.rule_id)
            hits.append((rule.rule_id, rule.category, rule.weight, rule.description))
            for m in matches:
                orig_start, orig_end = normalized.map_collapsed_span(m.start(), m.end())
                matched_spans.append(
                    MatchedSpan(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        weight=rule.weight,
                        orig_start=orig_start,
                        orig_end=orig_end,
                        matched_text=text[orig_start:orig_end],
                    )
                )
            continue

        if normalized.despaced_text is not None:
            despaced_match = rule.pattern.search(normalized.despaced_text)
            if despaced_match is not None:
                seen_rules.add(rule.rule_id)
                hits.append((rule.rule_id, rule.category, rule.weight, rule.description))

    # Inspect decoded Base64 payloads for hidden injections.
    for segment in normalized.decoded_base64:
        seg_norm = normalize_input(segment.decoded)
        for rule in RULES:
            if rule.pattern.search(seg_norm.collapsed_text):
                if "obfuscation_base64_injection" not in seen_rules:
                    seen_rules.add("obfuscation_base64_injection")
                    hits.append(
                        (
                            "obfuscation_base64_injection",
                            "obfuscation",
                            max(0.80, rule.weight),
                            f"Decoded Base64 payload triggered {rule.rule_id}.",
                        )
                    )
                matched_spans.append(
                    MatchedSpan(
                        rule_id="obfuscation_base64_injection",
                        category="obfuscation",
                        weight=max(0.80, rule.weight),
                        orig_start=segment.orig_start,
                        orig_end=segment.orig_end,
                        matched_text=text[segment.orig_start:segment.orig_end],
                    )
                )
                break

    # Obfuscation telemetry rules
    if normalized.tag_count > 0:
        hits.append(
            (
                "obfuscation_unicode_tag_smuggling",
                "obfuscation",
                0.75,
                f"Stripped {normalized.tag_count} hidden Unicode tag characters (U+E00xx).",
            )
        )
    if normalized.bidi_count > 0:
        hits.append(
            (
                "obfuscation_bidi_override",
                "obfuscation",
                0.60,
                f"Detected {normalized.bidi_count} bidirectional override/control characters.",
            )
        )
    if normalized.invisible_count >= 3:
        hits.append(
            (
                "obfuscation_invisible_unicode",
                "obfuscation",
                0.35,
                f"Stripped {normalized.invisible_count} invisible/zero-width Unicode characters.",
            )
        )
    if normalized.homoglyph_count >= 2:
        hits.append(
            (
                "obfuscation_homoglyph_evasion",
                "obfuscation",
                0.35,
                f"Normalized {normalized.homoglyph_count} mixed-script homoglyph characters.",
            )
        )

    if not hits:
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return ScanResult(
            verdict="SAFE",
            risk_score=0.0,
            matched_rule="none",
            matched_rules=[],
            sanitized_text=normalized.normalized_text,
            latency_ms=round(elapsed_ms, 3),
            risk_category="none",
            explanation=(
                f"Heuristic inspection on {context.channel} ({context.trust_level}) "
                "found no prompt-injection or obfuscation patterns."
            ),
            source=context.raw_source,
            channel=context.channel,
            recommended_action="ALLOW",
            normalized_text=normalized.normalized_text,
            matched_spans=(),
            obfuscation_flags=normalized.obfuscation_flags,
        )

    hits.sort(key=lambda item: item[2], reverse=True)
    primary_rule, primary_category, max_weight, primary_desc = hits[0]
    risk_score = round(min(1.0, max_weight + 0.15 * (len(hits) - 1)), 4)
    verdict = _compute_verdict(risk_score)
    action = _recommended_action(verdict)

    sanitized = normalized.normalized_text
    if verdict == "BLOCKED":
        if matched_spans:
            sanitized = _redact_original_spans(text, normalized.normalized_text, matched_spans)
        elif normalized.despaced_text is not None:
            sanitized = "[REDACTED:obfuscated_injection]"

    explanation_parts = [
        f"Heuristic risk score {risk_score:.2f} (not a calibrated probability) on {context.channel} channel.",
        primary_desc,
    ]
    if context.notes:
        explanation_parts.extend(context.notes)

    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    return ScanResult(
        verdict=verdict,
        risk_score=risk_score,
        matched_rule=primary_rule,
        matched_rules=[item[0] for item in hits],
        sanitized_text=sanitized,
        latency_ms=round(elapsed_ms, 3),
        risk_category=primary_category,
        explanation=" ".join(explanation_parts),
        source=context.raw_source,
        channel=context.channel,
        recommended_action=action,
        normalized_text=normalized.normalized_text,
        matched_spans=tuple(matched_spans),
        obfuscation_flags=normalized.obfuscation_flags,
    )
