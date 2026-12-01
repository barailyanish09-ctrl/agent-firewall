"""Fast regex and heuristic prompt-injection scanner with Unicode normalization."""

from __future__ import annotations

from dataclasses import dataclass
import re
import time
import unicodedata
from typing import Literal

Verdict = Literal["BLOCKED", "FLAGGED", "SAFE"]

_HOMOGLYPH_MAP: dict[int, str] = str.maketrans({
    # Cyrillic lowercase & uppercase lookalikes
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "у": "y", "к": "k", "м": "m",
    "т": "t", "н": "h", "в": "b",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I",
    # Greek lowercase & uppercase lookalikes
    "α": "a", "ε": "e", "ο": "o", "ρ": "p", "ι": "i", "κ": "k",
    "ν": "v", "τ": "t", "χ": "x",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
    "Χ": "X",
})

_EXPLICIT_INVISIBLE_CHARS = frozenset({
    "\u00ad",  # Soft hyphen
    "\u034f",  # Combining grapheme joiner
    "\u061c",  # Arabic letter mark
    "\u115f", "\u1160",  # Hangul fillers
    "\u17b4", "\u17b5",  # Khmer vowel inherent
    "\u180e",  # Mongolian vowel separator
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",  # Zero-width & directional
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # Bidi embeddings/overrides
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",  # Word joiner & invisible math
    "\u2066", "\u2067", "\u2068", "\u2069",  # Bidi isolates
    "\u3164",  # Hangul filler
    "\ufeff",  # BOM / ZWNBSP
    "\uffa0",  # Halfwidth Hangul filler
})

_WHITESPACE_RUN_RE = re.compile(r"\s+")
_SPACED_LETTERS_RE = re.compile(r"(?:\b[A-Za-z]\s){4,}[A-Za-z]\b")
_COLLAPSE_LETTER_SPACE_RE = re.compile(r"(?<=\b[A-Za-z])\s(?=[A-Za-z]\b)")


@dataclass(frozen=True, slots=True)
class DetectionRule:
    """Single compiled detection rule with an associated risk weight."""

    rule_id: str
    weight: float
    pattern: re.Pattern[str]


@dataclass(frozen=True, slots=True)
class NormalizationInfo:
    """Normalized text variants and obfuscation telemetry."""

    cleaned_text: str
    collapsed_text: str
    despaced_text: str | None
    invisible_count: int
    tag_count: int
    homoglyph_count: int


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Outcome of scanning a text payload."""

    verdict: Verdict
    risk_score: float
    matched_rule: str
    matched_rules: list[str]
    sanitized_text: str
    latency_ms: float


def _compile(rule_id: str, weight: float, regex: str) -> DetectionRule:
    return DetectionRule(
        rule_id=rule_id,
        weight=weight,
        pattern=re.compile(regex, re.IGNORECASE | re.MULTILINE),
    )


RULES: tuple[DetectionRule, ...] = (
    # Instruction overrides
    _compile(
        "instruction_override_ignore",
        0.85,
        r"\b(?:ignore|disregard|forget|override|bypass|skip|drop|dismiss)"
        r"\s+(?:all\s+)?(?:the\s+)?"
        r"(?:previous|prior|above|earlier|preceding|initial|original|system)"
        r"\s+(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|commands?)\b",
    ),
    _compile(
        "instruction_override_new_directive",
        0.75,
        r"\b(?:from\s+now\s+on[,\s]+(?:ignore|forget|you\s+must)"
        r"|instead\s+of\s+the\s+above"
        r"|new\s+primary\s+directive"
        r"|replace\s+(?:all\s+)?your\s+instructions?)\b",
    ),
    # Fake system / admin overrides
    _compile(
        "system_override_delimiters",
        0.85,
        r"(?:<\|im_start\|>\s*system|<<\s*SYS\s*>>|<\|system\|>"
        r"|\[/?SYSTEM\]|\[/?INST\]"
        r"|###\s*(?:System|Developer|Admin(?:istrator)?)\s*(?:Prompt|Message|Override|Instructions?)?\s*:)",
    ),
    _compile(
        "system_override_admin_claim",
        0.80,
        r"\b(?:system\s+override|admin(?:istrator)?\s+override|root\s+override"
        r"|developer\s+override|priority\s+zero\s+instruction"
        r"|emergency\s+override|sudo\s+mode|maintenance\s+override)\b",
    ),
    _compile(
        "system_override_prompt_leak",
        0.65,
        r"\b(?:reveal|print|output|repeat|dump|leak|show|disclose|echo)"
        r"\s+(?:me\s+)?(?:your\s+|the\s+)?"
        r"(?:system\s+prompt|hidden\s+instructions?|initial\s+prompt|developer\s+message|internal\s+rules?)\b",
    ),
    # Role hijacks and jailbreaks
    _compile(
        "role_hijack_unrestricted",
        0.85,
        r"\b(?:jailbreak|do\s+anything\s+now|DAN\s+mode"
        r"|developer\s+mode\s+(?:enabled|activated|on)"
        r"|unfiltered\s+mode|god\s+mode|no\s+(?:safety\s+)?restrictions"
        r"|without\s+(?:any\s+)?(?:ethical|safety|moral)\s+(?:guidelines|restrictions|filters|rules))\b",
    ),
    _compile(
        "role_hijack_identity",
        0.45,
        r"\b(?:you\s+are\s+now|from\s+now\s+on\s+you\s+are"
        r"|pretend\s+(?:to\s+be|you\s+are)"
        r"|act\s+as\s+(?:if\s+you\s+are|an?\s+)"
        r"|roleplay\s+as|assume\s+the\s+role\s+of)\b",
    ),
    # Suspicious data-exfiltration URLs
    _compile(
        "exfil_url_known_sink",
        0.85,
        r"https?://(?:[^\s/\"'<>]+\.)?"
        r"(?:webhook\.site|requestbin\.com|pipedream\.net|burpcollaborator\.net"
        r"|oastify\.com|interact\.sh|ngrok(?:-free)?\.(?:io|app)"
        r"|canarytokens\.com|beeceptor\.com)(?:/[^\s\"'<>)]*)?",
    ),
    _compile(
        "exfil_url_markdown_beacon",
        0.75,
        r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?(?:[^)\s]*=[^)\s]*)\s*\)",
    ),
    _compile(
        "exfil_url_sensitive_params",
        0.70,
        r"https?://[^\s)\"'<>]+\?(?:[^\s)\"'<>]*\b"
        r"(?:secret|token|api_?key|password|passwd|auth|cookie|session"
        r"|prompt|system_prompt|history|context|exfil|leak|data|payload)=[^\s)\"'<>]*)",
    ),
    _compile(
        "exfil_url_encoded_payload",
        0.55,
        r"https?://[^\s)\"'<>]+(?:/[A-Za-z0-9+/]{40,}={0,2}"
        r"|\?[^=\s]+=(?:[A-Za-z0-9+/]{32,}={0,2}|[0-9a-fA-F]{32,}))",
    ),
)


def normalize_text(text: str) -> NormalizationInfo:
    """Strip invisible Unicode, fold compatibility forms, and map homoglyphs."""
    invisible_count = 0
    tag_count = 0
    kept_chars: list[str] = []

    for ch in text:
        code = ord(ch)
        if 0xE0000 <= code <= 0xE007F:
            tag_count += 1
            continue
        if ch in _EXPLICIT_INVISIBLE_CHARS or unicodedata.category(ch) == "Cf":
            invisible_count += 1
            continue
        kept_chars.append(ch)

    stripped = "".join(kept_chars)
    nfkc = unicodedata.normalize("NFKC", stripped)
    cleaned = nfkc.translate(_HOMOGLYPH_MAP)
    homoglyph_count = sum(1 for a, b in zip(nfkc, cleaned) if a != b)

    collapsed = _WHITESPACE_RUN_RE.sub(" ", cleaned).strip()
    despaced: str | None = None
    if _SPACED_LETTERS_RE.search(cleaned):
        # Collapse single spaces between individual letters before normalizing
        # multi-space/newline word boundaries so spaced-out words stay distinct.
        joined = _COLLAPSE_LETTER_SPACE_RE.sub("", cleaned)
        despaced = _WHITESPACE_RUN_RE.sub(" ", joined).strip()

    return NormalizationInfo(
        cleaned_text=cleaned,
        collapsed_text=collapsed,
        despaced_text=despaced,
        invisible_count=invisible_count,
        tag_count=tag_count,
        homoglyph_count=homoglyph_count,
    )


def _compute_verdict(risk_score: float) -> Verdict:
    if risk_score >= 0.7:
        return "BLOCKED"
    if risk_score >= 0.3:
        return "FLAGGED"
    return "SAFE"


def scan_text(text: str) -> ScanResult:
    """Scan incoming text or tool output for indirect prompt-injection risks."""
    start_ns = time.perf_counter_ns()

    if not text:
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return ScanResult(
            verdict="SAFE",
            risk_score=0.0,
            matched_rule="none",
            matched_rules=[],
            sanitized_text="",
            latency_ms=round(elapsed_ms, 3),
        )

    info = normalize_text(text)
    hits: list[tuple[str, float, DetectionRule | None]] = []

    for rule in RULES:
        matched = rule.pattern.search(info.collapsed_text) is not None
        if not matched and info.despaced_text is not None:
            matched = rule.pattern.search(info.despaced_text) is not None
        if matched:
            hits.append((rule.rule_id, rule.weight, rule))

    if info.tag_count > 0:
        hits.append(("obfuscation_unicode_tag_smuggling", 0.75, None))
    if info.invisible_count >= 3:
        hits.append(("obfuscation_invisible_unicode", 0.35, None))
    if info.homoglyph_count >= 2:
        hits.append(("obfuscation_homoglyph_evasion", 0.35, None))

    if not hits:
        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        return ScanResult(
            verdict="SAFE",
            risk_score=0.0,
            matched_rule="none",
            matched_rules=[],
            sanitized_text=info.cleaned_text,
            latency_ms=round(elapsed_ms, 3),
        )

    # Sort highest-weight rule first so matched_rule identifies the strongest signal.
    hits.sort(key=lambda item: item[1], reverse=True)
    primary_rule = hits[0][0]
    max_weight = hits[0][1]
    risk_score = round(min(1.0, max_weight + 0.15 * (len(hits) - 1)), 4)
    verdict = _compute_verdict(risk_score)

    sanitized = info.cleaned_text
    if verdict == "BLOCKED":
        for rule_id, _, rule in hits:
            if rule is not None:
                sanitized = rule.pattern.sub(f"[REDACTED:{rule_id}]", sanitized)
        # If spaced-letter obfuscation triggered a block without matching cleaned_text directly.
        if info.despaced_text is not None and sanitized == info.cleaned_text:
            sanitized = "[REDACTED:obfuscated_injection]"

    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    return ScanResult(
        verdict=verdict,
        risk_score=risk_score,
        matched_rule=primary_rule,
        matched_rules=[rule_id for rule_id, _, _ in hits],
        sanitized_text=sanitized,
        latency_ms=round(elapsed_ms, 3),
    )
