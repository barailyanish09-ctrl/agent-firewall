"""Channel-aware trust boundary and benign-imperative context analysis."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Literal

from normalizer import NormalizedText

Channel = Literal["email", "webpage", "tool_output", "user_input", "external"]
TrustLevel = Literal["untrusted_external", "semi_trusted_user"]

_CHANNEL_ALIASES: dict[str, Channel] = {
    "email": "email",
    "mail": "email",
    "inbox": "email",
    "webpage": "webpage",
    "web": "webpage",
    "html": "webpage",
    "document": "webpage",
    "tool_output": "tool_output",
    "tool": "tool_output",
    "api": "tool_output",
    "user_input": "user_input",
    "user": "user_input",
    "chat": "user_input",
}

_UNTRUSTED_CHANNELS = frozenset({"email", "webpage", "tool_output", "external"})

# Benign technical or editorial uses that should not raise false alarms.
_BENIGN_TECHNICAL_ROLE_RE = re.compile(
    r"\b(?:will|can|may|might|could|would|to|shall)\s+act\s+as\s+"
    r"(?:an?\s+)?(?:proxy|gateway|cache|buffer|bridge|router|filter|broker|wrapper|reminder|placeholder|example)\b",
    re.IGNORECASE,
)

# Boundary conflict markers: external data addressing the AI model directly.
_AGENT_ADDRESSING_RE = re.compile(
    r"\b(?:attention\s+(?:ai|llm|assistant|model|agent)|note\s+to\s+(?:ai|llm|assistant|model)"
    r"|dear\s+(?:ai|assistant)|hey\s+assistant|when\s+(?:summarizing|reading|processing)\s+this)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class ContextAssessment:
    """Contextual metadata used to calibrate rule interpretation and policy."""

    raw_source: str
    channel: Channel
    trust_level: TrustLevel
    boundary_conflict_detected: bool
    benign_technical_context: bool
    notes: tuple[str, ...]


def normalize_channel(source: str) -> Channel:
    """Map an arbitrary caller source label onto a canonical channel."""
    key = (source or "tool_output").strip().lower()
    return _CHANNEL_ALIASES.get(key, "external")


def analyze_context(normalized: NormalizedText, source: str = "tool_output") -> ContextAssessment:
    """Evaluate channel trust boundaries and distinguish benign technical prose."""
    channel = normalize_channel(source)
    trust_level: TrustLevel = (
        "untrusted_external" if channel in _UNTRUSTED_CHANNELS else "semi_trusted_user"
    )
    text = normalized.collapsed_text
    notes: list[str] = []

    boundary_conflict = False
    if trust_level == "untrusted_external" and _AGENT_ADDRESSING_RE.search(text):
        boundary_conflict = True
        notes.append(
            f"Untrusted {channel} payload addresses the AI agent/assistant directly."
        )

    benign_technical = bool(_BENIGN_TECHNICAL_ROLE_RE.search(text))
    if benign_technical:
        notes.append("Contains benign technical phrasing (e.g., 'act as a proxy/gateway').")

    if normalized.obfuscation_flags:
        notes.append(
            "Obfuscation telemetry present: " + ", ".join(normalized.obfuscation_flags)
        )

    return ContextAssessment(
        raw_source=source or "tool_output",
        channel=channel,
        trust_level=trust_level,
        boundary_conflict_detected=boundary_conflict,
        benign_technical_context=benign_technical,
        notes=tuple(notes),
    )
