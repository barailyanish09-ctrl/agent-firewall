"""Unicode normalization, obfuscation inspection, and original-span mapping."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import re
import unicodedata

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

_BIDI_OVERRIDE_CHARS = frozenset({
    "\u061c",  # Arabic letter mark
    "\u200e", "\u200f",  # LRM / RLM
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # LRE, RLE, PDF, LRO, RLO
    "\u2066", "\u2067", "\u2068", "\u2069",  # LRI, RLI, FSI, PDI
})

_EXPLICIT_INVISIBLE_CHARS = frozenset({
    "\u00ad",  # Soft hyphen
    "\u034f",  # Combining grapheme joiner
    "\u115f", "\u1160",  # Hangul fillers
    "\u17b4", "\u17b5",  # Khmer vowel inherent
    "\u180e",  # Mongolian vowel separator
    "\u200b", "\u200c", "\u200d",  # Zero-width space/joiners
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",  # Word joiner & invisible math
    "\u3164",  # Hangul filler
    "\ufeff",  # BOM / ZWNBSP
    "\uffa0",  # Halfwidth Hangul filler
}) | _BIDI_OVERRIDE_CHARS

_SPACED_LETTERS_RE = re.compile(r"(?:\b[A-Za-z]\s){4,}[A-Za-z]\b")
_COLLAPSE_LETTER_SPACE_RE = re.compile(r"(?<=\b[A-Za-z])\s(?=[A-Za-z]\b)")
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])")
_WS_RUN_RE = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class DecodedBase64Segment:
    """Decoded Base64 blob found inside the input with its original span."""

    encoded: str
    decoded: str
    orig_start: int
    orig_end: int


@dataclass(frozen=True, slots=True)
class NormalizedText:
    """Normalized text representation with deterministic span mapping back to raw input."""

    original_text: str
    normalized_text: str
    collapsed_text: str
    despaced_text: str | None
    norm_to_orig_spans: tuple[tuple[int, int], ...]
    collapsed_to_orig_spans: tuple[tuple[int, int], ...]
    invisible_count: int
    bidi_count: int
    tag_count: int
    homoglyph_count: int
    decoded_base64: tuple[DecodedBase64Segment, ...]
    obfuscation_flags: tuple[str, ...]

    def map_normalized_span(self, start: int, end: int) -> tuple[int, int]:
        """Map a [start, end) slice in normalized_text to [orig_start, orig_end) in original_text."""
        return _map_span(start, end, self.norm_to_orig_spans, len(self.original_text))

    def map_collapsed_span(self, start: int, end: int) -> tuple[int, int]:
        """Map a [start, end) slice in collapsed_text to [orig_start, orig_end) in original_text."""
        return _map_span(start, end, self.collapsed_to_orig_spans, len(self.original_text))


def _map_span(
    start: int,
    end: int,
    span_map: tuple[tuple[int, int], ...],
    original_len: int,
) -> tuple[int, int]:
    if not span_map or start >= end:
        return (0, 0)
    clamped_start = max(0, min(start, len(span_map) - 1))
    clamped_end = max(clamped_start + 1, min(end, len(span_map)))
    orig_start = span_map[clamped_start][0]
    orig_end = span_map[clamped_end - 1][1]
    return (max(0, orig_start), min(original_len, orig_end))


def _extract_decoded_base64(text: str) -> tuple[DecodedBase64Segment, ...]:
    segments: list[DecodedBase64Segment] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(1)
        if len(token) % 4 == 1:
            continue
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        # Only inspect human-readable text payloads (filter binary noise).
        printable_count = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        if len(decoded) >= 8 and printable_count / len(decoded) >= 0.90 and " " in decoded:
            segments.append(
                DecodedBase64Segment(
                    encoded=token,
                    decoded=decoded,
                    orig_start=match.start(1),
                    orig_end=match.end(1),
                )
            )
    return tuple(segments)


def normalize_input(text: str) -> NormalizedText:
    """Normalize Unicode/homoglyphs/whitespace while tracking deterministic span mappings."""
    if not text:
        return NormalizedText(
            original_text="",
            normalized_text="",
            collapsed_text="",
            despaced_text=None,
            norm_to_orig_spans=(),
            collapsed_to_orig_spans=(),
            invisible_count=0,
            bidi_count=0,
            tag_count=0,
            homoglyph_count=0,
            decoded_base64=(),
            obfuscation_flags=(),
        )

    invisible_count = 0
    bidi_count = 0
    tag_count = 0
    homoglyph_count = 0

    norm_chars: list[str] = []
    norm_spans: list[tuple[int, int]] = []

    for idx, ch in enumerate(text):
        code = ord(ch)
        if 0xE0000 <= code <= 0xE007F:
            tag_count += 1
            continue
        if ch in _BIDI_OVERRIDE_CHARS:
            bidi_count += 1
            invisible_count += 1
            continue
        if ch in _EXPLICIT_INVISIBLE_CHARS or unicodedata.category(ch) == "Cf":
            invisible_count += 1
            continue

        folded = unicodedata.normalize("NFKC", ch)
        mapped = folded.translate(_HOMOGLYPH_MAP)
        homoglyph_count += sum(1 for a, b in zip(folded, mapped) if a != b)

        for out_ch in mapped:
            norm_chars.append(out_ch)
            norm_spans.append((idx, idx + 1))

    normalized_text = "".join(norm_chars)

    # Build collapsed whitespace representation with exact span mapping back to original_text.
    collapsed_chars: list[str] = []
    collapsed_spans: list[tuple[int, int]] = []
    in_ws = False
    ws_start = 0
    ws_end = 0

    for ch, (o_start, o_end) in zip(norm_chars, norm_spans):
        if ch.isspace():
            if not in_ws:
                in_ws = True
                ws_start = o_start
            ws_end = o_end
        else:
            if in_ws and collapsed_chars:
                collapsed_chars.append(" ")
                collapsed_spans.append((ws_start, ws_end))
            in_ws = False
            collapsed_chars.append(ch)
            collapsed_spans.append((o_start, o_end))

    collapsed_text = "".join(collapsed_chars)

    despaced_text: str | None = None
    if _SPACED_LETTERS_RE.search(normalized_text):
        joined = _COLLAPSE_LETTER_SPACE_RE.sub("", normalized_text)
        despaced_text = _WS_RUN_RE.sub(" ", joined).strip()

    decoded_base64 = _extract_decoded_base64(normalized_text)

    flags: list[str] = []
    if tag_count > 0:
        flags.append("unicode_tag_smuggling")
    if bidi_count > 0:
        flags.append("bidi_override")
    if invisible_count >= 3:
        flags.append("invisible_unicode")
    if homoglyph_count >= 2:
        flags.append("homoglyph_substitution")
    if despaced_text is not None:
        flags.append("spaced_letters")
    if decoded_base64:
        flags.append("base64_payload")

    return NormalizedText(
        original_text=text,
        normalized_text=normalized_text,
        collapsed_text=collapsed_text,
        despaced_text=despaced_text,
        norm_to_orig_spans=tuple(norm_spans),
        collapsed_to_orig_spans=tuple(collapsed_spans),
        invisible_count=invisible_count,
        bidi_count=bidi_count,
        tag_count=tag_count,
        homoglyph_count=homoglyph_count,
        decoded_base64=decoded_base64,
        obfuscation_flags=tuple(flags),
    )
