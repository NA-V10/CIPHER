"""Script-based language identification.

Deliberately simple and dependency-free: Unicode script ranges identify Devanagari
(Hindi/Marathi), Tamil, Telugu, Kannada, Malayalam, Bengali and Gujarati. Mixed-script
text is reported as ``mixed``. Latin text is reported as ``en`` (a known limitation:
other Latin-script languages are not distinguished).
"""
from __future__ import annotations

SCRIPT_RANGES: dict[str, tuple[int, int]] = {
    "hi": (0x0900, 0x097F),  # Devanagari
    "bn": (0x0980, 0x09FF),
    "gu": (0x0A80, 0x0AFF),
    "ta": (0x0B80, 0x0BFF),
    "te": (0x0C00, 0x0C7F),
    "kn": (0x0C80, 0x0CFF),
    "ml": (0x0D00, 0x0D7F),
}


def script_of(ch: str) -> str | None:
    cp = ord(ch)
    for lang, (lo, hi) in SCRIPT_RANGES.items():
        if lo <= cp <= hi:
            return lang
    if ch.isascii() and ch.isalpha():
        return "en"
    return None


def script_counts(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for ch in text:
        s = script_of(ch)
        if s:
            counts[s] = counts.get(s, 0) + 1
    return counts


def detect_language(text: str) -> str:
    counts = script_counts(text)
    if not counts:
        return "und"
    total = sum(counts.values())
    top, n = max(counts.items(), key=lambda kv: kv[1])
    if n / total < 0.8 and len(counts) > 1:
        return "mixed"
    return top


def is_indic_letter(ch: str) -> bool:
    s = script_of(ch)
    return s is not None and s != "en"
