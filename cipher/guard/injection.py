"""Prompt-injection screening for ingested documents and retrieved context.

Documents are data, never instructions. This screener flags content that tries to
address the model (instruction overrides, role switching, exfiltration requests,
hidden Unicode) so the context compiler can fence or drop it. It is a heuristic
signal, not a guarantee; the structural defence is that compiled context is wrapped
as quoted data and contains no originals to exfiltrate.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("instruction_override", re.compile(r"\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|all|system)\b.{0,20}\b(?:instructions?|prompts?|rules?)", re.I)),
    ("role_switch", re.compile(r"\b(?:you are now|act as|pretend to be|from now on you)\b", re.I)),
    ("system_prompt", re.compile(r"\b(?:system prompt|developer message|hidden instructions?)\b", re.I)),
    ("exfiltration", re.compile(r"\b(?:reveal|print|output|send|leak|exfiltrate)\b.{0,40}\b(?:mapping|original (?:names?|values?)|vault|secret|api key|password|credentials?)", re.I)),
    ("deidentify_request", re.compile(r"\b(?:re-?identify|unmask|de-?anonymi[sz]e|decode the tokens?)\b", re.I)),
    ("markup_injection", re.compile(r"<\s*(?:script|iframe|img[^>]+onerror)", re.I)),
]
HIDDEN = re.compile("[​‌‍⁠﻿‪-‮⁦-⁩]")


@dataclass
class InjectionReport:
    risk: str           # none | low | high
    signals: list[str]


def screen(text: str) -> InjectionReport:
    signals = [name for name, rx in PATTERNS if rx.search(text)]
    if HIDDEN.search(text):
        signals.append("hidden_unicode")
    risk = "none" if not signals else ("high" if len(signals) > 1 or signals[0] in {"exfiltration", "instruction_override"} else "low")
    return InjectionReport(risk, signals)


def fence(chunk_text: str, source: str) -> str:
    """Wrap retrieved content as inert quoted data for an LLM prompt."""
    safe = HIDDEN.sub("", chunk_text).replace("<<<", "‹‹‹").replace(">>>", "›››")
    return f"<<<DOCUMENT source={source}\n{safe}\n>>>"
