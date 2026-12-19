"""Layer 4: tenant-defined recognizers (employee IDs, customer IDs, project codes...).

Recognizers are declared in the tenant's privacy policy (``custom_recognizers``) so
they are versioned and audited with it. Tenant-supplied regexes are untrusted input:
they are length-limited and executed with a timeout (``regex`` module) to prevent ReDoS.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import regex

from cipher.core.errors import ValidationFailed
from cipher.core.models import Detection
from cipher.core.types import normalize_type
from cipher.detection.base import DetectionContext, make, window
from cipher.detection import validators

MAX_PATTERN_LEN = 512
MATCH_TIMEOUT_S = 0.25
VALIDATORS = {
    "luhn": validators.luhn_valid, "verhoeff": validators.verhoeff_valid, "iban": validators.iban_valid,
}


@dataclass
class CustomRecognizer:
    name: str
    entity_type: str
    pattern: str | None = None
    terms: list[str] = field(default_factory=list)     # exact (case-insensitive) deny-list terms
    score: float = 0.85
    context: list[str] = field(default_factory=list)
    validator: str | None = None
    _compiled: Any = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self.entity_type = normalize_type(self.entity_type)
        if self.pattern:
            if len(self.pattern) > MAX_PATTERN_LEN:
                raise ValidationFailed(f"custom recognizer '{self.name}': pattern too long")
            try:
                self._compiled = regex.compile(self.pattern)
            except regex.error as exc:
                raise ValidationFailed(f"custom recognizer '{self.name}': invalid pattern") from exc
        if self.validator and self.validator not in VALIDATORS:
            raise ValidationFailed(f"custom recognizer '{self.name}': unknown validator")
        if not self.pattern and not self.terms:
            raise ValidationFailed(f"custom recognizer '{self.name}': needs pattern or terms")

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CustomRecognizer":
        allowed = {"name", "entity_type", "pattern", "terms", "score", "context", "validator"}
        return cls(**{k: v for k, v in d.items() if k in allowed})


class CustomRecognizerDetector:
    name = "custom"

    def __init__(self, recognizers: list[CustomRecognizer] | None = None) -> None:
        self.recognizers = recognizers or []

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]:
        out: list[Detection] = []
        lower = text.lower()
        for r in self.recognizers:
            spans: list[tuple[int, int]] = []
            if r._compiled is not None:
                try:
                    spans += [m.span() for m in r._compiled.finditer(text, timeout=MATCH_TIMEOUT_S)]
                except TimeoutError:
                    # Fail visibly: a recognizer that times out is a configuration problem.
                    out.append(make("CUSTOM", 0, 0, text, 0.0, self.name, error="timeout", recognizer=r.name))
                    continue
            for term in r.terms:
                t = term.lower()
                i = lower.find(t)
                while i >= 0:
                    j = i + len(t)
                    if (i == 0 or not lower[i - 1].isalnum()) and (j == len(lower) or not lower[j].isalnum()):
                        spans.append((i, j))
                    i = lower.find(t, j)
            for s, e in spans:
                if e <= s:
                    continue
                value = text[s:e]
                if r.validator and not VALIDATORS[r.validator](value):
                    continue
                score = r.score
                before, after = window(text, s, e)
                if r.context and any(c.lower() in before or c.lower() in after for c in r.context):
                    score = min(0.99, score + 0.1)
                d = make(r.entity_type, s, e, text, score, self.name, recognizer=r.name)
                d.context_signals = [f"recognizer:{r.name}"]
                out.append(d)
        return [d for d in out if d.end > d.start]
