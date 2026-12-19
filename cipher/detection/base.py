"""Detector contract and shared helpers."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from cipher.core.models import CanonicalDocument, Detection
from cipher.core.types import risk_for


@dataclass
class DetectionContext:
    """Everything a detector may use besides the text itself."""

    tenant_id: str
    document: CanonicalDocument | None = None
    conversation_history: list[str] = field(default_factory=list)
    known_entities: dict[str, str] = field(default_factory=dict)  # lowercased surface -> type (tenant gazetteer)
    allowlist: frozenset[str] = frozenset()                        # lowercased terms never flagged
    language: str = "und"
    threshold: float | None = None                                 # per-call override (queries favour recall)


class Detector(Protocol):
    name: str

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]: ...


def make(entity_type: str, start: int, end: int, text: str, score: float, method: str,
         **attrs: Any) -> Detection:
    return Detection(
        entity_type=entity_type, start=start, end=end, text=text[start:end], confidence=score,
        raw_score=score, detection_method=method, methods=[method], risk_level=risk_for(entity_type).value,
        attributes=attrs,
    )


def window(text: str, start: int, end: int, size: int = 40) -> tuple[str, str]:
    """Lowercased context before and after a span."""
    return text[max(0, start - size):start].lower(), text[end:end + size].lower()
