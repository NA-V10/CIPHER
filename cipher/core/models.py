"""Canonical internal representation.

Every input adapter produces a :class:`CanonicalDocument`. Its ``text`` is the
concatenation of segments; every segment records where its characters came from
(page, field path, source character offsets), so any span in ``text`` can be
mapped back to the original input through :meth:`CanonicalDocument.locate`.
"""
from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from typing import Any


def new_id() -> str:
    return str(uuid.uuid4())


@dataclass(slots=True)
class Segment:
    """A contiguous run of canonical text with provenance."""

    start: int                      # offset in CanonicalDocument.text
    end: int
    kind: str = "text"              # text | field | message | cell | page
    field_path: str | None = None   # e.g. "customer.contact.email" or "row[3].email"
    field_name: str | None = None   # leaf key, used for contextual detection
    page: int | None = None
    section: str | None = None
    speaker: str | None = None      # chat role
    source_start: int | None = None  # offset in the original raw input, when meaningful
    source_end: int | None = None


@dataclass(slots=True)
class Chunk:
    chunk_id: str
    start: int
    end: int
    index: int


@dataclass(slots=True)
class CanonicalDocument:
    text: str
    source_type: str
    tenant_id: str
    document_id: str = field(default_factory=new_id)
    segments: list[Segment] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    language: str = "und"
    provenance: dict[str, Any] = field(default_factory=dict)
    chunks: list[Chunk] = field(default_factory=list)

    def segment_at(self, offset: int) -> Segment | None:
        for seg in self.segments:
            if seg.start <= offset < seg.end:
                return seg
        return None

    def locate(self, start: int, end: int) -> dict[str, Any]:
        """Map a canonical span back to source coordinates."""
        seg = self.segment_at(start)
        if seg is None:
            return {"start": start, "end": end}
        loc: dict[str, Any] = {"segment_kind": seg.kind}
        if seg.field_path:
            loc["field_path"] = seg.field_path
        if seg.page is not None:
            loc["page"] = seg.page
        if seg.speaker:
            loc["speaker"] = seg.speaker
        if seg.source_start is not None:
            loc["source_start"] = seg.source_start + (start - seg.start)
            loc["source_end"] = seg.source_start + (end - seg.start)
        return loc


@dataclass(slots=True)
class Detection:
    """A single sensitive span. Mirrors the public detection schema."""

    entity_type: str
    start: int
    end: int
    text: str                       # never serialised to logs or API responses by default
    confidence: float
    detection_method: str
    risk_level: str
    source: str = "document"
    action: str | None = None
    raw_score: float | None = None
    methods: list[str] = field(default_factory=list)
    context_signals: list[str] = field(default_factory=list)
    field_path: str | None = None
    language: str | None = None
    entity_id: str | None = None    # set by entity resolution
    attributes: dict[str, Any] = field(default_factory=dict)

    def public(self, include_text: bool = False) -> dict[str, Any]:
        d = asdict(self)
        if not include_text:
            d.pop("text")
        return d

    @property
    def length(self) -> int:
        return self.end - self.start


@dataclass(slots=True)
class Relationship:
    source_entity: str
    relation: str
    target: str               # entity id or a literal (non-sensitive) value
    target_is_entity: bool = True
    evidence_start: int | None = None
    evidence_end: int | None = None
    confidence: float = 0.8


@dataclass(slots=True)
class EntityMention:
    entity_id: str
    entity_type: str
    start: int
    end: int
    resolution: str           # exact | alias | coreference | new | unresolved
    confidence: float
