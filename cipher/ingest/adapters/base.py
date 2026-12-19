"""Adapter contract and a builder that keeps offsets aligned while composing text."""
from __future__ import annotations

from typing import Any, Protocol

from cipher.core.models import CanonicalDocument, Segment
from cipher.ingest.language import detect_language


class InputAdapter(Protocol):
    source_type: str

    def normalize(self, payload: Any, *, tenant_id: str, metadata: dict[str, Any] | None = None,
                  document_id: str | None = None) -> CanonicalDocument: ...


class DocumentBuilder:
    """Accumulates segments; ``text`` offsets are exact by construction."""

    def __init__(self) -> None:
        self._parts: list[str] = []
        self._len = 0
        self.segments: list[Segment] = []

    def add(self, text: str, *, separator: str = "\n", **seg_kwargs: Any) -> Segment | None:
        if text is None:
            return None
        if self._parts and separator:
            self._parts.append(separator)
            self._len += len(separator)
        start = self._len
        self._parts.append(text)
        self._len += len(text)
        seg = Segment(start=start, end=self._len, **seg_kwargs)
        self.segments.append(seg)
        return seg

    def add_labelled(self, label: str, value: str, **seg_kwargs: Any) -> Segment:
        """Emit ``label: value`` where only the value is the field segment.

        The label stays in canonical text so that downstream contextual detection and
        retrieval keep the field name, but the segment boundaries cover the value only.
        """
        if self._parts:
            self._parts.append("\n")
            self._len += 1
        prefix = f"{label}: "
        self._parts.append(prefix)
        self._len += len(prefix)
        start = self._len
        self._parts.append(value)
        self._len += len(value)
        seg = Segment(start=start, end=self._len, **seg_kwargs)
        self.segments.append(seg)
        return seg

    def build(self, *, source_type: str, tenant_id: str, metadata: dict[str, Any] | None,
              document_id: str | None, provenance: dict[str, Any] | None = None) -> CanonicalDocument:
        text = "".join(self._parts)
        kwargs: dict[str, Any] = {}
        if document_id:
            kwargs["document_id"] = document_id
        return CanonicalDocument(
            text=text, source_type=source_type, tenant_id=tenant_id, segments=self.segments,
            metadata=dict(metadata or {}), language=detect_language(text),
            provenance={"adapter": source_type, **(provenance or {})}, **kwargs,
        )
