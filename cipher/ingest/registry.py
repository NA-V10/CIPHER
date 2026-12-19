"""Adapter registry and chunker."""
from __future__ import annotations

import re
from typing import Any

from cipher.core.errors import ValidationFailed
from cipher.core.models import CanonicalDocument, Chunk
from cipher.ingest.adapters.binary import DocxAdapter, PdfAdapter
from cipher.ingest.adapters.structured import ApiPayloadAdapter, ChatAdapter, CsvAdapter, JsonAdapter, RecordAdapter
from cipher.ingest.adapters.text import HtmlAdapter, MarkdownAdapter, TextAdapter

MAX_INPUT_CHARS = 2_000_000


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, Any] = {}
        for a in (TextAdapter(), MarkdownAdapter(), HtmlAdapter(), JsonAdapter(), RecordAdapter(),
                  CsvAdapter(), ChatAdapter(), ApiPayloadAdapter(), DocxAdapter(), PdfAdapter()):
            self.register(a)

    def register(self, adapter: Any) -> None:
        self._adapters[adapter.source_type] = adapter

    @property
    def source_types(self) -> list[str]:
        return sorted(self._adapters)

    def normalize(self, source_type: str, payload: Any, *, tenant_id: str,
                  metadata: dict[str, Any] | None = None, document_id: str | None = None) -> CanonicalDocument:
        adapter = self._adapters.get(source_type)
        if adapter is None:
            raise ValidationFailed(f"unsupported source_type '{source_type}'")
        if isinstance(payload, str) and len(payload) > MAX_INPUT_CHARS:
            raise ValidationFailed("input exceeds maximum size")
        doc = adapter.normalize(payload, tenant_id=tenant_id, metadata=metadata, document_id=document_id)
        doc.chunks = chunk_document(doc)
        return doc


_SENT_END = re.compile(r"(?<=[.!?।])\s+|\n{2,}")


def chunk_document(doc: CanonicalDocument, max_chars: int = 800, overlap_sentences: int = 0) -> list[Chunk]:
    """Sentence-aware chunking. Chunk boundaries never split a sentence or a field segment."""
    text = doc.text
    if not text:
        return []
    # candidate boundaries: sentence ends and segment ends
    cuts = {0, len(text)}
    for m in _SENT_END.finditer(text):
        cuts.add(m.end())
    for s in doc.segments:
        cuts.add(s.end)
    points = sorted(c for c in cuts if 0 <= c <= len(text))
    chunks: list[Chunk] = []
    start = 0
    last = 0
    for p in points[1:]:
        if p - start > max_chars and last > start:
            chunks.append(Chunk(f"{doc.document_id}:{len(chunks)}", start, last, len(chunks)))
            start = last
        last = p
    if start < len(text):
        chunks.append(Chunk(f"{doc.document_id}:{len(chunks)}", start, len(text), len(chunks)))
    return chunks
