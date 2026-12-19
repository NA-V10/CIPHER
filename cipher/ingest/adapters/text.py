"""Plain text, Markdown and HTML adapters."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any

from cipher.core.models import CanonicalDocument
from cipher.ingest.adapters.base import DocumentBuilder


class TextAdapter:
    source_type = "text"

    def normalize(self, payload: str, *, tenant_id: str, metadata: dict[str, Any] | None = None,
                  document_id: str | None = None) -> CanonicalDocument:
        b = DocumentBuilder()
        b.add(payload, kind="text", source_start=0, source_end=len(payload))
        return b.build(source_type=self.source_type, tenant_id=tenant_id, metadata=metadata, document_id=document_id)


_HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.M)


class MarkdownAdapter:
    """Keeps Markdown verbatim (offsets identical to source); segments by heading."""

    source_type = "markdown"

    def normalize(self, payload: str, *, tenant_id: str, metadata: dict[str, Any] | None = None,
                  document_id: str | None = None) -> CanonicalDocument:
        b = DocumentBuilder()
        heads = list(_HEADING.finditer(payload))
        bounds = [0] + [h.start() for h in heads if h.start() > 0] + [len(payload)]
        section = None
        cursor_parts: list[tuple[int, int, str | None]] = []
        for i in range(len(bounds) - 1):
            s, e = bounds[i], bounds[i + 1]
            m = _HEADING.match(payload, s)
            if m:
                section = m.group(2)
            cursor_parts.append((s, e, section))
        # Emit contiguous text without separators so canonical offsets == source offsets.
        for s, e, sec in cursor_parts:
            b.add(payload[s:e], separator="", kind="text", section=sec, source_start=s, source_end=e)
        return b.build(source_type=self.source_type, tenant_id=tenant_id, metadata=metadata, document_id=document_id)


class _TextExtractor(HTMLParser):
    SKIP = {"script", "style", "noscript", "template"}
    BLOCK = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "td", "th"}

    def __init__(self, raw: str) -> None:
        super().__init__(convert_charrefs=True)
        self.raw = raw
        self.line_starts = [0] + [m.end() for m in re.finditer("\n", raw)]
        self.skip_depth = 0
        self.items: list[tuple[str, int, str | None]] = []  # (text, source_offset, section)
        self.section: str | None = None
        self._in_heading = False

    def _offset(self) -> int:
        line, col = self.getpos()
        return self.line_starts[line - 1] + col

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self.SKIP:
            self.skip_depth += 1
        if tag in {"h1", "h2", "h3"}:
            self._in_heading = True

    def handle_endtag(self, tag: str) -> None:
        if tag in self.SKIP and self.skip_depth:
            self.skip_depth -= 1
        if tag in {"h1", "h2", "h3"}:
            self._in_heading = False

    def handle_data(self, data: str) -> None:
        if self.skip_depth or not data.strip():
            return
        text = " ".join(data.split())
        if self._in_heading:
            self.section = text
        self.items.append((text, self._offset(), self.section))


class HtmlAdapter:
    """Extracts visible text. Script/style content is dropped (and so cannot inject)."""

    source_type = "html"

    def normalize(self, payload: str, *, tenant_id: str, metadata: dict[str, Any] | None = None,
                  document_id: str | None = None) -> CanonicalDocument:
        p = _TextExtractor(payload)
        p.feed(payload)
        p.close()
        b = DocumentBuilder()
        for text, off, sec in p.items:
            # source offsets are approximate when whitespace was collapsed; start is exact.
            b.add(text, kind="text", section=sec, source_start=off, source_end=off + len(text))
        return b.build(source_type=self.source_type, tenant_id=tenant_id, metadata=metadata, document_id=document_id)
