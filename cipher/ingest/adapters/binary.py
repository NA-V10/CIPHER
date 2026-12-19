"""DOCX (stdlib) and PDF (optional ``pypdf``) adapters.

DOCX is parsed directly from its OOXML (``word/document.xml``) with the standard
library, so it has no extra dependency. PDF text extraction requires ``pypdf``; if it
is not installed the adapter raises ``FeatureDisabled`` rather than guessing.
Scanned PDFs and images need OCR, which is **not implemented**.
"""
from __future__ import annotations

import io
import zipfile
from typing import Any
from xml.etree import ElementTree as ET

from cipher.core.errors import FeatureDisabled, ValidationFailed
from cipher.core.models import CanonicalDocument
from cipher.ingest.adapters.base import DocumentBuilder

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
MAX_UNCOMPRESSED = 50 * 1024 * 1024


class DocxAdapter:
    source_type = "docx"

    def normalize(self, payload: bytes, *, tenant_id: str, metadata: dict[str, Any] | None = None,
                  document_id: str | None = None) -> CanonicalDocument:
        try:
            zf = zipfile.ZipFile(io.BytesIO(payload))
            info = zf.getinfo("word/document.xml")
        except (zipfile.BadZipFile, KeyError) as exc:
            raise ValidationFailed("not a valid DOCX file") from exc
        if info.file_size > MAX_UNCOMPRESSED:  # zip-bomb guard
            raise ValidationFailed("DOCX document part too large")
        root = ET.fromstring(zf.read(info))
        b = DocumentBuilder()
        section = None
        for idx, para in enumerate(root.iter(f"{W}p")):
            text = "".join(t.text or "" for t in para.iter(f"{W}t"))
            if not text.strip():
                continue
            style = para.find(f"{W}pPr/{W}pStyle")
            if style is not None and (style.get(f"{W}val") or "").lower().startswith("heading"):
                section = text
            b.add(text, kind="text", section=section, field_path=f"paragraph[{idx}]")
        return b.build(source_type=self.source_type, tenant_id=tenant_id, metadata=metadata, document_id=document_id)


class PdfAdapter:
    source_type = "pdf"

    def normalize(self, payload: bytes, *, tenant_id: str, metadata: dict[str, Any] | None = None,
                  document_id: str | None = None) -> CanonicalDocument:
        try:
            from pypdf import PdfReader  # type: ignore
        except ImportError as exc:
            raise FeatureDisabled("PDF support requires the optional 'pypdf' package") from exc
        reader = PdfReader(io.BytesIO(payload))
        b = DocumentBuilder()
        for pno, page in enumerate(reader.pages, start=1):
            text = page.extract_text() or ""
            if text.strip():
                b.add(text, kind="page", page=pno, separator="\n\n")
        return b.build(source_type=self.source_type, tenant_id=tenant_id, metadata=metadata, document_id=document_id)
