"""JSON, CSV, database-record, chat and API-payload adapters.

Structured values are emitted as ``field_name: value`` lines. Each value becomes a
``field`` segment carrying its full path (``customer.contacts[0].email``) and leaf
name, which the contextual detector uses as a strong signal.
"""
from __future__ import annotations

import csv
import io
import json
from typing import Any

from cipher.core.errors import ValidationFailed
from cipher.core.models import CanonicalDocument
from cipher.ingest.adapters.base import DocumentBuilder

MAX_DEPTH = 32


def _walk(b: DocumentBuilder, node: Any, path: str, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise ValidationFailed("structured input exceeds maximum nesting depth")
    if isinstance(node, dict):
        for k, v in node.items():
            _walk(b, v, f"{path}.{k}" if path else str(k), depth + 1)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _walk(b, v, f"{path}[{i}]", depth + 1)
    elif node is None:
        return
    else:
        leaf = path.rsplit(".", 1)[-1].split("[", 1)[0] if path else "value"
        b.add_labelled(leaf, str(node), kind="field", field_path=path or "value", field_name=leaf)


class JsonAdapter:
    source_type = "json"

    def normalize(self, payload: Any, *, tenant_id: str, metadata: dict[str, Any] | None = None,
                  document_id: str | None = None) -> CanonicalDocument:
        if isinstance(payload, (str, bytes)):
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise ValidationFailed("invalid JSON payload") from exc
        b = DocumentBuilder()
        _walk(b, payload, "", 0)
        return b.build(source_type=self.source_type, tenant_id=tenant_id, metadata=metadata, document_id=document_id)


class RecordAdapter(JsonAdapter):
    """Database rows: a dict or a list of dicts. ``metadata.table`` names the source table."""

    source_type = "record"

    def normalize(self, payload: Any, *, tenant_id: str, metadata: dict[str, Any] | None = None,
                  document_id: str | None = None) -> CanonicalDocument:
        rows = payload if isinstance(payload, list) else [payload]
        table = (metadata or {}).get("table", "record")
        b = DocumentBuilder()
        for i, row in enumerate(rows):
            if not isinstance(row, dict):
                raise ValidationFailed("record rows must be objects")
            _walk(b, row, f"{table}[{i}]", 0)
        return b.build(source_type=self.source_type, tenant_id=tenant_id, metadata=metadata, document_id=document_id)


class CsvAdapter:
    source_type = "csv"

    def normalize(self, payload: str, *, tenant_id: str, metadata: dict[str, Any] | None = None,
                  document_id: str | None = None) -> CanonicalDocument:
        reader = csv.DictReader(io.StringIO(payload))
        b = DocumentBuilder()
        for i, row in enumerate(reader):
            for col, val in row.items():
                if col is None or val in (None, ""):
                    continue
                b.add_labelled(col, val, kind="cell", field_path=f"row[{i}].{col}", field_name=col)
        return b.build(source_type=self.source_type, tenant_id=tenant_id, metadata=metadata, document_id=document_id)


class ChatAdapter:
    """A conversation: list of ``{"role": ..., "content": ...}`` messages."""

    source_type = "chat"

    def normalize(self, payload: Any, *, tenant_id: str, metadata: dict[str, Any] | None = None,
                  document_id: str | None = None) -> CanonicalDocument:
        if isinstance(payload, str):
            payload = json.loads(payload)
        if not isinstance(payload, list):
            raise ValidationFailed("chat payload must be a list of messages")
        b = DocumentBuilder()
        for i, msg in enumerate(payload):
            if not isinstance(msg, dict) or "content" not in msg:
                raise ValidationFailed("each chat message needs 'content'")
            role = str(msg.get("role", "user"))
            b.add(str(msg["content"]), kind="message", speaker=role, field_path=f"messages[{i}]")
        return b.build(source_type=self.source_type, tenant_id=tenant_id, metadata=metadata, document_id=document_id)


class ApiPayloadAdapter(JsonAdapter):
    """API request/response payloads: ``{"request": {...}, "response": {...}}`` or any JSON."""

    source_type = "api_payload"
