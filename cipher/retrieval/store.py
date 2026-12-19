"""Lazily (re)builds per-tenant indexes from ``protected_document_views``."""
from __future__ import annotations

import threading

import numpy as np
from sqlalchemy import select

from cipher.retrieval.index import ChunkEntry, TenantIndex
from cipher.storage.db import Database
from cipher.storage.orm import DocumentRecord, ProtectedDocumentView


class IndexManager:
    def __init__(self, db: Database, dim: int) -> None:
        self.db = db
        self.dim = dim
        self._indexes: dict[str, TenantIndex] = {}
        self._lock = threading.Lock()

    def get(self, tenant_id: str) -> TenantIndex:
        with self._lock:
            idx = self._indexes.get(tenant_id)
            if idx is None:
                idx = self._load(tenant_id)
                self._indexes[tenant_id] = idx
            return idx

    def invalidate(self, tenant_id: str) -> None:
        with self._lock:
            self._indexes.pop(tenant_id, None)

    def _load(self, tenant_id: str) -> TenantIndex:
        idx = TenantIndex(self.dim)
        with self.db.session() as s:
            docs = {d.id: d for d in s.scalars(select(DocumentRecord).where(
                DocumentRecord.tenant_id == tenant_id, DocumentRecord.status == "active")).all()}
            rows = s.scalars(select(ProtectedDocumentView).where(ProtectedDocumentView.tenant_id == tenant_id)
                             .order_by(ProtectedDocumentView.document_id, ProtectedDocumentView.chunk_index)).all()
            by_chunk: dict[str, dict[str, ProtectedDocumentView]] = {}
            for r in rows:
                by_chunk.setdefault(r.chunk_id, {})[r.view_type] = r
        for chunk_id, views in by_chunk.items():
            sem = views.get("semantic")
            if sem is None or sem.document_id not in docs or sem.embedding is None:
                continue
            vec = np.frombuffer(sem.embedding, dtype=np.float32)
            if vec.shape[0] != self.dim:
                continue  # embedding model changed; needs re-embedding job
            d = docs[sem.document_id]
            idx.add(ChunkEntry(chunk_id, sem.document_id, sem.chunk_index, sem.access_level, d.source_type,
                               d.metadata_json or {}, views["protected"].content if "protected" in views else "",
                               sem.content, views["entity"].content if "entity" in views else "",
                               frozenset(sem.entity_ids or [])), vec)
        return idx
