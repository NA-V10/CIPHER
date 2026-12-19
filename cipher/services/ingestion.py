"""Ingestion: protect a document and persist every artefact except plaintext."""
from __future__ import annotations

import hashlib
import hmac
from datetime import timedelta
from typing import Any

import numpy as np
from sqlalchemy import select

from cipher.core.errors import NotFound
from cipher.core.models import CanonicalDocument
from cipher.detection.base import DetectionContext
from cipher.embedding.providers import Embedder
from cipher.guard.injection import screen
from cipher.identity.keys import KeyManager
from cipher.identity.resolution import LinkEvidence
from cipher.ingest.registry import AdapterRegistry
from cipher.policy.engine import ActivePolicy, PolicyStore
from cipher.policy.models import SENSITIVITY_LEVELS
from cipher.retrieval.index import ChunkEntry
from cipher.retrieval.store import IndexManager
from cipher.services.protection import ProtectionPipeline, ProtectionResult
from cipher.storage.db import Database
from cipher.storage.orm import (DetectedEntity, DocumentRecord, EntityRegistry, IdentityLink, ProtectedDocumentView,
                                RelationshipEdge, TransformationRecord, aware, utcnow)
from cipher.transform.engine import TRANSFORMER_VERSION, apply_transformations

SAFE_METADATA_KEYS = {"title", "category", "department", "tags", "source", "table", "section", "doc_type", "year"}


def keyed_hash(keys: KeyManager, tenant_id: str, purpose: str, value: str) -> str:
    """Tenant-keyed, non-reversible hash for dedup and audit correlation (never a plain hash)."""
    k = keys.tokenization_key(tenant_id, f"__{purpose}__", keys.active_version(tenant_id, "tokenization")).reveal()
    return hmac.new(k, value.encode(), hashlib.sha256).hexdigest()


class IngestionService:
    def __init__(self, db: Database, adapters: AdapterRegistry, pipeline: ProtectionPipeline, policies: PolicyStore,
                 embedder: Embedder, indexes: IndexManager, keys: KeyManager) -> None:
        self.db, self.adapters, self.pipeline, self.policies = db, adapters, pipeline, policies
        self.embedder, self.indexes, self.keys = embedder, indexes, keys

    # -------------------------------------------------------------------------------
    def sanitize_metadata(self, tenant_id: str, metadata: dict[str, Any], policy: ActivePolicy) -> dict[str, Any]:
        """Metadata can carry PII too: values are scanned and transformed; unknown keys are dropped
        unless their values are clean."""
        out: dict[str, Any] = {}
        for k, v in (metadata or {}).items():
            if not isinstance(v, (str, int, float, bool)):
                continue
            sval = str(v)
            dets = self.pipeline.engine.detect(sval, DetectionContext(tenant_id=tenant_id)).detections
            if not dets:
                out[k] = v
                continue
            policy.apply(dets)
            for d in dets:
                if d.action == "stable_tokenize":
                    d.action = "redact"  # metadata never gets resolvable tokens
            out[k] = apply_transformations(sval, dets).text
        return out

    def ingest(self, tenant_id: str, source_type: str, payload: Any, *, metadata: dict[str, Any] | None = None,
               sensitivity: str = "internal", access_level: int | None = None, external_ref: str | None = None,
               conversation_history: list[str] | None = None) -> tuple[DocumentRecord, ProtectionResult]:
        policy = self.policies.active(tenant_id)
        doc = self.adapters.normalize(source_type, payload, tenant_id=tenant_id, metadata=metadata)
        result = self.pipeline.protect(doc, policy, sensitivity=sensitivity, conversation_history=conversation_history)
        level = access_level if access_level is not None else SENSITIVITY_LEVELS.get(sensitivity, 1)
        record = self._persist(doc, result, policy, sensitivity, level, external_ref)
        return record, result

    def _persist(self, doc: CanonicalDocument, r: ProtectionResult, policy: ActivePolicy, sensitivity: str,
                 level: int, external_ref: str | None) -> DocumentRecord:
        tenant = doc.tenant_id
        retention = utcnow() + timedelta(days=policy.document.retention_days)
        meta = self.sanitize_metadata(tenant, doc.metadata, policy)
        inj = screen(doc.text)
        meta["_injection_risk"] = inj.risk
        if inj.signals:
            meta["_injection_signals"] = inj.signals
        semantic_texts = [c.semantic for c in r.chunks]
        vectors = self.embedder.embed(semantic_texts) if semantic_texts else np.zeros((0, self.embedder.dim))
        with self.db.session() as s:
            rec = DocumentRecord(id=doc.document_id, tenant_id=tenant, source_type=doc.source_type,
                                 external_ref_hash=keyed_hash(self.keys, tenant, "ref", external_ref) if external_ref else None,
                                 language=doc.language, sensitivity=sensitivity, access_level=level, metadata_json=meta,
                                 content_hmac=keyed_hash(self.keys, tenant, "content", doc.text),
                                 policy_version=policy.version, retention_until=retention)
            s.add(rec)
            s.flush()
            chunk_of = {}
            for ch in doc.chunks:
                for d in r.detections:
                    if ch.start <= d.start < ch.end:
                        chunk_of[id(d)] = ch.chunk_id
            for d in r.detections:
                s.add(DetectedEntity(tenant_id=tenant, document_id=doc.document_id, chunk_id=chunk_of.get(id(d)),
                                     entity_type=d.entity_type, start=d.start, end=d.end, confidence=d.confidence,
                                     detection_method=d.detection_method, methods=d.methods, risk_level=d.risk_level,
                                     action=d.action or "keep", entity_id=d.entity_id, field_path=d.field_path))
            self._upsert_registry(s, tenant, r, retention)
            self._upsert_links(s, tenant, r.resolution.links)
            for rel in r.relationships:
                chunk = next((c.chunk_id for c in r.chunks if rel.source_entity in c.entity_ids), None)
                s.add(RelationshipEdge(tenant_id=tenant, document_id=doc.document_id, chunk_id=chunk,
                                       source_entity=rel.source_entity, relation=rel.relation, target=rel.target,
                                       target_is_entity=rel.target_is_entity, confidence=rel.confidence))
            for c, vec in zip(r.chunks, vectors):
                for view, content in (("protected", c.protected), ("semantic", c.semantic), ("entity", c.entity)):
                    s.add(ProtectedDocumentView(
                        tenant_id=tenant, document_id=doc.document_id, chunk_id=c.chunk_id, chunk_index=c.index,
                        view_type=view, content=content, entity_ids=c.entity_ids, access_level=level,
                        embedding=vec.astype(np.float32).tobytes() if view == "semantic" else None,
                        embedding_model=self.embedder.name if view == "semantic" else None))
            s.add(TransformationRecord(tenant_id=tenant, document_id=doc.document_id, policy_id=policy.id,
                                       policy_version=policy.version, transformer_version=TRANSFORMER_VERSION,
                                       decisions=r.transform.decisions,
                                       offset_map=[list(m) for m in r.transform.offset_map], counts=r.transform.counts))
        self._recompute_identities(tenant)
        idx = self.indexes.get(tenant)
        for c, vec in zip(r.chunks, vectors):
            idx.add(ChunkEntry(c.chunk_id, doc.document_id, c.index, level, doc.source_type, meta, c.protected,
                               c.semantic, c.entity, frozenset(c.entity_ids)), vec)
        return rec

    def _upsert_registry(self, s, tenant: str, r: ProtectionResult, retention) -> None:
        counts: dict[str, int] = {}
        types: dict[str, str] = {}
        for m in r.resolution.mentions:
            if m.resolution == "exact":
                counts[m.entity_id] = counts.get(m.entity_id, 0) + 1
                types[m.entity_id] = m.entity_type
        for eid, n in counts.items():
            row = s.scalar(select(EntityRegistry).where(EntityRegistry.tenant_id == tenant, EntityRegistry.entity_id == eid))
            desc = r.profiles.get(eid).descriptor if eid in r.profiles else None
            if row is None:
                s.add(EntityRegistry(tenant_id=tenant, entity_id=eid, entity_type=types[eid], mention_count=n,
                                     document_count=1, semantic_descriptor=desc, retention_until=retention))
            else:
                row.mention_count += n
                row.document_count += 1
                row.retention_until = max(aware(row.retention_until), retention) if row.retention_until else retention
                if desc and desc != row.semantic_descriptor:
                    row.semantic_descriptor = desc
                    row.version += 1
                if row.status == "erased":
                    row.status = "active"
                    row.version += 1

    def _upsert_links(self, s, tenant: str, links: list[LinkEvidence]) -> None:
        for l in links:
            a, b = sorted((l.entity_a, l.entity_b)) if l.link_type == "alias" else (l.entity_a, l.entity_b)
            row = s.scalar(select(IdentityLink).where(IdentityLink.tenant_id == tenant, IdentityLink.entity_a == a,
                                                      IdentityLink.entity_b == b, IdentityLink.link_type == l.link_type))
            if row is None:
                s.add(IdentityLink(tenant_id=tenant, entity_a=a, entity_b=b, link_type=l.link_type,
                                   confidence=l.confidence, status=l.status))
            else:
                row.evidence_count += 1
                row.confidence = max(row.confidence, l.confidence)
                if l.status == "confirmed" or row.evidence_count >= 3:
                    row.status = "confirmed"

    def _recompute_identities(self, tenant: str) -> None:
        """Identity clusters.

        1. Strong identifiers (e-mail, phone, IDs) cluster over ``co_identifier`` links, which
           only arise when one document attaches both to the same person.
        2. A name token joins a cluster only if *all* its confirmed identifiers fall in one
           cluster. A name attached to identifiers of different clusters (two people sharing a
           name) stays unassigned: ambiguous identities are left unresolved, never merged.
        """
        with self.db.session() as s:
            links = s.scalars(select(IdentityLink).where(IdentityLink.tenant_id == tenant,
                                                         IdentityLink.status == "confirmed")).all()
            parent: dict[str, str] = {}

            def find(x: str) -> str:
                parent.setdefault(x, x)
                while parent[x] != x:
                    parent[x] = parent[parent[x]]
                    x = parent[x]
                return x

            name_links: dict[str, set[str]] = {}
            for l in links:
                if l.link_type == "co_identifier":
                    ra, rb = find(l.entity_a), find(l.entity_b)
                    if ra != rb:
                        parent[max(ra, rb)] = min(ra, rb)
                elif l.link_type == "has_identifier":
                    find(l.entity_b)
                    name_links.setdefault(l.entity_a, set()).add(l.entity_b)
            clusters: dict[str, list[str]] = {}
            for x in list(parent):
                clusters.setdefault(find(x), []).append(x)
            ident = {}
            for members in clusters.values():
                cid = "id_" + hashlib.sha256("|".join(sorted(members)).encode()).hexdigest()[:12]
                for m in members:
                    ident[m] = cid
            for name, ids in name_links.items():
                cids = {ident[i] for i in ids}
                ident[name] = cids.pop() if len(cids) == 1 else None  # ambiguous -> unresolved
            if ident:
                for row in s.scalars(select(EntityRegistry).where(EntityRegistry.tenant_id == tenant,
                                                                  EntityRegistry.entity_id.in_(list(ident)))).all():
                    row.identity_id = ident[row.entity_id]

    # -------------------------------------------------------------------------------
    def delete_document(self, tenant_id: str, document_id: str) -> None:
        """Secure deletion: views, spans, edges and records go; the index forgets the document."""
        with self.db.session() as s:
            rec = s.get(DocumentRecord, document_id)
            if rec is None or rec.tenant_id != tenant_id:
                raise NotFound("document not found")
            s.delete(rec)  # cascades
        self.indexes.get(tenant_id).remove_document(document_id)

    def purge_expired(self) -> int:
        now = utcnow()
        with self.db.session() as s:
            expired = s.scalars(select(DocumentRecord).where(DocumentRecord.retention_until < now)).all()
            pairs = [(d.tenant_id, d.id) for d in expired]
        for t, d in pairs:
            self.delete_document(t, d)
        return len(pairs)
