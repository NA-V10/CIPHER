"""Relational schema.

Two independent metadata objects / databases:

* ``MainBase`` — operational store used by ingestion and retrieval. Holds **no
  plaintext PII**: only protected views, token identifiers, spans and metadata.
* ``VaultBase`` — identity vault: wrapped data keys and AES-256-GCM encrypted
  original values. Only ``cipher.identity.vault`` opens this database.

See ``docs/DATA_MODEL.md`` for rationale.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, LargeBinary, String, Text,
                        UniqueConstraint)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _uuid() -> str:
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(dt: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; treat stored values as UTC."""
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


UUID = String(36)


class MainBase(DeclarativeBase):
    pass


class VaultBase(DeclarativeBase):
    pass


class Timestamped:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


# ------------------------------------------------------------------ main database
class Tenant(MainBase, Timestamped):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    status: Mapped[str] = mapped_column(String(20), default="active")
    retention_days: Mapped[int] = mapped_column(Integer, default=365)
    settings: Mapped[dict] = mapped_column(JSON, default=dict)


class ApiKey(MainBase, Timestamped):
    __tablename__ = "api_keys"
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)   # HMAC-SHA256 of the key, never the key
    roles: Mapped[list] = mapped_column(JSON, default=list)
    purposes: Mapped[list] = mapped_column(JSON, default=list)       # allowed re-identification purposes
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PrivacyPolicy(MainBase, Timestamped):
    __tablename__ = "privacy_policies"
    __table_args__ = (UniqueConstraint("tenant_id", "version"),)
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(200), default="default")
    document: Mapped[dict] = mapped_column(JSON)
    checksum: Mapped[str] = mapped_column(String(64))
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by: Mapped[str] = mapped_column(String(100), default="system")


class DocumentRecord(MainBase, Timestamped):
    __tablename__ = "document_records"
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    source_type: Mapped[str] = mapped_column(String(30))
    external_ref_hash: Mapped[str | None] = mapped_column(String(64), index=True)
    language: Mapped[str] = mapped_column(String(10), default="und")
    sensitivity: Mapped[str] = mapped_column(String(20), default="internal")
    access_level: Mapped[int] = mapped_column(Integer, default=1)   # caller clearance must be >= this
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict)  # sanitised; no PII
    content_hmac: Mapped[str] = mapped_column(String(64))           # keyed hash for dedup, not reversible
    policy_version: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(20), default="active")
    retention_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DetectedEntity(MainBase, Timestamped):
    __tablename__ = "detected_entities"
    __table_args__ = (Index("ix_detected_doc", "tenant_id", "document_id"),)
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    document_id: Mapped[str] = mapped_column(ForeignKey("document_records.id", ondelete="CASCADE"))
    chunk_id: Mapped[str | None] = mapped_column(String(80))
    entity_type: Mapped[str] = mapped_column(String(40), index=True)
    start: Mapped[int] = mapped_column(Integer)
    end: Mapped[int] = mapped_column(Integer)
    confidence: Mapped[float] = mapped_column(Float)
    detection_method: Mapped[str] = mapped_column(String(40))
    methods: Mapped[list] = mapped_column(JSON, default=list)
    risk_level: Mapped[str] = mapped_column(String(10))
    action: Mapped[str] = mapped_column(String(20))
    entity_id: Mapped[str | None] = mapped_column(String(40), index=True)
    field_path: Mapped[str | None] = mapped_column(String(300))


class EntityRegistry(MainBase, Timestamped):
    __tablename__ = "entity_registry"
    __table_args__ = (UniqueConstraint("tenant_id", "entity_id"),)
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    entity_id: Mapped[str] = mapped_column(String(40))
    entity_type: Mapped[str] = mapped_column(String(40), index=True)
    identity_id: Mapped[str | None] = mapped_column(String(40), index=True)  # resolved identity cluster
    status: Mapped[str] = mapped_column(String(20), default="active")
    mention_count: Mapped[int] = mapped_column(Integer, default=0)
    document_count: Mapped[int] = mapped_column(Integer, default=0)
    semantic_descriptor: Mapped[str | None] = mapped_column(String(200))
    version: Mapped[int] = mapped_column(Integer, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    retention_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class IdentityLink(MainBase, Timestamped):
    """Evidence that two surface tokens denote the same real-world entity."""

    __tablename__ = "identity_links"
    __table_args__ = (UniqueConstraint("tenant_id", "entity_a", "entity_b", "link_type"),)
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    entity_a: Mapped[str] = mapped_column(String(40), index=True)
    entity_b: Mapped[str] = mapped_column(String(40), index=True)
    link_type: Mapped[str] = mapped_column(String(20))      # has_identifier | alias
    confidence: Mapped[float] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(20))         # confirmed | candidate
    evidence_count: Mapped[int] = mapped_column(Integer, default=1)


class RelationshipEdge(MainBase, Timestamped):
    __tablename__ = "relationships"
    __table_args__ = (Index("ix_rel_src", "tenant_id", "source_entity"), Index("ix_rel_tgt", "tenant_id", "target"))
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    document_id: Mapped[str] = mapped_column(ForeignKey("document_records.id", ondelete="CASCADE"), index=True)
    chunk_id: Mapped[str | None] = mapped_column(String(80))
    source_entity: Mapped[str] = mapped_column(String(40))
    relation: Mapped[str] = mapped_column(String(40))
    target: Mapped[str] = mapped_column(String(200))
    target_is_entity: Mapped[bool] = mapped_column(Boolean, default=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.8)


class ProtectedDocumentView(MainBase, Timestamped):
    __tablename__ = "protected_document_views"
    __table_args__ = (Index("ix_view_doc", "tenant_id", "document_id", "view_type"),)
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    document_id: Mapped[str] = mapped_column(ForeignKey("document_records.id", ondelete="CASCADE"))
    chunk_id: Mapped[str] = mapped_column(String(80))
    chunk_index: Mapped[int] = mapped_column(Integer)
    view_type: Mapped[str] = mapped_column(String(20))       # protected | semantic | entity
    content: Mapped[str] = mapped_column(Text)
    entity_ids: Mapped[list] = mapped_column(JSON, default=list)
    embedding: Mapped[bytes | None] = mapped_column(LargeBinary)
    embedding_model: Mapped[str | None] = mapped_column(String(100))
    access_level: Mapped[int] = mapped_column(Integer, default=1)


class TransformationRecord(MainBase, Timestamped):
    __tablename__ = "transformation_records"
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    document_id: Mapped[str] = mapped_column(ForeignKey("document_records.id", ondelete="CASCADE"), index=True)
    policy_id: Mapped[str] = mapped_column(String(36))
    policy_version: Mapped[int] = mapped_column(Integer)
    transformer_version: Mapped[str] = mapped_column(String(20))
    decisions: Mapped[list] = mapped_column(JSON)     # [{entity_type, action, rule, start, end, entity_id}]
    offset_map: Mapped[list] = mapped_column(JSON)    # [[orig_start, orig_end, new_start, new_end], ...]
    counts: Mapped[dict] = mapped_column(JSON)


class RetrievalAuditLog(MainBase, Timestamped):
    __tablename__ = "retrieval_audit_logs"
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), index=True)
    principal: Mapped[str] = mapped_column(String(100))
    correlation_id: Mapped[str] = mapped_column(String(64))
    query_hmac: Mapped[str] = mapped_column(String(64))         # keyed hash of query text, not the text
    resolved_entities: Mapped[list] = mapped_column(JSON)       # token ids only
    result_ids: Mapped[list] = mapped_column(JSON)
    filtered_unauthorized: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[float] = mapped_column(Float)


class ReidentificationAuditLog(MainBase, Timestamped):
    __tablename__ = "reidentification_audit_logs"
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), index=True)
    principal: Mapped[str] = mapped_column(String(100))
    correlation_id: Mapped[str] = mapped_column(String(64))
    entity_ids: Mapped[list] = mapped_column(JSON)
    purpose: Mapped[str] = mapped_column(String(60))
    decision: Mapped[str] = mapped_column(String(20))           # granted | denied
    reason: Mapped[str] = mapped_column(String(200))
    emergency: Mapped[bool] = mapped_column(Boolean, default=False)


class SecurityEvent(MainBase, Timestamped):
    __tablename__ = "security_events"
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str | None] = mapped_column(String(36), index=True)
    principal: Mapped[str | None] = mapped_column(String(100))
    event_type: Mapped[str] = mapped_column(String(60), index=True)
    severity: Mapped[str] = mapped_column(String(10))
    details: Mapped[dict] = mapped_column(JSON, default=dict)   # never raw PII
    correlation_id: Mapped[str | None] = mapped_column(String(64))


# ------------------------------------------------------------------ vault database
class EncryptionKeyVersion(VaultBase, Timestamped):
    __tablename__ = "encryption_key_versions"
    __table_args__ = (UniqueConstraint("tenant_id", "purpose", "version"),)
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36), index=True)
    purpose: Mapped[str] = mapped_column(String(20))
    version: Mapped[int] = mapped_column(Integer)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    kek_id: Mapped[str] = mapped_column(String(60))
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | retiring | retired | destroyed
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ProtectedEntityMapping(VaultBase, Timestamped):
    __tablename__ = "protected_entity_mappings"
    __table_args__ = (
        UniqueConstraint("tenant_id", "key_version", "lookup_hash"),
        Index("ix_mapping_entity", "tenant_id", "entity_id"),
    )
    id: Mapped[str] = mapped_column(UUID, primary_key=True, default=_uuid)
    tenant_id: Mapped[str] = mapped_column(String(36))
    entity_id: Mapped[str] = mapped_column(String(40))
    entity_type: Mapped[str] = mapped_column(String(40))
    key_version: Mapped[int] = mapped_column(Integer)           # tokenization key version of lookup_hash
    lookup_hash: Mapped[str] = mapped_column(String(64))        # HMAC-SHA256(type key, normalised value)
    vault_key_version: Mapped[int] = mapped_column(Integer)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)      # AES-256-GCM(original surface)
    retention_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
