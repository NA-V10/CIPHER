"""/detect, /transform, /ingest, /documents."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select

from cipher.api.deps import container, require
from cipher.api.schemas import (ChunkViewOut, DetectionOut, DetectRequest, DetectResponse, IngestRequest, IngestResponse,
                                TransformRequest, TransformResponse)
from cipher.core.errors import ValidationFailed
from cipher.core.models import CanonicalDocument, Detection
from cipher.detection.base import DetectionContext
from cipher.security.auth import Principal
from cipher.services.container import Container
from cipher.storage.orm import DocumentRecord

router = APIRouter(prefix="/api/v1", tags=["protection"])


def _detection_out(d: Detection, doc: CanonicalDocument | None) -> DetectionOut:
    return DetectionOut(entity_type=d.entity_type, start=d.start, end=d.end, confidence=d.confidence,
                        detection_method=d.detection_method, methods=d.methods, risk_level=d.risk_level,
                        source=d.source, action=d.action, context_signals=d.context_signals, field_path=d.field_path,
                        entity_id=d.entity_id, policy_rule=d.attributes.get("policy_rule"),
                        location=doc.locate(d.start, d.end) if doc else {})


def _normalize(c: Container, req, tenant_id: str) -> CanonicalDocument:
    try:
        payload = req.resolved_payload()
    except ValueError as exc:
        raise ValidationFailed(str(exc)) from exc
    return c.adapters.normalize(req.source_type if req.text is None else "text", payload, tenant_id=tenant_id,
                                metadata=req.metadata)


@router.post("/detect", response_model=DetectResponse)
def detect(req: DetectRequest, p: Principal = Depends(require("detect")), c: Container = Depends(container)):
    """Detect sensitive spans. Returns offsets and provenance only, never the matched text."""
    doc = _normalize(c, req, p.tenant_id)
    policy = c.policies.active(p.tenant_id)
    ctx = DetectionContext(tenant_id=p.tenant_id, conversation_history=req.conversation_history,
                           allowlist=frozenset(a.lower() for a in policy.document.allowlist))
    rep = c.engine.detect_document(doc, ctx, policy.custom_recognizers())
    policy.apply(rep.detections, req.sensitivity)
    for d in rep.detections:
        c.metrics.inc("cipher_entities_detected_total", entity_type=d.entity_type, method=d.detection_method)
    c.metrics.observe("cipher_detection_latency_ms", sum(rep.timings_ms.values()))
    return DetectResponse(detections=[_detection_out(d, doc) for d in rep.detections], language=doc.language,
                          detectors=rep.detectors, timings_ms=rep.timings_ms)


@router.post("/transform", response_model=TransformResponse)
def transform(req: TransformRequest, p: Principal = Depends(require("transform")), c: Container = Depends(container)):
    """Protect content without storing documents. Tokens are registered in the vault so they stay stable."""
    doc = _normalize(c, req, p.tenant_id)
    policy = c.policies.active(p.tenant_id)
    r = c.pipeline.protect(doc, policy, sensitivity=req.sensitivity, role=req.role,
                           conversation_history=req.conversation_history)
    for a, n in r.transform.counts.items():
        c.metrics.inc("cipher_transformations_total", n, action=a)
    c.metrics.observe("cipher_transformation_latency_ms", sum(r.timings_ms.values()))
    return TransformResponse(
        document_id=doc.document_id, protected_text=r.transform.text,
        chunks=[ChunkViewOut(chunk_id=ch.chunk_id, protected_text=ch.protected, semantic_view=ch.semantic,
                             entity_view=ch.entity, entity_ids=ch.entity_ids) for ch in r.chunks],
        detections=[_detection_out(d, doc) for d in r.detections],
        entities=[{"entity_id": pr.entity_id, "entity_type": pr.entity_type, "semantic_descriptor": pr.descriptor,
                   "relationships": pr.relationships} for pr in r.profiles.values()],
        relationships=[{"source": x.source_entity, "relation": x.relation, "target": x.target,
                        "target_is_entity": x.target_is_entity} for x in r.relationships],
        summary=r.summary(), policy_version=policy.version, timings_ms=r.timings_ms)


@router.post("/ingest", response_model=IngestResponse)
def ingest(req: IngestRequest, p: Principal = Depends(require("ingest")), c: Container = Depends(container)):
    try:
        payload = req.resolved_payload()
    except ValueError as exc:
        raise ValidationFailed(str(exc)) from exc
    source = req.source_type if req.text is None else "text"
    rec, r = c.ingestion.ingest(p.tenant_id, source, payload, metadata=req.metadata, sensitivity=req.sensitivity,
                                access_level=req.access_level, external_ref=req.external_ref,
                                conversation_history=req.conversation_history)
    c.metrics.inc("cipher_documents_processed_total", source_type=source)
    for d in r.detections:
        c.metrics.inc("cipher_entities_detected_total", entity_type=d.entity_type, method=d.detection_method)
    for a, n in r.transform.counts.items():
        c.metrics.inc("cipher_transformations_total", n, action=a)
    c.metrics.observe("cipher_ingest_latency_ms", sum(r.timings_ms.values()))
    if rec.metadata_json.get("_injection_risk") == "high":
        c.audit.security_event("prompt_injection_flagged", "medium", p.tenant_id, p.audit_id, document_id=rec.id,
                               signals=rec.metadata_json.get("_injection_signals", []))
    return IngestResponse(document_id=rec.id, chunks=len(r.chunks), summary=r.summary(), policy_version=rec.policy_version,
                          injection_risk=rec.metadata_json.get("_injection_risk", "none"))


@router.get("/documents")
def list_documents(limit: int = 50, p: Principal = Depends(require("entities:read")), c: Container = Depends(container)):
    with c.db.session() as s:
        rows = s.scalars(select(DocumentRecord).where(DocumentRecord.tenant_id == p.tenant_id,
                                                      DocumentRecord.access_level <= p.clearance)
                         .order_by(DocumentRecord.created_at.desc()).limit(min(limit, 500))).all()
        return [{"document_id": r.id, "source_type": r.source_type, "language": r.language, "sensitivity": r.sensitivity,
                 "access_level": r.access_level, "policy_version": r.policy_version, "metadata": r.metadata_json,
                 "created_at": r.created_at.isoformat()} for r in rows]


@router.delete("/documents/{document_id}")
def delete_document(document_id: str, p: Principal = Depends(require("documents:delete")), c: Container = Depends(container)):
    c.ingestion.delete_document(p.tenant_id, document_id)
    c.audit.security_event("document_deleted", "low", p.tenant_id, p.audit_id, document_id=document_id)
    return {"deleted": document_id}
