"""/policies, /health, /metrics, /guard, /audit, /stats, /benchmarks."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from sqlalchemy import func, select, text

from cipher.api.deps import container, require
from cipher.api.schemas import GuardRequest, PolicyCreateRequest
from cipher.core.errors import ValidationFailed
from cipher.detection.base import DetectionContext
from cipher.security.auth import Principal
from cipher.services.container import Container
from cipher.storage.orm import (DetectedEntity, DocumentRecord, EntityRegistry, ReidentificationAuditLog,
                                SecurityEvent, TransformationRecord)

router = APIRouter(prefix="/api/v1", tags=["operations"])
BENCH_RESULTS = Path(__file__).resolve().parents[3] / "bench" / "results" / "latest.json"


@router.get("/policies")
def get_policies(p: Principal = Depends(require("policies:read")), c: Container = Depends(container)):
    c.policies.active(p.tenant_id)
    return c.policies.list(p.tenant_id)


@router.post("/policies")
def create_policy(req: PolicyCreateRequest, p: Principal = Depends(require("policies:write")),
                  c: Container = Depends(container)):
    data = req.policy if req.policy is not None else req.policy_yaml
    if data is None:
        raise ValidationFailed("provide 'policy' or 'policy_yaml'")
    ap = c.policies.create(p.tenant_id, data, created_by=p.audit_id, activate=req.activate)
    c.audit.security_event("policy_created", "low", p.tenant_id, p.audit_id, version=ap.version, checksum=ap.checksum,
                           activated=req.activate)
    return {"id": ap.id, "version": ap.version, "checksum": ap.checksum, "active": req.activate}


@router.post("/policies/{version}/activate")
def activate_policy(version: int, p: Principal = Depends(require("policies:write")), c: Container = Depends(container)):
    c.policies.activate(p.tenant_id, version)
    c.audit.security_event("policy_activated", "low", p.tenant_id, p.audit_id, version=version)
    return {"active_version": version}


@router.post("/guard/output")
def guard_output(req: GuardRequest, p: Principal = Depends(require("query")), c: Container = Depends(container)):
    res = c.guard.check(req.text, p.tenant_id, c.policies.active(p.tenant_id),
                        set(req.allowed_entity_ids) if req.allowed_entity_ids is not None else None)
    return {"text": res.text, "findings": res.findings, "modified": res.modified, "leak_detected": res.leaked}


@router.get("/health")
def health(c: Container = Depends(container)):
    checks: dict[str, dict] = {}
    for name, db in (("database", c.db), ("vault", c.vault_db)):
        try:
            with db.session() as s:
                s.execute(text("SELECT 1"))
            checks[name] = {"status": "ok"}
        except Exception as exc:
            checks[name] = {"status": "error", "error": type(exc).__name__}
    try:
        c.engine.detect("health check", DetectionContext("__health__"))
        checks["detection"] = {"status": "ok", "detectors": [d.name for d in c.engine.detectors]}
    except Exception as exc:
        checks["detection"] = {"status": "error", "error": type(exc).__name__}
    checks["optional_detectors"] = {"status": "ok", "presidio": c.optional_detectors.get("presidio", "disabled"),
                                    "gliner": c.optional_detectors.get("gliner", "disabled")}
    checks["embedding"] = {"status": "ok", "provider": c.query.retriever.embedder.name}
    checks["reidentification"] = {"status": "ok", "enabled": c.reid.enabled}
    overall = "ok" if all(v["status"] == "ok" for v in checks.values()) else "degraded"
    return {"status": overall, "checks": checks, "environment": c.settings.environment}


@router.get("/metrics")
def metrics(format: str = "json", p: Principal = Depends(require("metrics:read")), c: Container = Depends(container)):
    if format == "prometheus":
        return PlainTextResponse(c.metrics.prometheus())
    return c.metrics.snapshot()


@router.get("/stats")
def stats(p: Principal = Depends(require("entities:read")), c: Container = Depends(container)):
    """Overview dashboard figures for the caller's tenant."""
    t = p.tenant_id
    with c.db.session() as s:
        docs = s.scalar(select(func.count()).select_from(DocumentRecord).where(DocumentRecord.tenant_id == t)) or 0
        by_type = dict(s.execute(select(DetectedEntity.entity_type, func.count()).where(DetectedEntity.tenant_id == t)
                                 .group_by(DetectedEntity.entity_type)).all())
        by_action = dict(s.execute(select(DetectedEntity.action, func.count()).where(DetectedEntity.tenant_id == t)
                                   .group_by(DetectedEntity.action)).all())
        ents = s.scalar(select(func.count()).select_from(EntityRegistry).where(EntityRegistry.tenant_id == t)) or 0
        alerts = s.scalars(select(SecurityEvent).where(SecurityEvent.tenant_id == t)
                           .order_by(SecurityEvent.created_at.desc()).limit(20)).all()
        transforms = s.scalar(select(func.count()).select_from(TransformationRecord).where(TransformationRecord.tenant_id == t)) or 0
    total = sum(by_action.values())
    protected = total - by_action.get("keep", 0)
    bench = json.loads(BENCH_RESULTS.read_text()) if BENCH_RESULTS.exists() else None
    return {"documents_processed": docs, "pii_detected": total, "entities_registered": ents,
            "entities_by_type": by_type, "actions": by_action, "transformation_records": transforms,
            "masking_rate": round(protected / total, 4) if total else None,
            "retrieval_preservation_index": (bench or {}).get("headline", {}).get("rpi_cipher_dual_view"),
            "privacy_alerts": [{"event_type": a.event_type, "severity": a.severity, "created_at": a.created_at.isoformat()}
                               for a in alerts]}


@router.get("/audit/reidentification")
def reid_audit(p: Principal = Depends(require("audit:read")), c: Container = Depends(container)):
    with c.db.session() as s:
        rows = s.scalars(select(ReidentificationAuditLog).where(ReidentificationAuditLog.tenant_id == p.tenant_id)
                         .order_by(ReidentificationAuditLog.created_at.desc()).limit(200)).all()
        return [{"principal": r.principal, "entity_ids": r.entity_ids, "purpose": r.purpose, "decision": r.decision,
                 "reason": r.reason, "emergency": r.emergency, "created_at": r.created_at.isoformat()} for r in rows]


@router.get("/audit/security-events")
def security_events(p: Principal = Depends(require("audit:read")), c: Container = Depends(container)):
    with c.db.session() as s:
        rows = s.scalars(select(SecurityEvent).where(SecurityEvent.tenant_id == p.tenant_id)
                         .order_by(SecurityEvent.created_at.desc()).limit(200)).all()
        return [{"event_type": r.event_type, "severity": r.severity, "details": r.details, "principal": r.principal,
                 "created_at": r.created_at.isoformat()} for r in rows]


@router.get("/benchmarks/latest")
def benchmarks(p: Principal = Depends(require("policies:read"))):
    if not BENCH_RESULTS.exists():
        return {"available": False, "hint": "run: python -m bench.run"}
    return {"available": True, **json.loads(BENCH_RESULTS.read_text())}
