"""/reidentify, /entities, /keys."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import or_, select

from cipher.api.deps import container, require
from cipher.api.schemas import ReidentifyRequest, RotateRequest
from cipher.core.errors import NotFound
from cipher.security.auth import Principal
from cipher.services.container import Container
from cipher.storage.orm import EntityRegistry, IdentityLink, RelationshipEdge

router = APIRouter(prefix="/api/v1", tags=["identity"])


@router.post("/reidentify")
def reidentify(req: ReidentifyRequest, p: Principal = Depends(require("reidentify")), c: Container = Depends(container)):
    """Strictest endpoint: disabled by default; policy, role, purpose, tenant and rate checks; always audited."""
    values = c.reid.reidentify(p, req.entity_ids, req.purpose, req.justification, req.emergency)
    return {"values": values, "purpose": req.purpose, "audited": True}


def _entity_dict(r: EntityRegistry) -> dict:
    return {"entity_id": r.entity_id, "entity_type": r.entity_type, "identity_id": r.identity_id, "status": r.status,
            "mention_count": r.mention_count, "document_count": r.document_count,
            "semantic_descriptor": r.semantic_descriptor, "version": r.version, "tenant_scope": r.tenant_id,
            "mapping_status": "vaulted" if r.status == "active" else r.status,
            "created_at": r.created_at.isoformat(), "updated_at": r.updated_at.isoformat() if r.updated_at else None}


@router.get("/entities")
def list_entities(entity_type: str | None = None, limit: int = 100, p: Principal = Depends(require("entities:read")),
                  c: Container = Depends(container)):
    with c.db.session() as s:
        q = select(EntityRegistry).where(EntityRegistry.tenant_id == p.tenant_id)
        if entity_type:
            q = q.where(EntityRegistry.entity_type == entity_type)
        rows = s.scalars(q.order_by(EntityRegistry.mention_count.desc()).limit(min(limit, 1000))).all()
        return [_entity_dict(r) for r in rows]


@router.get("/entities/{entity_id}")
def get_entity(entity_id: str, p: Principal = Depends(require("entities:read")), c: Container = Depends(container)):
    """Entity metadata, relationships and identity links. Never the original value."""
    with c.db.session() as s:
        r = s.scalar(select(EntityRegistry).where(EntityRegistry.tenant_id == p.tenant_id,
                                                  EntityRegistry.entity_id == entity_id))
        if r is None:
            raise NotFound("entity not found")  # same answer for other tenants' ids
        edges = s.scalars(select(RelationshipEdge).where(
            RelationshipEdge.tenant_id == p.tenant_id,
            or_(RelationshipEdge.source_entity == entity_id, RelationshipEdge.target == entity_id))).all()
        links = s.scalars(select(IdentityLink).where(
            IdentityLink.tenant_id == p.tenant_id,
            or_(IdentityLink.entity_a == entity_id, IdentityLink.entity_b == entity_id))).all()
        out = _entity_dict(r)
        out["relationships"] = [{"source": e.source_entity, "relation": e.relation, "target": e.target,
                                 "target_is_entity": e.target_is_entity, "document_id": e.document_id} for e in edges]
        out["identity_links"] = [{"other": l.entity_b if l.entity_a == entity_id else l.entity_a, "type": l.link_type,
                                  "status": l.status, "confidence": l.confidence, "evidence": l.evidence_count}
                                 for l in links]
        return out


@router.post("/keys/rotate")
def rotate_keys(req: RotateRequest, p: Principal = Depends(require("keys:rotate")), c: Container = Depends(container)):
    if req.purpose == "tokenization":
        v = c.vault.rotate_tokenization_key(p.tenant_id)
    else:
        v = c.vault.rotate_vault_key(p.tenant_id)
    c.audit.security_event("key_rotated", "low", p.tenant_id, p.audit_id, purpose=req.purpose, new_version=v)
    return {"purpose": req.purpose, "active_version": v}
