"""Policy evaluation and versioned persistence.

Evaluation order (later wins), each decision recording which rule produced it:

    default_action -> entities[type] -> sensitivity_overrides[level][type]
    -> role_overrides[role][type] -> invariants (secrets: remove)

A detection below the rule's ``min_confidence`` gets ``keep`` *unless* it is high or
critical risk, in which case the stricter action is still applied (fail-closed).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

import yaml
from sqlalchemy import func, select, update

from cipher.core.errors import NotFound, ValidationFailed
from cipher.core.models import Detection
from cipher.core.types import SECRET_TYPES
from cipher.detection.custom import CustomRecognizer
from cipher.policy.models import DEFAULT_POLICY, EntityRule, PolicyDocument
from cipher.storage.db import Database
from cipher.storage.orm import PrivacyPolicy


@dataclass(frozen=True)
class Decision:
    action: str
    rule: str
    preserve_semantics: bool = False
    generalize_to: str | None = None


@dataclass
class ActivePolicy:
    id: str
    tenant_id: str
    version: int
    document: PolicyDocument
    checksum: str

    def custom_recognizers(self) -> list[CustomRecognizer]:
        return [CustomRecognizer.from_dict(r) for r in self.document.custom_recognizers]

    def decide(self, det: Detection, sensitivity: str = "internal", role: str | None = None,
               min_confidence: float | None = None) -> Decision:
        """``min_confidence`` can only lower the rule's bar (more protection), never raise it."""
        doc = self.document
        etype = det.entity_type
        rule: EntityRule = EntityRule(action=doc.default_action)
        where = "default_action"
        if etype in doc.entities:
            rule, where = doc.entities[etype], f"entities.{etype}"
        over = doc.sensitivity_overrides.get(sensitivity, {})
        if etype in over:
            rule, where = over[etype], f"sensitivity_overrides.{sensitivity}.{etype}"
        if role and etype in doc.role_overrides.get(role, {}):
            rule, where = doc.role_overrides[role][etype], f"role_overrides.{role}.{etype}"
        if etype in {t.value for t in SECRET_TYPES}:
            return Decision("remove", "invariant.secret")
        threshold = rule.min_confidence if rule.min_confidence is not None else doc.min_confidence
        if min_confidence is not None:
            threshold = min(threshold, min_confidence)
        if det.confidence < threshold and det.risk_level not in {"high", "critical"}:
            return Decision("keep", f"{where}.below_min_confidence")
        return Decision(rule.action, where, rule.preserve_semantics, rule.generalize_to)

    def apply(self, dets: list[Detection], sensitivity: str = "internal", role: str | None = None,
              min_confidence: float | None = None) -> list[Decision]:
        out = []
        for d in dets:
            dec = self.decide(d, sensitivity, role, min_confidence)
            d.action = dec.action
            d.attributes["policy_rule"] = dec.rule
            d.attributes["preserve_semantics"] = dec.preserve_semantics
            if dec.generalize_to:
                d.attributes["generalize_to"] = dec.generalize_to
            out.append(dec)
        return out


def checksum(doc: PolicyDocument) -> str:
    return hashlib.sha256(json.dumps(doc.model_dump(), sort_keys=True).encode()).hexdigest()


def parse_policy(data: dict[str, Any] | str) -> PolicyDocument:
    if isinstance(data, str):
        data = yaml.safe_load(data)
    try:
        doc = PolicyDocument.model_validate(data)
        for r in doc.custom_recognizers:
            CustomRecognizer.from_dict(r)  # validates patterns
        return doc
    except ValidationFailed:
        raise
    except Exception as exc:
        raise ValidationFailed(f"invalid policy: {exc}") from exc


class PolicyStore:
    """Policies are immutable versions; activating one deactivates the rest."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._cache: dict[str, ActivePolicy] = {}

    def create(self, tenant_id: str, data: dict[str, Any] | str, created_by: str, activate: bool = True) -> ActivePolicy:
        doc = parse_policy(data)
        with self.db.session() as s:
            ver = (s.scalar(select(func.max(PrivacyPolicy.version)).where(PrivacyPolicy.tenant_id == tenant_id)) or 0) + 1
            row = PrivacyPolicy(tenant_id=tenant_id, version=ver, name=doc.name, document=doc.model_dump(),
                                checksum=checksum(doc), is_active=False, created_by=created_by)
            s.add(row)
            s.flush()
            if activate:
                s.execute(update(PrivacyPolicy).where(PrivacyPolicy.tenant_id == tenant_id).values(is_active=False))
                row.is_active = True
            pid = row.id
        self._cache.pop(tenant_id, None)
        return ActivePolicy(pid, tenant_id, ver, doc, checksum(doc))

    def active(self, tenant_id: str) -> ActivePolicy:
        if tenant_id in self._cache:
            return self._cache[tenant_id]
        with self.db.session() as s:
            row = s.scalar(select(PrivacyPolicy).where(PrivacyPolicy.tenant_id == tenant_id, PrivacyPolicy.is_active))
            if row is None:
                pass
            else:
                ap = ActivePolicy(row.id, tenant_id, row.version, PolicyDocument.model_validate(row.document), row.checksum)
                self._cache[tenant_id] = ap
                return ap
        return self.create(tenant_id, DEFAULT_POLICY, created_by="system")

    def list(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = s.scalars(select(PrivacyPolicy).where(PrivacyPolicy.tenant_id == tenant_id)
                             .order_by(PrivacyPolicy.version.desc())).all()
            return [{"id": r.id, "version": r.version, "name": r.name, "is_active": r.is_active, "checksum": r.checksum,
                     "created_by": r.created_by, "created_at": r.created_at.isoformat(), "document": r.document}
                    for r in rows]

    def activate(self, tenant_id: str, version: int) -> None:
        with self.db.session() as s:
            row = s.scalar(select(PrivacyPolicy).where(PrivacyPolicy.tenant_id == tenant_id, PrivacyPolicy.version == version))
            if row is None:
                raise NotFound("policy version not found")
            s.execute(update(PrivacyPolicy).where(PrivacyPolicy.tenant_id == tenant_id).values(is_active=False))
            row.is_active = True
        self._cache.pop(tenant_id, None)
