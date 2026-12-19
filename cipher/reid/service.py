"""Controlled re-identification.

The only component holding the vault's grant issuer. Every request passes, in order:

1. global switch ``CIPHER_REIDENTIFICATION_ENABLED`` (off by default);
2. tenant policy ``reidentification.enabled`` (off by default);
3. principal permission ``reidentify`` and role in ``allowed_roles``
   (or, if configured, emergency access with a written justification);
4. purpose in the policy's purposes and, if the API key is purpose-bound, in its purposes;
5. size limit and rate limit;
6. tenant ownership: every requested entity id must exist in the caller's tenant registry.

Every decision — grant or denial — is written to ``reidentification_audit_logs``;
denials also raise a security event. Original values are returned to the caller only;
they are never logged or audited.
"""
from __future__ import annotations

from sqlalchemy import select

from cipher.core.errors import AccessDenied, FeatureDisabled
from cipher.identity.vault import GrantIssuer, IdentityVault
from cipher.policy.engine import PolicyStore
from cipher.security.audit import AuditLogger
from cipher.security.auth import Principal, RateLimiter
from cipher.storage.db import Database
from cipher.storage.orm import EntityRegistry


class ReidentificationService:
    def __init__(self, vault: IdentityVault, issuer: GrantIssuer, db: Database, policies: PolicyStore,
                 audit: AuditLogger, enabled: bool, limiter: RateLimiter | None = None) -> None:
        self._vault, self._issuer = vault, issuer
        self.db, self.policies, self.audit, self.enabled = db, policies, audit, enabled
        self.limiter = limiter or RateLimiter(rate_per_min=10, burst=5)

    def _deny(self, p: Principal, ids: list[str], purpose: str, reason: str, emergency: bool = False,
              exc: type[Exception] = AccessDenied) -> None:
        self.audit.reidentification(p.tenant_id, p.audit_id, ids, purpose, "denied", reason, emergency)
        self.audit.security_event("reidentification_denied", "high", p.tenant_id, p.audit_id, reason=reason,
                                  entity_count=len(ids))
        raise exc(f"re-identification denied: {reason}")

    def reidentify(self, p: Principal, entity_ids: list[str], purpose: str, justification: str = "",
                   emergency: bool = False) -> dict[str, str]:
        ids = list(dict.fromkeys(entity_ids))
        if not self.enabled:
            self._deny(p, ids, purpose, "disabled_globally", emergency, FeatureDisabled)
        pol = self.policies.active(p.tenant_id).document.reidentification
        if not pol.enabled:
            self._deny(p, ids, purpose, "disabled_by_tenant_policy", emergency, FeatureDisabled)
        if "reidentify" not in p.permissions:
            self._deny(p, ids, purpose, "missing_permission", emergency)
        role_ok = any(r in pol.allowed_roles for r in p.roles)
        if not role_ok:
            if not (emergency and pol.emergency_access_enabled and any(r in pol.emergency_roles for r in p.roles)
                    and len(justification.strip()) >= 20):
                self._deny(p, ids, purpose, "role_not_allowed", emergency)
        if purpose not in pol.purposes or (p.purposes and purpose not in p.purposes):
            self._deny(p, ids, purpose, "purpose_not_allowed", emergency)
        if not ids or len(ids) > pol.max_entities_per_request:
            self._deny(p, ids, purpose, "entity_count_out_of_range", emergency)
        try:
            self.limiter.check(p, "reidentify")
        except AccessDenied:
            self._deny(p, ids, purpose, "rate_limited", emergency)
        with self.db.session() as s:
            owned = set(s.scalars(select(EntityRegistry.entity_id).where(
                EntityRegistry.tenant_id == p.tenant_id, EntityRegistry.entity_id.in_(ids),
                EntityRegistry.status == "active")).all())
        if owned != set(ids):
            # Do not reveal which ids exist elsewhere: one generic reason.
            self._deny(p, ids, purpose, "entity_not_in_tenant", emergency)
        grant = self._issuer.issue(p.tenant_id, p.audit_id, purpose, ids)
        values = self._vault.reveal(grant, ids)
        self.audit.reidentification(p.tenant_id, p.audit_id, ids, purpose, "granted",
                                    "emergency_access" if emergency and not role_ok else "policy_allowed", emergency)
        return values
