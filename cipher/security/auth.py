"""API-key authentication, RBAC and rate limiting."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field

from sqlalchemy import select

from cipher.core.errors import AccessDenied, AuthenticationFailed, ValidationFailed
from cipher.identity.keys import SecretBytes
from cipher.storage.db import Database
from cipher.storage.orm import ApiKey, Tenant

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"detect", "query", "resolve", "entities:read", "policies:read"}),
    "analyst": frozenset({"detect", "transform", "query", "resolve", "entities:read", "policies:read"}),
    "ingestor": frozenset({"detect", "transform", "ingest", "policies:read"}),
    "admin": frozenset({"detect", "transform", "ingest", "query", "resolve", "entities:read", "policies:read",
                        "policies:write", "documents:delete", "keys:rotate", "metrics:read", "audit:read"}),
    "privacy_officer": frozenset({"reidentify", "entities:read", "audit:read", "query", "resolve", "policies:read"}),
    "auditor": frozenset({"audit:read", "metrics:read", "policies:read", "entities:read"}),
}
ROLE_CLEARANCE = {"viewer": 1, "analyst": 2, "ingestor": 1, "admin": 3, "privacy_officer": 3, "auditor": 0}


@dataclass(frozen=True)
class Principal:
    key_id: str
    tenant_id: str
    roles: tuple[str, ...]
    purposes: tuple[str, ...] = ()
    name: str = ""

    @property
    def permissions(self) -> frozenset[str]:
        out: set[str] = set()
        for r in self.roles:
            out |= ROLE_PERMISSIONS.get(r, frozenset())
        return frozenset(out)

    @property
    def clearance(self) -> int:
        return max((ROLE_CLEARANCE.get(r, 0) for r in self.roles), default=0)

    def require(self, permission: str) -> None:
        if permission not in self.permissions:
            raise AccessDenied(f"missing permission '{permission}'")

    @property
    def audit_id(self) -> str:
        return f"key:{self.key_id[:8]}"


class ApiKeyAuthenticator:
    """Keys are random 256-bit strings; only HMAC(pepper, key) is stored."""

    PREFIX = "ck_"

    def __init__(self, db: Database, pepper: SecretBytes) -> None:
        self.db = db
        self._pepper = pepper

    def _hash(self, key: str) -> str:
        return hmac.new(self._pepper.reveal(), key.encode(), hashlib.sha256).hexdigest()

    def create_key(self, tenant_id: str, name: str, roles: list[str], purposes: list[str] | None = None,
                   key: str | None = None) -> str:
        unknown = set(roles) - set(ROLE_PERMISSIONS)
        if unknown:
            raise ValidationFailed(f"unknown roles: {sorted(unknown)}")
        key = key or self.PREFIX + secrets.token_urlsafe(32)
        with self.db.session() as s:
            s.add(ApiKey(tenant_id=tenant_id, name=name, key_hash=self._hash(key), roles=roles, purposes=purposes or []))
        return key

    def authenticate(self, key: str | None) -> Principal:
        if not key or len(key) > 200:
            raise AuthenticationFailed("missing or malformed API key")
        h = self._hash(key)
        with self.db.session() as s:
            row = s.scalar(select(ApiKey).where(ApiKey.key_hash == h))
            if row is None or row.revoked_at is not None:
                raise AuthenticationFailed("invalid API key")
            tenant = s.get(Tenant, row.tenant_id)
            if tenant is None or tenant.status != "active":
                raise AuthenticationFailed("tenant inactive")
            return Principal(row.id, row.tenant_id, tuple(row.roles), tuple(row.purposes or ()), row.name)


@dataclass
class _Bucket:
    tokens: float
    updated: float = field(default_factory=time.monotonic)


class RateLimiter:
    """Token bucket per (principal, action). Limits enumeration through resolve/reidentify."""

    def __init__(self, rate_per_min: float, burst: int) -> None:
        self.rate = rate_per_min / 60.0
        self.burst = burst
        self._b: dict[tuple[str, str], _Bucket] = {}
        self._lock = threading.Lock()

    def check(self, principal: Principal, action: str) -> None:
        key = (principal.key_id, action)
        with self._lock:
            b = self._b.setdefault(key, _Bucket(float(self.burst)))
            now = time.monotonic()
            b.tokens = min(self.burst, b.tokens + (now - b.updated) * self.rate)
            b.updated = now
            if b.tokens < 1:
                raise AccessDenied("rate limit exceeded")
            b.tokens -= 1
