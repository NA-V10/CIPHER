"""Identity vault: stable tokenisation + encrypted original-value storage.

Two capabilities with different trust levels:

* :class:`TokenIndex` (forward, value -> token). Used by ingestion and query
  resolution. Never returns plaintext.
* :meth:`IdentityVault.reveal` (reverse, token -> value). Requires a signed,
  short-lived :class:`Grant`. The vault hands its grant issuer out **once**; the
  service container gives it to the re-identification service only.

Python cannot enforce memory isolation inside one process; this boundary prevents
accidental or casual access and is backed by an import-boundary test and by running
the vault on a separate database with separate credentials. Deployments needing a
hard boundary should run re-identification as a separate process (see THREAT_MODEL).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from datetime import datetime

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import delete, select, update

from cipher.core.errors import AccessDenied, KeyManagementError
from cipher.core.types import TOKEN_PREFIX
from cipher.identity.keys import KeyManager, WrappedKey
from cipher.identity.normalize import normalize_value
from cipher.storage.db import Database
from cipher.storage.orm import EncryptionKeyVersion, ProtectedEntityMapping, utcnow

ID_LENGTHS = (8, 12, 16, 24, 32)


class DbKeyStore:
    """Wrapped DEKs persisted in the vault database."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get(self, tenant_id: str, purpose: str, version: int) -> WrappedKey | None:
        with self.db.session() as s:
            r = s.scalar(select(EncryptionKeyVersion).where(
                EncryptionKeyVersion.tenant_id == tenant_id, EncryptionKeyVersion.purpose == purpose,
                EncryptionKeyVersion.version == version))
            return WrappedKey(r.tenant_id, r.purpose, r.version, r.wrapped_key, r.kek_id, r.status) if r else None

    def put(self, key: WrappedKey) -> None:
        with self.db.session() as s:
            s.add(EncryptionKeyVersion(tenant_id=key.tenant_id, purpose=key.purpose, version=key.version,
                                       wrapped_key=key.wrapped, kek_id=key.kek_id, status=key.status))

    def versions(self, tenant_id: str, purpose: str) -> list[WrappedKey]:
        with self.db.session() as s:
            rows = s.scalars(select(EncryptionKeyVersion).where(
                EncryptionKeyVersion.tenant_id == tenant_id, EncryptionKeyVersion.purpose == purpose)
                .order_by(EncryptionKeyVersion.version)).all()
            return [WrappedKey(r.tenant_id, r.purpose, r.version, r.wrapped_key, r.kek_id, r.status) for r in rows]

    def set_status(self, tenant_id: str, purpose: str, version: int, status: str) -> None:
        with self.db.session() as s:
            s.execute(update(EncryptionKeyVersion).where(
                EncryptionKeyVersion.tenant_id == tenant_id, EncryptionKeyVersion.purpose == purpose,
                EncryptionKeyVersion.version == version).values(status=status, rotated_at=utcnow()))
            if status == "destroyed":
                s.execute(update(EncryptionKeyVersion).where(
                    EncryptionKeyVersion.tenant_id == tenant_id, EncryptionKeyVersion.purpose == purpose,
                    EncryptionKeyVersion.version == version).values(wrapped_key=b""))


class Tokenizer:
    """T = HMAC-SHA256(K_tenant,type,version, scope || entity_type || normalize(value))."""

    def __init__(self, keys: KeyManager) -> None:
        self.keys = keys

    def lookup_hash(self, tenant_id: str, entity_type: str, value: str, version: int, scope: str = "tenant") -> str:
        key = self.keys.tokenization_key(tenant_id, entity_type, version).reveal()
        msg = b"\x1f".join([scope.encode(), entity_type.encode(), normalize_value(entity_type, value).encode()])
        return hmac.new(key, msg, hashlib.sha256).hexdigest()

    @staticmethod
    def entity_id(entity_type: str, lookup_hash: str, length: int = 8) -> str:
        return f"{TOKEN_PREFIX.get(entity_type, 'x')}_{lookup_hash[:length]}"


@dataclass(frozen=True)
class Grant:
    tenant_id: str
    principal: str
    purpose: str
    entity_ids: tuple[str, ...]
    expires_at: float
    signature: str = field(repr=False)

    def payload(self) -> bytes:
        return json.dumps([self.tenant_id, self.principal, self.purpose, list(self.entity_ids), self.expires_at]).encode()


class GrantIssuer:
    def __init__(self, secret: bytes) -> None:
        self._secret = secret

    def issue(self, tenant_id: str, principal: str, purpose: str, entity_ids: list[str], ttl_s: float = 30) -> Grant:
        g = Grant(tenant_id, principal, purpose, tuple(entity_ids), time.time() + ttl_s, "")
        sig = hmac.new(self._secret, g.payload(), hashlib.sha256).hexdigest()
        return Grant(g.tenant_id, g.principal, g.purpose, g.entity_ids, g.expires_at, sig)


class IdentityVault:
    def __init__(self, db: Database, keys: KeyManager, retention_days: int = 365) -> None:
        self.db = db
        self.keys = keys
        self.tokenizer = Tokenizer(keys)
        self.retention_days = retention_days
        self._grant_secret = os.urandom(32)
        self._issuer_taken = False

    # ---------------------------------------------------------------- capabilities
    def take_grant_issuer(self) -> GrantIssuer:
        if self._issuer_taken:
            raise AccessDenied("grant issuer already assigned")
        self._issuer_taken = True
        return GrantIssuer(self._grant_secret)

    def token_index(self) -> "TokenIndex":
        return TokenIndex(self)

    # ---------------------------------------------------------------- encryption
    def _aad(self, tenant_id: str, entity_id: str, entity_type: str, version: int) -> bytes:
        return f"cipher-vault|{tenant_id}|{entity_id}|{entity_type}|{version}".encode()

    def _encrypt(self, tenant_id: str, entity_id: str, entity_type: str, value: str) -> tuple[int, bytes, bytes]:
        v = self.keys.active_version(tenant_id, "vault")
        key = self.keys.data_key(tenant_id, "vault", v).reveal()
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, value.encode(), self._aad(tenant_id, entity_id, entity_type, v))
        return v, nonce, ct

    def _decrypt(self, row: ProtectedEntityMapping) -> str:
        key = self.keys.data_key(row.tenant_id, "vault", row.vault_key_version).reveal()
        try:
            return AESGCM(key).decrypt(row.nonce, row.ciphertext,
                                       self._aad(row.tenant_id, row.entity_id, row.entity_type, row.vault_key_version)).decode()
        except Exception as exc:
            raise KeyManagementError("vault record failed authentication") from exc

    # ---------------------------------------------------------------- forward
    def _find(self, tenant_id: str, entity_type: str, value: str) -> str | None:
        versions = self.keys.all_versions(tenant_id, "tokenization") or [self.keys.active_version(tenant_id, "tokenization")]
        hashes = [(v, self.tokenizer.lookup_hash(tenant_id, entity_type, value, v)) for v in versions]
        with self.db.session() as s:
            for v, h in hashes:
                eid = s.scalar(select(ProtectedEntityMapping.entity_id).where(
                    ProtectedEntityMapping.tenant_id == tenant_id, ProtectedEntityMapping.key_version == v,
                    ProtectedEntityMapping.lookup_hash == h, ProtectedEntityMapping.deleted_at.is_(None)))
                if eid:
                    return eid
        return None

    def _find_many(self, tenant_id: str, candidates: list[tuple[str, str]]) -> dict[tuple[str, str], str]:
        if not candidates:
            return {}
        versions = self.keys.all_versions(tenant_id, "tokenization")
        if not versions:
            return {}  # tenant has no keys yet, hence no entities
        by_hash: dict[tuple[int, str], tuple[str, str]] = {}
        for v in versions:
            for c in candidates:
                by_hash[(v, self.tokenizer.lookup_hash(tenant_id, c[0], c[1], v))] = c
        out: dict[tuple[str, str], str] = {}
        with self.db.session() as s:
            rows = s.execute(select(ProtectedEntityMapping.key_version, ProtectedEntityMapping.lookup_hash,
                                    ProtectedEntityMapping.entity_id).where(
                ProtectedEntityMapping.tenant_id == tenant_id,
                ProtectedEntityMapping.lookup_hash.in_([h for _, h in by_hash]),
                ProtectedEntityMapping.deleted_at.is_(None))).all()
        for v, h, eid in rows:
            c = by_hash.get((v, h))
            if c:
                out[c] = eid
        return out

    def _get_or_create(self, tenant_id: str, entity_type: str, value: str,
                       retention_until: datetime | None = None) -> tuple[str, bool]:
        existing = self._find(tenant_id, entity_type, value)
        if existing:
            return existing, False
        version = self.keys.active_version(tenant_id, "tokenization")
        h = self.tokenizer.lookup_hash(tenant_id, entity_type, value, version)
        with self.db.session() as s:
            for n in ID_LENGTHS:  # collision-safe: lengthen the identifier until it is unique
                eid = Tokenizer.entity_id(entity_type, h, n)
                taken = s.scalar(select(ProtectedEntityMapping.id).where(
                    ProtectedEntityMapping.tenant_id == tenant_id, ProtectedEntityMapping.entity_id == eid))
                if not taken:
                    break
            else:  # pragma: no cover - 128-bit collision
                raise KeyManagementError("token collision could not be resolved")
            vv, nonce, ct = self._encrypt(tenant_id, eid, entity_type, value.strip())
            s.add(ProtectedEntityMapping(tenant_id=tenant_id, entity_id=eid, entity_type=entity_type,
                                         key_version=version, lookup_hash=h, vault_key_version=vv,
                                         nonce=nonce, ciphertext=ct, retention_until=retention_until))
        return eid, True

    # ---------------------------------------------------------------- reverse
    def reveal(self, grant: Grant, entity_ids: list[str]) -> dict[str, str]:
        expected = hmac.new(self._grant_secret, grant.payload(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, grant.signature):
            raise AccessDenied("invalid re-identification grant")
        if grant.expires_at < time.time():
            raise AccessDenied("re-identification grant expired")
        if not set(entity_ids) <= set(grant.entity_ids):
            raise AccessDenied("grant does not cover requested entities")
        out: dict[str, str] = {}
        with self.db.session() as s:
            rows = s.scalars(select(ProtectedEntityMapping).where(
                ProtectedEntityMapping.tenant_id == grant.tenant_id,  # tenant bound by the grant
                ProtectedEntityMapping.entity_id.in_(entity_ids),
                ProtectedEntityMapping.deleted_at.is_(None))).all()
            for r in rows:
                out.setdefault(r.entity_id, self._decrypt(r))
        return out

    # ---------------------------------------------------------------- lifecycle
    def rotate_tokenization_key(self, tenant_id: str) -> int:
        """Re-key lookup hashes. Entity identifiers stay stable; only lookup rows change."""
        old = self.keys.active_version(tenant_id, "tokenization")
        new = self.keys.rotate(tenant_id, "tokenization")
        with self.db.session() as s:
            rows = s.scalars(select(ProtectedEntityMapping).where(
                ProtectedEntityMapping.tenant_id == tenant_id, ProtectedEntityMapping.key_version == old,
                ProtectedEntityMapping.deleted_at.is_(None))).all()
            for r in rows:
                value = self._decrypt(r)
                h = self.tokenizer.lookup_hash(tenant_id, r.entity_type, value, new)
                s.add(ProtectedEntityMapping(tenant_id=tenant_id, entity_id=r.entity_id, entity_type=r.entity_type,
                                             key_version=new, lookup_hash=h, vault_key_version=r.vault_key_version,
                                             nonce=r.nonce, ciphertext=r.ciphertext, retention_until=r.retention_until))
            s.execute(delete(ProtectedEntityMapping).where(
                ProtectedEntityMapping.tenant_id == tenant_id, ProtectedEntityMapping.key_version == old))
        self.keys.retire(tenant_id, "tokenization", old)
        return new

    def rotate_vault_key(self, tenant_id: str) -> int:
        """Re-encrypt every original value under a new data key."""
        old_versions = set(self.keys.all_versions(tenant_id, "vault"))
        new = self.keys.rotate(tenant_id, "vault")
        with self.db.session() as s:
            rows = s.scalars(select(ProtectedEntityMapping).where(ProtectedEntityMapping.tenant_id == tenant_id)).all()
            for r in rows:
                value = self._decrypt(r)
                vv, nonce, ct = self._encrypt(tenant_id, r.entity_id, r.entity_type, value)
                r.vault_key_version, r.nonce, r.ciphertext = vv, nonce, ct
        for v in old_versions:
            self.keys.retire(tenant_id, "vault", v)
        return new

    def erase_entity(self, tenant_id: str, entity_id: str) -> int:
        """Secure deletion of one identity: ciphertext and lookup hashes are removed."""
        with self.db.session() as s:
            res = s.execute(delete(ProtectedEntityMapping).where(
                ProtectedEntityMapping.tenant_id == tenant_id, ProtectedEntityMapping.entity_id == entity_id))
            return res.rowcount or 0

    def purge_expired(self, now: datetime | None = None) -> int:
        now = now or utcnow()
        with self.db.session() as s:
            res = s.execute(delete(ProtectedEntityMapping).where(
                ProtectedEntityMapping.retention_until.is_not(None), ProtectedEntityMapping.retention_until < now))
            return res.rowcount or 0

    def shred_tenant(self, tenant_id: str) -> None:
        """Crypto-shredding: destroy keys then delete rows."""
        self.keys.destroy_tenant_keys(tenant_id)
        with self.db.session() as s:
            s.execute(delete(ProtectedEntityMapping).where(ProtectedEntityMapping.tenant_id == tenant_id))

    def stats(self, tenant_id: str) -> dict[str, int]:
        with self.db.session() as s:
            n = len(s.scalars(select(ProtectedEntityMapping.id).where(ProtectedEntityMapping.tenant_id == tenant_id)).all())
        return {"mappings": n}


class TokenIndex:
    """Forward-only view of the vault. Safe to hand to ingestion and query code."""

    def __init__(self, vault: IdentityVault) -> None:
        self._vault = vault

    def resolve(self, tenant_id: str, entity_type: str, value: str) -> str | None:
        return self._vault._find(tenant_id, entity_type, value)

    def resolve_many(self, tenant_id: str, candidates: list[tuple[str, str]]) -> dict[tuple[str, str], str]:
        """Batch lookup of (entity_type, value) pairs in one query. Lookup only; never creates."""
        return self._vault._find_many(tenant_id, candidates)

    def get_or_create(self, tenant_id: str, entity_type: str, value: str,
                      retention_until: datetime | None = None) -> tuple[str, bool]:
        return self._vault._get_or_create(tenant_id, entity_type, value, retention_until)
