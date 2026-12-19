"""Key management: envelope encryption with tenant-scoped data keys.

Hierarchy::

    KEK (master key, from env / file / KMS adapter)          -- never stored in a DB
     └── per tenant, per purpose, per version: random 256-bit DEK,
         stored only wrapped (AES-256-GCM under the KEK, AAD = tenant|purpose|version)
          ├── purpose "tokenization": HKDF(DEK, info=entity_type) -> HMAC-SHA256 key
          └── purpose "vault":        AES-256-GCM key for original-value ciphertexts

Compromise of one tenant's DEK reveals nothing about another tenant. Rotation creates
a new version; old versions stay readable until retired. Keys never reach logs: the
``SecretBytes`` wrapper redacts itself in ``repr``.
"""
from __future__ import annotations

import base64
import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cipher.core.errors import KeyManagementError

log = logging.getLogger("cipher.keys")
PURPOSES = ("tokenization", "vault")


class SecretBytes:
    __slots__ = ("_v",)

    def __init__(self, v: bytes) -> None:
        self._v = v

    def reveal(self) -> bytes:
        return self._v

    def __repr__(self) -> str:
        return "SecretBytes(<redacted>)"

    __str__ = __repr__


class KeyEncryptionKeyProvider(Protocol):
    """Adapter seam for a KMS/HSM. ``wrap``/``unwrap`` must be authenticated."""

    kek_id: str

    def wrap(self, plaintext: bytes, aad: bytes) -> bytes: ...
    def unwrap(self, blob: bytes, aad: bytes) -> bytes: ...


class LocalKEK:
    """KEK held in process memory, loaded from ``CIPHER_MASTER_KEY`` or a key file.

    This is the local implementation; production deployments should substitute a
    KMS-backed provider (documented limitation: no cloud KMS adapter ships yet).
    """

    def __init__(self, key: bytes, kek_id: str = "local-v1") -> None:
        if len(key) != 32:
            raise KeyManagementError("master key must be 32 bytes")
        self._aead = AESGCM(key)
        self._raw = key
        self.kek_id = kek_id

    def derive(self, label: str) -> SecretBytes:
        """Derive an auxiliary service secret (e.g. the API-key pepper) from the KEK."""
        hk = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"cipher-aux", info=label.encode())
        return SecretBytes(hk.derive(self._raw))

    def wrap(self, plaintext: bytes, aad: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aead.encrypt(nonce, plaintext, aad)

    def unwrap(self, blob: bytes, aad: bytes) -> bytes:
        try:
            return self._aead.decrypt(blob[:12], blob[12:], aad)
        except Exception as exc:
            raise KeyManagementError("unable to unwrap data key") from exc

    @classmethod
    def from_settings(cls, master_key_b64: str | None, master_key_file: str | None, environment: str) -> "LocalKEK":
        if master_key_b64:
            return cls(base64.b64decode(master_key_b64))
        if master_key_file and Path(master_key_file).exists():
            return cls(base64.b64decode(Path(master_key_file).read_text().strip()))
        if environment == "prod":
            raise KeyManagementError("CIPHER_MASTER_KEY or CIPHER_MASTER_KEY_FILE is required in prod")
        path = Path(master_key_file or ".cipher/dev_master.key")
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text(base64.b64encode(os.urandom(32)).decode())
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            log.warning("generated a development master key; do not use in production")
        return cls(base64.b64decode(path.read_text().strip()))


@dataclass
class WrappedKey:
    tenant_id: str
    purpose: str
    version: int
    wrapped: bytes
    kek_id: str
    status: str = "active"


class KeyStore(Protocol):
    def get(self, tenant_id: str, purpose: str, version: int) -> WrappedKey | None: ...
    def put(self, key: WrappedKey) -> None: ...
    def versions(self, tenant_id: str, purpose: str) -> list[WrappedKey]: ...
    def set_status(self, tenant_id: str, purpose: str, version: int, status: str) -> None: ...


class InMemoryKeyStore:
    def __init__(self) -> None:
        self._keys: dict[tuple[str, str, int], WrappedKey] = {}

    def get(self, tenant_id: str, purpose: str, version: int) -> WrappedKey | None:
        return self._keys.get((tenant_id, purpose, version))

    def put(self, key: WrappedKey) -> None:
        self._keys[(key.tenant_id, key.purpose, key.version)] = key

    def versions(self, tenant_id: str, purpose: str) -> list[WrappedKey]:
        return sorted((k for (t, p, _), k in self._keys.items() if t == tenant_id and p == purpose), key=lambda k: k.version)

    def set_status(self, tenant_id: str, purpose: str, version: int, status: str) -> None:
        self._keys[(tenant_id, purpose, version)].status = status


class KeyManager:
    def __init__(self, kek: KeyEncryptionKeyProvider, store: KeyStore) -> None:
        self.kek = kek
        self.store = store
        self._cache: dict[tuple[str, str, int], SecretBytes] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _aad(tenant_id: str, purpose: str, version: int) -> bytes:
        return f"cipher-dek|{tenant_id}|{purpose}|{version}".encode()

    def active_version(self, tenant_id: str, purpose: str) -> int:
        vs = [k for k in self.store.versions(tenant_id, purpose) if k.status == "active"]
        if not vs:
            self._create(tenant_id, purpose, 1)
            return 1
        return max(k.version for k in vs)

    def all_versions(self, tenant_id: str, purpose: str) -> list[int]:
        return [k.version for k in self.store.versions(tenant_id, purpose) if k.status in {"active", "retiring"}]

    def _create(self, tenant_id: str, purpose: str, version: int) -> None:
        if purpose not in PURPOSES:
            raise KeyManagementError("unknown key purpose")
        dek = os.urandom(32)
        wrapped = self.kek.wrap(dek, self._aad(tenant_id, purpose, version))
        self.store.put(WrappedKey(tenant_id, purpose, version, wrapped, self.kek.kek_id))

    def data_key(self, tenant_id: str, purpose: str, version: int) -> SecretBytes:
        ck = (tenant_id, purpose, version)
        with self._lock:
            if ck in self._cache:
                return self._cache[ck]
            wk = self.store.get(tenant_id, purpose, version)
            if wk is None or wk.status == "destroyed":
                raise KeyManagementError("data key unavailable")
            key = SecretBytes(self.kek.unwrap(wk.wrapped, self._aad(tenant_id, purpose, version)))
            self._cache[ck] = key
            return key

    def tokenization_key(self, tenant_id: str, entity_type: str, version: int) -> SecretBytes:
        """Entity-type-separated HMAC key derived from the tenant's tokenization DEK."""
        ck = (tenant_id, f"tok:{entity_type}", version)
        cached = self._cache.get(ck)
        if cached is not None:
            return cached
        dek = self.data_key(tenant_id, "tokenization", version).reveal()
        hk = HKDF(algorithm=hashes.SHA256(), length=32, salt=f"cipher-tok-v{version}".encode(),
                  info=f"{tenant_id}|{entity_type}".encode())
        key = SecretBytes(hk.derive(dek))
        with self._lock:
            self._cache[ck] = key
        return key

    def rotate(self, tenant_id: str, purpose: str) -> int:
        """Create a new active version; previous versions move to ``retiring`` (still readable)."""
        current = self.active_version(tenant_id, purpose)
        new = current + 1
        self._create(tenant_id, purpose, new)
        self.store.set_status(tenant_id, purpose, current, "retiring")
        return new

    def retire(self, tenant_id: str, purpose: str, version: int) -> None:
        self.store.set_status(tenant_id, purpose, version, "retired")
        with self._lock:
            for ck in [c for c in self._cache if c[0] == tenant_id and c[2] == version
                       and (c[1] == purpose or (purpose == "tokenization" and c[1].startswith("tok:")))]:
                del self._cache[ck]

    def destroy_tenant_keys(self, tenant_id: str) -> None:
        """Crypto-shredding: destroying a tenant's DEKs renders its vault unreadable."""
        for purpose in PURPOSES:
            for k in self.store.versions(tenant_id, purpose):
                self.store.set_status(tenant_id, purpose, k.version, "destroyed")
        with self._lock:
            for ck in [c for c in self._cache if c[0] == tenant_id]:
                del self._cache[ck]
