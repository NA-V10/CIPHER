"""Configuration, loaded from environment variables (``CIPHER_*``).

No secret has a default value usable in production. In ``dev`` and ``test``
environments, an ephemeral master key may be generated if none is configured;
in ``prod`` startup fails instead.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _bool(v: str | None, default: bool) -> bool:
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _float(name: str, default: float) -> float:
    v = os.environ.get(name)
    return float(v) if v else default


@dataclass
class Settings:
    environment: str = "dev"                     # dev | test | prod
    database_url: str = "sqlite:///./cipher.db"
    vault_database_url: str = "sqlite:///./cipher_vault.db"
    master_key_b64: str | None = None            # 32-byte base64 key-encryption key
    master_key_file: str | None = None
    active_key_version: int = 1
    reidentification_enabled: bool = False
    bootstrap_api_keys: str | None = None        # "key:tenant:role1|role2,..." (dev only)
    embedding_provider: str = "hashing"          # hashing | sentence_transformers
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    embedding_dim: int = 384
    reranker: str = "lexical"                    # lexical | cross_encoder
    enable_presidio: bool = False                # opt-in; lowers precision on English (docs/BENCHMARK_EXTERNAL.md)
    enable_gliner: bool = False
    verifier_url: str | None = None              # local SLM endpoint; must be loopback
    verifier_model: str = "qwen2.5:1.5b"
    detection_threshold: float = 0.5
    log_level: str = "INFO"
    retention_days_default: int = 365
    auto_create_schema: bool = True             # False in prod: schema is owned by Alembic
    weights: dict[str, float] = field(default_factory=lambda: {
        "dense": 0.35, "bm25": 0.25, "graph": 0.10, "entity": 0.25, "metadata": 0.05,
    })

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ.get
        s = cls(
            environment=e("CIPHER_ENV", "dev"),
            database_url=e("CIPHER_DATABASE_URL", cls.database_url),
            vault_database_url=e("CIPHER_VAULT_DATABASE_URL", cls.vault_database_url),
            master_key_b64=e("CIPHER_MASTER_KEY"),
            master_key_file=e("CIPHER_MASTER_KEY_FILE"),
            active_key_version=int(e("CIPHER_ACTIVE_KEY_VERSION", "1")),
            reidentification_enabled=_bool(e("CIPHER_REIDENTIFICATION_ENABLED"), False),
            bootstrap_api_keys=e("CIPHER_BOOTSTRAP_API_KEYS"),
            embedding_provider=e("CIPHER_EMBEDDING_PROVIDER", "hashing"),
            embedding_model=e("CIPHER_EMBEDDING_MODEL", cls.embedding_model),
            embedding_dim=int(e("CIPHER_EMBEDDING_DIM", "384")),
            reranker=e("CIPHER_RERANKER", "lexical"),
            enable_presidio=_bool(e("CIPHER_ENABLE_PRESIDIO"), False),
            enable_gliner=_bool(e("CIPHER_ENABLE_GLINER"), False),
            verifier_url=e("CIPHER_VERIFIER_URL"),
            verifier_model=e("CIPHER_VERIFIER_MODEL", "qwen2.5:1.5b"),
            detection_threshold=_float("CIPHER_DETECTION_THRESHOLD", 0.5),
            log_level=e("CIPHER_LOG_LEVEL", "INFO"),
            retention_days_default=int(e("CIPHER_RETENTION_DAYS", "365")),
        )
        s.auto_create_schema = _bool(e("CIPHER_AUTO_CREATE_SCHEMA"), not s.is_prod)
        for k in list(s.weights):
            s.weights[k] = _float(f"CIPHER_WEIGHT_{k.upper()}", s.weights[k])
        return s

    @property
    def is_prod(self) -> bool:
        return self.environment == "prod"
