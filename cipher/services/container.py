"""Explicit dependency wiring (no hidden globals). One ``Container`` per process."""
from __future__ import annotations

import logging
from dataclasses import dataclass

from sqlalchemy import select

from cipher.config import Settings
from cipher.detection.calibration import Calibrator
from cipher.detection.ensemble import DetectionEngine
from cipher.detection.registry import RegistryDetector
from cipher.detection.external import GlinerDetector, PresidioDetector
from cipher.detection.verifier import ChainVerifier, HeuristicVerifier, LocalLLMVerifier
from cipher.embedding.providers import make_embedder
from cipher.guard.output import OutputGuard
from cipher.identity.keys import KeyManager, LocalKEK
from cipher.identity.resolution import EntityResolver
from cipher.identity.vault import DbKeyStore, IdentityVault
from cipher.ingest.registry import AdapterRegistry
from cipher.observability.metrics import Metrics
from cipher.policy.engine import PolicyStore
from cipher.reid.service import ReidentificationService
from cipher.retrieval.hybrid import CrossEncoderReranker, HybridRetriever, LexicalEntityReranker
from cipher.retrieval.query import QueryResolver
from cipher.retrieval.store import IndexManager
from cipher.security.audit import AuditLogger
from cipher.security.auth import ApiKeyAuthenticator, RateLimiter
from cipher.services.ingestion import IngestionService
from cipher.services.protection import ProtectionPipeline
from cipher.services.query import QueryService
from cipher.storage.db import main_db, vault_db
from cipher.storage.orm import Tenant

log = logging.getLogger("cipher")


@dataclass
class Container:
    settings: Settings
    db: object
    vault_db: object
    keys: KeyManager
    vault: IdentityVault
    engine: DetectionEngine
    adapters: AdapterRegistry
    policies: PolicyStore
    pipeline: ProtectionPipeline
    indexes: IndexManager
    ingestion: IngestionService
    query: QueryService
    reid: ReidentificationService
    guard: OutputGuard
    auth: ApiKeyAuthenticator
    audit: AuditLogger
    metrics: Metrics
    resolve_limiter: RateLimiter
    optional_detectors: dict

    def create_tenant(self, name: str) -> str:
        with self.db.session() as s:
            existing = s.scalar(select(Tenant).where(Tenant.name == name))
            if existing:
                return existing.id
            t = Tenant(name=name, retention_days=self.settings.retention_days_default)
            s.add(t)
            s.flush()
            tid = t.id
        self.policies.active(tid)  # materialise default policy v1
        return tid


def build_container(settings: Settings | None = None, kek: LocalKEK | None = None) -> Container:
    settings = settings or Settings.from_env()
    db = main_db(settings.database_url, create=settings.auto_create_schema)
    vdb = vault_db(settings.vault_database_url, create=settings.auto_create_schema)
    kek = kek or LocalKEK.from_settings(settings.master_key_b64, settings.master_key_file, settings.environment)
    keys = KeyManager(kek, DbKeyStore(vdb))
    vault = IdentityVault(vdb, keys, settings.retention_days_default)
    issuer = vault.take_grant_issuer()          # handed to the re-identification service only
    token_index = vault.token_index()

    verifiers = [HeuristicVerifier()]
    if settings.verifier_url:
        verifiers.insert(0, LocalLLMVerifier(settings.verifier_url, settings.verifier_model))
    engine = DetectionEngine(calibrator=Calibrator(), verifier=ChainVerifier(verifiers), threshold=settings.detection_threshold)
    engine.add_detector(RegistryDetector(token_index))
    optional: dict = {}
    if settings.enable_presidio:
        p = PresidioDetector()
        optional["presidio"] = p.available or p.unavailable_reason
        engine.add_detector(p)
    if settings.enable_gliner:
        g = GlinerDetector()
        optional["gliner"] = g.available or g.unavailable_reason
        engine.add_detector(g)

    metrics = Metrics()
    audit = AuditLogger(db, metrics)
    policies = PolicyStore(db)
    adapters = AdapterRegistry()
    pipeline = ProtectionPipeline(engine, EntityResolver(token_index))
    embedder = make_embedder(settings.embedding_provider, settings.embedding_model, settings.embedding_dim)
    indexes = IndexManager(db, embedder.dim)
    reranker = CrossEncoderReranker() if settings.reranker == "cross_encoder" else LexicalEntityReranker()
    retriever = HybridRetriever(db, embedder, settings.weights, reranker)
    guard = OutputGuard(engine, token_index)
    ingestion = IngestionService(db, adapters, pipeline, policies, embedder, indexes, keys)
    query = QueryService(QueryResolver(engine, token_index, db), retriever, indexes, policies, guard, audit, keys)
    reid = ReidentificationService(vault, issuer, db, policies, audit, settings.reidentification_enabled)
    auth = ApiKeyAuthenticator(db, kek.derive("api-key-pepper"))
    c = Container(settings, db, vdb, keys, vault, engine, adapters, policies, pipeline, indexes, ingestion, query, reid,
                  guard, auth, audit, metrics, RateLimiter(rate_per_min=600, burst=100), optional)
    _bootstrap(c)
    return c


def _bootstrap(c: Container) -> None:
    """Dev/test convenience: ``CIPHER_BOOTSTRAP_API_KEYS="key:tenant:role|role,..."``. Refused in prod."""
    spec = c.settings.bootstrap_api_keys
    if not spec:
        return
    if c.settings.is_prod:
        log.error("CIPHER_BOOTSTRAP_API_KEYS is ignored in prod")
        return
    for item in spec.split(","):
        key, tenant, roles = item.strip().split(":")
        tid = c.create_tenant(tenant)
        try:
            c.auth.authenticate(key)
        except Exception:
            c.auth.create_key(tid, f"bootstrap-{tenant}", roles.split("|"), key=key)
