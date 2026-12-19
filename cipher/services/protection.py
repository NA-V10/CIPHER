"""The protection pipeline: normalise -> detect -> policy -> resolve -> transform -> views.

This module never persists anything; ``IngestionService`` stores its output.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from cipher.core.models import CanonicalDocument, Detection, Relationship
from cipher.core.types import token_label
from cipher.detection.base import DetectionContext
from cipher.detection.ensemble import DetectionEngine, DetectionReport
from cipher.identity.resolution import EntityResolver, ResolutionResult
from cipher.policy.engine import ActivePolicy
from cipher.transform.engine import TransformResult, apply_transformations
from cipher.transform.semantics import (EntityProfile, build_profiles, entity_view, extract_relationships,
                                        resolve_pronouns, semantic_view)


@dataclass
class ChunkViews:
    chunk_id: str
    index: int
    protected: str
    semantic: str
    entity: str
    entity_ids: list[str]


@dataclass
class ProtectionResult:
    document: CanonicalDocument
    report: DetectionReport
    resolution: ResolutionResult
    transform: TransformResult
    relationships: list[Relationship]
    profiles: dict[str, EntityProfile]
    chunks: list[ChunkViews]
    policy: ActivePolicy
    timings_ms: dict[str, float] = field(default_factory=dict)

    @property
    def detections(self) -> list[Detection]:
        return self.report.detections

    def summary(self) -> dict[str, Any]:
        by_type: dict[str, int] = {}
        for d in self.detections:
            by_type[d.entity_type] = by_type.get(d.entity_type, 0) + 1
        return {"entities_by_type": by_type, "actions": self.transform.counts,
                "unresolved_mentions": self.resolution.unresolved, "relationships": len(self.relationships)}


class ProtectionPipeline:
    def __init__(self, engine: DetectionEngine, resolver: EntityResolver) -> None:
        self.engine = engine
        self.resolver = resolver

    def _is_safe(self, phrase: str, tenant_id: str) -> bool:
        return not self.engine.detect(phrase, DetectionContext(tenant_id=tenant_id)).detections

    def protect(self, doc: CanonicalDocument, policy: ActivePolicy, *, sensitivity: str = "internal",
                role: str | None = None, conversation_history: list[str] | None = None) -> ProtectionResult:
        t: dict[str, float] = {}
        t0 = time.perf_counter()
        ctx = DetectionContext(tenant_id=doc.tenant_id, conversation_history=conversation_history or [],
                               allowlist=frozenset(a.lower() for a in policy.document.allowlist))
        report = self.engine.detect_document(doc, ctx, policy.custom_recognizers())
        t["detect"] = _ms(t0)

        t0 = time.perf_counter()
        policy.apply(report.detections, sensitivity, role)
        resolution = self.resolver.resolve(doc.tenant_id, doc.text, report.detections)
        t["resolve"] = _ms(t0)

        t0 = time.perf_counter()
        tr = apply_transformations(doc.text, report.detections)
        coref_tokens: list[tuple[int, int, str]] = []
        types = {m.entity_id: m.entity_type for m in resolution.mentions}
        for c in resolution.coreferences:
            ps = tr.to_protected(c.start)
            coref_tokens.append((ps, ps + (c.end - c.start), f"{token_label(types.get(c.entity_id, 'PERSON'))}:{c.entity_id}"))
        preserve = {d.entity_id: bool(d.attributes.get("preserve_semantics")) for d in report.detections if d.entity_id}
        chunks: list[ChunkViews] = []
        all_rels: list[Relationship] = []
        profiles_all: dict[str, EntityProfile] = {}
        boundaries = doc.chunks or []
        if not boundaries:
            from cipher.ingest.registry import chunk_document
            boundaries = chunk_document(doc)
        for ch in boundaries:
            ps, pe = tr.to_protected(ch.start), tr.to_protected(ch.end) if ch.end < len(doc.text) else len(tr.text)
            protected = tr.text[ps:pe]
            local_coref = [(s - ps, e - ps, tok) for s, e, tok in coref_tokens if ps <= s < pe]
            resolved = resolve_pronouns(protected, local_coref)
            rels = extract_relationships(resolved)
            ent_ids = sorted({d.entity_id for d in report.detections if d.entity_id and ch.start <= d.start < ch.end}
                             | {c.entity_id for c in resolution.coreferences if ch.start <= c.start < ch.end})
            profiles = build_profiles({e: types[e] for e in ent_ids if e in types}, rels, preserve,
                                      lambda p: self._is_safe(p, doc.tenant_id))
            for eid, p in profiles.items():
                agg = profiles_all.setdefault(eid, EntityProfile(eid, p.entity_type))
                agg.descriptor = agg.descriptor or p.descriptor
                agg.relationships.extend(r for r in p.relationships if r not in agg.relationships)
            all_rels.extend(rels)
            chunks.append(ChunkViews(ch.chunk_id, ch.index, protected, semantic_view(resolved, profiles),
                                     entity_view(profiles, token_label), ent_ids))
        t["transform"] = _ms(t0)
        return ProtectionResult(doc, report, resolution, tr, all_rels, profiles_all, chunks, policy, t)


def _ms(t0: float) -> float:
    return round((time.perf_counter() - t0) * 1000, 3)
