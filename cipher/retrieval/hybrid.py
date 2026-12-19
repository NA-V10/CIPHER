"""Privacy-aware hybrid retrieval.

    S(d,q) = α·S_dense + β·S_bm25 + γ·S_graph + δ·S_entity + ε·S_metadata

Each signal is min-max normalised over the authorised candidate set before weighting.
Reciprocal Rank Fusion is available as an alternative (``fusion="rrf"``).

Authorisation is a **filter applied before any scoring**: chunks above the caller's
clearance, or of deleted documents, are never scored, never reranked and never
returned. Indexes are per tenant, so cross-tenant chunks are not even reachable.
"""
from __future__ import annotations

import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Protocol

from sqlalchemy import or_, select

from cipher.embedding.providers import Embedder
from cipher.retrieval.index import TenantIndex, bm25_tokens
from cipher.retrieval.query import ResolvedQuery
from cipher.storage.db import Database
from cipher.storage.orm import RelationshipEdge

SIGNALS = ("dense", "bm25", "graph", "entity", "metadata")


@dataclass
class RetrievalFilters:
    max_access_level: int
    source_types: list[str] | None = None
    metadata_equals: dict[str, str] = field(default_factory=dict)      # hard filter
    metadata_boost: dict[str, str] = field(default_factory=dict)       # soft (S_metadata)


@dataclass
class RetrievedChunk:
    chunk_id: str
    document_id: str
    score: float
    signals: dict[str, float]
    protected: str
    semantic: str
    entity_view: str
    entity_ids: list[str]
    rank_provenance: dict[str, int]


@dataclass
class RetrievalResult:
    results: list[RetrievedChunk]
    graph_entities: dict[str, float]
    authorized_candidates: int
    filtered_unauthorized: int
    timings_ms: dict[str, float]

    def context(self, max_chars: int = 6000) -> str:
        """Compile protected context for an LLM. Contains tokens, never originals."""
        parts, n = [], 0
        for r in self.results:
            block = f"[source {r.document_id}#{r.chunk_id.split(':')[-1]}]\n{r.protected}\n"
            if n + len(block) > max_chars:
                break
            parts.append(block)
            n += len(block)
        return "\n".join(parts)


class Reranker(Protocol):
    name: str

    def score(self, query: ResolvedQuery, chunks: list[RetrievedChunk]) -> list[float]: ...


class LexicalEntityReranker:
    """Local fallback reranker: query-term coverage + entity coverage + phrase proximity."""

    name = "lexical_entity"

    def score(self, query: ResolvedQuery, chunks: list[RetrievedChunk]) -> list[float]:
        q = set(bm25_tokens(query.protected + " " + query.semantic))
        out = []
        for c in chunks:
            toks = set(bm25_tokens(c.protected + " " + c.semantic))
            cov = len(q & toks) / len(q) if q else 0.0
            ent = (len(set(query.entities) & set(c.entity_ids)) / len(query.entities)) if query.entities else 0.0
            out.append(0.6 * cov + 0.4 * ent)
        return out


class CrossEncoderReranker:
    name = "cross_encoder"

    def __init__(self, model: str = "cross-encoder/ms-marco-MiniLM-L-6-v2") -> None:
        from sentence_transformers import CrossEncoder  # type: ignore
        self._m = CrossEncoder(model)

    def score(self, query: ResolvedQuery, chunks: list[RetrievedChunk]) -> list[float]:
        import numpy as np
        s = self._m.predict([(query.semantic, c.semantic) for c in chunks])
        return list(1 / (1 + np.exp(-np.asarray(s))))


def _norm(scores: dict[int, float]) -> dict[int, float]:
    if not scores:
        return {}
    hi, lo = max(scores.values()), min(scores.values())
    if hi == lo:
        return {k: 1.0 for k in scores}
    return {k: (v - lo) / (hi - lo) for k, v in scores.items()}


class HybridRetriever:
    def __init__(self, db: Database, embedder: Embedder, weights: dict[str, float],
                 reranker: Reranker | None = None, rerank_weight: float = 0.3) -> None:
        self.db, self.embedder, self.weights = db, embedder, dict(weights)
        self.reranker = reranker or LexicalEntityReranker()
        self.rerank_weight = rerank_weight

    def graph_neighbours(self, tenant_id: str, seeds: dict[str, float], hops: int = 2) -> dict[str, float]:
        """Entities reachable from query entities over relationship edges, decayed per hop."""
        frontier, found = dict(seeds), {}
        with self.db.session() as s:
            for hop in range(hops):
                if not frontier:
                    break
                ids = list(frontier)
                edges = s.scalars(select(RelationshipEdge).where(
                    RelationshipEdge.tenant_id == tenant_id, RelationshipEdge.target_is_entity,
                    or_(RelationshipEdge.source_entity.in_(ids), RelationshipEdge.target.in_(ids)))).all()
                nxt: dict[str, float] = {}
                for e in edges:
                    for a, b in ((e.source_entity, e.target), (e.target, e.source_entity)):
                        if a in frontier and b not in seeds:
                            w = frontier[a] * 0.5 * e.confidence
                            if w > found.get(b, 0):
                                found[b] = w
                                nxt[b] = w
                frontier = nxt
        return found

    def retrieve(self, tenant_id: str, index: TenantIndex, query: ResolvedQuery, filters: RetrievalFilters,
                 k: int = 10, fusion: str = "weighted", weights: dict[str, float] | None = None,
                 rerank: bool = True) -> RetrievalResult:
        t: dict[str, float] = {}
        w = {**self.weights, **(weights or {})}
        t0 = time.perf_counter()
        # ---- mandatory authorisation filter (before scoring) ----
        allowed, denied = [], 0
        for i, e in enumerate(index.entries):
            ok = e.access_level <= filters.max_access_level
            ok = ok and (not filters.source_types or e.source_type in filters.source_types)
            ok = ok and all(str(e.metadata.get(k_)) == v for k_, v in filters.metadata_equals.items())
            if ok:
                allowed.append(i)
            elif e.access_level > filters.max_access_level:
                denied += 1
        t["filter"] = _ms(t0)

        t0 = time.perf_counter()
        qvec = self.embedder.embed([query.semantic])[0]
        qtokens = bm25_tokens(query.protected + " " + query.semantic)
        graph_ents = self.graph_neighbours(tenant_id, query.weighted_entities) if query.weighted_entities else {}
        raw = {
            "dense": index.dense(qvec, allowed),
            "bm25": index.bm25(qtokens, allowed),
            "entity": index.entity(query.weighted_entities, allowed, query.relations),
            "graph": index.entity(graph_ents, allowed),
            "metadata": {i: sum(1.0 for k_, v in filters.metadata_boost.items()
                                if str(index.entries[i].metadata.get(k_)) == v) / max(1, len(filters.metadata_boost))
                         for i in allowed} if filters.metadata_boost else {},
        }
        t["signals"] = _ms(t0)

        t0 = time.perf_counter()
        norm = {s: _norm(v) for s, v in raw.items()}
        candidates = set().union(*[set(v) for v in raw.values()])
        ranks = {s: {i: r + 1 for r, (i, _) in enumerate(sorted(v.items(), key=lambda kv: -kv[1]))} for s, v in raw.items()}
        fused: dict[int, float] = {}
        for i in candidates:
            if fusion == "rrf":
                fused[i] = sum(w.get(s, 0) * 1.0 / (60 + ranks[s][i]) for s in SIGNALS if i in ranks[s])
            else:
                fused[i] = sum(w.get(s, 0) * norm[s].get(i, 0.0) for s in SIGNALS)
        ordered = sorted(fused, key=lambda i: -fused[i])[: max(k * 3, 20)]
        items = []
        for i in ordered:
            e = index.entries[i]
            items.append(RetrievedChunk(e.chunk_id, e.document_id, fused[i],
                                        {s: round(norm[s].get(i, 0.0), 4) for s in SIGNALS},
                                        e.protected, e.semantic, e.entity_view, sorted(e.entity_ids),
                                        {s: ranks[s][i] for s in SIGNALS if i in ranks[s]}))
        t["fusion"] = _ms(t0)

        t0 = time.perf_counter()
        if rerank and items:
            fmax = max(c.score for c in items) or 1.0
            for c, rs in zip(items, self.reranker.score(query, items)):
                c.signals["rerank"] = round(float(rs), 4)
                c.score = (1 - self.rerank_weight) * (c.score / fmax) + self.rerank_weight * float(rs)
            items.sort(key=lambda c: -c.score)
        t["rerank"] = _ms(t0)
        # duplicate removal: identical protected content (e.g. re-ingested copies)
        seen, deduped = set(), []
        for c in items:
            key = re.sub(r"\s+", " ", c.protected.strip())
            if key in seen:
                continue
            seen.add(key)
            c.score = round(c.score, 6)
            deduped.append(c)
        return RetrievalResult(deduped[:k], graph_ents, len(allowed), denied, t)


def _ms(t0: float) -> float:
    return round((time.perf_counter() - t0) * 1000, 3)
