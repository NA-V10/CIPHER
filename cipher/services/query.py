"""Query service: resolve -> authorised hybrid retrieval -> (optional) answer -> output guard -> audit."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass

from cipher.guard.injection import fence
from cipher.guard.output import GuardResult, OutputGuard
from cipher.identity.keys import KeyManager
from cipher.policy.engine import PolicyStore
from cipher.retrieval.hybrid import HybridRetriever, RetrievalFilters, RetrievalResult
from cipher.retrieval.index import bm25_tokens
from cipher.retrieval.query import QueryResolver, ResolvedQuery
from cipher.retrieval.store import IndexManager
from cipher.security.audit import AuditLogger
from cipher.security.auth import Principal
from cipher.services.ingestion import keyed_hash


class ExtractiveAnswerer:
    """Local, deterministic answerer: returns the retrieved sentences that best cover the query.

    This is a stand-in for an LLM generator (interface: ``answer(query, result) -> str``).
    It never sees originals: it works on protected text only.
    """

    name = "extractive"

    def answer(self, query: ResolvedQuery, result: RetrievalResult, max_sentences: int = 2) -> str:
        q = set(bm25_tokens(query.protected))
        scored = []
        for rank, r in enumerate(result.results[:3]):
            for sent in re.split(r"(?<=[.!?])\s+", r.protected):
                toks = set(bm25_tokens(sent))
                ov = len(q & toks) + 2 * len(set(query.entities) & {t.split(":")[-1] for t in re.findall(r"\w+:\w+", sent)})
                if ov:
                    scored.append((ov - 0.1 * rank, sent.strip()))
        scored.sort(key=lambda x: -x[0])
        return " ".join(s for _, s in scored[:max_sentences])


@dataclass
class QueryOutcome:
    resolved: ResolvedQuery
    retrieval: RetrievalResult
    answer: GuardResult | None
    context: str
    latency_ms: float


class QueryService:
    def __init__(self, resolver: QueryResolver, retriever: HybridRetriever, indexes: IndexManager,
                 policies: PolicyStore, guard: OutputGuard, audit: AuditLogger, keys: KeyManager,
                 answerer: ExtractiveAnswerer | None = None) -> None:
        self.resolver, self.retriever, self.indexes, self.policies = resolver, retriever, indexes, policies
        self.guard, self.audit, self.keys = guard, audit, keys
        self.answerer = answerer or ExtractiveAnswerer()

    def query(self, p: Principal, text: str, *, k: int = 5, fusion: str = "weighted",
              weights: dict[str, float] | None = None, filters: RetrievalFilters | None = None,
              generate_answer: bool = True, include_flagged: bool = False,
              conversation_history: list[str] | None = None) -> QueryOutcome:
        t0 = time.perf_counter()
        policy = self.policies.active(p.tenant_id)
        rq = self.resolver.resolve(p.tenant_id, text, policy, conversation_history)
        f = filters or RetrievalFilters(max_access_level=p.clearance)
        f.max_access_level = min(f.max_access_level, p.clearance)  # callers cannot raise their own clearance
        res = self.retriever.retrieve(p.tenant_id, self.indexes.get(p.tenant_id), rq, f, k=k, fusion=fusion, weights=weights)
        idx = self.indexes.get(p.tenant_id)
        flagged = {e.chunk_id for e in idx.entries if e.metadata.get("_injection_risk") == "high"}
        blocks = [fence(r.protected, f"{r.document_id}#{r.chunk_id.split(':')[-1]}")
                  for r in res.results if include_flagged or r.chunk_id not in flagged]
        context = "\n".join(blocks)
        answer = None
        if generate_answer:
            allowed = set(rq.weighted_entities) | {e for r in res.results for e in r.entity_ids}
            answer = self.guard.check(self.answerer.answer(rq, res), p.tenant_id, policy, allowed)
        latency = round((time.perf_counter() - t0) * 1000, 3)
        self.audit.retrieval(p.tenant_id, p.audit_id, keyed_hash(self.keys, p.tenant_id, "query", text),
                             list(rq.entities), [r.chunk_id for r in res.results], res.filtered_unauthorized, latency)
        return QueryOutcome(rq, res, answer, context, latency)
