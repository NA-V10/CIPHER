"""/query and /resolve."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from cipher.api.deps import container, require
from cipher.api.schemas import QueryRequest, ResolveRequest
from cipher.retrieval.hybrid import RetrievalFilters
from cipher.security.auth import Principal
from cipher.services.container import Container

router = APIRouter(prefix="/api/v1", tags=["retrieval"])


@router.post("/resolve")
def resolve(req: ResolveRequest, p: Principal = Depends(require("resolve")), c: Container = Depends(container)):
    """Rewrite a natural-language query into protected and semantic forms. Rate limited (oracle protection)."""
    c.resolve_limiter.check(p, "resolve")
    rq = c.query.resolver.resolve(p.tenant_id, req.query, c.policies.active(p.tenant_id))
    return rq.public()


@router.post("/query")
def query(req: QueryRequest, p: Principal = Depends(require("query")), c: Container = Depends(container)):
    c.resolve_limiter.check(p, "resolve")
    f = RetrievalFilters(max_access_level=p.clearance, source_types=req.filters.source_types,
                         metadata_equals=req.filters.metadata_equals, metadata_boost=req.filters.metadata_boost)
    out = c.query.query(p, req.query, k=req.k, fusion=req.fusion, weights=req.weights, filters=f,
                        generate_answer=req.generate_answer, include_flagged=req.include_flagged,
                        conversation_history=req.conversation_history)
    c.metrics.observe("cipher_retrieval_latency_ms", out.latency_ms)
    c.metrics.inc("cipher_queries_total", outcome="hit" if out.retrieval.results else "empty")
    if out.answer and out.answer.leaked:
        c.metrics.inc("cipher_output_guard_interventions_total")
        c.audit.security_event("output_guard_intervention", "medium", p.tenant_id, p.audit_id,
                               findings=[{k: v for k, v in f_.items() if k != "entity_id"} for f_ in out.answer.findings])
    return {
        "resolved_query": out.resolved.public(),
        "results": [{"chunk_id": r.chunk_id, "document_id": r.document_id, "score": r.score, "signals": r.signals,
                     "rank_provenance": r.rank_provenance, "protected_text": r.protected, "semantic_view": r.semantic,
                     "entity_view": r.entity_view, "entity_ids": r.entity_ids} for r in out.retrieval.results],
        "graph_entities": out.retrieval.graph_entities,
        "answer": None if out.answer is None else {"text": out.answer.text, "guard_findings": out.answer.findings,
                                                   "modified_by_guard": out.answer.modified, "generator": "extractive"},
        "context": out.context,
        "authorization": {"clearance": p.clearance, "authorized_candidates": out.retrieval.authorized_candidates,
                          "filtered_unauthorized": out.retrieval.filtered_unauthorized},
        "timings_ms": {**out.retrieval.timings_ms, "total": out.latency_ms},
    }
