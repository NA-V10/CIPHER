"""Query-aware resolution and hybrid retrieval. Covers mandatory test 4 (and a small test 12)."""
from __future__ import annotations

from cipher.retrieval.hybrid import RetrievalFilters
from cipher.security.auth import Principal

DOCS = [
    "Arjun works at Company A as an engineer.",
    "Priya works at Zentrix Labs as a data scientist.",
    "The cafeteria menu changes every Monday.",
    "Ravi joined Company B as a product manager.",
    "Quarterly revenue grew because of new enterprise deals.",
]


def principal(tid: str, roles=("analyst",)) -> Principal:
    return Principal("k" * 16, tid, tuple(roles))


def ingest_all(c, tid, docs=DOCS, **kw):
    return [c.ingestion.ingest(tid, "text", d, **kw)[0].id for d in docs]


# TEST 4
def test_query_aware_retrieval(container, tenant_a):
    ids = ingest_all(container, tenant_a)
    out = container.query.query(principal(tenant_a), "What is Arjun's role at Company A?", k=3)
    assert out.resolved.entities  # both names resolved to protected ids
    assert "Arjun" not in out.resolved.protected and "PERSON:p_" in out.resolved.protected
    assert out.retrieval.results[0].document_id == ids[0]
    assert "engineer" in out.answer.text and "Arjun" not in out.answer.text
    assert "Arjun" not in out.context


def test_query_never_creates_vault_entries(container, tenant_a):
    ingest_all(container, tenant_a)
    before = container.vault.stats(tenant_a)["mappings"]
    rq = container.query.resolver.resolve(tenant_a, "Where does Zorblax Quentin work? Mail zq@example.com",
                                          container.policies.active(tenant_a))
    assert container.vault.stats(tenant_a)["mappings"] == before
    assert "EMAIL" in rq.unresolved_types and "zq@example.com" not in rq.protected


def test_email_query_finds_document(container, tenant_a):
    ids = ingest_all(container, tenant_a, DOCS + ["Escalations go to asha.k@example.org for billing."])
    out = container.query.query(principal(tenant_a), "who handles asha.k@example.org?", k=3)
    assert out.retrieval.results[0].document_id == ids[-1]
    assert out.retrieval.results[0].signals["entity"] == 1.0


def test_authorization_is_prefilter(container, tenant_a):
    ingest_all(container, tenant_a, ["Arjun works at Company A as an engineer."])
    secret_id = ingest_all(container, tenant_a, ["Arjun salary review notes for Company A."], sensitivity="restricted")[0]
    viewer = Principal("v" * 16, tenant_a, ("viewer",))  # clearance 1
    out = container.query.query(viewer, "Arjun Company A salary", k=10)
    assert secret_id not in {r.document_id for r in out.retrieval.results}
    assert out.retrieval.filtered_unauthorized == 1
    assert "salary" not in out.context
    # caller-supplied filters cannot raise clearance
    out = container.query.query(viewer, "salary", filters=RetrievalFilters(max_access_level=3))
    assert secret_id not in {r.document_id for r in out.retrieval.results}
    admin = Principal("a" * 16, tenant_a, ("admin",))
    assert secret_id in {r.document_id for r in container.query.query(admin, "Arjun salary", k=10).retrieval.results}


def test_cross_tenant_retrieval_isolated(container, tenant_a, tenant_b):
    ingest_all(container, tenant_a, ["Arjun works at Company A as an engineer."])
    out = container.query.query(principal(tenant_b), "What is Arjun's role at Company A?")
    assert out.retrieval.results == [] and not out.resolved.entities


def test_graph_and_identity_expansion(container, tenant_a):
    ingest_all(container, tenant_a, ["Arjun Kumar's email is arjun@example.com.",
                                     "Write to arjun@example.com about the Zentrix Labs launch.",
                                     "The cafeteria menu changes every Monday."])
    out = container.query.query(principal(tenant_a), "What is Arjun Kumar working on?", k=3)
    assert out.resolved.weighted_entities  # expanded to the e-mail through the identity link
    docs = [r.document_id for r in out.retrieval.results[:2]]
    assert len(docs) == 2  # both documents about the same identity rank above the distractor
    assert "cafeteria" not in out.retrieval.results[0].protected


def test_rrf_and_custom_weights(container, tenant_a):
    ids = ingest_all(container, tenant_a)
    p = principal(tenant_a)
    assert container.query.query(p, "Arjun Company A", fusion="rrf").retrieval.results[0].document_id == ids[0]
    out = container.query.query(p, "Arjun Company A", weights={"dense": 0, "bm25": 0, "graph": 0, "entity": 1, "metadata": 0})
    assert out.retrieval.results[0].document_id == ids[0]


def test_provenance_and_dedup(container, tenant_a):
    ingest_all(container, tenant_a, ["Priya works at Zentrix Labs as a data scientist."] * 2)
    out = container.query.query(principal(tenant_a), "Priya Zentrix Labs", k=5)
    assert len(out.retrieval.results) == 1  # duplicate content collapsed
    r = out.retrieval.results[0]
    assert set(r.signals) >= {"dense", "bm25", "entity", "graph", "metadata", "rerank"} and r.rank_provenance


def test_metadata_filters(container, tenant_a):
    container.ingestion.ingest(tenant_a, "text", "Priya works at Zentrix Labs.", metadata={"department": "research"})
    container.ingestion.ingest(tenant_a, "text", "Priya presented at Zentrix Labs.", metadata={"department": "sales"})
    f = RetrievalFilters(max_access_level=2, metadata_equals={"department": "sales"})
    out = container.query.query(principal(tenant_a), "Priya", filters=f)
    assert len(out.retrieval.results) == 1 and "presented" in out.retrieval.results[0].protected


def test_index_rebuild_from_database(container, tenant_a):
    ids = ingest_all(container, tenant_a)
    container.indexes.invalidate(tenant_a)
    out = container.query.query(principal(tenant_a), "What is Arjun's role at Company A?", k=1)
    assert out.retrieval.results[0].document_id == ids[0]


def test_deleted_document_not_retrievable(container, tenant_a):
    ids = ingest_all(container, tenant_a)
    container.ingestion.delete_document(tenant_a, ids[0])
    out = container.query.query(principal(tenant_a), "What is Arjun's role at Company A?", k=5)
    assert ids[0] not in {r.document_id for r in out.retrieval.results}


# TEST 12 (small, in-test version; the full study is CIPHER-Bench)
def test_retrieval_regression_rpi(container, tenant_a):
    from cipher.embedding.providers import HashingEmbedder
    from cipher.retrieval.index import ChunkEntry, TenantIndex
    from cipher.retrieval.query import ResolvedQuery
    queries = [("What is Arjun's role at Company A?", 0), ("Which company did Ravi join?", 3),
               ("Where does Priya work?", 1)]
    ids = ingest_all(container, tenant_a)
    # baseline: identical retriever over ORIGINAL text, no protection
    emb = HashingEmbedder(container.indexes.dim)
    orig = TenantIndex(emb.dim)
    for i, d in enumerate(DOCS):
        orig.add(ChunkEntry(f"o{i}", f"d{i}", 0, 0, "text", {}, d, d, "", frozenset()), emb.embed([d])[0])
    hits_orig = hits_prot = 0
    for q, rel in queries:
        rq = ResolvedQuery(q, q)
        r = container.query.retriever.retrieve(tenant_a, orig, rq, RetrievalFilters(3), k=1)
        hits_orig += r.results[0].document_id == f"d{rel}"
        out = container.query.query(principal(tenant_a), q, k=1, generate_answer=False)
        hits_prot += out.retrieval.results[0].document_id == ids[rel]
    rpi = (hits_prot / len(queries)) / (hits_orig / len(queries))
    assert rpi >= 1.0 - 1e-9, rpi


def test_query_screens_unknown_full_names(container, tenant_a):
    """A name the tenant has never seen must not survive into the protected or semantic query."""
    policy = container.policies.active(tenant_a)
    r = container.query.resolver.resolve(tenant_a, "Where does Zorvath Quell work?", policy)
    assert "Zorvath" not in r.protected and "Zorvath" not in r.semantic
    r = container.query.resolver.resolve(tenant_a, "What does Kubernetes do?", policy)
    assert "Kubernetes" in r.semantic  # ordinary terms are not generalised
