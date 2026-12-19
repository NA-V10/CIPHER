# CIPHER — Architecture Audit

Audit date: 2026-12-18
Auditor role: AI infrastructure / privacy / security engineering

## 0. Summary

The repository at `e:\CIPHER` was **empty** at the time of the audit: no source files,
no git history, no configuration, no tests, no deployment descriptors. There is
therefore no existing architecture to preserve, no API compatibility to maintain and
no existing masking implementation to extend.

CIPHER is a greenfield build. The prompt's instruction to "extend, don't rewrite"
is satisfied vacuously; the more relevant constraint is the **runtime environment**
the code must run in, which was inspected instead.

## 1. Current architecture

| Area | Finding |
|---|---|
| Source code | None |
| Backend framework | None in repo. Host has FastAPI 0.137, Pydantic 2.13, Uvicorn 0.49 installed |
| Existing PII masking | None |
| Ingestion pipeline / parsers | None |
| Chunking | None |
| Embedding pipeline | None. No `sentence-transformers` on host |
| Vector database | None |
| Graph database | None |
| PostgreSQL schemas | None. No `psql` client on host; Docker 29 is available |
| Retrieval | None |
| AuthN / AuthZ | None |
| APIs | None |
| Environment variables | None |
| Tests | None. `pytest` not installed on host |
| Logging / observability | None |
| Deployment config | None. Docker available |

Host runtime: Windows 11, Python 3.14.6, Node 24, Docker 29.
Python packages available: `fastapi`, `pydantic`, `cryptography 49`, `sqlalchemy 2.0`,
`alembic 1.18`, `numpy 2.4`, `httpx`, `uvicorn`, `PyYAML`, `regex`.
Not available: `presidio-analyzer`, `spacy`, `gliner`, `sentence-transformers`,
`pypdf`, `python-docx`, `beautifulsoup4`, `psycopg`.

## 2. Existing PII processing flow

None exists. For benchmarking purposes, "System A — existing masking" is defined as
the conventional approach the problem statement describes: regex detection plus
generic `[TYPE]` placeholder replacement (see `bench/systems.py`). It is labelled
as a **reference baseline**, not as an artifact found in the repository.

## 3. Masking weaknesses to design against

These come from the problem statement and from the failure modes of the conventional
baseline, not from inspected code:

1. **Identity collapse.** `[PERSON]` for every person destroys the ability to tell
   two people apart or to see the same person twice.
2. **Relationship loss.** `works at [ORGANIZATION]` keeps the predicate but drops both ends.
3. **Query mismatch.** A query naming "Arjun" cannot match a document containing `[PERSON]`.
4. **Embedding degradation.** Placeholders add noise and remove discriminative tokens.
5. **Inconsistent detection.** Single-detector pipelines miss secrets, structured-field PII
   and non-Latin scripts.
6. **Secrets treated as PII.** Pseudonymising an API key still lets you correlate it; secrets
   must be removed, fail-closed.

## 4. Retrieval failure points (design-level)

- Lexical retrieval fails when the query term was replaced in the index.
- Dense retrieval degrades when entity-bearing tokens are replaced with constant placeholders.
- Cross-document joins are impossible without stable identifiers.
- Authorization is often applied as a post-filter or a score; it must be a hard pre-filter.

## 5. Components worth retaining

None in the repository. On the host, these installed libraries are adopted so that no new
heavy dependencies are needed for the core:

- FastAPI + Pydantic (API, validation, OpenAPI docs)
- SQLAlchemy 2 + Alembic (schema, migrations; SQLite locally, PostgreSQL in Docker)
- `cryptography` (HKDF, HMAC, AES-256-GCM)
- NumPy (vector index)

## 6. Required architectural decisions

| Decision | Choice | Rationale |
|---|---|---|
| Topology | Modular monolith, one Python package `cipher` | No existing services; prompt prefers it |
| DB | SQLAlchemy; SQLite default, PostgreSQL via `CIPHER_DATABASE_URL` | Runs on host without Postgres, prod-grade in Docker |
| Identity vault | Separate DB/engine (`CIPHER_VAULT_DATABASE_URL`), AES-256-GCM envelope encryption | Isolation from retrieval stores |
| NER | Pluggable detectors. Built-in rule/gazetteer/context NER always on; Presidio and GLiNER adapters load only if installed | Presidio/spaCy are not installable on this host today; the interface must not depend on them |
| Embeddings | `Embedder` protocol. Default: local deterministic feature-hashing embedder; optional sentence-transformers | No embedding provider exists to reuse; avoids mandatory model downloads |
| Vector store | In-process NumPy index persisted in DB, per tenant | No vector DB present; swappable behind an interface |
| Graph | Relationship edges in the relational DB, traversed in-process | No graph DB present; avoids a new service |
| BM25 | Local implementation | Small and dependency-free |
| Reranker | `Reranker` protocol; lexical/entity-overlap fallback, optional cross-encoder | Same reasoning as embeddings |
| Semantic verifier (Layer 5) | `Verifier` protocol; deterministic heuristic default; optional local Ollama-compatible endpoint restricted to localhost | Raw PII must never leave the host |

## 7. Integration risks

1. **Python 3.14** is very new; some ML wheels (spaCy, torch) may lag. Mitigated by keeping
   all ML integrations optional.
2. **Built-in NER quality** will be lower than transformer NER. It is measured honestly in
   CIPHER-Bench; the Presidio/GLiNER adapters are the upgrade path.
3. **Local hashing embedder** captures lexical rather than deep semantic similarity. Benchmarks
   report it as such.
4. **SQLite** lacks row-level security and column privileges; strict DB permissions for the vault
   are documented for the PostgreSQL deployment (`deploy/postgres/init.sql`).
5. **Key management** defaults to a key file or environment master key. A KMS/HSM adapter
   interface exists but no cloud KMS is integrated; this is a documented limitation.
