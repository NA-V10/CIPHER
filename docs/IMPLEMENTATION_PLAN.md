# CIPHER — Implementation Plan

Each phase is independently testable. "Done" means code and tests are merged and
passing; an interface without a working implementation does not count.

| Phase | Scope | Acceptance criteria |
|---|---|---|
| 1 | Audit, architecture, plan | `ARCHITECTURE_AUDIT.md`, `IMPLEMENTATION_PLAN.md`, `DEVELOPMENT_STATUS.md` exist |
| 2 | Canonical document model, input adapters, detection ensemble (pattern, secrets, structured-field, NER, contextual, custom registry, verifier, span resolution, calibration) | Unit tests for every validator; tests 6, 7, 8, 9 pass |
| 3 | Key management (HKDF, versions, rotation), HMAC tokenizer, AES-256-GCM identity vault, entity resolution (normalisation, coreference, cross-doc, ambiguity) | Tests 1, 2, 3 pass; vault ciphertext contains no plaintext; tokens differ across tenants and key versions |
| 4 | Versioned policy engine (tenant/role/sensitivity), transformation engine (tokenize/redact/generalize/remove) with offset maps, semantic descriptors, relation extraction | Test 5 passes; policy decisions recorded in transformation records |
| 5 | Dual views (semantic + entity), DB schema + Alembic migration, embedding abstraction, vector/BM25/graph indexes | Ingestion stores both views; no raw PII in any non-vault table (scanned by test) |
| 6 | Query resolver, hybrid retrieval (dense, BM25, entity, graph, metadata), weighted fusion + RRF, reranker, provenance | Test 4 passes; authz is a hard pre-filter (adversarial test) |
| 7 | AuthN (API keys), RBAC, re-identification service (disabled by default, purpose-bound, audited) | Test 10 passes; vault inaccessible from retrieval code (import-boundary test) |
| 8 | Output privacy guard, log redaction, prompt-injection screening, retention/deletion | Test 11 passes; log redaction test passes |
| 9 | CIPHER-Bench: synthetic datasets, systems A–E, detection/retrieval/privacy/perf metrics, RPI, report | Test 12 passes; `bench/run.py` regenerates `docs/BENCHMARK_REPORT.md` reproducibly (fixed seed) |
| 10 | Developer dashboard, API docs, threat model, deployment guide, Docker | Dashboard served at `/dashboard`; `docker compose up` config present |

## Ordering rationale

Detection → identity → policy/transform is the dependency chain for ingestion.
Retrieval needs stored views. Re-identification and the output guard need the vault and
detection. The benchmark needs everything. The dashboard is a thin client of the API.

## Out of scope for this iteration (documented, not faked)

- Image OCR and audio adapters (interfaces only; listed as not supported)
- Cloud KMS/HSM integration (interface + local implementation)
- Transformer coreference models (rule-based coreference implemented)
