# CIPHER architecture

CIPHER is a modular monolith (one Python package, one API process). It has two databases and an
explicit dependency-injection container (`cipher/services/container.py`). Every component below is a
plain class with constructor-injected collaborators, so any of them can be replaced or tested in
isolation.

## Data flow

```
             ┌────────────── ingest / transform / detect ───────────────┐
input ──► adapters ──► detection ensemble ──► entity resolution ──► policy engine ──► transforms
(text, HTML,   (offset-     (regex+validators, secrets,  (tokens via TokenIndex,  (versioned,    (protected text,
 JSON, CSV,     preserving   field context, rule NER,     aliases, coreference,    tenant/role/   semantic view,
 chat, DOCX,    canonical    registry lookup, custom,     identity links)          sensitivity)   entity view)
 PDF …)         document)    optional Presidio/GLiNER/SLM)                                          │
                                                                                                    ▼
                                              main DB (no plaintext PII) ◄── persist ── chunks, views, embeddings,
                                                                                        relationships, audit
             ┌──────────────────────────── query ───────────────────────────────┐
query ──► query resolution (detect, then lookup-only tokens; never creates vault entries)
      ──► authorisation pre-filter (tenant + access_level ≤ clearance) ──► hybrid scoring
          (dense, BM25, entity, graph, metadata; weighted or RRF) ──► rerank ──► dedup ──► context
      ──► extractive answer ──► output guard (secrets, originals, foreign tokens) ──► response
```

Re-identification is a separate path. It goes through `ReidentificationService` and needs every one of
the following, checked in this order:

1. The global flag is on.
2. The tenant policy allows re-identification.
3. The key holds the `reidentify` permission.
4. The caller has an allowed role.
5. The purpose is allowed.
6. The request is within the entity-count limit and the rate limit.
7. The requested entities belong to the caller's tenant.

Only after these checks does the service obtain a signed, short-lived `Grant` and call
`IdentityVault.reveal`.

## Packages

| Package | Responsibility |
|---|---|
| `cipher/ingest` | Adapters to `CanonicalDocument` (text plus segments with source offsets and field paths); language detection; chunking |
| `cipher/detection` | Detector layers, Platt calibration, noisy-OR ensemble, overlap resolution, propagation, fail-closed rules |
| `cipher/identity` | Key hierarchy (`LocalKEK` → per-tenant DEKs), HMAC tokeniser, `TokenIndex` (lookup or create; never returns plaintext), `IdentityVault` (reveal needs a `Grant`), entity resolution |
| `cipher/policy` | Policy documents with invariants, immutable versions, decisions per detection |
| `cipher/transform` | Offset-safe replacement; relationship extraction; semantic and entity views |
| `cipher/retrieval` | Per-tenant index (dense, BM25, entity postings, facts), query resolution, hybrid retriever, rerankers |
| `cipher/guard` | Output guard; prompt-injection screen and context fencing |
| `cipher/reid` | Controlled re-identification |
| `cipher/security` | API-key auth (HMAC-stored keys), RBAC, rate limiting, audit writers |
| `cipher/observability` | JSON logs with PII redaction, correlation ids, metrics |
| `cipher/api` | FastAPI app, versioned routers under `/api/v1`, error handlers, dashboard mount |
| `bench/` | CIPHER-Bench: synthetic datasets, baseline systems, metrics, report |

## Trust boundaries

1. **Main database** holds no plaintext PII. Instead it holds:
   - tokens and the protected views;
   - HMAC-keyed hashes (query audit, content, external refs);
   - embeddings of *protected* text.

   `test_no_raw_pii_in_main_database` checks this by scanning every column.
2. **Vault database** has its own engine, URL and credentials. It holds AES-256-GCM ciphertexts
   (AAD binds tenant, entity id, type and key version) and wrapped DEKs.
3. **Code boundary.** Retrieval, query and answering code never imports the vault.
   `test_vault_isolated_from_retrieval_code` enforces this by checking imports through the AST. Code
   outside the vault gets only `TokenIndex` (forward lookup), and `GrantIssuer` is handed out exactly
   once, to the re-identification service.
4. **Tenant boundary.** Token keys are derived per tenant and per entity type, so the same value gives
   different tokens in different tenants. Every query filters by tenant, and `/entities/{id}` returns
   404 for another tenant's id.
5. **Output boundary.** Anything leaving `/query` passes the output guard. Context handed to a generator
   is fenced, and chunks flagged for prompt injection are excluded unless the caller explicitly asks for
   them.

Limits of these boundaries are listed in [DEVELOPMENT_STATUS.md](../DEVELOPMENT_STATUS.md#known-limitations) and
[THREAT_MODEL.md](THREAT_MODEL.md).

## Key hierarchy

```
KEK (env / file / secret mount; never in source or DB)
 └─ wraps (AES-GCM, AAD = cipher-dek|tenant|purpose|version)
     ├─ tokenisation DEK v1..n ── HKDF(info = tenant|entity_type) ── HMAC-SHA256 tokens and lookup hashes
     └─ vault DEK v1..n ── AES-256-GCM encryption of original values
```

Two kinds of rotation:

- **Tokenisation rotation** rewrites the lookup hashes under the new key. Entity ids stay stable, so
  protected text never has to be rewritten.
- **Vault rotation** re-encrypts the stored values.

Destroying a tenant's DEKs (`shred_tenant`) makes every one of its vault entries unrecoverable
(crypto-shredding).

## Identity model

There are two layers:

1. **Surface tokens.** Within a tenant, the same normalised value of the same type always maps to the
   same token, for example `PERSON:p_0bd26682`. Phones normalise to their last 10 digits; emails are
   lowercased.
2. **Identity links**, built from evidence:
   - `has_identifier`: a person and an email or phone in the same sentence, or through a resolved
     pronoun.
   - `alias`: a unique given name of a full name in the same document. These are kept as candidates.
   - `co_identifier`: identifiers that belong to the same person mention.

   Identity clusters are a union-find over `co_identifier` links only. A name joins a cluster only when
   all its identifiers fall into a single cluster. Names never merge identities, so two different people
   called "Arjun Mehta" stay separate.

## Retrieval scoring

The weighted fusion score is:

```
score = Σ wᵢ · minmax(signalᵢ)    over i ∈ {dense, bm25, entity, graph, metadata}
        then (1 − r) · score + r · rerank,  with r = 0.3
```

Default weights are dense .35, bm25 .25, entity .25, graph .10, metadata .05. They can be overridden
with `CIPHER_WEIGHT_*` or per request. RRF (k = 60) is the alternative.

The entity signal gets a bonus when a chunk holds a fact matching the relation the query asks about
(for example `reports_to` for "who does X report to").

Authorisation is applied **before** scoring. Unauthorised chunks are never scored, ranked or returned,
and the response reports how many were filtered.

## Mandatory tests

| # | Requirement | Test |
|---|---|---|
| 1 | Repeated person → same entity | `tests/test_identity.py::test_repeated_person_same_entity` |
| 2 | Email consistency | `tests/test_identity.py::test_email_consistency` |
| 3 | Cross-tenant isolation | `tests/test_identity.py::test_cross_tenant_isolation`, `tests/test_retrieval.py::test_cross_tenant_retrieval_isolated` |
| 4 | Query-aware retrieval | `tests/test_retrieval.py::test_query_aware_retrieval` |
| 5 | Semantic preservation | `tests/test_transform.py::test_semantic_preservation` |
| 6 | Secrets removed, fail closed | `tests/test_detection.py::test_secrets_detected_and_fail_closed`, `::test_secret_detector_failure_is_fatal` |
| 7 | Ambiguous entities in context | `tests/test_detection.py::test_ambiguous_apple`, `::test_ambiguous_apple_fruit_context` |
| 8 | Multilingual (English, Hindi, Tamil) | `tests/test_detection.py::test_english_hindi_tamil`, `::test_mixed_language_language_tag` |
| 9 | Structured data | `tests/test_detection.py::test_nested_json_field_context`, `::test_csv_and_record` |
| 10 | Unauthorised re-identification blocked | `tests/test_security.py::test_unauthorized_reidentification_variants`, `::test_reidentification_disabled_by_default` |
| 11 | Output leakage blocked | `tests/test_security.py::test_output_leakage_blocked` |
| 12 | Retrieval regression (RPI) | `tests/test_retrieval.py::test_retrieval_regression_rpi`, plus the full benchmark |
