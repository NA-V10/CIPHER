# CIPHER threat model

Scope: the CIPHER API, its two databases, its keys, and the context it hands to downstream generators.
Method: STRIDE per asset, followed by the residual risks we accept or have not yet solved.

## Assets

| Asset | Where it lives | Protection |
|---|---|---|
| Original PII values | Vault DB only | AES-256-GCM under per-tenant vault DEKs; AAD binds tenant, entity id, type and version |
| Key-encryption key (KEK) | Environment variable or mounted secret file | Never in source, DB, logs or responses; required in prod |
| Data keys (DEKs) | Vault DB, wrapped by the KEK | AES-GCM wrap with AAD binding tenant, purpose and version |
| Tokens and lookup hashes | Main DB and vault DB | HMAC-SHA256 under per-tenant HKDF-derived keys (not plain SHA-256: low-entropy values would be brute-forced) |
| Protected text, views, embeddings | Main DB, in-memory index | Contain tokens, not values. **Still personal data** (pseudonymised, not anonymised) |
| API keys | Main DB | Only HMAC(pepper derived from the KEK, key) is stored |
| Audit logs | Main DB | Hold ids and decisions; queries are stored as keyed HMACs, never as text |

## Adversaries

1. **External caller without a key.** Every route except `/health` requires a key.
2. **Authenticated user of tenant A** trying to reach tenant B, or data above their clearance.
3. **Malicious document author**: prompt injection, or content crafted to exfiltrate data through the
   answer.
4. **Downstream LLM provider or log pipeline** that sees whatever CIPHER emits.
5. **Database thief** holding a dump of the main DB, the vault DB, or both, without the KEK.
6. **Insider with a privacy-officer key** abusing re-identification.
7. **Attacker with code execution in the API process.** Not defended against; see residual risks.

## STRIDE

| Threat | Example | Mitigation | Test |
|---|---|---|---|
| Spoofing | Guessing or replaying API keys | 256-bit random keys, stored as HMAC, revocable; rate limiting | `test_api.py` auth tests |
| Spoofing | Supplying another tenant's entity id | Every lookup is filtered by the principal's tenant; `/entities/{id}` returns 404; re-identification checks ownership | `test_user_supplied_entity_ids_not_trusted`, `test_cross_tenant_grant_cannot_read_other_tenant` |
| Tampering | Editing vault ciphertexts or swapping rows between entities | GCM tag plus AAD binding; decryption fails | `test_tamper_detection` |
| Tampering | Editing an active policy | Versions are immutable, each with a checksum; activation is audited; invariants (secrets are always removed) are enforced at parse time | `test_policy_invariants`, `test_policy_yaml_and_versioning` |
| Repudiation | Denying a re-identification | Every attempt (granted or denied) is written with principal, purpose, justification, ids, reason and correlation id | `test_authorized_reidentification_is_audited` |
| Information disclosure | PII in logs | `RedactionFilter` scrubs log records; logs carry ids and counts, not text | `test_log_redaction`; Docker log scan |
| Information disclosure | PII in the main DB | Only tokens, keyed hashes and protected views are stored | `test_no_raw_pii_in_main_database`; `pg_dump` scan |
| Information disclosure | Cross-tenant token correlation | Token keys are derived per tenant | `test_cross_tenant_isolation`; benchmark cross-tenant overlap 0 |
| Information disclosure | Dictionary attack on tokens | Tokens are keyed HMACs | Benchmark: plain SHA-256 is 100% recovered, HMAC 0% |
| Information disclosure | Results above the caller's clearance | Authorisation pre-filter **before** scoring; unauthorised chunks never reach the context | `test_authorization_is_prefilter` |
| Information disclosure | The answer echoing an original value or another tenant's token | Output guard: removes secrets, maps originals back to tokens, redacts unknown PII, replaces foreign tokens | `test_output_leakage_blocked`, `test_output_guard_unknown_pii_and_foreign_tokens` |
| Information disclosure | Raw names in queries | Queries are screened at a lower threshold; query resolution is lookup-only | `test_query_screens_unknown_full_names`, `test_query_never_creates_vault_entries` |
| Information disclosure | Secrets in documents | Secret detectors fail closed (a detector error aborts the request); secrets are always removed | `test_secrets_detected_and_fail_closed`, `test_secret_detector_failure_is_fatal` |
| Denial of service | ReDoS through a custom recognizer | `regex` module with a 0.25 s timeout and length limits | `test_custom_recognizer_redos_times_out` |
| Denial of service | Zip bombs, huge bodies, deep JSON | DOCX expansion guard, 30 MB body limit, JSON depth limit 32 | adapter tests |
| Elevation of privilege | Re-identification without authorisation | Disabled by default; seven independent checks plus a rate limit; signed, expiring, single-tenant grants; `GrantIssuer` is handed out once | `test_unauthorized_reidentification_variants`, `test_forged_and_expired_grants_rejected` |
| Elevation of privilege | Prompt injection in retrieved content | Injection screen at ingest; flagged chunks are excluded from context by default; context is fenced. **The LLM is not the security boundary**: authorisation and the guard run outside it | `test_prompt_injection_flagged_and_fenced` |

## Residual risks

These are accepted or open. They are tracked in [DEVELOPMENT_STATUS.md](../DEVELOPMENT_STATUS.md).

1. **Process compromise.** The API process holds both database credentials and the KEK. Code execution
   in it defeats the vault boundary. Mitigations: run the vault as a separate service and use KMS-held
   keys (next milestones).
2. **Detection misses.** Any PII that is not detected is stored and emitted in clear. Rule NER has known
   gaps: obfuscated or lowercase names, homoglyphs, unknown single-token names in queries. Mitigations:
   enable model NER, fit calibration on your data, add custom recognizers.
3. **Inference and linkage attacks.** Tokens plus quasi-identifiers (role, organisation, location, dates)
   can single people out. Pseudonymised output is personal data. Treat it under the same legal basis as
   the source data.
4. **Embeddings.** Embeddings are computed from protected text, but they are still derived from personal
   data and may leak attributes. They are stored with the same access controls and are never treated as
   anonymous.
5. **Downstream use.** Once a caller sends `context` to an external LLM, CIPHER controls only what was
   sent (protected, fenced, guard-checked), not what the provider retains.
6. **Single-node rate limiting.** Limits are held in process memory, so they reset on restart and are
   not shared between replicas.
