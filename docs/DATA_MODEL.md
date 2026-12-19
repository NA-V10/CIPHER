# CIPHER data model

There are two databases: **main**, which holds no plaintext PII, and **vault**, which holds ciphertext
and wrapped keys. Every table has `created_at`, and most have `updated_at`. Every tenant-owned row
carries `tenant_id`, and every query filters on it. The schema is defined in `cipher/storage/orm.py`
and migrated with Alembic (`migrations/main`, `migrations/vault`).

## Main database

| Table | Columns (besides timestamps) | Notes |
|---|---|---|
| `tenants` | id, name, status, retention_days, settings | |
| `api_keys` | id, tenant_id, name, key_hash, roles, purposes, revoked_at | `key_hash` = HMAC(pepper, key); the key itself is never stored |
| `privacy_policies` | id, tenant_id, version, name, document, checksum, is_active, created_by | Immutable versions; one active per tenant |
| `document_records` | id, tenant_id, source_type, external_ref_hash, language, sensitivity, access_level, metadata_json, content_hmac, policy_version, status, retention_until, deleted_at | No content. Refs and content are keyed hashes; metadata is sanitised |
| `detected_entities` | id, tenant_id, document_id, chunk_id, entity_type, start, end, confidence, detection_method, methods, risk_level, action, entity_id, field_path | Offsets and types only, never the matched text |
| `entity_registry` | id, tenant_id, entity_id, entity_type, identity_id, status, mention_count, document_count, semantic_descriptor, version, retention_until | Descriptors come from explicit roles and are re-scanned for PII |
| `identity_links` | id, tenant_id, entity_a, entity_b, link_type, confidence, status, evidence_count | `has_identifier`, `alias` (candidate), `co_identifier` |
| `relationships` | id, tenant_id, document_id, chunk_id, source_entity, relation, target, target_is_entity, confidence | Extracted from *protected* text; a non-entity `target` is text (e.g. a role) |
| `protected_document_views` | id, tenant_id, document_id, chunk_id, chunk_index, view_type, content, entity_ids, embedding, embedding_model, access_level | `view_type`: protected, semantic or entity. Embeddings are of protected text and still personal data |
| `transformation_records` | id, tenant_id, document_id, policy_id, policy_version, transformer_version, decisions, offset_map, counts | One decision per detection, for audit and reproducibility |
| `retrieval_audit_logs` | id, tenant_id, principal, correlation_id, query_hmac, resolved_entities, result_ids, filtered_unauthorized, latency_ms | The query is stored as a keyed HMAC, never as text |
| `reidentification_audit_logs` | id, tenant_id, principal, correlation_id, entity_ids, purpose, decision, reason, emergency | Every attempt, whether granted or denied |
| `security_events` | id, tenant_id, principal, event_type, severity, details, correlation_id | Denials, rate limits, injection flags, emergency access |

## Vault database

| Table | Columns | Notes |
|---|---|---|
| `encryption_key_versions` | id, tenant_id, purpose, version, wrapped_key, kek_id, status, rotated_at | DEKs wrapped by the KEK. `purpose` is `tokenization` or `vault` |
| `protected_entity_mappings` | id, tenant_id, entity_id, entity_type, key_version, lookup_hash, vault_key_version, nonce, ciphertext, retention_until, deleted_at | `lookup_hash` = HMAC(token key, scope␟type␟normalised value) for forward lookup. `ciphertext` = AES-256-GCM(original), with AAD = tenant, entity id, type and vault version |

## Entity ids

An entity id is `<prefix>_<first 8 hex of lookup HMAC>`, lengthened on collision. Prefixes:
`p` person, `o` organization, `l` location, `e` email, `ph` phone, and so on (`TOKEN_PREFIX` in
`cipher/core/types.py`). In protected text a token reads `TYPE:id`, for example `PERSON:p_0bd26682`.
Ids are stable across tokenisation-key rotation, because rotation rewrites `lookup_hash` instead of
the ids.
