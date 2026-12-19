# CIPHER API (v1)

Base path: `/api/v1`. The running server also serves an OpenAPI schema at `/openapi.json` and
interactive docs at `/docs`. This page explains the rules those generated docs don't show.

## Conventions

* **Authentication.** Send `X-API-Key: <key>` or `Authorization: Bearer <key>`. Keys are created with
  `python -m cipher create-key <tenant> --roles analyst[,…] [--purposes fraud_investigation,…]`. A key is
  shown once; only its HMAC is stored. Every key belongs to exactly one tenant, and every operation is
  scoped to that tenant.
* **Errors.** Every error has the body `{"error": code, "message": text, "correlation_id": id}`.
  Validation errors list field locations, but they never echo the input value back.
* **Correlation.** Send `X-Correlation-ID` to set the id, or let the server generate one. Every
  response returns it, and audit rows carry it.
* **Responses never contain original sensitive values.** The one exception is `/reidentify`, which is
  disabled by default. Detections report offsets and types, not text.
* **Limits.** Request bodies may be up to 30 MB. Text may be up to 1,000,000 characters. A base64
  payload may decode to at most 25 MB. Responses carry `Cache-Control: no-store`.

## Roles

Clearance is the highest `access_level` a role may retrieve.

| Role | Permissions | Clearance |
|---|---|---|
| viewer | detect, query, resolve, entities:read, policies:read | 1 |
| analyst | detect, transform, query, resolve, entities:read, policies:read | 2 |
| ingestor | detect, transform, ingest, policies:read | 1 |
| admin | all of the above except reidentify, plus policies:write, documents:delete, keys:rotate, metrics:read, audit:read | 3 |
| privacy_officer | reidentify, query, resolve, entities:read, policies:read, audit:read | 3 |
| auditor | audit:read, metrics:read, policies:read, entities:read | 0 |

## Input payload

`/detect`, `/transform` and `/ingest` share an input payload:

```json
{
  "text": "…",                    // or "payload": any JSON / base64 string
  "source_type": "text",          // text|markdown|html|json|csv|record|chat|api_payload|docx|pdf
  "encoding": "utf-8",            // or "base64" for docx/pdf
  "metadata": {"department": "eng"},
  "conversation_history": ["earlier turn", "…"]
}
```

Unknown fields are rejected. Metadata is sanitised before storage:
- non-scalar values are dropped;
- scalar values are scanned for PII and secrets, and any finding is protected according to the active
  policy.

## Endpoints

| Method and path | Permission | Purpose |
|---|---|---|
| `POST /detect` | detect | Detections only (type, span, confidence, methods, risk, proposed action, policy rule) |
| `POST /transform` | transform | Protect without storing: protected text, per-chunk semantic and entity views, entities, relationships |
| `POST /ingest` | ingest | Protect and store: persist views, embeddings, registry, links and audit; index for retrieval. Extra fields: `sensitivity`, `access_level` (0–3), `external_ref` |
| `GET /documents?limit=` | entities:read | The tenant's documents (metadata only) |
| `DELETE /documents/{id}` | documents:delete | Soft delete; removes the document from the index immediately |
| `POST /resolve` | resolve | Resolve a query to protected form (lookup only; never creates entities) |
| `POST /query` | query | Hybrid retrieval and answer |
| `POST /guard/output` | query | Run the output guard over any text |
| `POST /reidentify` | reidentify | Controlled re-identification (see below) |
| `GET /entities?entity_type=&limit=` | entities:read | Registry entries for the tenant |
| `GET /entities/{entity_id}` | entities:read | Entity detail, relationships and identity links; 404 for other tenants' ids |
| `POST /keys/rotate` | keys:rotate | `{"purpose": "tokenization" \| "vault"}` |
| `GET /policies` | policies:read | All versions plus the active one |
| `POST /policies` | policies:write | Create a new immutable version: `{"policy": {...}}` or `{"policy_yaml": "..."}`, `activate` |
| `POST /policies/{version}/activate` | policies:write | Activate an existing version (rollback) |
| `GET /health` | none | Subsystem status; contains no tenant data |
| `GET /metrics?format=json\|prometheus` | metrics:read | Counters and latency histograms |
| `GET /stats` | entities:read | Dashboard overview figures for the tenant |
| `GET /audit/reidentification` | audit:read | Re-identification audit log |
| `GET /audit/security-events` | audit:read | Security events (denials, rate limits, injection flags) |
| `GET /benchmarks/latest` | policies:read | The last CIPHER-Bench results file, if present |

### `POST /query`

```json
{
  "query": "Who does Arjun report to?",
  "k": 5,
  "fusion": "weighted",                  // or "rrf"
  "weights": {"dense": 0.3, "entity": 0.4},
  "filters": {"source_types": ["text"], "metadata_equals": {"team": "infra"}, "metadata_boost": {}},
  "generate_answer": true,
  "include_flagged": false,
  "conversation_history": []
}
```

The response contains:
- `resolved_query`: the protected query, the semantic query, entities, expansions and the asked
  relations;
- `results[]`: score, per-signal scores, per-signal ranks (provenance), protected text, semantic view;
- `graph_entities`;
- `context`: fenced and ready for a generator;
- `answer`: text, guard findings and the generator name;
- `authorization`: clearance, the number of authorised candidates, the number filtered before scoring.

To use an external LLM, send it `context` together with `resolved_query.protected_query` or
`semantic_query`, and pass its reply through `POST /guard/output` before showing it to anyone.

### `POST /reidentify`

```json
{"entity_ids": ["p_0bd26682"], "purpose": "fraud_investigation",
 "justification": "Case 1234: confirm account holder", "emergency": false}
```

Every condition below must hold; otherwise the response is `403` with a reason code, and the attempt is
audited:
- `CIPHER_REIDENTIFICATION_ENABLED=true`;
- the tenant policy has `reidentification.enabled: true`;
- the key has the `reidentify` permission and an allowed role;
- the purpose is in the policy, and bound to the key if the key has purposes;
- the request is within the per-request entity limit and the rate limit (10 per minute, burst 5);
- every id belongs to the caller's tenant.

`emergency: true` waives the role check (not the permission check), needs a justification of at least
20 characters, and raises a high-severity security event. The response `{"values": {...}, "audited": true}`
is the only place original values leave the system.

## Example

```bash
KEY=$(python -m cipher create-key acme --roles admin)
curl -s localhost:8000/api/v1/ingest -H "X-API-Key: $KEY" -H 'content-type: application/json' \
  -d '{"text":"Zorvath Quell works at Brintle Labs. Email zorvath.quell@example.test."}'
curl -s localhost:8000/api/v1/query  -H "X-API-Key: $KEY" -H 'content-type: application/json' \
  -d '{"query":"Where does Zorvath Quell work?"}'
```
