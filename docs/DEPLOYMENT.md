# Deploying CIPHER

## Local development (SQLite)

```bash
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt     # Windows: .venv\Scripts\pip
export CIPHER_BOOTSTRAP_API_KEYS="ck_dev_admin_key_change_me_000000001:dev:admin|privacy_officer"
python -m cipher serve            # http://127.0.0.1:8000/dashboard/
python -m pytest                  # test suite
python -m bench.run               # benchmark → bench/results/latest.json, docs/BENCHMARK_REPORT.md
```

In `dev` mode:
- if no master key is configured, one is generated at `.cipher/dev_master.key`;
- tables are created automatically;
- bootstrap keys are accepted.

None of these happen in `prod`.

## Docker Compose (Postgres)

```bash
mkdir -p secrets && python -m cipher generate-master-key > secrets/master.key
cp .env.example .env              # set every *_PASSWORD
docker compose up --build -d
docker compose exec api python -m cipher create-key acme --roles admin
```

The stack has three services:

| Service | What it does |
|---|---|
| `postgres` | `deploy/postgres/init.sh` creates `cipher_main` and `cipher_vault`, each with an owner role (migrations, DDL) and a runtime role (DML only). `CONNECT` is revoked from `PUBLIC`, so the main runtime role cannot connect to the vault database, and the reverse. Not published to the host. |
| `migrate` | One-shot job: `alembic -n main upgrade head` and `alembic -n vault upgrade head`, as the owner roles. |
| `api` | Runs as the runtime roles, as a non-root user, with a read-only root filesystem and all capabilities dropped. The KEK comes in as a Docker secret file. The port binds to `127.0.0.1` (`CIPHER_HTTP_PORT`, default 8000). |

Verified here (Docker 29, Postgres 16):
- the stack comes up healthy;
- migrations apply;
- ingest and query work in `prod` mode;
- `pg_dump` of the main DB contains no plaintext test values;
- the main runtime role is refused `CONNECT` on the vault DB.

## Production checklist

* `CIPHER_ENV=prod`. The service then refuses to start without a KEK, refuses bootstrap keys, and does
  not create tables.
* **KEK.** Generate it with `python -m cipher generate-master-key`, store it in a secrets manager, and
  mount it as a file (`CIPHER_MASTER_KEY_FILE`). Never bake it into an image. Losing it makes every vault
  entry and token key unrecoverable, so back it up under separate custody. A KMS-backed KEK is a
  planned milestone.
* **Separate credentials** for the main and vault databases (as in `init.sh`). Back them up separately.
  Restrict vault backups more tightly.
* **TLS** at a reverse proxy in front of the API. The app speaks plain HTTP.
* **One API worker per process.** The retrieval index is in memory. Scale by tenant sharding, not by
  adding workers that share tenants.
* **Re-identification.** Leave `CIPHER_REIDENTIFICATION_ENABLED=false` unless there is a documented
  need. If enabled:
  - turn it on per tenant in the policy, with an explicit purpose list;
  - give `privacy_officer` keys bound purposes (`create-key … --purposes …`);
  - monitor `/audit/reidentification` and `/audit/security-events`.
* **Retention.** Schedule `python -m cipher purge-expired`, which handles documents and vault mappings
  past their retention dates.
* **Rotation.** Call `POST /api/v1/keys/rotate` with `{"purpose": "tokenization"}` or `"vault"` on your
  rotation schedule. Entity ids and protected text stay valid.
* **Tenant offboarding.** `IdentityVault.shred_tenant(tenant_id)` destroys the tenant's DEKs and makes
  its vault content unrecoverable. It is available programmatically only; there is no API or CLI command
  yet, by design, because it is irreversible. Delete the tenant's main-DB rows separately.
* **Logs.** JSON to stdout, PII-redacted, with correlation ids. Ship them to your log store. Metrics are
  at `/api/v1/metrics?format=prometheus` (needs `metrics:read`).

## Optional components

| Component | Install | Setting | Status |
|---|---|---|---|
| Presidio NER | `pip install ".[ner]"` and a spaCy model | `CIPHER_ENABLE_PRESIDIO=true` (off by default) | Implemented; benchmarked in docs/BENCHMARK_EXTERNAL.md (more recall, lower precision, ~8x slower) |
| GLiNER | `pip install ".[gliner]"`, model available locally | `CIPHER_ENABLE_GLINER=true` | Implemented, unverified |
| Sentence-transformer embeddings | `pip install ".[embeddings]"` | `CIPHER_EMBEDDING_PROVIDER=sentence_transformers` | Implemented, unverified |
| Local verifier model | A local model server, e.g. Ollama | `CIPHER_VERIFIER_URL=http://127.0.0.1:11434` (loopback only) | Implemented, unverified |
| PDF input | `pip install ".[pdf]"` | — | Implemented, unverified |

After enabling any of these, run `python -m pytest` and `python -m bench.run`. Compare the benchmark
report before relying on the component.

Changing the embedding provider or its dimension changes the stored vectors. Re-ingest, or rebuild
the views, after switching.

## Migrations

```bash
alembic -n main  upgrade head     # uses CIPHER_DATABASE_URL
alembic -n vault upgrade head     # uses CIPHER_VAULT_DATABASE_URL
alembic -n main  -x url=<url> check
```

New migrations: `alembic -n main revision --autogenerate -m "..."`. Review the generated file before
committing it.
