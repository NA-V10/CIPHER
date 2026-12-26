<div align="center">

# 🛡️ CIPHER

### Contextual Identity Protection, Hybrid Entity Resolution & Retrieval

**Protect personal data before it reaches your search index or your LLM, and still find what you need.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
![Tests](https://img.shields.io/badge/tests-264%20passing-brightgreen)
![Languages](https://img.shields.io/badge/languages-English%20%C2%B7%20Hindi%20%C2%B7%20Tamil-orange)

[How it works](#-how-it-works) ·
[Architecture](#-architecture) ·
[Quick start](#-quick-start) ·
[Benchmarks](#-benchmarks) ·
[API](#-api-at-a-glance) ·
[Limitations](#-honest-limitations) ·
[Docs](#-documentation)

</div>

---

## ✨ What is CIPHER?

Retrieval-augmented generation (RAG) systems copy your documents into search indexes, embeddings and
LLM prompts. If those documents contain names, emails, Aadhaar numbers or API keys, every copy is a
leak waiting to happen. The usual fix, redaction, makes the data safe but useless: once every name
becomes `[PERSON]`, you can no longer ask *"who does Zorvath report to?"*.

CIPHER sits between your data and your retrieval or LLM stack and keeps **both** properties:

| | Plain redaction | **CIPHER** |
|---|---|---|
| PII in the search index | removed | removed |
| Same person recognisable across documents | ❌ | ✅ stable, tenant-scoped tokens |
| "Who does *X* report to?" still answerable | ❌ | ✅ query resolution + entity view |
| Secrets (API keys, passwords) | sometimes | ✅ always removed, fail-closed |
| Getting the original back | impossible | ✅ possible, **off by default**, gated and audited |

```text
input     Zorvath Quell works at Brintle Labs. Email zorvath.quell@example.test, PAN HYQPM7381O, password: Hunter2!x

protected PERSON:p_1368b50b works at ORG:o_da247e89. Email EMAIL:e_53069ef1, PAN [PAN], password: [REMOVED]
semantic  A person works at an organization. Email an email address, PAN [PAN], password:
entities  PERSON:p_1368b50b works_at ORG:o_da247e89
```
<sub>Real output of <code>POST /api/v1/transform</code>. All names and identifiers in this README are invented.</sub>

### Highlights

- 🔍 **Layered detection** of 33 entity types: validated IDs (Aadhaar with Verhoeff, PAN, cards with
  Luhn, IBAN, SSN), secrets and tokens, Indian and US/UK addresses (including keyword-less ones like
  *"Flat 3B, Sunrise Apartments, Indiranagar"*), labelled identifiers (MRN, employee/customer IDs,
  VINs, usernames), places, dates written in prose, nationalities, ethnic groups and religions, and
  names and organisations in **English, Hindi and Tamil**.
- 🔐 **HMAC-SHA256 tokens** derived per tenant *and* per entity type: the same person gets the same token
  everywhere in a tenant and a different one in every other tenant. A plain SHA-256 table can be
  reversed by guessing likely values; these tokens can't be without the tenant key.
- 🗄️ **Isolated identity vault:** originals are AES-256-GCM encrypted in a *separate database*. Retrieval
  code is barred from importing the vault, and a test enforces that.
- 🧭 **Dual-view retrieval:** each chunk gets a *semantic view* ("a person works at an organization")
  and an *entity view* (`PERSON:p_… works_at ORG:o_…`). Hybrid search (dense + BM25 + entity + graph
  + metadata) keeps retrieval quality equal to searching the raw text on our benchmark.
- 🧱 **Authorization as a filter, not a score:** unauthorized chunks are dropped *before* ranking,
  never just ranked lower.
- 🧯 **Output guard:** every answer is scanned for secrets, original values and other tenants' tokens
  before it leaves the API.
- 📜 **Versioned policy engine:** per-type actions (`stable_tokenize`, `redact`, `generalize`,
  `remove`, `keep`) with invariants. You can't configure "keep" for a critical type such as a secret.
- 📊 **Measured, not claimed:** reproducible benchmarks on third-party data (Gretel, AI4Bharat
  Naamapadam, and the held-out Text Anonymization Benchmark), with confidence intervals and strict
  span matching, against Presidio (as shipped *and* tuned), spaCy and scrubadub. That includes the
  results where CIPHER loses.

---

## ⚙️ How it works

### 1 · Ingest: from raw document to protected views

```mermaid
flowchart LR
    A["📄 Input<br/>text · HTML · JSON · CSV<br/>chat · DOCX · PDF"] --> B["Adapters<br/>offset-preserving<br/>canonical document"]
    B --> C["Detection ensemble<br/>7 detector layers<br/>calibrated + combined"]
    C --> D["Entity resolution<br/>stable HMAC tokens<br/>aliases · identity links"]
    D --> E["Policy engine<br/>versioned rules<br/>per type · role · sensitivity"]
    E --> F["Transforms"]
    F --> G["Protected text"]
    F --> H["Semantic view"]
    F --> I["Entity view<br/>+ relationships"]
    G & H & I --> J[("Main DB<br/>no plaintext PII")]
    D -. "encrypted originals" .-> V[("🔒 Identity vault<br/>separate DB")]
```

1. **Adapters** turn every format into one canonical document, keeping a map back to the original
   offsets and field paths (so `{"user": {"email": …}}` keeps its field context).
2. **Detection**: seven layers each propose spans. Every layer's confidence is rescaled to a common
   probability scale, the layers' votes are combined, and overlapping spans are merged. If a
   security-critical detector fails (secrets, validated IDs), processing **fails closed** rather than
   passing text through unprotected.
3. **Entity resolution** maps each value to a token like `PERSON:p_0bd26682`. Values are normalised
   first, so `Zorvath.Quell@Example.TEST` and `zorvath.quell@example.test` share a token. It also links identifiers
   that belong to the same person, but never merges two people just because they share a name.
4. **Policy** decides the action for each detection; **transforms** apply it with offset-safe
   replacement and build the two retrieval views.

### 2 · Detection layers

| Layer | Finds | How |
|---|---|---|
| `regex` | emails, phones, cards, IBAN, Aadhaar, PAN, passport, SSN, IPs, dates | patterns + checksum validators (Luhn, Verhoeff, mod-97, plausibility) |
| `secret` | API keys, passwords, JWTs, private keys, DSN passwords | provider formats + entropy + `key=value` context |
| `field_context` | anything inside `email`, `phone`, `password` fields | JSON/CSV field names, nested paths |
| `address` | Indian, US and UK addresses, with or without keywords | anchors (house no., PIN/ZIP, unit words, USPS suffixes) + component scoring |
| `identifier` | MRN, employee/customer IDs, VINs, device IDs, national/tax IDs, usernames | label vocabulary + known prefixes; business refs (Order ID, Invoice #) skipped |
| `ner_rules` | people, organisations, locations (EN/HI/TA) | US Census name lists, Hindi name lexicon, context grammar, form labels |
| `registry` | entities already known to the tenant | lookup of previously tokenized values |
| *optional* | Presidio, GLiNER, a local small LLM as a verifier | off by default; enable per deployment |

### 3 · Query: ask in plain language, search in protected space

```mermaid
sequenceDiagram
    autonumber
    actor U as User / app
    participant API as CIPHER API
    participant Q as Query resolver
    participant R as Hybrid retriever
    participant G as Output guard
    U->>API: "Who does Zorvath Quell report to?"
    API->>API: authenticate key → tenant + role
    API->>Q: resolve query
    Q-->>API: "Who does PERSON:p_8468c29c report to?"<br/>(lookup only, never creates entities)
    API->>R: protected query + clearance
    R->>R: drop chunks above clearance / other tenants
    R->>R: score: dense · BM25 · entity · graph · metadata
    R-->>API: ranked protected chunks + provenance
    API->>G: answer + context
    G-->>API: block secrets, originals, foreign tokens
    API-->>U: PERSON:p_b4c7803a reports to PERSON:p_cdc2be9b
```

The answer is built from protected text. Your application, or an authorised human through the
re-identification flow below, decides whether any token is ever turned back into a name.

### 4 · Re-identification: possible, but never by default

```mermaid
flowchart TD
    S(["POST /reidentify"]) --> A{"Global flag on?<br/><i>off by default</i>"}
    A -- no --> X[❌ 403 + security event]
    A -- yes --> B{Tenant policy allows?}
    B -- no --> X
    B -- yes --> C{"Key has <code>reidentify</code><br/>and an allowed role?"}
    C -- no --> X
    C -- yes --> D{"Purpose allowed?<br/>Entity count & rate limit OK?"}
    D -- no --> X
    D -- yes --> E{All entities in caller's tenant?}
    E -- no --> X
    E -- yes --> F["Signed, short-lived Grant"] --> G[("🔒 Vault.reveal")] --> H["✅ Originals + audit record"]
```

---

## 🏗️ Architecture

CIPHER is a modular monolith: one Python package, one API process, **two databases**, and an
explicit dependency-injection container. Every component is a plain class with injected
collaborators, so any piece can be swapped or tested in isolation.

```mermaid
flowchart TB
    subgraph Clients
        APP["Your app / RAG pipeline"]
        DASH["Web dashboard<br/>/dashboard"]
    end

    subgraph API["FastAPI · /api/v1"]
        AUTH["API-key auth (HMAC-stored)<br/>RBAC · rate limits · correlation ids"]
    end

    subgraph Core["Services (DI container)"]
        ING["Ingestion"]
        PROT["Protection"]
        QRY["Query"]
        REID["Re-identification"]
    end

    subgraph Engines
        DET["Detection ensemble"]
        POL["Policy engine"]
        TRF["Transforms + views"]
        RET["Hybrid retriever<br/>+ reranker"]
        GRD["Output guard<br/>+ injection screen"]
        TOK["TokenIndex<br/>lookup / create only"]
    end

    subgraph Stores
        MAIN[("Main DB<br/>tokens · views · embeddings<br/>audit · policies")]
        VAULT[("Vault DB<br/>AES-256-GCM ciphertexts<br/>wrapped DEKs")]
    end

    KEK{{"KEK<br/>env · file · Docker secret"}}

    APP --> AUTH
    DASH --> AUTH
    AUTH --> ING & PROT & QRY & REID
    ING --> DET --> POL --> TRF
    PROT --> DET
    ING --> TOK
    QRY --> RET --> GRD
    TOK --> MAIN
    TRF --> MAIN
    RET --> MAIN
    TOK -. "store encrypted originals" .-> VAULT
    REID == "Grant required" ==> VAULT
    KEK -. wraps .-> VAULT
    KEK -. wraps .-> TOK

    classDef vault fill:#3b1d2e,stroke:#e05d8a,color:#fff
    classDef key fill:#3b3216,stroke:#e0b84d,color:#fff
    class VAULT vault
    class KEK key
```

### Trust boundaries

| Boundary | Guarantee | Enforced by |
|---|---|---|
| **Main database** | No plaintext PII: only tokens, protected views, keyed hashes and embeddings of *protected* text | `test_no_raw_pii_in_main_database` scans every column |
| **Vault database** | Own engine, URL and credentials; values encrypted with AES-256-GCM, with tenant, entity and key version bound into the encryption | Separate Postgres roles; `CONNECT` revoked between databases |
| **Code** | Retrieval, query and answer code never import the vault | `test_vault_isolated_from_retrieval_code` checks imports through the AST |
| **Tenant** | Keys derived per tenant, every query filtered by tenant, foreign ids return 404 | Cross-tenant tests on tokens, retrieval and entities |
| **Output** | Answers pass the output guard; context is fenced; chunks flagged for prompt injection are excluded | `test_output_leakage_blocked` |

### Key hierarchy

```mermaid
flowchart TD
    KEK["🔑 KEK<br/>env / file / secret mount<br/><i>never in source or DB</i>"]
    KEK -->|"AES-GCM wrap"| TD["Tokenization DEK v1..n"]
    KEK -->|"AES-GCM wrap"| VD["Vault DEK v1..n"]
    TD -->|"HKDF per tenant + entity type"| H["HMAC-SHA256<br/>tokens + lookup hashes"]
    VD --> ENC["AES-256-GCM<br/>encrypted originals"]
```

- **Rotation:** rotating the tokenization key rewrites lookup hashes while entity ids stay stable, so
  protected text never has to be rewritten. Rotating the vault key re-encrypts the stored values.
- **Crypto-shredding:** destroying a tenant's DEKs (`shred_tenant`) makes all of its vault entries
  unrecoverable.

### Repository layout

```text
cipher/
├── api/            FastAPI app, versioned routers, schemas, error handlers
├── ingest/         format adapters → canonical document, language detection, chunking
├── detection/      detector layers, calibration, ensemble, overlap resolution
│   └── data/       English name lists (US Census), Hindi name lexicon
├── identity/       key hierarchy, HMAC tokenizer, TokenIndex, vault, entity resolution
├── policy/         policy models, invariants, versioned engine
├── transform/      offset-safe replacement, relationships, semantic & entity views
├── retrieval/      per-tenant index, query resolution, hybrid retriever, rerankers
├── guard/          output guard, prompt-injection screen
├── reid/           controlled re-identification
├── security/       API keys, RBAC, rate limiting, audit
├── observability/  JSON logs with PII redaction, metrics
├── services/       DI container and application services
└── storage/        SQLAlchemy models for the main and vault databases
bench/              CIPHER-Bench + third-party benchmarks (Gretel, Naamapadam)
dashboard/          single-page web console (no build step)
migrations/         Alembic migrations, separate for main and vault
deploy/             Postgres init (separate roles per database)
docs/               architecture, API, threat model, data model, benchmark reports
tests/              264 tests, including the 12 mandatory security/behaviour tests
```

---

## 🚀 Quick start

**Requirements:** Python 3.11+. Optional: Docker for the Postgres stack.

```bash
git clone https://github.com/NA-V10/CIPHER.git && cd CIPHER
python -m venv .venv
source .venv/bin/activate                 # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

# a development API key: "key:tenant:role1|role2" (refused when CIPHER_ENV=prod)
export CIPHER_BOOTSTRAP_API_KEYS="ck_dev_admin_key_change_me_000000001:dev:admin"
python -m cipher serve
```

| Open | What you get |
|---|---|
| http://127.0.0.1:8000/dashboard/ | Web console (paste the key in the sidebar) |
| http://127.0.0.1:8000/docs | Interactive OpenAPI docs |

Protect some text:

```bash
curl -s localhost:8000/api/v1/transform \
  -H "X-API-Key: ck_dev_admin_key_change_me_000000001" \
  -H "content-type: application/json" \
  -d '{"text":"Zorvath Quell works at Brintle Labs. Email zorvath.quell@example.test, password: Hunter2!x"}'
```

Ingest and ask:

```bash
K=ck_dev_admin_key_change_me_000000001
curl -s localhost:8000/api/v1/ingest -H "X-API-Key: $K" -H "content-type: application/json" \
  -d '{"text":"Zorvath Quell reports to Mira Dovecka at Brintle Labs."}'
curl -s localhost:8000/api/v1/query  -H "X-API-Key: $K" -H "content-type: application/json" \
  -d '{"query":"Who does Zorvath Quell report to?"}'
```

> In `dev` mode CIPHER generates a local master key at `.cipher/dev_master.key` (git-ignored) and
> creates tables automatically. Neither happens in `prod`.

### Production: Docker Compose + Postgres

```bash
mkdir -p secrets && python -m cipher generate-master-key > secrets/master.key
cp .env.example .env                       # set every *_PASSWORD
docker compose up --build -d
docker compose exec api python -m cipher create-key acme --roles admin
```

The stack has three services:
- **Postgres:** two databases, each with separate owner and runtime roles that can't reach each
  other's database.
- **Migrations:** a one-shot job that sets up both databases.
- **API:** runs as a non-root user on a read-only filesystem, with the master key mounted as a Docker
  secret.

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for the production checklist.

### CLI

| Command | Purpose |
|---|---|
| `python -m cipher serve [--host --port]` | Run the API and dashboard |
| `python -m cipher create-tenant <name>` | Create a tenant |
| `python -m cipher create-key <tenant> --roles analyst[,…] [--purposes …]` | Create an API key (shown once; only its HMAC is stored) |
| `python -m cipher generate-master-key` | Print a new 32-byte base64 key-encryption key |
| `python -m cipher purge-expired` | Apply retention: purge expired documents |

### Configuration (most used)

| Variable | Default | Meaning |
|---|---|---|
| `CIPHER_ENV` | `dev` | `dev` / `test` / `prod`. `prod` requires a configured master key, refuses bootstrap keys and leaves the schema to Alembic |
| `CIPHER_MASTER_KEY_FILE` / `CIPHER_MASTER_KEY` | — | Key-encryption key (prefer the file form) |
| `CIPHER_DATABASE_URL` / `CIPHER_VAULT_DATABASE_URL` | local SQLite | Main and vault databases (keep them separate) |
| `CIPHER_REIDENTIFICATION_ENABLED` | `false` | Global switch for `/reidentify` |
| `CIPHER_ENABLE_PRESIDIO` / `CIPHER_ENABLE_GLINER` | `false` | Optional model detectors |
| `CIPHER_EMBEDDING_PROVIDER` | `hashing` | `hashing` (no model) or `sentence_transformers` (needs `pip install ".[embeddings]"`) |

Full list: [.env.example](.env.example).

---

## 🖥️ Dashboard

<table>
<tr>
<td width="50%"><img src="docs/images/dashboard-overview.png" alt="Overview: documents, detections by type, masking rate and subsystem health"/><p align="center"><b>Overview</b>: activity and subsystem health</p></td>
<td width="50%"><img src="docs/images/dashboard-playground.png" alt="Detection playground: highlighted spans with type, confidence, method, risk and policy action"/><p align="center"><b>Detection playground</b>: every span, its signals and the policy action</p></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/dashboard-inspector.png" alt="Document inspector: original vs protected output, semantic and entity views"/><p align="center"><b>Document inspector</b>: original vs. protected, both retrieval views</p></td>
<td width="50%"><img src="docs/images/dashboard-retrieval.png" alt="Retrieval playground: resolved query, answer after output guard, ranking with per-signal scores"/><p align="center"><b>Retrieval playground</b>: resolved query, guarded answer, per-signal ranking</p></td>
</tr>
</table>

<sub>Screenshots from a throwaway instance loaded with invented documents.</sub>

---

## 📊 Benchmarks

All numbers are reproducible from this repository with
`pip install -r requirements-bench.txt`, `python -m bench.external --download` and
`python -m bench.external`. Full report with per-type tables: [docs/BENCHMARK_EXTERNAL.md](docs/BENCHMARK_EXTERNAL.md).

> **Short version.** On data like what it was developed on, CIPHER is more precise than Presidio and
> 5–90× faster. On held-out text it has never seen, Presidio still finds more (coverage 0.75 against
> 0.71, F1 0.84 against 0.76), although adding locations, prose dates, people mentioned in passing
> and nationalities narrowed the coverage gap. **Do not run
> CIPHER alone on unfamiliar text** without checking it on a sample first.

### How the comparison was made fair

- **Home advantage, stated up front.** CIPHER's English rules were developed by studying Gretel's
  *validation* split and, for people mentioned in passing, half of the
  [Few-NERD](https://github.com/thunlp/Few-NERD) validation split (Wikipedia sentences). Its Hindi
  name list was learned from Naamapadam's validation split. Presidio
  as shipped was never adapted to either dataset. Test splits were never used for development.
- **Presidio given the same knowledge** (`presidio_tuned`, [bench/presidio_tuned.py](bench/presidio_tuned.py)):
  - a transformer NER model, chosen on Gretel validation from three candidates;
  - India recognizers;
  - ID recognizers built from CIPHER's own label vocabulary as Presidio context words;
  - overlap resolution.
- **A held-out dataset:** [TAB](https://github.com/NorskRegnesentral/text-anonymization-benchmark),
  127 real court judgments annotated for anonymisation. Neither tool was developed or tuned on it.
  Every tool runs at the cutoff it got on Gretel validation.
- **Same scorer for everyone:**
  - cutoffs tuned on validation by the same rule;
  - overlap *and* strict exact-span matching;
  - 95% bootstrap intervals over documents.

### Held out: TAB court judgments (the fairest test)

127 judgments, 5,112 mentions the annotators marked as needing masking.

> **How "held out" TAB still is.** TAB's text was never read while writing rules, and no cutoff was
> chosen on it. However, the *choice* to work on locations, prose dates, people mentioned in passing
> and nationalities came from earlier TAB runs. That is a weak form of feedback, so the CIPHER figures
> below are slightly optimistic. The rules were built and checked on Gretel validation, Few-NERD
> validation and hand-written cases only.

| System | Coverage | Precision | F1 | F1 strict |
|---|---|---|---|---|
| CIPHER | 0.710 (0.680–0.742) | 0.735 | 0.757 (0.738–0.777) | 0.558 |
| **Presidio as shipped** | 0.748 (0.715–0.780) | **0.742** | **0.837** (0.823–0.851) | **0.656** |
| Presidio tuned | **0.858** (0.829–0.882) | 0.522 | 0.674 | 0.475 |
| spaCy `en_core_web_lg` | 0.846 | 0.531 | 0.676 | 0.496 |
| CIPHER + Presidio | 0.807 | 0.631 | 0.725 | 0.562 |

<sub>Precision here is type-strict precision on each tool's supported types. Coverage counts any
overlapping prediction, whatever its label.</sub>

**Presidio wins here, outside the confidence intervals.** The losses are concentrated in a few types:

| Type, as annotated | CIPHER first run | + places, prose dates | + people, nationalities (now) | Presidio |
|---|---|---|---|---|
| Dates written in prose (2,454) | 0.74 | 0.93 | 0.93 | 0.99 |
| Locations (336) | 0.20 | 0.71 | 0.71 | 0.82 |
| People mentioned in passing (718) | 0.77 | 0.80 | 0.85 | 0.92 |
| People who are *direct* identifiers (233) | 0.94 | 0.97 | 0.99 | 0.98 |
| Organisations (576) | – | 0.37 | 0.38 | 0.17 |
| Demographics, e.g. nationality (167) | – | 0.08 | 0.21 | 0.44 |
| Case/application numbers (140) | 0.00 | 0.00 | 0.00 | 0.01 |

**More coverage, lower precision.** Type-strict precision went 0.909 → 0.776 → 0.735:
- CIPHER now also tags dates and places that TAB's annotators did not consider identifying.
- TAB has no nationality type, so all 141 nationality/religion predictions count as wrong. Without
  them, precision would be 0.758.
- The person rules added 172 person predictions on TAB: 48 match a labelled person, and 124 match
  none. These might be people TAB does not mark as needing masking, or real errors. Telling them
  apart would mean reading TAB, which would end its use as a held-out test.

On TAB's *direct* identifiers (the values that must always be masked) the tools are level: CIPHER
0.618, Presidio 0.620. Nobody catches case numbers.

### Gretel PII-masking EN v1 (CIPHER developed on its validation split)

5,000 test documents.

| System | Coverage | Precision (any) | F1 | F1 strict | F1, types both support |
|---|---|---|---|---|---|
| **CIPHER** | 0.853 (0.848–0.858) | **0.924** | **0.854** | **0.749** | **0.892** |
| Presidio as shipped | 0.600 | 0.860 | 0.691 | 0.563 | 0.691 |
| **Presidio tuned** | **0.905** (0.900–0.909) | 0.846 | 0.693 | 0.582 | 0.724 |
| CIPHER + Presidio | 0.887 | 0.880 | 0.820 | 0.718 | 0.843 |
| spaCy `en_core_web_lg` | 0.427 | 0.693 | 0.503 | 0.342 | 0.603 |
| scrubadub | 0.145 | 0.984 | 0.735 | 0.733 | 0.741 |

Tuned Presidio finds *more* PII than CIPHER even here, but with many more false or mislabelled spans.
CIPHER leads on precision and F1, and that lead is partly home advantage.

### Hindi and Tamil: AI4Bharat Naamapadam (Hindi list learned on validation)

| System | Hindi coverage | Hindi F1 | Tamil coverage | Tamil F1 |
|---|---|---|---|---|
| **CIPHER** | **0.358** | **0.493** | 0.062 | 0.088 |
| Presidio | 0.101 | 0.063 | 0.082 | 0.048 |
| spaCy | 0.173 | 0.081 | **0.177** | 0.071 |

Presidio and spaCy ship no Hindi or Tamil models, so this shows CIPHER covers a gap, not that it beats
them. Tamil is weak for every tool.

### Speed

Measured on the same 2-thread CPU in the same run. Absolute times depend on hardware.

| | Gretel (short documents) | TAB (long judgments) |
|---|---|---|
| CIPHER | 3 ms/doc | 39 ms/doc |
| Presidio as shipped | 18 ms/doc | 211 ms/doc |
| Presidio tuned (transformer) | 286 ms/doc | 4,173 ms/doc |

### CIPHER-Bench (synthetic, end to end)

`python -m bench.run`: 88 documents, 172 queries, seed 42.

| | Unprotected original | Regex placeholder masking | **CIPHER dual view** |
|---|---|---|---|
| Detection F1 | — | 0.593 | **0.993** |
| Retrieval Recall@5 | 0.997 | 0.794 | **0.997** |
| Retrieval preservation (RPI@10) | 1.0 | 0.826 | **1.0** |
| Verbatim PII leakage in the index | 0.688 | 0.375 | **0.0** |

RPI@10 compares recall@10 on protected data with recall@10 on the raw original. A dictionary attack
(guess likely values, hash them, compare) recovers 100% of plain SHA-256 tokens and 0% of CIPHER's
HMAC tokens without the tenant key. On the same synthetic
PII set, detection F1 is 0.685 for Presidio, 0.749 with its India recognizers, 0.634 for spaCy and
0.273 for scrubadub.

> ⚠️ This corpus was written alongside CIPHER and favours what it was built for (Indian IDs,
> Hindi/Tamil, secrets), so treat these as upper bounds. That is exactly why the third-party benchmark
> above exists. Report: [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md).

---

## 🔌 API at a glance

Base path `/api/v1`. Authenticate with `X-API-Key: <key>` or `Authorization: Bearer <key>`. Every
key belongs to exactly one tenant. Responses never contain original values; `/reidentify` is the
only exception, and it is disabled by default.

| Endpoint | Purpose |
|---|---|
| `POST /detect` | Detections only: type, span, confidence, methods, risk, proposed action |
| `POST /transform` | Protect without storing: protected text, semantic & entity views, relationships |
| `POST /ingest` | Protect, store and index (with `sensitivity` and `access_level`) |
| `POST /resolve` | Turn a natural-language query into its protected form (lookup only) |
| `POST /query` | Hybrid retrieval + guarded extractive answer |
| `POST /guard/output` | Run the output guard over any text, e.g. an LLM's reply |
| `POST /reidentify` | Controlled re-identification (off by default, see above) |
| `GET /entities`, `GET /entities/{id}` | Tenant's entity registry, relationships, identity links |
| `GET/POST /policies`, `POST /policies/{v}/activate` | Immutable policy versions, activation and rollback |
| `POST /keys/rotate` | Rotate tokenization or vault keys |
| `GET /health`, `GET /metrics`, `GET /audit/*` | Health, Prometheus/JSON metrics, audit logs |

Roles: `viewer`, `analyst`, `ingestor`, `admin`, `privacy_officer`, `auditor`. Each role has its own permissions
and clearance level. Details: [docs/API.md](docs/API.md).

---

## 🧪 Testing

```bash
python -m pytest            # 264 tests, ~10 s
python -m bench.run         # synthetic benchmark → docs/BENCHMARK_REPORT.md
```

These 12 mandatory guarantees each have a named test, mapped in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#mandatory-tests):
- the same person gets the same entity across documents, and the same email gets the same token;
- tenants are isolated;
- query-aware retrieval works, and protected views keep their meaning;
- secrets are removed and processing fails closed;
- ambiguous names are resolved from context ("Apple" the company vs. the fruit);
- English, Hindi and Tamil are supported, as is structured data;
- unauthorised re-identification is blocked;
- output leakage is blocked;
- retrieval quality does not regress.

---

## 🧭 Honest limitations

CIPHER reduces exposure. It does not make data anonymous. The main gaps today:

- **Pseudonymisation ≠ anonymisation.** Protected text and its embeddings are still personal data
  under most regimes. Combinations such as role + organisation + city can re-identify someone.
- **Weaker than Presidio on unfamiliar text.** On held-out court judgments (TAB), CIPHER covers 71%
  of what must be masked, against 75% for Presidio, and its F1 is lower (0.76 against 0.84). It
  misses more people mentioned in passing, nationalities and other demographic details, case numbers,
  and places with fewer than 15,000 inhabitants. Run CIPHER together with an NER model (`CIPHER_ENABLE_PRESIDIO=true`) when your text is
  not like its development data, and measure on a sample first.
- **Rule-based name detection** misses unfamiliar names with no context. A record that starts with a
  bare invented name ("Ilsa Marrow, PAN …") is missed, while "Name: Ilsa Marrow" is caught.
- **Tamil coverage is low** (0.06 on Naamapadam). Treat Tamil as experimental.
- **Obfuscated input** ("r a h u l @ gmail", homoglyphs, spaced-out phone numbers) is not normalised yet.
- **Key management:** the KEK comes from an environment variable or file; cloud KMS integration is planned.
  The vault is a separate *database*, but it runs in the same process as the API, not as a separate service.
- **No OCR, images or audio.**

The complete list, with what is verified and what isn't: [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).

---

## 🗺️ Roadmap

- [ ] Cloud KMS-backed KEK (AWS KMS, GCP KMS, Vault Transit) and a key-ceremony guide
- [ ] Vault as a separate service with its own network policy
- [x] Locations (GeoNames gazetteer) and dates written in prose
- [ ] Close the rest of the held-out gap: GLiNER *inside* the ensemble for
      English and Tamil, measured on TAB without tuning on it
- [ ] Normalising obfuscated input before detection; folding homoglyphs
- [ ] pgvector backend for multi-worker deployments
- [ ] Calibration fitted on labelled real (consented) data

---

## 📚 Documentation

| Document | Contents |
|---|---|
| [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) | What is done, what is unverified, known limitations, next milestones |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data flow, trust boundaries, key hierarchy, mandatory-test map |
| [docs/API.md](docs/API.md) | Endpoints, roles, request rules, re-identification |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, adversaries, STRIDE, residual risks |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | Tables in the main and vault databases |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Local, Docker and production checklist; optional components |
| [docs/BENCHMARK_EXTERNAL.md](docs/BENCHMARK_EXTERNAL.md) | Gretel and Naamapadam results with confidence intervals |
| [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md) | CIPHER-Bench: detection, retrieval, privacy, performance |

---

## 📄 License

CIPHER is released under the **Apache License 2.0**. See [LICENSE](LICENSE).

Copyright 2026 NA-V10.

**Bundled data has its own terms:**

| File | Source | Terms |
|---|---|---|
| `cipher/detection/data/en_names.json` | US Census Bureau 1990 first names, 2010 surnames | US government work, public domain |
| `cipher/detection/data/locations.json` | [GeoNames](https://www.geonames.org/): countries, states/provinces, cities ≥ 15,000 inhabitants | CC BY 4.0. Place names © GeoNames, used under CC BY 4.0 |
| `cipher/detection/data/hi_person_names.json` | Learned from AI4Bharat Naamapadam (Hindi validation split) | The dataset card says CC0-1.0, its loader script says CC BY-NC 4.0. **Confirm before commercial use**, or rebuild it with `python -m bench.build_hi_names` from data you are licensed to use |

Third-party benchmark datasets are downloaded on demand and are not redistributed here.

<div align="center">
<br/>
<sub>Built with care for the data of people who never agreed to be in your index.</sub>
</div>
