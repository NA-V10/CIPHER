# CIPHER development status

Last updated: 2026-12-18. Test suite: **173 passed** (`python -m pytest`). Benchmark: `python -m bench.run`
(seed 42), report in [docs/BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md).

Status vocabulary used below:

* **Done**: implemented, wired into the running service and covered by tests.
* **Implemented, unverified**: code exists and is wired in, but could not be exercised here (an optional
  dependency is not installed). Do not rely on it until it has been tested in your environment.
* **Not implemented**: no code, or only an interface.

## Phases

| Phase | Scope | Status |
|---|---|---|
| 1 | Foundation: config, schema (13 main + 2 vault tables), DI container, logging, errors | Done |
| 2 | Input adapters (text, markdown, HTML, JSON, CSV, record, chat, API payload, DOCX, PDF) | Done (PDF needs `pypdf`: implemented, unverified) |
| 3 | Detection: regex/validators, secrets, field context, rule NER, custom registry, calibration, overlap resolution, fail-closed handling | Done |
| 3 | Detection: Presidio, GLiNER and local-SLM verifier adapters | Implemented; Presidio benchmarked as a standalone baseline, not yet as an ensemble member; GLiNER not installed; for the verifier only the loopback-URL restriction is tested, never a real model call) |
| 4 | Entity resolution, HMAC tokenisation, key versioning and rotation, encrypted vault, crypto-shredding | Done |
| 5 | Policy engine (versioned, immutable, tenant/role/sensitivity aware) and transformations | Done |
| 6 | Semantic transform, relationship extraction, dual views | Done |
| 7 | Hybrid retrieval (dense, BM25, entity, graph, metadata; weighted and RRF), reranking, authorisation pre-filter, query resolution | Done (cross-encoder reranker and sentence-transformer embedder: implemented, unverified) |
| 8 | Re-identification (disabled by default), output guard, prompt-injection screen, RBAC, rate limiting, audit | Done |
| 9 | CIPHER-Bench (systems O, A, B*, C*, D, E; detection, retrieval, privacy and performance metrics) | Done; Presidio (B, C), scrubadub and spaCy NER run as baselines when installed (`requirements-bench.txt`) |
| 10 | API docs, dashboard, Docker, Alembic migrations, deployment and threat-model docs | Done |

## Verified in this environment

* Full test suite, including all 12 mandatory tests (mapping in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#mandatory-tests)).
* `docker compose up` stack: Postgres 16 with separate main and vault databases and roles, Alembic
  migrations, and the API in `prod` mode. End to end: create a key with the CLI, ingest, query.
  * A `pg_dump` of the main database contained no synthetic plaintext values.
  * The vault database held ciphertext only.
  * The API logs held no plaintext.
  * The main runtime role cannot connect to the vault database.
* Alembic: upgrade, then `alembic check` (no drift from the ORM), downgrade, and upgrade again, for both
  databases.
* Developer dashboard: all seven tabs rendered in headless Chromium against a demo tenant, with no
  console errors.

## Known limitations

Each limitation below is stated as it is. None of them is solved by an interface or a placeholder.

**Detection**

* Rule NER is the default. Recall on synthetic data is high (PERSON 0.943), but real text with unusual
  names, lowercase names or no context will be missed more often. Install Presidio and/or GLiNER for
  model-based NER, then re-run the benchmark.
* Known adversarial misses: obfuscated emails ("name at domain dot com"), spaced-out phone digits,
  all-lowercase names, homoglyph emails, and names inside prompt-injection text.
* An unknown, single-token name in a short query (for example "What is Ilsabet's role?") is not
  detected if the tenant has never ingested it. Multi-token unknown names are screened, because queries
  use a lower threshold (0.35). Names the tenant has ingested are caught by the registry lookup.
* Platt calibration parameters are hand-set defaults. `fit_platt` exists, but the synthetic benchmark
  produced no negatives to fit on. Calibrate on labelled samples of your own data.
* Street addresses (`cipher/detection/address.py`) are detected structurally: street/area/building
  keywords, house and unit numbers, Indian PIN, US ZIP and UK postcodes, in English, Hindi and Tamil.
  On the generated benchmark set it scores 1.0 precision and recall with no false positives, but those
  formats were used during development. Keyword-less addresses ("Flat 3B, Sunrise, Indiranagar")
  are found when a capitalised unit word (Flat, Door No, House, H.No, Plot, Villa, Apt, Suite) is
  followed by two components, a known city or a postcode; a bare house number ("12, Lavelle,
  Bengaluru") needs a postcode or an address phrase ("I live at"), because "#45, Payments, Checkout"
  and "Chapter 12, Python, Java" look the same. Keyword-less addresses with no unit word and no such
  corroboration, and landmark-only rural addresses, are missed. An unlisted
  person name placed right after an address can be absorbed into it; this over-redacts, which is the
  safe direction.
* Hindi and Tamil support is rule-based, not a trained multilingual model. Hindi names without an
  honorific come from a word list learned from half of Naamapadam's Hindi validation split
  (`cipher/detection/data/hi_person_names.json`, rebuilt by `python -m bench.build_hi_names`). On the
  held-out half it finds 68% of names at 91% precision (Naamapadam's labels are silver-standard; many
  "false positives" are unlabelled real names). Hindi locations and organisations, and all Tamil
  entities, are still mostly missed: Tamil attaches case endings to names, so a word list does not
  transfer. **Licence:** Naamapadam's dataset card says CC0-1.0 but its loader script says
  CC BY-NC 4.0; confirm before shipping the derived list in a commercial product.
* Dates: numeric (`/`, `-`, `.`; day-first, month-first and year-first), month-name and ISO 8601
  timestamps, and dates written in prose:
  - "March 1998", "12-13 March 1998", "3rd of March 1998", "on 3 June", "June 5";
  - "the 1990s";
  - a year or month after a temporal word: "in 1998", "since 1994", "between 1994 and 1997",
    "in the summer of 1999", "in September".

  A year with no temporal word ("scored 1999 points") and a year followed by a count noun
  ("in 2000 cases", "2000 euros") are not dates. A time written on its own ("10:22 AM") is
  deliberately not detected.
* Locations: GeoNames countries, states/provinces and cities of 15,000+ inhabitants
  (`cipher/detection/data/locations.json`, CC BY 4.0, rebuilt by `python -m bench.build_locations`),
  plus accented Latin names ("Kraków", "Diyarbakır"). Place names that are also everyday words or
  people's names ("Reading", "Florence", "Victoria", "Turkey") count only with location context:
  "lives in", "born in", "near", or "City, Country". Places smaller than 15,000 inhabitants and
  regions GeoNames does not list are not found as locations. Developed with hand-written
  probes and Gretel validation; TAB was not used.
* English names: rule-based, using US Census first-name (1990) and surname (2010) lists
  (`cipher/detection/data/en_names.json`, public domain, rebuilt by `python -m bench.build_en_names`),
  form labels ("Name:", "Patient:", "Bill To:"), name grammar ("I, <name>, born", "<name>, DOB") and a
  penalty for capitalised everyday words ("Date of Birth", "Onboarding Form"). Names from outside
  those lists still need context. A role word before a name counts as context ("Patient Grace
  Hopper", "the tenant Mark Rivers"). Given names that are also modal verbs or months (Will, May,
  April, June, August) are kept only before a surname-like word and with person context: mid-sentence
  and not after a date word ("in May", "since April"), or person grammar / a role word / a form label
  around them. At a sentence start without such context ("Will Price increase?") they are left out,
  so "Will Price joined" is found (via "joined") but a bare "Will Price." opening a sentence is not.
* People mentioned in passing: role and kin words before a name ("his brother, Ahmet", "the sculptor
  Anselm Toraine", "running back Frank Gorely"), ranks and offices ("Judge Venkel", "Inspector
  Brandvik", "King Aldric"; not "General Motors" or "Queen Street"), grammar only people have ("Venkara
  was born", "Nooraki died", "married Teodor Kalvanic"; not "The Government stated that"), initials
  with person context ("the witness H.K. stated"), and a surname found on its own after the full
  name appeared in the same document ("Frank Gorely … Gorely was named"; surnames that are everyday
  words, such as "Green", are not spread). A bare unknown name with no context is still missed.
  Developed on the even-numbered sentences of the Few-NERD validation split (Wikipedia, CC BY-SA 4.0,
  used for development only, not shipped): person coverage 0.448 → 0.510 with PERSON precision 0.621 →
  0.634. The odd-numbered sentences, not looked at while developing, moved the same way (0.457 →
  0.509, precision 0.637 → 0.647). Gretel validation did not change (F1 0.855).
* Nationalities, ethnic groups and religions (`NRP`, `cipher/detection/demographics.py`): a
  hand-written word list ("Turkish", "Moldovans", "Chechen", "Roma", "Muslim", "Russian Orthodox").
  Religion and ethnic origin are special-category data (GDPR Art. 9), so the default policy redacts
  them. Country adjectives count only when they describe a person ("a Turkish national", "of Polish
  descent", "he is Bulgarian"); "the Japanese destroyer", "the Turkish Government", "translated into
  English", "Turkish Airlines" and "Christian Dunmore" are not tagged. Ethnic and religious words
  count anywhere, so "a Buddhist temple" is tagged too. No dataset labels these, so precision was
  judged by reading samples from Few-NERD and Gretel validation; it is not measured. Presidio's and
  spaCy's NRP/NORP labels now map to `NRP` instead of `ORGANIZATION` (which also removes those
  predictions from spaCy's organisation scores in the benchmark).
  Developed against Gretel's validation split.
* US/UK street addresses: USPS Publication 28 street suffixes ("Gateway", "Crest", "Ramp") count only
  directly after "<house number> <Name>", and not when a lowercase noun follows ("3 Golf Club members").
* Detection on third-party data is far below the synthetic benchmark: see
  [docs/BENCHMARK_EXTERNAL.md](docs/BENCHMARK_EXTERNAL.md) (Gretel English PII, Naamapadam Hindi and
  Tamil, and the held-out TAB court judgments).
* **On held-out text, Presidio is better.** On TAB, whose text no tool was developed on, CIPHER covers
  0.71 of the mentions that need masking, against 0.75 for Presidio as shipped and 0.86 for a
  transformer-based Presidio. CIPHER's F1 is 0.76 against Presidio's 0.84.

  | Run | Coverage | F1 | Type-strict precision |
  |---|---|---|---|
  | First run | 0.54 | 0.74 | 0.91 |
  | + locations, prose dates | 0.69 | 0.77 | 0.78 |
  | + people in passing, nationalities | 0.71 | 0.76 | 0.73 |

  The latest step raised coverage but lowered F1. Its 141 nationality/religion predictions all count
  as wrong, because TAB has no such type (precision without them: 0.76). Its person rules added 48
  matched and 124 unmatched person predictions. Whether those 124 are errors or people TAB does not
  ask to mask is unknown, because finding out would mean reading TAB.

  Coverage by type, CIPHER against Presidio:
  - locations 0.71 against 0.82 (was 0.20);
  - dates written in prose 0.93 against 0.99 (was 0.74);
  - people mentioned in passing 0.85 against 0.92 (was 0.77);
  - nationalities and other demographics 0.21 against 0.44 (was 0.08).

  These four gaps were chosen from TAB results, so TAB is no longer a perfectly blind test for
  CIPHER. Its rules and cutoffs were still built without reading TAB text.

  CIPHER's lead on Gretel (F1 0.86 against 0.69) is measured on the dataset whose validation split its
  rules were developed on, so part of it is home advantage. A Presidio given the same knowledge finds
  more PII than CIPHER even there, though less precisely. Nobody detects case or application numbers
  ("no. 36110/97").
* Labelled identifiers (`cipher/detection/identifiers.py`): a value next to a label such as "MRN:",
  "Patient ID", "Employee ID", "Customer #", "Licence plate", "VIN", "Device ID", "IMEI",
  "National ID", "Tax ID", "Username:" (also a label before several values, "Account numbers A and B"), known prefixes
  ("MRN-…", "EMP…", "VIN…") and unlabelled UK NINOs. New types: MEDICAL_RECORD, VEHICLE_ID,
  DEVICE_ID, NATIONAL_ID, TAX_ID, ID_NUMBER, USERNAME. A labelled type wins over a pattern match
  ("National ID: 349-84-5656" is a NATIONAL_ID, not a US_SSN). Values need ≥2 digits, so an id
  made only of letters is missed; usernames are found only after a label with ":", "=" or quotes.
  Business references ("Order ID", "Invoice #", "Ticket ID") are deliberately left alone. An
  unlabelled identifier with no known prefix is not detected. Developed on Gretel validation.

**Inputs**

* No OCR, images or audio. Multimodal input is not supported.

**Identity and keys**

* The key-encryption key comes from an environment variable or a file (`LocalKEK`). There is no
  KMS or HSM integration yet. In production, mount the key from a secrets manager, and add a KMS-backed
  `KEK` implementation before handling regulated data.
* The vault boundary is enforced in-process: separate database, separate credentials, capability
  objects, and a test that checks import boundaries. The vault is not a separate network service, so a
  compromise of the API process gives access to both credentials. For stronger isolation, run the vault
  as a separate service.

**Retrieval**

* The default embedder is a feature-hashing embedder, not a semantic model. It is deterministic,
  dependency-free and has no network access, but its conceptual recall is limited.
* The retrieval index is in memory, per process. Run one API worker per tenant shard. The index
  rebuilds from the database at startup. Horizontal scaling needs an external vector store.
* The benchmark corpus is synthetic and templated, so absolute numbers are optimistic. Weight tuning
  saturates on the dev corpus (default weights rank 30th; many configurations tie), so the defaults were
  kept.

**Privacy model**

* Pseudonymisation is not anonymisation. Protected text and its embeddings remain personal data under
  most regimes, because quasi-identifiers (role, organisation, city) can re-identify people. CIPHER does
  not measure or prevent inference attacks.
* Relationship targets that are not entities (roles, project descriptions) are stored as text taken
  from already-protected content. Detected PII in them is tokenised, but undetected PII would pass
  through.

**Answering**

* The built-in answerer is extractive. Integration with an external LLM is left to the caller, who must
  send only `context` and the protected or semantic query, never raw input.

## Next milestones

1. KMS-backed `KEK` (AWS KMS, GCP KMS or Vault Transit), plus key-ceremony documentation.
2. Benchmark GLiNER (needs PyTorch and a ~1 GB model) and Presidio *inside* the ensemble (so far it
   is only compared as a standalone baseline). Fit calibration on labelled real samples.
3. External vector store (pgvector) to replace the in-process index, for multi-worker deployments.
4. Vault as a separate service with its own network policy.
5. Fixes for the adversarial cases: normalise obfuscation before detection, plus homoglyph folding.
