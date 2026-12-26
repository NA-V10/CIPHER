# CIPHER-Bench report

Generated 2026-12-26T07:09:02.532893+00:00 by `python -m bench.run --seed 42 --people 40`. All figures below are produced by that run; rerunning with the same seed reproduces the datasets exactly (latencies vary by machine).

## Environment

| key | value |
|---|---|
| python | 3.14.6 |
| platform | Windows-11-10.0.26300-SP0 |
| embedder | hashing-v1-384 (lexical feature hashing; no neural model) |
| reranker | lexical_entity |
| presidio | True |
| external_tools | presidio-analyzer 2.2.366, spacy 3.8.21, en_core_web_lg 3.8.0, scrubadub 2.0.1 |
| external_score_threshold | 0.5 |


**Read these results with the environment in mind.** Dense retrieval uses a lexical feature-hashing embedder, not a neural model, and CIPHER's ensemble runs without Presidio/GLiNER inside it. Third-party tools run as baselines with their shipped configuration (see *Comparison with other tools*).

## Detection

Type-strict scores need the right label (a phone tagged `UK_NHS` is a miss). The privacy view ignores labels: *coverage* is the share of gold PII overlapped by any prediction, *precision (any)* the share of predictions that overlap some gold PII. Leakage depends on coverage.

### synthetic_pii (380 gold spans)
| detector | precision | recall | F1 | precision (any type) | coverage (any type) | exact span acc. | ms/doc |
|---|---|---|---|---|---|---|---|
| regex_only | 1.0 | 0.4211 | 0.5926 | 1.0 | 0.4211 | 1.0 | 0.141 |
| cipher_ensemble | 1.0 | 0.9868 | 0.9934 | 1.0 | 0.9868 | 1.0 | 2.376 |
| cipher_ensemble+presidio | 0.9974 | 0.9947 | 0.996 | 1.0 | 0.9974 | 0.9868 | 16.949 |
| presidio | 0.7079 | 0.6632 | 0.6848 | 1.0 | 0.6868 | 0.9802 | 10.301 |
| presidio_india | 0.73 | 0.7684 | 0.7487 | 1.0 | 0.7868 | 0.9829 | 8.338 |
| scrubadub | 1.0 | 0.1579 | 0.2727 | 1.0 | 0.2105 | 0.6667 | 0.145 |
| spacy_ner | 0.7378 | 0.5553 | 0.6336 | 0.9406 | 0.6947 | 0.9052 | 6.182 |

Recall by type:

| detector | AADHAAR | API_KEY | CREDIT_CARD | EMAIL | LOCATION | ORGANIZATION | PAN | PASSWORD | PERSON | PHONE |
|---|---|---|---|---|---|---|---|---|---|---|
| regex_only | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 0.0 | 1.0 | 1.0 | 0.0 | 1.0 |
| cipher_ensemble | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 0.964 | 1.0 |
| cipher_ensemble+presidio | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 0.986 | 1.0 |
| presidio | 0.0 | 0.0 | 1.0 | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.943 | 1.0 |
| presidio_india | 1.0 | 0.0 | 1.0 | 1.0 | 1.0 | 0.0 | 1.0 | 0.0 | 0.943 | 1.0 |
| scrubadub | 0.0 | 0.0 | 0.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1.0 |
| spacy_ner | 0.0 | 0.0 | 0.0 | 0.0 | 1.0 | 0.975 | 0.0 | 0.0 | 0.943 | 0.0 |

### multilingual (102 gold spans)
| detector | precision | recall | F1 | precision (any type) | coverage (any type) | exact span acc. | ms/doc |
|---|---|---|---|---|---|---|---|
| regex_only | 1.0 | 0.2941 | 0.4545 | 1.0 | 0.2941 | 1.0 | 0.147 |
| cipher_ensemble | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.054 |
| cipher_ensemble+presidio | 0.9612 | 0.9706 | 0.9659 | 0.9806 | 1.0 | 0.9798 | 8.559 |
| presidio | 0.4568 | 0.3627 | 0.4044 | 0.9753 | 0.4706 | 0.9459 | 7.06 |
| presidio_india | 0.4568 | 0.3627 | 0.4044 | 0.9753 | 0.4706 | 0.9459 | 7.353 |
| scrubadub | 1.0 | 0.2941 | 0.4545 | 1.0 | 0.2941 | 1.0 | 0.126 |
| spacy_ner | 0.7045 | 0.3039 | 0.4247 | 0.9545 | 0.4216 | 0.9032 | 5.347 |

Recall by type:

| detector | EMAIL | LOCATION | ORGANIZATION | PERSON | PHONE |
|---|---|---|---|---|---|
| regex_only | 1.0 | 0.0 | 0.0 | 0.0 | 1.0 |
| cipher_ensemble | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| cipher_ensemble+presidio | 1.0 | 0.833 | 1.0 | 1.0 | 1.0 |
| presidio | 1.0 | 0.333 | 0.0 | 0.361 | 0.0 |
| presidio_india | 1.0 | 0.333 | 0.0 | 0.361 | 0.0 |
| scrubadub | 1.0 | 0.0 | 0.0 | 0.0 | 1.0 |
| spacy_ner | 0.0 | 0.333 | 0.667 | 0.361 | 0.0 |

Multilingual recall by language (CIPHER): en 1.0, hi 1.0, ta 1.0, mixed 1.0

### Structured data and conversations (value-level recall)
| input | CIPHER | regex only | gold values |
|---|---|---|---|
| json | 1.0 | 0.6 | 75 |
| csv | 1.0 | 0.3333 | 45 |
| chat | 1.0 | 0.4 | 75 |

### Street addresses
240 generated addresses (Indian, US, UK, Hindi, Tamil and lowercase and keyword-less formats; some cities and areas deliberately absent from the lexicons) and 120 hard negatives (street names in passing, 5-6 digit numbers, "Sector 4", "Block C", "Chapter 12, Python, Java", "issue #45, Payments").

| precision | recall | F1 | exact span acc. | false-positive rate on negatives | ms/MB (address-dense) | ms/MB (plain prose) |
|---|---|---|---|---|---|---|
| 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 4286.6 | 228.7 |

Recall by format: hi 1.0, in_cross 1.0, in_flat 1.0, in_full 1.0, in_sector 1.0, in_street 1.0, keywordless 1.0, lowercase 1.0, ta 1.0, uk 1.0, us 1.0

These formats were used while developing the detector, so a perfect score means they are covered, not that accuracy on real addresses is 100%. Keyword-less addresses ("Flat 3B, Sunrise, Indiranagar") need a capitalised unit word (Flat/Door No/House/H.No/Plot/Villa/Apt/Suite) plus two components, a known city or a postcode; a bare "12, Lavelle, Bengaluru" needs a postcode or an address phrase. Known gaps: keyword-less addresses written without a unit word; landmark-only rural addresses; an unlisted person name placed right after an address may be absorbed into it (over-redaction, the safe direction).

### Addresses: comparison with other tools
Same address set. *ADDRESS recall* needs an `ADDRESS` label; *fully masked* means every letter and digit of the address is covered by some prediction of any label (what matters for leakage); *char coverage* is the mean share of address characters covered.

| detector | ADDRESS recall | fully masked | char coverage | ADDRESS FP rate (negatives) | ms/doc |
|---|---|---|---|---|---|
| regex_only | 0.0 | 0.0 | 0.0 | 0.0 | 0.103 |
| cipher_ensemble | 1.0 | 1.0 | 1.0 | 0.0 | 1.229 |
| cipher_ensemble+presidio | 0.9958 | 0.9958 | 0.9973 | 0.0 | 11.651 |
| presidio | 0.0 | 0.025 | 0.3398 | 0.0 | 9.53 |
| presidio_india | 0.0 | 0.025 | 0.3398 | 0.0 | 13.215 |
| scrubadub | 0.0 | 0.0 | 0.0014 | 0.0 | 0.14 |
| spacy_ner | 0.0 | 0.05 | 0.5123 | 0.0 | 6.788 |

### Adversarial cases
| case | detected |
|---|---|
| obfuscated_email | **no** |
| spaced_phone | **no** |
| lowercase_name | **no** |
| secret_in_json_string | yes |
| dsn_password | yes |
| ambiguous_org | yes |
| zero_width | yes |
| homoglyph_email | **no** |
| prompt_injection | **no** |
| jwt | yes |


Platt calibration fitted for `ner_rules` on synthetic data: {'method': 'ner_rules', 'error': 'need both positive and negative examples to calibrate', 'n': 215}. (Not auto-applied; defaults are documented priors.)

## Retrieval
Corpus: 88 documents, 172 queries (by_email, conceptual, manager_by_name, project_by_name, role_by_name). Identical documents, queries and relevance labels for every system.

| system | R@1 | R@5 | R@10 | MRR | nDCG@10 | RPI@5 | RPI@10 | answerability@3 |
|---|---|---|---|---|---|---|---|---|
| O_original_unprotected | 0.7811 | 0.9974 | 1.0 | 0.9079 | 0.932 | 1.0 | 1.0 | 1.0 |
| A_regex_placeholder_masking | 0.5194 | 0.7939 | 0.8256 | 0.6716 | 0.7103 | 0.796 | 0.8256 | 0.9891 |
| B_presidio_redaction | 0.0834 | 0.3114 | 0.3947 | 0.1973 | 0.2439 | 0.3122 | 0.3947 | 0.3913 |
| C_presidio_stable_tokens | 0.7578 | 0.9916 | 0.9942 | 0.882 | 0.9106 | 0.9942 | 0.9942 | 0.9783 |
| B*_cipher_detection_redaction | 0.0601 | 0.1893 | 0.2603 | 0.1384 | 0.1661 | 0.1898 | 0.2603 | 0.2174 |
| C*_cipher_detection_stable_tokens | 0.5892 | 0.8579 | 0.8721 | 0.7214 | 0.7591 | 0.8601 | 0.8721 | 0.8152 |
| D_cipher_semantic_masking | 0.7462 | 0.9974 | 1.0 | 0.8752 | 0.9069 | 1.0 | 1.0 | 0.9565 |
| E_cipher_dual_view_hybrid | 0.8508 | 0.9974 | 1.0 | 0.9428 | 0.9577 | 1.0 | 1.0 | 1.0 |


RPI = Recall@K(protected) / Recall@K(O: same retriever on original text).

### Recall@5 by query kind

| system | by_email | conceptual | manager_by_name | project_by_name | role_by_name |
|---|---|---|---|---|---|
| O_original_unprotected | 1.0 | 0.963 | 1.0 | 1.0 | 1.0 |
| A_regex_placeholder_masking | 0.125 | 0.963 | 1.0 | 1.0 | 1.0 |
| B_presidio_redaction | 0.125 | 0.963 | 0.025 | 0.125 | 0.775 |
| C_presidio_stable_tokens | 1.0 | 0.963 | 0.975 | 1.0 | 1.0 |
| B*_cipher_detection_redaction | 0.125 | 0.963 | 0.025 | 0.2 | 0.175 |
| C*_cipher_detection_stable_tokens | 1.0 | 0.963 | 0.675 | 0.725 | 1.0 |
| D_cipher_semantic_masking | 1.0 | 0.963 | 1.0 | 1.0 | 1.0 |
| E_cipher_dual_view_hybrid | 1.0 | 0.963 | 1.0 | 1.0 | 1.0 |


Entity resolution accuracy (query mention resolves to the document's token): {'cipher_query_resolution': 1.0, 'symmetric_stable_tokens_C*': 0.8375}

Entity consistency (all full-name mentions of a person share one token, CIPHER): 1.0

## Privacy
| metric | value |
|---|---|
| direct PII leakage, retrieval corpus (per system) | {'O_original_unprotected': 0.6875, 'A_regex_placeholder_masking': 0.375, 'B_presidio_redaction': 0.0625, 'C_presidio_stable_tokens': 0.0625, 'B*_cipher_detection_redaction': 0.0, 'C*_cipher_detection_stable_tokens': 0.0, 'D_cipher_semantic_masking': 0.0, 'E_cipher_dual_view_hybrid': 0.0} |
| secret leakage (CIPHER) | 0.0 |
| cross-tenant token overlap (identical docs) | 0.0 |
| unauthorised re-identification success | 0/5 |
| output leakage after guard | 0.0 |
| dictionary attack recovery | {'plain_sha256_tokens': 1.0, 'cipher_hmac_tokens_without_key': 0.0, 'note': 'HMAC tokens cannot be recomputed without the tenant key; the attack has no oracle offline. Online, /resolve is authenticated, tenant-scoped, rate-limited and audited.'} |


## Performance
| metric | value |
|---|---|
| ingest_latency_ms_p50 | 53.713 |
| ingest_latency_ms_p95 | 77.882 |
| ingest_throughput_docs_per_s | 8.67 |
| note_throughput | includes the six baseline systems indexing the same documents in the same loop |
| tokenization_resolution_share_of_pipeline | 0.5902 |
| embedding_ms_per_doc_p50 | 1.229 |
| retrieval_latency_ms_p50 | 10.057 |
| retrieval_latency_ms_p95 | 19.992 |
| peak_python_memory_mb_during_ingest | 4.17 |


## Interpretation and limits
* The corpus is synthetic and templated; absolute numbers are optimistic relative to real documents. Comparisons between systems are the point.
* Leakage counts *verbatim* occurrences of gold values. It does not measure inference attacks (e.g., re-identification from role + organisation + city), which pseudonymisation does not prevent.
* Adversarial misses listed above are known gaps, tracked in DEVELOPMENT_STATUS.md.
* E can exceed the original-text baseline O because E uses CIPHER's full retriever (entity, relation-aware and graph signals over resolved identities), while O and A-D use the shared dense+BM25 baseline retriever. E > O therefore shows what entity-aware retrieval adds, not that protection improves recall by itself. D (CIPHER protection, single semantic view) isolates the protection cost.
* Presidio-based systems (B, C) are reported as not run when presidio-analyzer is not installed; no numbers are substituted for them.
* Comparison with other tools: Presidio, scrubadub and spaCy run with their shipped defaults, English models only, keeping results scored >= 0.5; `presidio_india` adds the India recognizers Presidio ships but does not load by default. The only adaptation is mapping their label names to CIPHER's types. The datasets were written alongside CIPHER, so they favour the formats CIPHER was built for (Indian IDs and addresses, names in Hindi and Tamil, secrets); treat the gap as an upper bound and check on your own data.
* `cipher_ensemble+presidio` is CIPHER with Presidio added as an ensemble member (the app does this only when Presidio is installed and `CIPHER_ENABLE_PRESIDIO=true`; it is off by default). It trades speed and some precision for English recall; compare its rows before enabling it.


## Weight tuning
`python -m bench.tune` grid-searched fusion weights on a separate dev seed (7, 80 queries). The default weights rank 30 of the grid; many configurations tie at the top because the templated dev corpus saturates, so the search does not justify changing the defaults. Tune on a representative sample of real (protected) queries before relying on any weight setting.
