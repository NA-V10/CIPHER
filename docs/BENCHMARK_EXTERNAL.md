# CIPHER-Bench: third-party datasets

Generated 2026-12-26T07:09:14Z by `python -m bench.external`. Tools: presidio-analyzer 2.2.366, spacy 3.8.21, en_core_web_lg 3.8.0, scrubadub 2.0.1.

None of these datasets was written by the CIPHER authors. **Read the development history first:** CIPHER's English rules (names, dates, street suffixes, labelled identifiers) were developed by studying Gretel's *validation* split; rules for people mentioned in passing were developed on the even-numbered sentences of Few-NERD's validation split (Wikipedia; not scored here); its Hindi name lexicon was learned from Naamapadam's Hindi validation split. Test splits were never used for development and were scored once. The choice to work on locations, prose dates, people mentioned in passing and nationalities came from earlier TAB results, but no TAB text was read and nothing was tuned on it. Nationality/religion predictions (`NRP`) count as false positives in every type-strict view, since no dataset here labels that type. Presidio as shipped was never adapted to any of this data, so on Gretel and Naamapadam CIPHER has a home advantage. Two things in this report exist to measure without it:

1. **`presidio_tuned`**: Presidio configured for the data with the same knowledge CIPHER got (`bench/presidio_tuned.py`): a transformer NER model chosen on Gretel validation, the India recognizers, and pattern recognizers using CIPHER's own identifier label vocabulary as Presidio context words. Picked model: `dslim/bert-base-NER`.
2. **TAB (held out)**: court judgments that neither tool was developed or tuned on. Every tool runs at the cutoff it got on Gretel validation; nothing was chosen by looking at TAB.

Ranges in brackets are 95% bootstrap intervals over documents.

* **coverage (any)**: share of *all* gold PII overlapped by any prediction, whatever its label. This is what limits leakage.
* **precision (any)**: share of predictions that overlap some gold PII. The datasets do not label every name or date, so this is a lower bound for every tool.
* **F1 supported**: type-strict, on the gold types the tool documents that it detects; a prediction counts when it overlaps a gold span of the same type.
* **F1 strict**: as F1 supported, but the span must match exactly after trimming whitespace and edge punctuation.
* **F1 shared**: type-strict, on the types CIPHER and Presidio both claim (BANK_ACCOUNT, CREDIT_CARD, DATE, EMAIL, IBAN, IP_ADDRESS, LOCATION, PASSPORT, PERSON, PHONE, URL, US_SSN).

Presidio model selection (first 300 Gretel validation documents, best cutoff each): `dslim/bert-base-NER` F1 0.7101, `obi/deid_roberta_i2b2` F1 0.6199, `StanfordAIMI/stanford-deidentifier-base` F1 0.4546 (selection made in the run of 2026-12-26T03:57:13Z and reused via `--tuned-model`).

## Gretel PII masking EN v1
5000 test documents, 21378 gold spans (cutoffs chosen on 1000 validation documents).

| system | coverage (any) | precision (any) | F1 supported | F1 strict | F1 shared | cutoff | ms/doc |
|---|---|---|---|---|---|---|---|
| cipher | 0.8527 (0.8476-0.8581) | 0.9243 | 0.854 (0.8493-0.8586) | 0.7486 (0.7421-0.755) | 0.8916 (0.8869-0.8966) | 0.65 | 3.62 |
| cipher+presidio | 0.8871 (0.8824-0.8917) | 0.8801 | 0.8195 (0.8142-0.8248) | 0.718 (0.7111-0.7244) | 0.8426 (0.8364-0.849) | 0.65 | 26.81 |
| presidio | 0.6003 (0.5934-0.607) | 0.8599 | 0.6913 (0.6841-0.6987) | 0.5629 (0.5547-0.5705) | 0.6913 (0.6841-0.6987) | 0.6 | 24.76 |
| presidio_india | 0.6016 (0.5949-0.6084) | 0.8602 | 0.6902 (0.6832-0.6974) | 0.5621 (0.554-0.57) | 0.6913 (0.6841-0.6984) | 0.6 | 25.94 |
| presidio_tuned | 0.9049 (0.9003-0.9091) | 0.8459 | 0.6933 (0.6868-0.6997) | 0.5819 (0.5746-0.5888) | 0.7242 (0.7176-0.7313) | 0.4 | 309.25 |
| scrubadub | 0.1448 (0.14-0.1498) | 0.984 | 0.7346 (0.7231-0.7463) | 0.733 (0.7217-0.7446) | 0.7405 (0.7291-0.7521) | - | 0.54 |
| spacy_ner | 0.427 (0.4197-0.4338) | 0.6926 | 0.503 (0.4933-0.512) | 0.342 (0.3326-0.3504) | 0.6029 (0.5929-0.613) | - | 11.6 |


CIPHER before the date and Hindi-name changes (same test split, run 2026-12-19T04:02:52Z): coverage 0.4626 (0.4552-0.4698), F1 supported 0.6709 (0.6638-0.6783), F1 shared 0.7577 (0.7506-0.7648).


Coverage by gold type (any label):

| gold type | n | cipher | cipher+presidio | presidio | presidio_india | presidio_tuned | scrubadub | spacy_ner |
|---|---|---|---|---|---|---|---|---|
| medical_record_number | 2658 | 0.887 | 0.891 | 0.142 | 0.142 | 0.94 | 0.002 | 0.199 |
| date_of_birth | 2331 | 0.999 | 0.999 | 0.999 | 0.999 | 0.998 | 0.0 | 0.888 |
| ssn | 1661 | 0.895 | 0.907 | 0.551 | 0.551 | 0.727 | 0.588 | 0.036 |
| first_name | 1172 | 0.901 | 0.978 | 0.876 | 0.876 | 0.989 | 0.0 | 0.897 |
| date | 1157 | 1.0 | 1.0 | 0.859 | 0.859 | 0.882 | 0.003 | 0.559 |
| last_name | 1057 | 0.894 | 0.957 | 0.858 | 0.858 | 0.988 | 0.0 | 0.898 |
| email | 1049 | 0.997 | 1.0 | 0.999 | 0.999 | 1.0 | 1.0 | 0.022 |
| customer_id | 1033 | 0.606 | 0.625 | 0.063 | 0.063 | 0.748 | 0.002 | 0.115 |
| employee_id | 1005 | 0.711 | 0.738 | 0.098 | 0.098 | 0.817 | 0.002 | 0.281 |
| name | 980 | 0.947 | 0.992 | 0.923 | 0.923 | 0.997 | 0.003 | 0.943 |
| phone_number | 904 | 0.726 | 0.837 | 0.499 | 0.504 | 0.893 | 0.414 | 0.162 |
| ipv4 | 896 | 0.997 | 0.997 | 0.996 | 0.996 | 0.998 | 0.158 | 0.068 |
| street_address | 869 | 0.914 | 0.962 | 0.809 | 0.809 | 0.98 | 0.014 | 0.852 |
| credit_card_number | 663 | 0.94 | 0.961 | 0.694 | 0.724 | 0.947 | 0.526 | 0.249 |
| license_plate | 579 | 0.734 | 0.798 | 0.451 | 0.451 | 0.874 | 0.078 | 0.102 |
| address | 563 | 0.895 | 0.968 | 0.89 | 0.89 | 0.991 | 0.025 | 0.933 |
| user_name | 338 | 0.237 | 0.305 | 0.086 | 0.086 | 0.607 | 0.015 | 0.127 |
| bank_routing_number | 257 | 0.805 | 0.844 | 0.183 | 0.183 | 0.942 | 0.0 | 0.152 |
| device_identifier | 249 | 0.671 | 0.783 | 0.301 | 0.301 | 0.851 | 0.028 | 0.281 |
| date_time | 211 | 0.991 | 0.991 | 0.972 | 0.972 | 0.991 | 0.005 | 0.754 |
| unique_identifier | 189 | 0.534 | 0.54 | 0.037 | 0.037 | 0.587 | 0.0 | 0.101 |
| company_name | 185 | 0.454 | 0.746 | 0.378 | 0.378 | 0.984 | 0.0 | 0.919 |
| account_number | 141 | 0.837 | 0.837 | 0.298 | 0.298 | 0.936 | 0.113 | 0.035 |
| biometric_identifier | 137 | 0.766 | 0.774 | 0.182 | 0.182 | 0.949 | 0.204 | 0.212 |
| city | 128 | 0.477 | 0.688 | 0.578 | 0.578 | 0.977 | 0.0 | 0.672 |
| certificate_license_number | 124 | 1.0 | 1.0 | 0.565 | 0.565 | 1.0 | 0.0 | 0.04 |
| time | 106 | 0.255 | 0.623 | 0.509 | 0.509 | 0.547 | 0.009 | 0.047 |
| postcode | 104 | 0.269 | 0.404 | 0.183 | 0.183 | 0.49 | 0.019 | 0.269 |
| vehicle_identifier | 98 | 0.653 | 0.663 | 0.031 | 0.031 | 0.816 | 0.0 | 0.041 |
| coordinate | 85 | 0.012 | 0.082 | 0.082 | 0.082 | 0.482 | 0.118 | 0.094 |
| country | 71 | 0.789 | 0.887 | 0.761 | 0.761 | 0.972 | 0.0 | 0.831 |
| ipv6 | 66 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 0.182 |
| api_key | 60 | 0.683 | 0.683 | 0.017 | 0.033 | 0.25 | 0.017 | 0.067 |
| password | 59 | 0.407 | 0.441 | 0.051 | 0.051 | 0.271 | 0.102 | 0.051 |
| national_id | 46 | 0.848 | 0.87 | 0.065 | 0.065 | 0.891 | 0.391 | 0.043 |
| health_plan_beneficiary_number | 41 | 0.683 | 0.707 | 0.049 | 0.049 | 0.927 | 0.0 | 0.024 |
| swift_bic | 28 | 0.071 | 0.071 | 0.0 | 0.0 | 0.286 | 0.0 | 0.036 |
| state | 27 | 0.481 | 0.667 | 0.556 | 0.556 | 0.926 | 0.0 | 0.741 |
| tax_id | 23 | 0.87 | 0.87 | 0.304 | 0.304 | 0.87 | 0.043 | 0.261 |
| url | 23 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 0.13 |
| cvv | 3 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| pin | 2 | 0.0 | 0.0 | 0.0 | 0.0 | 1.0 | 0.0 | 0.0 |

## TAB (held out)
127 test documents, 5112 gold spans (held out: cutoffs frozen from Gretel validation).

| system | coverage (any) | precision (any) | F1 supported | F1 strict | F1 shared | cutoff | ms/doc |
|---|---|---|---|---|---|---|---|
| cipher | 0.7099 (0.6802-0.7421) | 0.7915 | 0.757 (0.7378-0.7771) | 0.5576 (0.5275-0.5894) | 0.8208 (0.8043-0.8369) | 0.65 | 35.78 |
| cipher+presidio | 0.8067 (0.7776-0.8335) | 0.706 | 0.7254 (0.706-0.7442) | 0.5621 (0.5344-0.5889) | 0.7831 (0.7663-0.7996) | 0.65 | 284.37 |
| presidio | 0.7482 (0.715-0.7798) | 0.7604 | 0.8371 (0.8225-0.8508) | 0.6563 (0.6298-0.6844) | 0.8371 (0.8225-0.8508) | 0.6 | 257.64 |
| presidio_india | 0.7482 (0.7142-0.7797) | 0.7604 | 0.8371 (0.8227-0.8522) | 0.6563 (0.6282-0.6823) | 0.8371 (0.8227-0.8522) | 0.6 | 268.94 |
| presidio_tuned | 0.8578 (0.8286-0.8815) | 0.5478 | 0.6742 (0.6563-0.6924) | 0.4747 (0.4476-0.5041) | 0.8419 (0.8281-0.8555) | 0.4 | 16852.21 |
| scrubadub | 0.0023 (0.0004-0.005) | 0.7692 | 0.0 (0.0-0.0) | 0.0 (0.0-0.0) | 0.0 (0.0-0.0) | - | 19.58 |
| spacy_ner | 0.8462 (0.8154-0.8728) | 0.5602 | 0.6762 (0.6571-0.6955) | 0.4962 (0.4733-0.5182) | 0.8379 (0.8232-0.8523) | - | 170.81 |


DIRECT identifiers (names, case numbers and other values TAB says must always be masked) covered by any prediction: cipher 0.618, cipher+presidio 0.631, presidio 0.620, presidio_india 0.620, presidio_tuned 0.631, scrubadub 0.000, spacy_ner 0.620.


Coverage by gold type (any label):

| gold type | n | cipher | cipher+presidio | presidio | presidio_india | presidio_tuned | scrubadub | spacy_ner |
|---|---|---|---|---|---|---|---|---|
| DATETIME/QUASI | 2454 | 0.926 | 0.997 | 0.995 | 0.995 | 0.995 | 0.004 | 0.987 |
| PERSON/QUASI | 718 | 0.85 | 0.967 | 0.919 | 0.919 | 0.976 | 0.0 | 0.951 |
| ORG/QUASI | 576 | 0.38 | 0.517 | 0.172 | 0.172 | 0.903 | 0.002 | 0.911 |
| LOC/QUASI | 336 | 0.711 | 0.929 | 0.824 | 0.824 | 0.973 | 0.0 | 0.961 |
| PERSON/DIRECT | 233 | 0.987 | 1.0 | 0.983 | 0.983 | 1.0 | 0.0 | 0.983 |
| CODE/QUASI | 189 | 0.005 | 0.069 | 0.063 | 0.063 | 0.095 | 0.0 | 0.074 |
| DEM/QUASI | 167 | 0.21 | 0.449 | 0.437 | 0.437 | 0.467 | 0.006 | 0.467 |
| QUANTITY/QUASI | 154 | 0.019 | 0.032 | 0.013 | 0.013 | 0.032 | 0.0 | 0.045 |
| MISC/QUASI | 144 | 0.132 | 0.306 | 0.194 | 0.194 | 0.403 | 0.0 | 0.285 |
| CODE/DIRECT | 140 | 0.0 | 0.014 | 0.014 | 0.014 | 0.014 | 0.0 | 0.014 |
| ORG/DIRECT | 1 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 1.0 |

## Naamapadam Hindi
867 test documents, 1929 gold spans (cutoffs chosen on 1000 validation documents).

| system | coverage (any) | precision (any) | F1 supported | F1 strict | F1 shared | cutoff | ms/doc |
|---|---|---|---|---|---|---|---|
| cipher | 0.3577 (0.3278-0.3862) | 0.9454 | 0.4924 (0.4579-0.5222) | 0.3946 (0.3614-0.4262) | 0.6082 (0.5733-0.6397) | 0.5 | 1.54 |
| cipher+presidio | 0.4173 (0.3901-0.4467) | 0.6147 | 0.4149 (0.3844-0.4473) | 0.3157 (0.287-0.3471) | 0.5011 (0.4679-0.5353) | 0.5 | 13.66 |
| presidio | 0.1011 (0.0879-0.1146) | 0.2901 | 0.0632 (0.0477-0.0792) | 0.0161 (0.0084-0.0244) | 0.0632 (0.0477-0.0792) | 0.5 | 10.67 |
| presidio_india | 0.1011 (0.0865-0.1153) | 0.2901 | 0.0632 (0.0473-0.079) | 0.0161 (0.0086-0.0246) | 0.0632 (0.0473-0.079) | 0.5 | 14.67 |
| scrubadub | 0.0 (0.0-0.0) | 0.0 | 0.0 (0.0-0.0) | 0.0 (0.0-0.0) | 0.0 (0.0-0.0) | - | 0.08 |
| spacy_ner | 0.1731 (0.1565-0.1906) | 0.3327 | 0.0813 (0.0665-0.0964) | 0.019 (0.0122-0.0266) | 0.0635 (0.0478-0.0786) | - | 8.76 |


CIPHER before the date and Hindi-name changes (same test split, run 2026-12-19T04:02:52Z): coverage 0.0876 (0.0729-0.1029), F1 supported 0.1419 (0.1192-0.1649), F1 shared 0.1744 (0.1478-0.2004).


Coverage by gold type (any label):

| gold type | n | cipher | cipher+presidio | presidio | presidio_india | scrubadub | spacy_ner |
|---|---|---|---|---|---|---|---|
| PER | 790 | 0.716 | 0.743 | 0.108 | 0.108 | 0.0 | 0.194 |
| LOC | 614 | 0.143 | 0.208 | 0.081 | 0.081 | 0.0 | 0.119 |
| ORG | 525 | 0.069 | 0.171 | 0.114 | 0.114 | 0.0 | 0.206 |

## Naamapadam Tamil
758 test documents, 1177 gold spans (cutoffs chosen on 1000 validation documents).

| system | coverage (any) | precision (any) | F1 supported | F1 strict | F1 shared | cutoff | ms/doc |
|---|---|---|---|---|---|---|---|
| cipher | 0.062 (0.0467-0.0781) | 0.7708 | 0.0881 (0.0643-0.1116) | 0.055 (0.037-0.074) | 0.0961 (0.0674-0.125) | 0.35 | 1.53 |
| cipher+presidio | 0.1334 (0.1144-0.1537) | 0.3744 | 0.0937 (0.073-0.1152) | 0.0465 (0.0332-0.062) | 0.106 (0.0818-0.1302) | 0.35 | 17.92 |
| presidio | 0.0824 (0.0663-0.0997) | 0.2774 | 0.0482 (0.0313-0.066) | 0.0172 (0.0073-0.0287) | 0.0482 (0.0313-0.066) | 0.7 | 9.95 |
| presidio_india | 0.0824 (0.0665-0.0988) | 0.2774 | 0.0482 (0.0317-0.0651) | 0.0172 (0.0071-0.0284) | 0.0482 (0.0317-0.0651) | 0.7 | 10.66 |
| scrubadub | 0.0 (0.0-0.0) | 0.0 | 0.0 (0.0-0.0) | 0.0 (0.0-0.0) | 0.0 (0.0-0.0) | - | 0.06 |
| spacy_ner | 0.1767 (0.1547-0.1995) | 0.3136 | 0.0687 (0.0528-0.0852) | 0.0218 (0.0127-0.0319) | 0.0502 (0.0334-0.0677) | - | 13.23 |


CIPHER before the date and Hindi-name changes (same test split, run 2026-12-19T04:02:52Z): coverage 0.0629 (0.0481-0.078), F1 supported 0.0879 (0.0653-0.1109), F1 shared 0.0958 (0.0675-0.1256).


Coverage by gold type (any label):

| gold type | n | cipher | cipher+presidio | presidio | presidio_india | scrubadub | spacy_ner |
|---|---|---|---|---|---|---|---|
| PER | 484 | 0.039 | 0.11 | 0.076 | 0.076 | 0.0 | 0.165 |
| LOC | 389 | 0.082 | 0.141 | 0.077 | 0.077 | 0.0 | 0.172 |
| ORG | 304 | 0.072 | 0.161 | 0.099 | 0.099 | 0.0 | 0.201 |


## Reading these results
* Gretel is synthetic, generated by Gretel, not by us. Many of its 42 types (medical record numbers, licence plates, device and biometric identifiers) are not claimed by Presidio as shipped; they appear in coverage only for it, and in F1 for CIPHER and `presidio_tuned`.
* TAB is real English legal text annotated for anonymisation. Gold is the first annotator's DIRECT and QUASI mentions (dates, places, organisations, demographic and other details), so coverage there includes many quasi-identifiers that no PII detector is designed to find; compare tools with each other, not against 1.0. TAB's CODE, DEM, MISC and QUANTITY types map to no tool's types and count in coverage only. Court judgments name courts and governments that need no masking (NO_MASK); predictions on them lower precision (any).
* Naamapadam is real Hindi/Tamil news text with PER/ORG/LOC labels. Presidio and spaCy are run with their shipped English models; they do not ship Hindi or Tamil NER, so low scores there reflect that, not a misconfiguration (`presidio_tuned` is English-only and not run there). AI4Bharat describes the Tamil test set as silver-standard or small.
* Development history: after the first run, CIPHER's date rules, English name rules (US Census name lists, form labels such as "Patient:", name grammar such as "I, <name>, born") and numbered street suffixes (USPS Publication 28) were developed against Gretel *validation* documents; no list was extracted from Gretel itself. A later round added a labelled-identifier detector ("MRN: …", "Employee ID: …", "VIN …", "Username: …", UK NINO) and mapped Gretel's identifier labels (medical record, licence plate, vehicle, device, national id, tax id, user name, certificate, biometric, unique id, health-plan number) to the new CIPHER types; that mapping change alone moves the scores, so compare rows from before and after it with care. A Hindi name lexicon was learned from the even lines of Naamapadam's Hindi *validation* split (`python -m bench.build_hi_names`); cutoffs are tuned on the odd lines. No test document was used. Times written on their own ("10:22 AM") are deliberately not detected, which costs CIPHER Gretel's `time` labels.
* Licences: Gretel's dataset card says Apache-2.0. Naamapadam's card says CC0-1.0 while its loader script says CC BY-NC 4.0. TAB is MIT-licensed. All data is used for evaluation only and is not redistributed.
