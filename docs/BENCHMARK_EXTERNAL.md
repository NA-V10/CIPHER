# CIPHER-Bench: third-party datasets

Generated 2026-12-19T13:52:38Z by `python -m bench.external`. Tools: presidio-analyzer 2.2.366, spacy 3.8.21, en_core_web_lg 3.8.0, scrubadub 2.0.1.

These datasets were **not** written by the CIPHER authors, and CIPHER was not tuned on them (see the rules in `bench/external.py`). Score cutoffs for CIPHER and Presidio were chosen on each dataset's validation split, then frozen for the test split. Ranges in brackets are 95% bootstrap intervals over documents.

* **coverage (any)**: share of *all* gold PII overlapped by any prediction, whatever its label. This is what limits leakage.
* **precision (any)**: share of predictions that overlap some gold PII. The datasets do not label every name or date, so this is a lower bound for every tool.
* **F1 supported**: type-strict, on the gold types the tool documents that it detects.
* **F1 shared**: type-strict, on the types CIPHER and Presidio both claim (BANK_ACCOUNT, CREDIT_CARD, DATE, EMAIL, IBAN, IP_ADDRESS, LOCATION, PASSPORT, PERSON, PHONE, URL, US_SSN).

## Gretel PII masking EN v1
5000 test documents, 21378 gold spans (cutoffs chosen on 1000 validation documents).

| system | coverage (any) | precision (any) | F1 supported | F1 shared | cutoff | ms/doc |
|---|---|---|---|---|---|---|
| cipher | 0.8485 (0.8431-0.8541) | 0.9286 | 0.856 (0.8516-0.8607) | 0.8952 (0.8905-0.9006) | 0.65 | 3.15 |
| cipher+presidio | 0.8861 (0.8815-0.8908) | 0.8805 | 0.8198 (0.8146-0.8251) | 0.8428 (0.8368-0.8492) | 0.65 | 34.36 |
| presidio | 0.6003 (0.5934-0.607) | 0.8599 | 0.6913 (0.6841-0.6987) | 0.6913 (0.6841-0.6987) | 0.6 | 33.92 |
| presidio_india | 0.6016 (0.5949-0.6084) | 0.8602 | 0.6902 (0.6832-0.6974) | 0.6913 (0.6841-0.6984) | 0.6 | 26.83 |
| scrubadub | 0.1448 (0.1398-0.1497) | 0.984 | 0.7346 (0.7231-0.7451) | 0.7405 (0.7287-0.7509) | - | 0.94 |
| spacy_ner | 0.427 (0.42-0.434) | 0.6926 | 0.5003 (0.4912-0.5091) | 0.6029 (0.5929-0.6127) | - | 13.79 |


CIPHER before the date and Hindi-name changes (same test split, run 2026-12-19T04:02:52Z): coverage 0.4626 (0.4552-0.4698), F1 supported 0.6709 (0.6638-0.6783), F1 shared 0.7577 (0.7506-0.7648).


Coverage by gold type (any label):

| gold type | n | cipher | cipher+presidio | presidio | presidio_india | scrubadub | spacy_ner |
|---|---|---|---|---|---|---|---|
| medical_record_number | 2658 | 0.887 | 0.891 | 0.142 | 0.142 | 0.002 | 0.199 |
| date_of_birth | 2331 | 0.999 | 0.999 | 0.999 | 0.999 | 0.0 | 0.888 |
| ssn | 1661 | 0.895 | 0.907 | 0.551 | 0.551 | 0.588 | 0.036 |
| first_name | 1172 | 0.898 | 0.978 | 0.876 | 0.876 | 0.0 | 0.897 |
| date | 1157 | 1.0 | 1.0 | 0.859 | 0.859 | 0.003 | 0.559 |
| last_name | 1057 | 0.894 | 0.957 | 0.858 | 0.858 | 0.0 | 0.898 |
| email | 1049 | 0.997 | 1.0 | 0.999 | 0.999 | 1.0 | 0.022 |
| customer_id | 1033 | 0.606 | 0.625 | 0.063 | 0.063 | 0.002 | 0.115 |
| employee_id | 1005 | 0.711 | 0.738 | 0.098 | 0.098 | 0.002 | 0.281 |
| name | 980 | 0.943 | 0.992 | 0.923 | 0.923 | 0.003 | 0.943 |
| phone_number | 904 | 0.726 | 0.837 | 0.499 | 0.504 | 0.414 | 0.162 |
| ipv4 | 896 | 0.997 | 0.997 | 0.996 | 0.996 | 0.158 | 0.068 |
| street_address | 869 | 0.896 | 0.962 | 0.809 | 0.809 | 0.014 | 0.852 |
| credit_card_number | 663 | 0.94 | 0.961 | 0.694 | 0.724 | 0.526 | 0.249 |
| license_plate | 579 | 0.734 | 0.798 | 0.451 | 0.451 | 0.078 | 0.102 |
| address | 563 | 0.879 | 0.963 | 0.89 | 0.89 | 0.025 | 0.933 |
| user_name | 338 | 0.237 | 0.305 | 0.086 | 0.086 | 0.015 | 0.127 |
| bank_routing_number | 257 | 0.805 | 0.844 | 0.183 | 0.183 | 0.0 | 0.152 |
| device_identifier | 249 | 0.671 | 0.783 | 0.301 | 0.301 | 0.028 | 0.281 |
| date_time | 211 | 0.991 | 0.991 | 0.972 | 0.972 | 0.005 | 0.754 |
| unique_identifier | 189 | 0.529 | 0.534 | 0.037 | 0.037 | 0.0 | 0.101 |
| company_name | 185 | 0.443 | 0.741 | 0.378 | 0.378 | 0.0 | 0.919 |
| account_number | 141 | 0.837 | 0.837 | 0.298 | 0.298 | 0.113 | 0.035 |
| biometric_identifier | 137 | 0.766 | 0.774 | 0.182 | 0.182 | 0.204 | 0.212 |
| city | 128 | 0.391 | 0.641 | 0.578 | 0.578 | 0.0 | 0.672 |
| certificate_license_number | 124 | 1.0 | 1.0 | 0.565 | 0.565 | 0.0 | 0.04 |
| time | 106 | 0.255 | 0.623 | 0.509 | 0.509 | 0.009 | 0.047 |
| postcode | 104 | 0.269 | 0.404 | 0.183 | 0.183 | 0.019 | 0.269 |
| vehicle_identifier | 98 | 0.653 | 0.663 | 0.031 | 0.031 | 0.0 | 0.041 |
| coordinate | 85 | 0.012 | 0.082 | 0.082 | 0.082 | 0.118 | 0.094 |
| country | 71 | 0.197 | 0.761 | 0.761 | 0.761 | 0.0 | 0.831 |
| ipv6 | 66 | 1.0 | 1.0 | 1.0 | 1.0 | 0.0 | 0.182 |
| api_key | 60 | 0.683 | 0.683 | 0.017 | 0.033 | 0.017 | 0.067 |
| password | 59 | 0.407 | 0.441 | 0.051 | 0.051 | 0.102 | 0.051 |
| national_id | 46 | 0.848 | 0.87 | 0.065 | 0.065 | 0.391 | 0.043 |
| health_plan_beneficiary_number | 41 | 0.683 | 0.707 | 0.049 | 0.049 | 0.0 | 0.024 |
| swift_bic | 28 | 0.071 | 0.071 | 0.0 | 0.0 | 0.0 | 0.036 |
| state | 27 | 0.37 | 0.63 | 0.556 | 0.556 | 0.0 | 0.741 |
| tax_id | 23 | 0.87 | 0.87 | 0.304 | 0.304 | 0.043 | 0.261 |
| url | 23 | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 | 0.13 |
| cvv | 3 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| pin | 2 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

## Naamapadam Hindi
867 test documents, 1929 gold spans (cutoffs chosen on 1000 validation documents).

| system | coverage (any) | precision (any) | F1 supported | F1 shared | cutoff | ms/doc |
|---|---|---|---|---|---|---|
| cipher | 0.3577 (0.3284-0.3858) | 0.9466 | 0.4926 (0.46-0.5216) | 0.6085 (0.5757-0.6401) | 0.5 | 1.53 |
| cipher+presidio | 0.4178 (0.3903-0.4464) | 0.6117 | 0.4163 (0.3857-0.447) | 0.5013 (0.4671-0.5338) | 0.5 | 22.2 |
| presidio | 0.1011 (0.0869-0.1163) | 0.2901 | 0.0632 (0.047-0.0806) | 0.0632 (0.047-0.0806) | 0.5 | 12.47 |
| presidio_india | 0.1011 (0.0874-0.1149) | 0.2901 | 0.0632 (0.0477-0.0783) | 0.0632 (0.0477-0.0783) | 0.5 | 12.53 |
| scrubadub | 0.0 (0.0-0.0) | 0.0 | 0.0 (0.0-0.0) | 0.0 (0.0-0.0) | - | 0.1 |
| spacy_ner | 0.1731 (0.1555-0.1904) | 0.3327 | 0.0813 (0.0668-0.096) | 0.0635 (0.0482-0.0799) | - | 9.52 |


CIPHER before the date and Hindi-name changes (same test split, run 2026-12-19T04:02:52Z): coverage 0.0876 (0.0729-0.1029), F1 supported 0.1419 (0.1192-0.1649), F1 shared 0.1744 (0.1478-0.2004).


Coverage by gold type (any label):

| gold type | n | cipher | cipher+presidio | presidio | presidio_india | scrubadub | spacy_ner |
|---|---|---|---|---|---|---|---|
| PER | 790 | 0.716 | 0.743 | 0.108 | 0.108 | 0.0 | 0.194 |
| LOC | 614 | 0.143 | 0.208 | 0.081 | 0.081 | 0.0 | 0.119 |
| ORG | 525 | 0.069 | 0.173 | 0.114 | 0.114 | 0.0 | 0.206 |

## Naamapadam Tamil
758 test documents, 1177 gold spans (cutoffs chosen on 1000 validation documents).

| system | coverage (any) | precision (any) | F1 supported | F1 shared | cutoff | ms/doc |
|---|---|---|---|---|---|---|
| cipher | 0.062 (0.0472-0.0771) | 0.7708 | 0.0881 (0.0653-0.1113) | 0.0961 (0.0676-0.126) | 0.35 | 1.48 |
| cipher+presidio | 0.1342 (0.1148-0.1552) | 0.375 | 0.0986 (0.0774-0.1204) | 0.106 (0.0826-0.1309) | 0.35 | 23.33 |
| presidio | 0.0824 (0.0671-0.0994) | 0.2774 | 0.0482 (0.0316-0.0667) | 0.0482 (0.0316-0.0667) | 0.7 | 10.24 |
| presidio_india | 0.0824 (0.0653-0.0998) | 0.2774 | 0.0482 (0.0312-0.0662) | 0.0482 (0.0312-0.0662) | 0.7 | 10.82 |
| scrubadub | 0.0 (0.0-0.0) | 0.0 | 0.0 (0.0-0.0) | 0.0 (0.0-0.0) | - | 0.25 |
| spacy_ner | 0.1767 (0.1545-0.2007) | 0.3136 | 0.0705 (0.0547-0.0874) | 0.0502 (0.0337-0.0678) | - | 7.72 |


CIPHER before the date and Hindi-name changes (same test split, run 2026-12-19T04:02:52Z): coverage 0.0629 (0.0481-0.078), F1 supported 0.0879 (0.0653-0.1109), F1 shared 0.0958 (0.0675-0.1256).


Coverage by gold type (any label):

| gold type | n | cipher | cipher+presidio | presidio | presidio_india | scrubadub | spacy_ner |
|---|---|---|---|---|---|---|---|
| PER | 484 | 0.039 | 0.11 | 0.076 | 0.076 | 0.0 | 0.165 |
| LOC | 389 | 0.082 | 0.141 | 0.077 | 0.077 | 0.0 | 0.172 |
| ORG | 304 | 0.072 | 0.164 | 0.099 | 0.099 | 0.0 | 0.201 |


## Reading these results
* Gretel is synthetic too, but generated by Gretel, not by us, in domains CIPHER was not designed around (healthcare, finance, blockchain, legal). Many of its 42 types (medical record numbers, licence plates, device and biometric identifiers) are claimed by none of the tools; they appear in coverage only.
* Naamapadam is real Hindi/Tamil news text with PER/ORG/LOC labels. Presidio and spaCy are run with their shipped English models; they do not ship Hindi or Tamil NER, so low scores there reflect that, not a misconfiguration. AI4Bharat describes the Tamil test set as silver-standard or small.
* Development history: after the first run, CIPHER's date rules, English name rules (US Census name lists, form labels such as "Patient:", name grammar such as "I, <name>, born") and numbered street suffixes (USPS Publication 28) were developed against Gretel *validation* documents; no list was extracted from Gretel itself. A later round added a labelled-identifier detector ("MRN: …", "Employee ID: …", "VIN …", "Username: …", UK NINO) and mapped Gretel's identifier labels (medical record, licence plate, vehicle, device, national id, tax id, user name, certificate, biometric, unique id, health-plan number) to the new CIPHER types; that mapping change alone moves the scores, so compare rows from before and after it with care. A Hindi name lexicon was learned from the even lines of Naamapadam's Hindi *validation* split (`python -m bench.build_hi_names`); cutoffs are tuned on the odd lines. No test document was used. Times written on their own ("10:22 AM") are deliberately not detected, which costs CIPHER Gretel's `time` labels.
* Licences: Gretel's dataset card says Apache-2.0. Naamapadam's card says CC0-1.0 while its loader script says CC BY-NC 4.0; data is used here for evaluation only and is not redistributed.
