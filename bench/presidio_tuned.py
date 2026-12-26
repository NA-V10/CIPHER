"""Presidio configured the way a competent user would set it up for this kind of data.

The default ``AnalyzerEngine`` (spaCy ``en_core_web_lg`` + built-in recognizers) is what most people
run first, but it is not Presidio at its best. This configuration gives Presidio the same knowledge
CIPHER's labelled-identifier detector has, using Presidio's own mechanisms:

* a transformer NER model through ``TransformersNlpEngine`` (the model is chosen on the validation
  split from ``CANDIDATE_MODELS``, never on test data), *added to* the default spaCy engine: the
  transformer engine turns spaCy's NER off, and spaCy is where Presidio's dates and NRP come from, so
  both engines run and their results are merged;
* the India recognizers Presidio ships but does not load by default;
* ``PatternRecognizer`` s for ID-like values (medical record, employee, customer, vehicle, device,
  national and tax ids, usernames, generic ids) with the *same label vocabulary* CIPHER uses
  (``cipher.detection.identifiers._LABELS``) as Presidio context words, plus the same ID prefixes;
* lenient SSN and card-number patterns that need context (Presidio's built-ins reject numbers that
  fail validity checks, which synthetic data often does);
* overlap resolution after the score cutoff (keep the higher score, then the longer span), the way
  Presidio's anonymizer resolves conflicts.

Context words boost a score by Presidio's default ``LemmaContextAwareEnhancer`` rules; patterns that
only count with context start at a low base score, so the validation-tuned cutoff decides.
"""
from __future__ import annotations

import re

from cipher.core.types import normalize_type
from cipher.detection.identifiers import _LABELS

#: Transformer NER models Presidio's documentation suggests, with their label -> Presidio entity map.
CANDIDATE_MODELS = {
    "dslim/bert-base-NER": {"PER": "PERSON", "ORG": "ORGANIZATION", "LOC": "LOCATION"},
    "obi/deid_roberta_i2b2": {"PATIENT": "PERSON", "STAFF": "PERSON", "HOSP": "ORGANIZATION",
                              "PATORG": "ORGANIZATION", "LOC": "LOCATION", "DATE": "DATE_TIME",
                              "PHONE": "PHONE_NUMBER", "EMAIL": "EMAIL_ADDRESS", "ID": "ID_NUMBER"},
    "StanfordAIMI/stanford-deidentifier-base": {"PATIENT": "PERSON", "HCW": "PERSON", "HOSPITAL": "ORGANIZATION",
                                                "VENDOR": "ORGANIZATION", "DATE": "DATE_TIME",
                                                "PHONE": "PHONE_NUMBER", "ID": "ID_NUMBER"},
}
#: Presidio entity names this config emits that CIPHER's normalize_type does not already map
_EXTRA_NAMES = {"ID_NUMBER": "ID_NUMBER", "US_DRIVER_LICENSE": "ID_NUMBER", "US_ITIN": "TAX_ID",
                "MEDICAL_LICENSE": "ID_NUMBER", "NRP": "NRP"}
_GENERIC = {"number", "numbers", "no", "id", "of", "the", "card", "plan"}

_ID_SHAPE = r"(?<![A-Za-z0-9])(?=[A-Za-z0-9-]*\d[A-Za-z0-9-]*\d)[A-Za-z0-9][A-Za-z0-9-]{3,30}(?![A-Za-z0-9])"
_PREFIXES = {"MEDICAL_RECORD": "MRN|MED|PAT", "EMPLOYEE_ID": "EMP", "CUSTOMER_ID": "CID|CUST",
             "BANK_ACCOUNT": "ACCT", "ID_NUMBER": "LIC|CERT|BIO|UID|HPBN", "VEHICLE_ID": "VIN"}


def _context_words(etype: str) -> list[str]:
    words = {w for lab in _LABELS[etype] for w in re.split(r"\W+", lab.lower()) if w}
    specific = sorted(words - _GENERIC)
    return specific or ["id"]


def _recognizers():
    from presidio_analyzer import Pattern, PatternRecognizer  # type: ignore
    from presidio_analyzer.predefined_recognizers import (  # type: ignore
        InAadhaarRecognizer, InPanRecognizer, InPassportRecognizer, InVoterRecognizer)
    recs = [InAadhaarRecognizer(), InPanRecognizer(), InPassportRecognizer(), InVoterRecognizer()]
    for etype in ("MEDICAL_RECORD", "CUSTOMER_ID", "EMPLOYEE_ID", "VEHICLE_ID", "DEVICE_ID", "NATIONAL_ID",
                  "TAX_ID", "BANK_ACCOUNT", "ID_NUMBER"):
        pats = [Pattern(f"{etype.lower()}_shape", _ID_SHAPE, 0.05)]
        if etype in _PREFIXES:
            pats.append(Pattern(f"{etype.lower()}_prefix",
                                rf"(?<![A-Za-z0-9-])(?:{_PREFIXES[etype]})-?(?=[A-Z0-9]*\d[A-Z0-9]*\d)[A-Z0-9]{{4,20}}"
                                r"(?![A-Za-z0-9])", 0.6))
        recs.append(PatternRecognizer(supported_entity=etype, patterns=pats, context=_context_words(etype)))
    recs.append(PatternRecognizer(
        supported_entity="USERNAME",
        patterns=[Pattern("username_shape", r"(?<![\w@.])(?=[\w.-]*[\d_.])[A-Za-z][\w.-]{2,30}(?![\w@])", 0.05)],
        context=["username", "user", "login", "handle", "userid", "screen"]))
    recs.append(PatternRecognizer(
        supported_entity="US_SSN",
        patterns=[Pattern("ssn_lenient", r"(?<!\d)\d{3}[- ]?\d{2}[- ]?\d{4}(?!\d)", 0.05)],
        context=["ssn", "social", "security", "sin"]))
    recs.append(PatternRecognizer(
        supported_entity="CREDIT_CARD",
        patterns=[Pattern("card_lenient", r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", 0.05)],
        context=["card", "credit", "debit", "visa", "mastercard", "amex", "cc"]))
    return recs


class TunedAnalyzer:
    """Default spaCy AnalyzerEngine (+ extra recognizers) merged with a transformer-NER AnalyzerEngine."""

    def __init__(self, model: str) -> None:
        from presidio_analyzer import AnalyzerEngine  # type: ignore
        from presidio_analyzer.nlp_engine import NerModelConfiguration, TransformersNlpEngine  # type: ignore
        mapping = dict(CANDIDATE_MODELS[model])
        ner_cfg = NerModelConfiguration(
            model_to_presidio_entity_mapping=mapping, aggregation_strategy="max", alignment_mode="expand",
            labels_to_ignore=["O", "MISC", "AGE", "PROFESSION", "OTHERPHI", "LOCATION-OTHER"])
        nlp = TransformersNlpEngine(
            models=[{"lang_code": "en", "model_name": {"spacy": "en_core_web_lg", "transformers": model}}],
            ner_model_configuration=ner_cfg)
        self.hf = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
        self.hf_entities = sorted(set(mapping.values()))
        self.base = AnalyzerEngine()
        for r in _recognizers():
            self.base.registry.add_recognizer(r)

    def analyze(self, text: str, language: str = "en"):
        return (self.base.analyze(text=text, language=language)
                + self.hf.analyze(text=text, language=language, entities=self.hf_entities))


def build_engine(model: str) -> TunedAnalyzer:
    return TunedAnalyzer(model)


def to_cipher(entity_type: str) -> str:
    return _EXTRA_NAMES.get(entity_type) or normalize_type(entity_type)


def resolve(spans: list[tuple[str, int, int, float]]) -> list[tuple[str, int, int]]:
    """Greedy overlap resolution: higher score first, then longer span."""
    kept: list[tuple[str, int, int, float]] = []
    for t, s, e, sc in sorted(spans, key=lambda x: (-x[3], -(x[2] - x[1]))):
        if all(e <= ks or s >= ke for _, ks, ke, _ in kept):
            kept.append((t, s, e, sc))
    return [(t, s, e) for t, s, e, _ in sorted(kept, key=lambda x: x[1])]


#: every type this configuration can emit, in CIPHER's names (for "supported types" scoring)
SUPPORTED_TYPES = {"PERSON", "ORGANIZATION", "LOCATION", "DATE", "EMAIL", "PHONE", "CREDIT_CARD", "IBAN",
                   "IP_ADDRESS", "URL", "US_SSN", "PASSPORT", "BANK_ACCOUNT", "AADHAAR", "PAN",
                   "MEDICAL_RECORD", "CUSTOMER_ID", "EMPLOYEE_ID", "VEHICLE_ID", "DEVICE_ID", "NATIONAL_ID",
                   "TAX_ID", "ID_NUMBER", "USERNAME"}
