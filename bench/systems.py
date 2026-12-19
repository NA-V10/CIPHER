"""Systems under comparison. All retrieval systems share one retriever implementation
(hashing embedder + BM25, equal weights, no reranking) except E, which is full CIPHER."""
from __future__ import annotations

import hashlib
import hmac
import os
import re

from cipher.detection.base import DetectionContext
from cipher.detection.ensemble import DetectionEngine
from cipher.detection.patterns import PatternDetector
from cipher.detection.secrets import SecretDetector
from cipher.embedding.providers import HashingEmbedder
from cipher.identity.normalize import normalize_value
from cipher.retrieval.hybrid import HybridRetriever, RetrievalFilters
from cipher.retrieval.index import ChunkEntry, TenantIndex
from cipher.retrieval.query import ResolvedQuery
from cipher.core.types import SECRET_TYPES, TOKEN_PREFIX, normalize_type

BASE_WEIGHTS = {"dense": 0.5, "bm25": 0.5, "graph": 0.0, "entity": 0.0, "metadata": 0.0}
SECRETS = {t.value for t in SECRET_TYPES}


def replace_spans(text: str, spans: list[tuple[str, int, int]], rep) -> str:
    out, cur = [], 0
    for t, s, e in sorted(spans, key=lambda x: x[1]):
        if s < cur:
            continue
        out.append(text[cur:s])
        out.append(rep(t, text[s:e]))
        cur = e
    out.append(text[cur:])
    return "".join(out)


class Detector:
    """Wraps a detection function returning (type, start, end) triples."""

    def __init__(self, name: str, fn) -> None:
        self.name, self.fn = name, fn

    def __call__(self, text: str) -> list[tuple[str, int, int]]:
        return self.fn(text)


def regex_detector() -> Detector:
    pd, sd, ctx = PatternDetector(), SecretDetector(), DetectionContext("bench")
    def fn(text):
        spans = [(d.entity_type, d.start, d.end, d.confidence) for d in pd.detect(text, ctx) + sd.detect(text, ctx)
                 if d.confidence >= 0.6]
        spans.sort(key=lambda x: (x[1], -(x[2] - x[1])))
        out, end = [], -1
        for t, s, e, _ in spans:
            if s >= end:
                out.append((t, s, e))
                end = e
        return out
    return Detector("regex_only", fn)


def cipher_detector(engine: DetectionEngine) -> Detector:
    return Detector("cipher_ensemble", lambda text: [(d.entity_type, d.start, d.end)
                                                     for d in engine.detect(text, DetectionContext("bench")).detections])


# ---------------------------------------------------------------- third-party baselines
# Each is optional: a missing package makes the factory return None and the report says "not run".
# Every tool runs with its shipped configuration; the only adaptation is mapping its label names onto
# CIPHER's types so type-strict scores are comparable. Type-agnostic coverage is reported as well.
EXTERNAL_SCORE_THRESHOLD = 0.5

_presidio_cache: dict[bool, object] = {}


def _presidio_engine(india: bool):
    if india not in _presidio_cache:
        try:
            from presidio_analyzer import AnalyzerEngine  # type: ignore
            eng = AnalyzerEngine()
            if india:
                # Presidio ships these recognizers but does not load them by default
                from presidio_analyzer.predefined_recognizers import (  # type: ignore
                    InAadhaarRecognizer, InPanRecognizer, InPassportRecognizer, InVoterRecognizer)
                for rec in (InAadhaarRecognizer, InPanRecognizer, InPassportRecognizer, InVoterRecognizer):
                    eng.registry.add_recognizer(rec())
            _presidio_cache[india] = eng
        except Exception:  # not installed, or spaCy model missing
            _presidio_cache[india] = None
    return _presidio_cache[india]


def presidio_detector(india: bool = False) -> Detector | None:
    """Microsoft Presidio AnalyzerEngine (spaCy en_core_web_lg NER + pattern recognizers)."""
    eng = _presidio_engine(india)
    if eng is None:
        return None

    def fn(text):
        return [(normalize_type(r.entity_type), r.start, r.end) for r in eng.analyze(text=text, language="en")
                if r.score >= EXTERNAL_SCORE_THRESHOLD]
    return Detector("presidio_india" if india else "presidio", fn)


_SCRUBADUB_TYPES = {"email": "EMAIL", "phone": "PHONE", "credit_card": "CREDIT_CARD", "url": "URL",
                    "social_security_number": "US_SSN", "credential": "PASSWORD", "twitter": "USERNAME",
                    "name": "PERSON", "address": "ADDRESS", "postalcode": "ADDRESS"}


def scrubadub_detector() -> Detector | None:
    """scrubadub 2.x with its default detectors (no name or address detection by default)."""
    try:
        import scrubadub  # type: ignore
        scrubber = scrubadub.Scrubber()
    except Exception:
        return None

    def fn(text):
        return [(_SCRUBADUB_TYPES.get(f.type, f.type.upper()), f.beg, f.end) for f in scrubber.iter_filth(text)]
    return Detector("scrubadub", fn)


_spacy_cache: list = []


def spacy_detector() -> Detector | None:
    """spaCy en_core_web_lg NER alone (PERSON/ORG/GPE/LOC/NORP...), the model Presidio uses for names."""
    if not _spacy_cache:
        try:
            import spacy  # type: ignore
            _spacy_cache.append(spacy.load("en_core_web_lg", disable=["parser", "lemmatizer"]))
        except Exception:
            _spacy_cache.append(None)
    nlp = _spacy_cache[0]
    if nlp is None:
        return None
    keep = {"PERSON", "ORG", "GPE", "LOC", "FAC", "NORP", "DATE"}

    def fn(text):
        return [(normalize_type({"FAC": "LOCATION", "NORP": "NRP"}.get(e.label_, e.label_)), e.start_char, e.end_char)
                for e in nlp(text).ents if e.label_ in keep]
    return Detector("spacy_ner", fn)


def external_detectors() -> list[Detector]:
    return [d for d in (presidio_detector(), presidio_detector(india=True), scrubadub_detector(), spacy_detector())
            if d is not None]


class MaskingSystem:
    """A (detector, transformation) pair indexed with the shared baseline retriever."""

    def __init__(self, name: str, detector: Detector | None, mode: str, db) -> None:
        self.name, self.detector, self.mode = name, detector, mode
        self.key = os.urandom(32)
        self.embedder = HashingEmbedder(384)
        self.retriever = HybridRetriever(db, self.embedder, BASE_WEIGHTS)
        self.index = TenantIndex(384)
        self.protected: dict[str, str] = {}

    def protect(self, text: str) -> str:
        if self.detector is None:
            return text
        spans = self.detector(text)
        if self.mode == "redact":
            return replace_spans(text, spans, lambda t, v: f"[{t}]")
        # stable tokenisation (symmetric: the same function is applied to queries)
        def tok(t, v):
            if t in SECRETS:
                return "[REMOVED]"
            h = hmac.new(self.key, f"{t}|{normalize_value(t, v)}".encode(), hashlib.sha256).hexdigest()[:8]
            return f"{t}:{TOKEN_PREFIX.get(t, 'x')}_{h}"
        return replace_spans(text, spans, tok)

    def add(self, doc_id: str, text: str) -> None:
        p = self.protect(text)
        self.protected[doc_id] = p
        self.index.add(ChunkEntry(doc_id, doc_id, 0, 0, "text", {}, p, p, "", frozenset()), self.embedder.embed([p])[0])

    def search(self, query: str, k: int) -> list[str]:
        q = self.protect(query)
        res = self.retriever.retrieve("bench", self.index, ResolvedQuery(q, q), RetrievalFilters(3), k=k, rerank=False)
        return [r.document_id for r in res.results]


class CipherSingleView:
    """System D: CIPHER protection + query-aware resolution, indexing only the protected view."""

    name = "D_cipher_semantic_masking"

    def __init__(self, container, tenant_id: str) -> None:
        self.c, self.tid = container, tenant_id
        self.embedder = HashingEmbedder(384)
        self.retriever = HybridRetriever(container.db, self.embedder, BASE_WEIGHTS)
        self.index = TenantIndex(384)
        self.protected: dict[str, str] = {}

    def add(self, doc_id: str, protected: str) -> None:
        self.protected[doc_id] = protected
        self.index.add(ChunkEntry(doc_id, doc_id, 0, 0, "text", {}, protected, protected, "", frozenset()),
                       self.embedder.embed([protected])[0])

    def search(self, query: str, k: int) -> list[str]:
        rq = self.c.query.resolver.resolve(self.tid, query, self.c.policies.active(self.tid))
        q = ResolvedQuery(rq.protected, rq.protected)
        return [r.document_id for r in self.retriever.retrieve(self.tid, self.index, q, RetrievalFilters(3), k=k,
                                                               rerank=False).results]


def strip_tokens(text: str) -> str:
    return re.sub(r"[A-Z_]+:[a-z]+_[0-9a-f]+", " ", text)
