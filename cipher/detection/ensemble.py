"""Detection ensemble: runs every layer, calibrates, verifies, resolves overlaps."""
from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field

from cipher.core.errors import CipherError
from cipher.core.models import CanonicalDocument, Detection
from cipher.core.types import SECRET_TYPES, risk_for
from cipher.detection.address import AddressDetector
from cipher.detection.identifiers import LabelledIdDetector
from cipher.detection.base import DetectionContext, Detector, make
from cipher.detection.calibration import Calibrator
from cipher.detection.gazetteer import STOPWORDS
from cipher.detection.demographics import DemographicDetector
from cipher.detection.custom import CustomRecognizer, CustomRecognizerDetector
from cipher.detection.ner import RuleNERDetector
from cipher.detection.patterns import PatternDetector
from cipher.detection.resolver import resolve_overlaps
from cipher.detection.secrets import SecretDetector
from cipher.detection.structured import StructuredFieldDetector
from cipher.detection.verifier import VERIFIABLE, HeuristicVerifier, Verifier

log = logging.getLogger("cipher.detection")

#: Detectors whose failure must abort processing rather than produce unprotected output.
FAIL_CLOSED = {"regex", "secret", "field_context", "address", "identifier"}
SECRET_THRESHOLD = 0.3
PROPAGATE_TYPES = {"PERSON", "ORGANIZATION", "LOCATION", "PROJECT"}


def _surname_ok(w: str) -> bool:
    """A surname worth labelling on its own: capitalised, not an initial, and not an everyday word
    ("Mark Green ... the Green Party" must not spread)."""
    from cipher.detection.ner import _en_names
    w = w.rstrip(".,")
    return len(w) >= 3 and w[0].isupper() and w[1:].islower() is not False and w.lower() not in STOPWORDS \
        and w.lower() not in _en_names().common


class DetectionFailed(CipherError):
    code = "detection_failed"
    status = 500


@dataclass
class DetectionReport:
    detections: list[Detection]
    timings_ms: dict[str, float] = field(default_factory=dict)
    detectors: list[str] = field(default_factory=list)
    language: str = "und"


class DetectionEngine:
    def __init__(self, detectors: list[Detector] | None = None, calibrator: Calibrator | None = None,
                 verifier: Verifier | None = None, threshold: float = 0.5) -> None:
        self.detectors: list[Detector] = detectors or [
            PatternDetector(), SecretDetector(), StructuredFieldDetector(), AddressDetector(), LabelledIdDetector(),
            RuleNERDetector(), DemographicDetector(),
        ]
        self.calibrator = calibrator or Calibrator()
        self.verifier = verifier if verifier is not None else HeuristicVerifier()
        self.threshold = threshold

    def add_detector(self, d: Detector) -> None:
        if getattr(d, "available", True):
            self.detectors.append(d)

    def detect(self, text: str, ctx: DetectionContext, custom: list[CustomRecognizer] | None = None) -> DetectionReport:
        timings: dict[str, float] = {}
        if ctx.conversation_history:
            ctx.known_entities = {**self._history_entities(ctx), **ctx.known_entities}
        detectors = list(self.detectors)
        if custom:
            detectors.append(CustomRecognizerDetector(custom))
        raw: list[Detection] = []
        for det in detectors:
            t0 = time.perf_counter()
            try:
                found = det.detect(text, ctx)
            except Exception as exc:
                if det.name in FAIL_CLOSED:
                    raise DetectionFailed(f"detector '{det.name}' failed; refusing to emit unprotected output") from exc
                log.warning("detector %s failed: %s", det.name, type(exc).__name__)
                found = []
            timings[det.name] = round((time.perf_counter() - t0) * 1000, 3)
            raw.extend(found)

        for d in raw:
            d.raw_score = d.confidence
            d.confidence = self.calibrator.calibrate(d.detection_method, d.entity_type, d.confidence)
            d.risk_level = risk_for(d.entity_type).value

        raw = [d for d in raw if d.text.strip().lower() not in ctx.allowlist or d.entity_type in SECRET_TYPES]
        t0 = time.perf_counter()
        self._verify(text, raw)
        timings["verifier"] = round((time.perf_counter() - t0) * 1000, 3)

        resolved = resolve_overlaps(raw, self.calibrator, text)
        resolved = [d for d in resolved if self._keep(d, ctx.threshold)]
        resolved = self._propagate(text, resolved)
        doc = ctx.document
        for d in resolved:
            d.language = ctx.language
            if doc is not None and d.field_path is None:
                seg = doc.segment_at(d.start)
                if seg is not None and seg.field_path:
                    d.field_path = seg.field_path
        return DetectionReport(resolved, timings, [d.name for d in detectors], ctx.language)

    def detect_document(self, doc: CanonicalDocument, ctx: DetectionContext | None = None,
                        custom: list[CustomRecognizer] | None = None) -> DetectionReport:
        ctx = ctx or DetectionContext(tenant_id=doc.tenant_id)
        ctx.document = doc
        ctx.language = doc.language
        return self.detect(doc.text, ctx, custom)

    # --------------------------------------------------------------------------------
    def _keep(self, d: Detection, threshold: float | None = None) -> bool:
        if d.entity_type in SECRET_TYPES:
            return d.confidence >= SECRET_THRESHOLD
        if d.attributes.get("validated") and d.risk_level in {"high", "critical"}:
            return True
        return d.confidence >= (self.threshold if threshold is None else threshold)

    def _verify(self, text: str, dets: list[Detection]) -> None:
        for d in dets:
            if d.entity_type not in VERIFIABLE:
                continue
            ambiguous = d.attributes.get("ambiguous") or 0.35 <= d.confidence <= 0.8
            if not ambiguous:
                continue
            p = self.verifier.verify(text, d)
            if p is None:
                continue
            d.attributes["verifier_score"] = p
            if "verifier" not in d.methods:
                d.methods.append("verifier")
            # Bayesian-style update in log-odds space, equal weight to prior and verifier.
            import math
            prior = min(max(d.confidence, 1e-4), 1 - 1e-4)
            pv = min(max(p, 1e-4), 1 - 1e-4)
            lo = math.log(prior / (1 - prior)) + math.log(pv / (1 - pv))
            d.confidence = round(1 / (1 + math.exp(-lo)), 4)

    def _propagate(self, text: str, dets: list[Detection]) -> list[Detection]:
        """Label every occurrence of a confidently detected name the same way within a document."""
        covered = [(d.start, d.end) for d in dets]
        extra: list[Detection] = []
        seen: set[tuple[str, str]] = set()
        for d in dets:
            if d.entity_type not in PROPAGATE_TYPES or d.confidence < 0.6:
                continue
            surfaces = [d.text]
            parts = d.text.split()
            if d.entity_type == "PERSON" and len(parts) >= 2 and len(parts[0]) >= 3 and parts[0][0].isupper() \
                    and parts[0].lower() not in STOPWORDS:
                surfaces.append(parts[0])  # "Tovan Varadan ... Tovan presented": the given name alone
            if d.entity_type == "PERSON" and len(parts) >= 2 and _surname_ok(parts[-1]):
                surfaces.append(parts[-1])  # "Frank Gorely ... when Gorely was named": the surname alone
            for surface in surfaces:
                key = (d.entity_type, surface)
                if key in seen or len(surface) < 3:
                    continue
                seen.add(key)
                self._propagate_surface(text, d, surface, covered, extra)
        return sorted(dets + extra, key=lambda x: x.start)

    @staticmethod
    def _propagate_surface(text: str, d: Detection, surface: str, covered: list, extra: list) -> None:
        for m in re.finditer(r"(?<!\w)" + re.escape(surface) + r"(?!\w)", text):
            s, e = m.span()
            if any(s < ce and cs < e for cs, ce in covered):
                continue
            p = make(d.entity_type, s, e, text, d.confidence * 0.95, "propagation", source_span=[d.start, d.end])
            p.confidence = round(d.confidence * 0.95, 4)
            p.context_signals = ["document_consistency"]
            extra.append(p)
            covered.append((s, e))

    def _history_entities(self, ctx: DetectionContext) -> dict[str, str]:
        known: dict[str, str] = {}
        sub = DetectionContext(tenant_id=ctx.tenant_id)
        ner = RuleNERDetector()
        for msg in ctx.conversation_history[-20:]:
            for d in ner.detect(msg, sub):
                if self.calibrator.calibrate(d.detection_method, d.entity_type, d.confidence) >= self.threshold:
                    known[d.text.lower()] = d.entity_type
        return known
