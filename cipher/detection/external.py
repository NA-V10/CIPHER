"""Optional NER integrations: Microsoft Presidio and GLiNER.

Both are imported lazily. If the package (or its NLP model) is unavailable the
detector reports ``available = False`` and the ensemble skips it; health checks
surface that state. Neither sends data off-host.
"""
from __future__ import annotations

import logging
from typing import Any

from cipher.core.models import Detection
from cipher.core.types import normalize_type
from cipher.detection.base import DetectionContext, make

log = logging.getLogger("cipher.detection")


class PresidioDetector:
    name = "presidio"

    def __init__(self, language: str = "en", entities: list[str] | None = None) -> None:
        self.language = language
        self.entities = entities
        self.available = False
        self.unavailable_reason: str | None = None
        self._engine: Any = None
        try:
            from presidio_analyzer import AnalyzerEngine  # type: ignore
            self._engine = AnalyzerEngine()
            self.available = True
        except Exception as exc:  # ImportError or missing spaCy model
            self.unavailable_reason = "not_installed" if isinstance(exc, ImportError) else "load_failed"

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]:
        if not self.available:
            return []
        results = self._engine.analyze(text=text, language=self.language, entities=self.entities)
        return [make(normalize_type(r.entity_type), r.start, r.end, text, float(r.score), self.name) for r in results]


class GlinerDetector:
    name = "gliner"
    LABELS = ["person", "organization", "location", "address", "date of birth", "medical condition",
              "bank account number", "project name"]
    LABEL_MAP = {"date of birth": "DATE", "medical condition": "MEDICAL", "bank account number": "BANK_ACCOUNT",
                 "project name": "PROJECT"}

    def __init__(self, model_name: str = "urchade/gliner_multi_pii-v1", threshold: float = 0.4) -> None:
        self.threshold = threshold
        self.available = False
        self.unavailable_reason: str | None = None
        self._model: Any = None
        try:
            from gliner import GLiNER  # type: ignore
            self._model = GLiNER.from_pretrained(model_name, local_files_only=True)
            self.available = True
        except Exception as exc:
            self.unavailable_reason = "not_installed" if isinstance(exc, ImportError) else "load_failed"

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]:
        if not self.available:
            return []
        out = []
        for ent in self._model.predict_entities(text, self.LABELS, threshold=self.threshold):
            etype = self.LABEL_MAP.get(ent["label"], normalize_type(ent["label"]))
            out.append(make(etype, ent["start"], ent["end"], text, float(ent["score"]), self.name))
        return out
