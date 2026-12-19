"""Layer 5: semantic verification of ambiguous detections.

The verifier only *adjusts* ambiguous PERSON/ORGANIZATION/LOCATION spans. It is
never consulted for high-risk identifiers or secrets (deterministic validators own
those), and it can never *remove* a high-risk detection: it is not a security boundary.

``LocalLLMVerifier`` talks to an Ollama-compatible endpoint and refuses any URL
whose host is not loopback, so raw text cannot be sent to an external provider.
"""
from __future__ import annotations

import ipaddress
import json
import logging
from typing import Protocol
from urllib.parse import urlparse

import httpx

from cipher.core.errors import ValidationFailed
from cipher.core.models import Detection
from cipher.detection import gazetteer as gz

log = logging.getLogger("cipher.detection")
VERIFIABLE = {"PERSON", "ORGANIZATION", "LOCATION"}


class Verifier(Protocol):
    name: str

    def verify(self, text: str, det: Detection) -> float | None:
        """Return a probability that ``det`` is correct, or None to abstain."""


def sentence_around(text: str, start: int, end: int) -> str:
    s = max(text.rfind(".", 0, start), text.rfind("\n", 0, start)) + 1
    e_candidates = [i for i in (text.find(".", end), text.find("\n", end)) if i != -1]
    e = min(e_candidates) + 1 if e_candidates else len(text)
    return text[s:e].strip()


class HeuristicVerifier:
    """Deterministic fallback: re-checks sentence-level cues the span-level NER cannot see."""

    name = "heuristic_verifier"

    def verify(self, text: str, det: Detection) -> float | None:
        sent = sentence_around(text, det.start, det.end).lower()
        surface = det.text.lower()
        if det.entity_type == "ORGANIZATION" and surface in gz.AMBIGUOUS_ORGS:
            if any(w in sent.split() for w in gz.NOT_ORG_CONTEXT if w not in {"an", "the"}):
                return 0.2
            if any(w in sent for w in ("released", "announced", "launched", "ceo", "shares", "iphone", "store", "acquired")):
                return 0.85
        if det.entity_type == "PERSON":
            if any(p in sent for p in (" he ", " she ", " his ", " her ", " him ")):
                return 0.75
        return None


def _is_loopback(url: str) -> bool:
    host = urlparse(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class LocalLLMVerifier:
    """Ollama-compatible ``/api/generate`` client, loopback only."""

    name = "slm_verifier"

    def __init__(self, url: str, model: str, client: httpx.Client | None = None, timeout: float = 5.0) -> None:
        if not _is_loopback(url):
            raise ValidationFailed("verifier endpoint must be a loopback address; raw text may not leave the host")
        self.url = url.rstrip("/")
        self.model = model
        self.client = client or httpx.Client(timeout=timeout)

    def verify(self, text: str, det: Detection) -> float | None:
        sentence = sentence_around(text, det.start, det.end)
        prompt = (
            "Answer with JSON {\"is_entity\": true|false, \"confidence\": 0..1}. "
            f"In the sentence below, is the marked span a {det.entity_type.lower()} name?\n"
            f"Sentence: {sentence}\nSpan: {det.text}"
        )
        try:
            r = self.client.post(f"{self.url}/api/generate",
                                 json={"model": self.model, "prompt": prompt, "stream": False, "format": "json"})
            r.raise_for_status()
            data = json.loads(r.json().get("response", "{}"))
            conf = float(data.get("confidence", 0.5))
            return conf if data.get("is_entity") else 1.0 - conf
        except Exception as exc:  # verifier failure must not break detection
            log.warning("verifier unavailable: %s", type(exc).__name__)
            return None


class ChainVerifier:
    name = "verifier"

    def __init__(self, verifiers: list[Verifier]) -> None:
        self.verifiers = verifiers

    def verify(self, text: str, det: Detection) -> float | None:
        for v in self.verifiers:
            res = v.verify(text, det)
            if res is not None:
                return res
        return None
