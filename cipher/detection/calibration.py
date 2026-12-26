"""Confidence calibration.

Detector raw scores are not comparable (a regex 0.9 is not a NER 0.9). Each
(method, entity_type) pair gets a Platt scaling ``p = sigmoid(a * raw + b)``. Defaults
are hand-set priors; ``fit_platt`` re-estimates them from labelled data (CIPHER-Bench
does this and reports the fitted parameters). Multiple agreeing detectors combine by
noisy-OR, which assumes conditional independence (an approximation, documented).
"""
from __future__ import annotations

import json
import math
from collections.abc import Iterable
from pathlib import Path

import numpy as np

# (a, b) per method; per (method, type) overrides take precedence.
DEFAULT_PARAMS: dict[str, tuple[float, float]] = {
    "regex": (9.0, -4.5),
    "secret": (10.0, -4.0),
    "entropy": (8.0, -4.5),
    "field_context": (9.0, -4.0),
    "ner_rules": (7.0, -3.3),
    "presidio": (6.0, -3.0),
    "gliner": (6.0, -3.0),
    "custom": (9.0, -4.5),
    "propagation": (7.0, -3.3),
    "coreference": (7.0, -3.5),
    "verifier": (8.0, -4.0),
    "registry": (8.0, -4.0),
    "address": (9.0, -4.5),
    "identifier": (8.0, -4.0),
    "demographic": (9.0, -4.5),
}


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


class Calibrator:
    def __init__(self, params: dict[str, tuple[float, float]] | None = None) -> None:
        self.params: dict[str, tuple[float, float]] = dict(DEFAULT_PARAMS)
        if params:
            self.params.update(params)

    def calibrate(self, method: str, entity_type: str, raw: float) -> float:
        a, b = self.params.get(f"{method}:{entity_type}") or self.params.get(method) or (6.0, -3.0)
        return round(_sigmoid(a * raw + b), 4)

    @staticmethod
    def combine(probabilities: Iterable[float]) -> float:
        prod = 1.0
        for p in probabilities:
            prod *= 1.0 - p
        return round(1.0 - prod, 4)

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps({k: list(v) for k, v in self.params.items()}, indent=2))

    @classmethod
    def load(cls, path: str | Path) -> "Calibrator":
        data = json.loads(Path(path).read_text())
        return cls({k: (float(v[0]), float(v[1])) for k, v in data.items()})


def fit_platt(raw_scores: list[float], labels: list[int], iters: int = 2000, lr: float = 0.5) -> tuple[float, float]:
    """Fit Platt parameters by gradient descent on log-loss (with Platt's target smoothing)."""
    x = np.asarray(raw_scores, dtype=float)
    y = np.asarray(labels, dtype=float)
    if len(x) == 0 or y.min() == y.max():
        raise ValueError("need both positive and negative examples to calibrate")
    n_pos, n_neg = y.sum(), len(y) - y.sum()
    t = np.where(y == 1, (n_pos + 1) / (n_pos + 2), 1 / (n_neg + 2))
    a, b = 1.0, 0.0
    for _ in range(iters):
        p = 1 / (1 + np.exp(-(a * x + b)))
        grad_a = float(np.mean((p - t) * x))
        grad_b = float(np.mean(p - t))
        a -= lr * grad_a * 10
        b -= lr * grad_b * 10
    return round(a, 4), round(b, 4)
