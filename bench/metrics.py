"""Metric implementations (detection, retrieval)."""
from __future__ import annotations

import math


def detection_scores(pred: list[tuple[str, int, int]], gold: list[tuple[str, int, int]]) -> dict[str, float]:
    """Span metrics. ``exact``: same type and offsets. ``overlap``: same type, any overlap.
    ``coverage``: gold span overlapped by any prediction regardless of type (privacy view)."""
    def ov(a, b):
        return a[1] < b[2] and b[1] < a[2]

    exact_tp = sum(1 for g in gold if g in pred)
    ov_tp_g = sum(1 for g in gold if any(p[0] == g[0] and ov(p, g) for p in pred))
    ov_tp_p = sum(1 for p in pred if any(p[0] == g[0] and ov(p, g) for g in gold))
    covered = sum(1 for g in gold if any(ov(p, g) for p in pred))
    covered_pred = sum(1 for p in pred if any(ov(p, g) for g in gold))
    return {"exact_tp": exact_tp, "overlap_tp_gold": ov_tp_g, "overlap_tp_pred": ov_tp_p, "covered": covered,
            "covered_pred": covered_pred,
            "n_pred": len(pred), "n_gold": len(gold)}


def aggregate_detection(rows: list[dict[str, float]]) -> dict[str, float]:
    s = {k: sum(r[k] for r in rows) for k in rows[0]} if rows else {}
    if not s or not s["n_gold"]:
        return {}
    p = s["overlap_tp_pred"] / s["n_pred"] if s["n_pred"] else 0.0
    r = s["overlap_tp_gold"] / s["n_gold"]
    pe = s["exact_tp"] / s["n_pred"] if s["n_pred"] else 0.0
    re_ = s["exact_tp"] / s["n_gold"]
    return {
        "precision": round(p, 4), "recall": round(r, 4), "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0,
        "exact_precision": round(pe, 4), "exact_recall": round(re_, 4),
        "exact_span_accuracy": round(s["exact_tp"] / s["overlap_tp_gold"], 4) if s["overlap_tp_gold"] else 0.0,
        "false_negative_rate": round(1 - r, 4), "coverage_any_type": round(s["covered"] / s["n_gold"], 4),
        # privacy view: a prediction is useful if it masks some gold PII, whatever label it carries
        "precision_any_type": round(s["covered_pred"] / s["n_pred"], 4) if s["n_pred"] else 0.0,
        "n_gold": int(s["n_gold"]), "n_pred": int(s["n_pred"]),
    }


def recall_at_k(ranked: list[str], relevant: set[str], k: int) -> float:
    return len(set(ranked[:k]) & relevant) / len(relevant) if relevant else 0.0


def mrr(ranked: list[str], relevant: set[str]) -> float:
    for i, d in enumerate(ranked, 1):
        if d in relevant:
            return 1.0 / i
    return 0.0


def ndcg_at_k(ranked: list[str], relevant: set[str], k: int = 10) -> float:
    dcg = sum(1.0 / math.log2(i + 1) for i, d in enumerate(ranked[:k], 1) if d in relevant)
    ideal = sum(1.0 / math.log2(i + 1) for i in range(1, min(len(relevant), k) + 1))
    return dcg / ideal if ideal else 0.0


def percentile(xs: list[float], p: float) -> float:
    if not xs:
        return 0.0
    s = sorted(xs)
    return round(s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))], 3)
