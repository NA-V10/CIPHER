"""Overlap resolution and duplicate merging.

Rules, in order:
1. Identical (type, span) results from several detectors merge; their calibrated
   probabilities combine by noisy-OR and the provenance lists union.
2. Overlapping spans of the same type merge into their union.
3. A confident ADDRESS absorbs the place/name spans it contains ("Bengaluru", "MG Road" read as a
   name), so the whole address is protected as one unit instead of only its city.
4. Overlapping spans of different types: highest priority wins, where priority is
   (secret, explicitly labelled identifier, validated high-risk identifier, calibrated confidence,
   span length).
   Secrets always win and absorb the union of what they overlap (fail-closed).
"""
from __future__ import annotations

from cipher.core.models import Detection
from cipher.core.types import SECRET_TYPES
from cipher.detection.calibration import Calibrator


ADDRESS_ABSORBS = {"LOCATION", "PERSON", "ORGANIZATION", "PROJECT"}
ADDRESS_ABSORB_MIN = 0.5


def _overlap(a: Detection, b: Detection) -> bool:
    return a.start < b.end and b.start < a.end


def _merge_into(dst: Detection, src: Detection, calibrator: Calibrator, text: str) -> None:
    # combine per-method maxima so the same detector twice does not double count
    per_method: dict[str, float] = dict(dst.attributes.get("_per_method", {dst.detection_method: dst.confidence}))
    for m, p in src.attributes.get("_per_method", {src.detection_method: src.confidence}).items():
        per_method[m] = max(per_method.get(m, 0.0), p)
    dst.attributes["_per_method"] = per_method
    dst.confidence = calibrator.combine(per_method.values())
    dst.start, dst.end = min(dst.start, src.start), max(dst.end, src.end)
    dst.text = text[dst.start:dst.end]
    for m in src.methods:
        if m not in dst.methods:
            dst.methods.append(m)
    for s in src.context_signals:
        if s not in dst.context_signals:
            dst.context_signals.append(s)
    if src.field_path and not dst.field_path:
        dst.field_path = src.field_path
    if src.attributes.get("validated"):
        dst.attributes["validated"] = True


def _priority(d: Detection) -> tuple:
    # an explicit label ("National ID: 349-84-5656") outranks a shape that merely validates as another type
    return (d.entity_type in SECRET_TYPES, bool(d.attributes.get("labelled")),
            bool(d.attributes.get("validated")) and d.risk_level in {"high", "critical"}, d.confidence, d.length)


def resolve_overlaps(dets: list[Detection], calibrator: Calibrator, text: str) -> list[Detection]:
    for d in dets:
        d.attributes.setdefault("_per_method", {d.detection_method: d.confidence})
    # 1 + 2: same-type merge
    by_type: dict[str, list[Detection]] = {}
    for d in sorted(dets, key=lambda x: (x.start, -x.end)):
        group = by_type.setdefault(d.entity_type, [])
        if group and _overlap(group[-1], d):
            _merge_into(group[-1], d, calibrator, text)
        else:
            group.append(d)
    merged = [d for g in by_type.values() for d in g]
    # 3: addresses absorb the place/name fragments inside them
    addresses = [d for d in merged if d.entity_type == "ADDRESS" and d.confidence >= ADDRESS_ABSORB_MIN]
    if addresses:
        kept = []
        for d in merged:
            host = next((a for a in addresses if d is not a and d.entity_type in ADDRESS_ABSORBS
                         and a.start <= d.start and d.end <= a.end), None)
            if host is None:
                kept.append(d)
            else:
                host.attributes.setdefault("suppressed", []).append(
                    {"entity_type": d.entity_type, "method": d.detection_method, "confidence": d.confidence})
        merged = kept
    # 4: cross-type
    accepted: list[Detection] = []
    for d in sorted(merged, key=_priority, reverse=True):
        clash = [a for a in accepted if _overlap(a, d)]
        if not clash:
            accepted.append(d)
            continue
        winner = clash[0]
        if winner.entity_type in SECRET_TYPES:
            # absorb the loser's extent so no fragment of the secret context survives
            winner.start, winner.end = min(winner.start, d.start), max(winner.end, d.end)
            winner.text = text[winner.start:winner.end]
        winner.attributes.setdefault("suppressed", []).append({"entity_type": d.entity_type, "method": d.detection_method,
                                                              "confidence": d.confidence})
    for d in accepted:
        d.attributes.pop("_per_method", None)
    return sorted(accepted, key=lambda x: x.start)
