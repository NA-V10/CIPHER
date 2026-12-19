"""Span replacement with an exact offset map.

``apply_transformations`` rewrites text right-to-left-safe (it builds the output in one
left-to-right pass) and returns an offset map so any original offset can be mapped
into the protected text and back.
"""
from __future__ import annotations

import bisect
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from cipher.core.models import Detection
from cipher.core.types import token_label

TRANSFORMER_VERSION = "1.0.0"
REMOVED_MARKER = "[REMOVED]"


@dataclass
class TransformResult:
    text: str
    offset_map: list[tuple[int, int, int, int]] = field(default_factory=list)  # (os, oe, ns, ne)
    decisions: list[dict] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def to_protected(self, orig_offset: int) -> int:
        """Map an original offset outside replaced spans into the protected text."""
        starts = [m[0] for m in self.offset_map]
        i = bisect.bisect_right(starts, orig_offset) - 1
        if i < 0:
            return orig_offset
        os_, oe, ns, ne = self.offset_map[i]
        if orig_offset < oe:
            return ns
        return ne + (orig_offset - oe)


def token_for(det: Detection) -> str:
    return f"{token_label(det.entity_type)}:{det.entity_id}"


def generalize(det: Detection) -> str:
    v, how = det.text.strip(), det.attributes.get("generalize_to")
    t = det.entity_type
    if t == "DATE":
        m = re.search(r"(?<!\d)(?:19|20)\d{2}(?!\d)", v)
        return m.group(0) if m and how in (None, "year") else "[DATE]"
    if t == "URL":
        host = urlparse(v).hostname or ""
        parts = host.split(".")
        return f"[URL:{'.'.join(parts[-2:])}]" if len(parts) >= 2 else "[URL]"
    if t == "EMAIL" and "@" in v:
        return f"[EMAIL@{v.split('@', 1)[1].lower()}]"
    if t == "PHONE":
        m = re.match(r"\s*\+(\d{1,3})", v)
        return f"[PHONE +{m.group(1)}]" if m else "[PHONE]"
    if t == "IP_ADDRESS":
        try:
            net = ipaddress.ip_network(f"{v}/24" if ":" not in v else f"{v}/48", strict=False)
            return f"[IP {net}]"
        except ValueError:
            return "[IP_ADDRESS]"
    if t == "CREDIT_CARD":
        return "[CARD ****" + re.sub(r"\D", "", v)[-4:] + "]" if how == "last4" else "[CREDIT_CARD]"
    return f"[{t}]"


def replacement(det: Detection) -> str | None:
    a = det.action
    if a == "stable_tokenize" and det.entity_id:
        return token_for(det)
    if a == "stable_tokenize":   # type not resolvable -> safe fallback
        return f"[{det.entity_type}]"
    if a == "redact":
        return f"[{det.entity_type}]"
    if a == "generalize":
        return generalize(det)
    if a == "remove":
        return REMOVED_MARKER
    return None  # keep


def apply_transformations(text: str, dets: list[Detection]) -> TransformResult:
    res = TransformResult(text="")
    out: list[str] = []
    cursor = 0
    new_len = 0
    for d in sorted(dets, key=lambda x: x.start):
        rep = replacement(d)
        res.decisions.append({"entity_type": d.entity_type, "action": d.action or "keep", "start": d.start, "end": d.end,
                              "rule": d.attributes.get("policy_rule"), "entity_id": d.entity_id,
                              "confidence": d.confidence, "methods": d.methods})
        res.counts[d.action or "keep"] = res.counts.get(d.action or "keep", 0) + 1
        if rep is None or d.start < cursor:
            continue
        out.append(text[cursor:d.start])
        new_len += d.start - cursor
        out.append(rep)
        res.offset_map.append((d.start, d.end, new_len, new_len + len(rep)))
        new_len += len(rep)
        cursor = d.end
    out.append(text[cursor:])
    res.text = "".join(out)
    return res
