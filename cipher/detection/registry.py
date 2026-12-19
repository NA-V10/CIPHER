"""Layer 3b: tenant entity-registry lookup.

Short texts (especially queries: "What is Tovan Varadan building?") carry too little
context for rule NER. If a candidate proper noun is *already a registered entity of this
tenant*, that is strong evidence. The check is privacy-preserving: candidates are
HMAC-ed with the tenant key and looked up in one batched query against the vault's
lookup hashes. No plaintext gazetteer exists anywhere, and nothing is created.

Oracle note: whether a detection carries method ``registry`` reveals that the tenant
has seen that name. The same is learnable through /resolve; both endpoints are
authenticated, tenant-scoped, rate-limited and audited (see THREAT_MODEL.md).
"""
from __future__ import annotations

import re

from cipher.core.models import Detection
from cipher.detection import gazetteer as gz
from cipher.detection.base import DetectionContext, make
from cipher.identity.vault import TokenIndex

_CAND = re.compile(r"(?<![\w@./])[A-Z][\w'’-]*(?:[ \t][A-Z][\w'’-]*){0,3}")
_INDIC = re.compile(r"[ऀ-ॿ஀-௿]+")
TYPES = ("PERSON", "ORGANIZATION", "LOCATION", "PROJECT")
MAX_CANDIDATES = 400


def _subspans(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """All contiguous token sub-runs of a capitalised run (handles 'Who is Asha Rao' -> 'Asha Rao')."""
    toks = [(m.start() + start, m.end() + start) for m in re.finditer(r"\S+", text[start:end])]
    out = []
    for i in range(len(toks)):
        for j in range(i, len(toks)):
            s, e = toks[i][0], toks[j][1]
            # strip possessive / trailing punctuation
            while e > s and text[e - 1] in "'’s" and text[e - 2:e] in {"'s", "’s"}:
                e -= 2
            out.append((s, e))
    return out


class RegistryDetector:
    name = "registry"

    def __init__(self, index: TokenIndex) -> None:
        self.index = index

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]:
        spans: list[tuple[int, int]] = []
        for m in _CAND.finditer(text):
            spans.extend(_subspans(text, m.start(), m.end()))
        spans.extend(m.span() for m in _INDIC.finditer(text))
        spans = [(s, e) for s, e in dict.fromkeys(spans)
                 if e - s >= 2 and text[s:e].lower() not in gz.STOPWORDS and text[s:e].lower() not in ctx.allowlist]
        spans = spans[:MAX_CANDIDATES]
        cands = [(t, text[s:e]) for s, e in spans for t in TYPES]
        found = self.index.resolve_many(ctx.tenant_id, cands)
        out: list[Detection] = []
        for s, e in spans:
            for t in TYPES:
                if (t, text[s:e]) in found:
                    d = make(t, s, e, text, 0.9, self.name)
                    d.context_signals = ["tenant_registry"]
                    out.append(d)
        return out
