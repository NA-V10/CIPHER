"""Per-tenant in-process retrieval index (dense + BM25 + entity postings).

Indexes only protected views. Each tenant has its own index object, so a query can
only ever score chunks of its own tenant. The index is a cache over
``protected_document_views`` and can be rebuilt from the database at any time.
"""
from __future__ import annotations

import math
import re
import threading
from collections import Counter, defaultdict
from dataclasses import dataclass, field

import numpy as np

_TOK = re.compile(r"[\w]+", re.UNICODE)
_STOP = frozenset("a an the is are was were of to in on at for with and or by as be it this that what who which "
                  "how does do did".split())


def bm25_tokens(text: str) -> list[str]:
    return [t for t in _TOK.findall(text.lower()) if t not in _STOP]


@dataclass
class ChunkEntry:
    chunk_id: str
    document_id: str
    chunk_index: int
    access_level: int
    source_type: str
    metadata: dict
    protected: str
    semantic: str
    entity_view: str
    entity_ids: frozenset[str]
    tokens: Counter = field(default_factory=Counter)
    length: int = 0
    facts: frozenset = frozenset()   # (subject_entity_id, relation) pairs parsed from the entity view


_FACT = re.compile(r"^[A-Z_]+:([a-z]+_[0-9a-f]+) ([a-z_]+)\b", re.M)


class TenantIndex:
    k1, b = 1.5, 0.75

    def __init__(self, dim: int) -> None:
        self.dim = dim
        self.entries: list[ChunkEntry] = []
        self.vectors = np.zeros((0, dim), dtype=np.float32)
        self.df: Counter = Counter()
        self.postings: dict[str, set[int]] = defaultdict(set)
        self.lock = threading.RLock()

    def add(self, entry: ChunkEntry, vector: np.ndarray) -> None:
        with self.lock:
            entry.tokens = Counter(bm25_tokens(entry.protected + "\n" + entry.semantic + "\n" + entry.entity_view))
            entry.length = sum(entry.tokens.values())
            entry.facts = frozenset((m.group(1), m.group(2)) for m in _FACT.finditer(entry.entity_view)
                                    if m.group(2) != "descriptor")
            idx = len(self.entries)
            self.entries.append(entry)
            self.vectors = np.vstack([self.vectors, vector.reshape(1, -1).astype(np.float32)])
            self.df.update(entry.tokens.keys())
            for e in entry.entity_ids:
                self.postings[e].add(idx)

    def remove_document(self, document_id: str) -> None:
        with self.lock:
            keep = [i for i, e in enumerate(self.entries) if e.document_id != document_id]
            entries, vectors = [self.entries[i] for i in keep], self.vectors[keep] if keep else np.zeros((0, self.dim), np.float32)
            self.entries, self.vectors = [], np.zeros((0, self.dim), dtype=np.float32)
            self.df, self.postings = Counter(), defaultdict(set)
            for e, v in zip(entries, vectors):
                self.add(e, v)

    @property
    def avgdl(self) -> float:
        return (sum(e.length for e in self.entries) / len(self.entries)) if self.entries else 0.0

    def bm25(self, query_tokens: list[str], candidates: list[int]) -> dict[int, float]:
        n, avg = len(self.entries), self.avgdl or 1.0
        out: dict[int, float] = {}
        for i in candidates:
            e = self.entries[i]
            s = 0.0
            for t in set(query_tokens):
                f = e.tokens.get(t, 0)
                if not f:
                    continue
                idf = math.log(1 + (n - self.df[t] + 0.5) / (self.df[t] + 0.5))
                s += idf * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * e.length / avg))
            if s > 0:
                out[i] = s
        return out

    def dense(self, qvec: np.ndarray, candidates: list[int]) -> dict[int, float]:
        if not candidates:
            return {}
        sims = self.vectors[candidates] @ qvec.astype(np.float32)
        return {i: float(s) for i, s in zip(candidates, sims) if s > 0}

    def entity(self, weighted_entities: dict[str, float], candidates: list[int],
               relations: list[str] | None = None) -> dict[int, float]:
        """Entity overlap, plus a relation bonus when the chunk states the asked-about relation
        with the query entity as its *subject* (View B: ``PERSON:p_x reports_to PERSON:p_y``)."""
        cand = set(candidates)
        out: dict[int, float] = defaultdict(float)
        for eid, w in weighted_entities.items():
            for i in self.postings.get(eid, ()):
                if i in cand:
                    out[i] += w
                    if relations and any((eid, r) in self.entries[i].facts for r in relations):
                        out[i] += w
        return dict(out)
