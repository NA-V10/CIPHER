"""Embedding providers.

``HashingEmbedder`` is the default: deterministic, local, no model download. It hashes
word unigrams, bigrams and character trigrams into a signed feature vector. It captures
lexical and sub-word similarity, not deep semantics; CIPHER-Bench reports results with it.
``SentenceTransformerEmbedder`` is used when configured and installed.

Only protected views are ever embedded. Embeddings are still treated as sensitive
(they are tenant-scoped and access-controlled like the views themselves).
"""
from __future__ import annotations

import hashlib
import re
from typing import Protocol

import numpy as np

_WORD = re.compile(r"\w+", re.UNICODE)
_STOP = frozenset("a an the is are was were of to in on at for with and or by as be it this that what who "
                  "which how does do did his her their its".split())


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, texts: list[str]) -> np.ndarray: ...


class HashingEmbedder:
    def __init__(self, dim: int = 384) -> None:
        self.dim = dim
        self.name = f"hashing-v1-{dim}"

    def _h(self, feat: str) -> tuple[int, float]:
        d = hashlib.blake2b(feat.encode(), digest_size=8).digest()
        n = int.from_bytes(d, "little")
        return n % self.dim, 1.0 if (n >> 63) & 1 else -1.0

    def _vec(self, text: str) -> np.ndarray:
        v = np.zeros(self.dim, dtype=np.float32)
        words = [w for w in _WORD.findall(text.lower())]
        content = [w for w in words if w not in _STOP]
        for w in content:
            i, s = self._h("w:" + w)
            v[i] += s * 1.0
            padded = f"#{w}#"
            for k in range(len(padded) - 2):
                i, s = self._h("c:" + padded[k:k + 3])
                v[i] += s * 0.25
        for a, b in zip(content, content[1:]):
            i, s = self._h(f"b:{a} {b}")
            v[i] += s * 0.5
        n = np.linalg.norm(v)
        return v / n if n > 0 else v

    def embed(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)
        return np.vstack([self._vec(t) for t in texts])


class SentenceTransformerEmbedder:
    def __init__(self, model_name: str) -> None:
        from sentence_transformers import SentenceTransformer  # type: ignore
        self._model = SentenceTransformer(model_name)
        self.dim = int(self._model.get_sentence_embedding_dimension())
        self.name = f"st:{model_name}"

    def embed(self, texts: list[str]) -> np.ndarray:
        return np.asarray(self._model.encode(texts, normalize_embeddings=True), dtype=np.float32)


def make_embedder(provider: str, model: str, dim: int) -> Embedder:
    if provider == "sentence_transformers":
        return SentenceTransformerEmbedder(model)
    return HashingEmbedder(dim)
