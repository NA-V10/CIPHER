"""Request-scoped correlation id."""
from __future__ import annotations

import uuid
from contextvars import ContextVar

_cid: ContextVar[str | None] = ContextVar("cipher_correlation_id", default=None)


def correlation_id() -> str:
    cid = _cid.get()
    if cid is None:
        cid = uuid.uuid4().hex
        _cid.set(cid)
    return cid


def set_correlation_id(cid: str | None) -> str:
    cid = cid if cid and len(cid) <= 64 and cid.replace("-", "").isalnum() else uuid.uuid4().hex
    _cid.set(cid)
    return cid
