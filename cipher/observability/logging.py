"""Structured JSON logging with a PII/secret redaction filter.

Every record passes through ``RedactionFilter``, which runs the deterministic pattern
and secret detectors over the rendered message and string ``extra`` fields. NER is not
used here (too slow, and logs should not contain names in the first place); the
primary control is that CIPHER code never logs raw values.
"""
from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone

from cipher.detection.base import DetectionContext
from cipher.detection.patterns import PatternDetector
from cipher.detection.secrets import SecretDetector
from cipher.observability.context import correlation_id

_detectors = (PatternDetector(), SecretDetector())
_ctx = DetectionContext(tenant_id="__logging__")
_STD = set(vars(logging.LogRecord("", 0, "", 0, "", (), None)).keys()) | {"message", "asctime"}


def redact(text: str) -> str:
    spans = []
    for d in _detectors:
        for det in d.detect(text, _ctx):
            if det.entity_type in {"URL", "DATE"}:
                continue
            spans.append((det.start, det.end, det.entity_type))
    if not spans:
        return text
    spans.sort()
    out, cur = [], 0
    for s, e, t in spans:
        if s < cur:
            continue
        out.append(text[cur:s])
        out.append(f"[REDACTED:{t}]")
        cur = e
    out.append(text[cur:])
    return "".join(out)


class RedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            msg = str(record.msg)
        record.msg = redact(msg)
        record.args = ()
        for k, v in list(vars(record).items()):
            if k not in _STD and isinstance(v, str):
                setattr(record, k, redact(v))
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(), "level": record.levelname, "logger": record.name,
            "msg": record.getMessage(), "correlation_id": correlation_id(),
        }
        for k, v in vars(record).items():
            if k not in _STD and not k.startswith("_"):
                payload[k] = v
        if record.exc_info:
            payload["exc_type"] = record.exc_info[0].__name__ if record.exc_info[0] else None  # no traceback values
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(level)
    for h in list(root.handlers):
        if getattr(h, "_cipher", False):
            root.removeHandler(h)
    h = logging.StreamHandler(sys.stdout)
    h.setFormatter(JsonFormatter())
    h.addFilter(RedactionFilter())
    h._cipher = True  # type: ignore[attr-defined]
    root.addHandler(h)
