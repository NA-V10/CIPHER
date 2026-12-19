"""Secret detection. Secrets are always removed downstream (fail-closed).

Detection is intentionally aggressive: a false positive costs a removed string,
a false negative leaks a credential.
"""
from __future__ import annotations

import re

from cipher.core.models import Detection
from cipher.detection.base import DetectionContext, make
from cipher.detection.validators import char_classes, shannon_entropy

# (entity_type, regex, value group, raw score)
KNOWN: list[tuple[str, re.Pattern[str], int, float]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"), 0, 0.99),
    ("API_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0, 0.99),
    ("API_KEY", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"), 0, 0.99),
    ("API_KEY", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b"), 0, 0.99),
    ("API_KEY", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b"), 0, 0.97),
    ("API_KEY", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), 0, 0.98),
    ("API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 0, 0.98),
    ("AUTH_TOKEN", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), 0, 0.98),
    ("AUTH_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), 0, 0.98),
    ("AUTH_TOKEN", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{16,}=*)"), 1, 0.95),
    ("PASSWORD", re.compile(r"(?i)\b(?:password|passwd|pwd|passcode|pin)\b[\"']?\s*(?:[:=]|is)\s*[\"']?([^\s\"',;]{4,})"), 1, 0.96),
    ("PASSWORD", re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://[^\s:/@]+:([^\s@/]{3,})@[^\s]+"), 1, 0.97),  # creds in URLs/DSNs
    ("API_KEY", re.compile(
        r"(?i)\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|token)\b"
        r"[\"']?\s*(?:[:=]|is)\s*[\"']?([A-Za-z0-9_\-./+=]{12,})"), 1, 0.93),
]

_CANDIDATE = re.compile(r"(?<![A-Za-z0-9_/+=-])[A-Za-z0-9_/+-]{32,}={0,2}(?![A-Za-z0-9_/+=-])")
_HEXISH = re.compile(r"^[0-9a-f]+$")


class SecretDetector:
    name = "secret"

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]:
        out: list[Detection] = []
        for etype, rx, grp, score in KNOWN:
            for m in rx.finditer(text):
                s, e = m.span(grp)
                out.append(make(etype, s, e, text, score, self.name, rule=rx.pattern[:24]))
        # High-entropy fallback for unknown token formats.
        for m in _CANDIDATE.finditer(text):
            tok = m.group(0)
            if "/" in tok and tok.count("/") > 2:      # likely a path or URL piece
                continue
            ent = shannon_entropy(tok)
            classes = char_classes(tok)
            if ent >= 4.0 and classes >= 3 or (_HEXISH.match(tok) and len(tok) >= 40 and ent >= 3.5):
                out.append(make("AUTH_TOKEN", m.start(), m.end(), text, 0.7, "entropy", entropy=round(ent, 2)))
        return out
