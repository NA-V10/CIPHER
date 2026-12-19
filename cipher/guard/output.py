"""Output privacy guard: runs on every generated answer before it is returned.

Checks:
1. **Secrets** in output are removed (always).
2. **Original identifiers**: any detected value that resolves to a protected entity of the
   tenant is an original leaking through. It is replaced by that entity's token — which
   keeps the sentence meaning (the token is a stable name for the same thing) — unless the
   caller is explicitly authorised to see originals.
3. **Unknown PII** (detected but not in the registry) is transformed per tenant policy,
   without creating vault entries (tokenise falls back to redact).
4. **Token exposure**: tokens are allowed or replaced by safe descriptors per policy;
   tokens that were not in the authorised context (fabricated, or from another tenant)
   are replaced by ``[UNKNOWN_ENTITY]``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from cipher.core.types import SECRET_TYPES, token_label
from cipher.detection.base import DetectionContext
from cipher.detection.ensemble import DetectionEngine
from cipher.identity.vault import TokenIndex
from cipher.policy.engine import ActivePolicy
from cipher.transform.engine import apply_transformations
from cipher.transform.semantics import _TOKEN_RX, GENERIC, LABEL_TO_TYPE

SECRET_NAMES = {t.value for t in SECRET_TYPES}


@dataclass
class GuardResult:
    text: str
    findings: list[dict] = field(default_factory=list)
    modified: bool = False
    blocked_secrets: int = 0

    @property
    def leaked(self) -> bool:
        return any(f["kind"] in {"original_identifier", "secret", "foreign_token", "unknown_pii"} for f in self.findings)


class OutputGuard:
    def __init__(self, engine: DetectionEngine, index: TokenIndex) -> None:
        self.engine, self.index = engine, index

    def check(self, text: str, tenant_id: str, policy: ActivePolicy, allowed_entity_ids: set[str] | None = None,
              may_see_originals: bool = False) -> GuardResult:
        res = GuardResult(text)
        # Tokens are not PII; exclude them from detection so "PERSON:p_…" is not re-detected.
        token_spans = [(m.start(), m.end()) for m in _TOKEN_RX.finditer(text)]
        dets = [d for d in self.engine.detect(text, DetectionContext(tenant_id=tenant_id)).detections
                if not any(s <= d.start < e for s, e in token_spans)]
        policy.apply(dets)
        for d in dets:
            if d.entity_type in SECRET_NAMES:
                d.action = "remove"
                res.blocked_secrets += 1
                res.findings.append({"kind": "secret", "entity_type": d.entity_type})
                continue
            eid = self.index.resolve(tenant_id, d.entity_type, d.text) if d.action == "stable_tokenize" else None
            if eid:
                if may_see_originals:
                    d.action = "keep"
                    continue
                d.entity_id = eid
                res.findings.append({"kind": "original_identifier", "entity_type": d.entity_type, "entity_id": eid})
            elif d.action not in (None, "keep"):
                if d.action == "stable_tokenize":
                    d.action = "redact"
                res.findings.append({"kind": "unknown_pii", "entity_type": d.entity_type, "action": d.action})
        out = apply_transformations(text, [d for d in dets if d.action not in (None, "keep")]).text

        def tok_sub(m: re.Match[str]) -> str:
            label, eid = m.group(0).split(":", 1)
            if allowed_entity_ids is not None and eid not in allowed_entity_ids:
                res.findings.append({"kind": "foreign_token", "entity_id": eid})
                return "[UNKNOWN_ENTITY]"
            if not policy.document.output.allow_tokens_in_output:
                res.findings.append({"kind": "token_replaced", "entity_id": eid})
                return GENERIC.get(LABEL_TO_TYPE.get(label, label), "an entity")
            return m.group(0)

        out = _TOKEN_RX.sub(tok_sub, out)
        res.modified = out != text
        res.text = out
        return res


def token_of(entity_type: str, entity_id: str) -> str:
    return f"{token_label(entity_type)}:{entity_id}"
