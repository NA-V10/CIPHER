"""Layer 3a: structured-field context. A field name like ``email`` or ``password``
classifies its whole value, even when the value would not match a pattern."""
from __future__ import annotations

import re

from cipher.core.models import Detection
from cipher.detection.base import DetectionContext, make

# Ordered: first match wins. Patterns are matched against a normalised field name.
FIELD_RULES: list[tuple[re.Pattern[str], str, float]] = [
    (re.compile(r"(password|passwd|pwd|passphrase|pin_?code|^pin$)"), "PASSWORD", 0.99),
    (re.compile(r"(api_?key|secret|private_?key|access_?key|client_?secret)"), "API_KEY", 0.99),
    (re.compile(r"(token|session_?id|cookie|authorization|auth$)"), "AUTH_TOKEN", 0.97),
    (re.compile(r"(e_?mail)"), "EMAIL", 0.95),
    (re.compile(r"(phone|mobile|cell|tel$|telephone|whatsapp|fax)"), "PHONE", 0.9),
    (re.compile(r"(ssn|social_?security)"), "US_SSN", 0.95),
    (re.compile(r"(aadhaa?r|uidai)"), "AADHAAR", 0.95),
    (re.compile(r"(^pan$|pan_?(no|number|card))"), "PAN", 0.95),
    (re.compile(r"(passport)"), "PASSPORT", 0.95),
    (re.compile(r"(iban)"), "IBAN", 0.95),
    (re.compile(r"(card_?(no|num|number)|credit_?card|cc_?num)"), "CREDIT_CARD", 0.95),
    (re.compile(r"(account_?(no|num|number)|acct|bank_?account)"), "BANK_ACCOUNT", 0.92),
    (re.compile(r"(^ip$|ip_?addr|client_?ip|remote_?addr)"), "IP_ADDRESS", 0.9),
    (re.compile(r"(dob|date_?of_?birth|birth_?date|birthday)"), "DATE", 0.95),
    (re.compile(r"(address|street|addr_?line|postal|zip|pincode)"), "ADDRESS", 0.88),
    (re.compile(r"(employee_?id|emp_?id|staff_?id)"), "EMPLOYEE_ID", 0.92),
    (re.compile(r"(customer_?id|cust_?id|client_?id|member_?id)"), "CUSTOMER_ID", 0.92),
    (re.compile(r"(diagnosis|condition|medical|prescription|medication|allerg)"), "MEDICAL", 0.85),
    (re.compile(r"(company|employer|organi[sz]ation|^org$|org_?name)"), "ORGANIZATION", 0.85),
    (re.compile(r"(^city$|^country$|^state$|location|hometown)"), "LOCATION", 0.8),
    (re.compile(r"(^name$|full_?name|first_?name|last_?name|surname|given_?name|customer_?name|"
                r"patient_?name|contact_?name|user_?name|^author$|^owner$|^manager$|^sender$|^recipient$)"), "PERSON", 0.9),
]

NON_SENSITIVE_VALUES = {"", "null", "none", "n/a", "na", "-", "true", "false", "unknown"}


def _norm(name: str) -> str:
    s = re.sub(r"([a-z])([A-Z])", r"\1_\2", name)
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def classify_field(name: str) -> tuple[str, float] | None:
    n = _norm(name)
    for rx, etype, score in FIELD_RULES:
        if rx.search(n):
            return etype, score
    return None


class StructuredFieldDetector:
    name = "field_context"

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]:
        doc = ctx.document
        if doc is None:
            return []
        out: list[Detection] = []
        for seg in doc.segments:
            if not seg.field_name:
                continue
            hit = classify_field(seg.field_name)
            if not hit:
                continue
            value = text[seg.start:seg.end]
            if value.strip().lower() in NON_SENSITIVE_VALUES:
                continue
            etype, score = hit
            # trim whitespace so spans are exact
            s = seg.start + (len(value) - len(value.lstrip()))
            e = seg.end - (len(value) - len(value.rstrip()))
            d = make(etype, s, e, text, score, self.name, field=seg.field_name)
            d.field_path = seg.field_path
            d.context_signals = [f"field:{_norm(seg.field_name)}"]
            out.append(d)
        return out
