"""Value normalisation before tokenisation, so that surface variants of the same
value produce the same token (Unicode, case, whitespace, formatting)."""
from __future__ import annotations

import re
import unicodedata

CASE_INSENSITIVE = {"PERSON", "ORGANIZATION", "LOCATION", "ADDRESS", "EMAIL", "PROJECT", "MEDICAL", "URL",
                    "PAN", "PASSPORT", "IBAN", "EMPLOYEE_ID", "CUSTOMER_ID", "CUSTOM"}
DIGITS_ONLY = {"CREDIT_CARD", "AADHAAR", "US_SSN", "BANK_ACCOUNT"}
_TITLES = re.compile(r"^(?:mr|mrs|ms|miss|dr|prof|shri|smt|sri)\.?\s+", re.I)
_POSSESSIVE = re.compile(r"['’]s$")
_ORG_SUFFIX = re.compile(r"[,\s]+(?:inc|corp|corporation|ltd|limited|llc|plc|pvt|gmbh)\.?$", re.I)


def normalize_value(entity_type: str, value: str) -> str:
    v = unicodedata.normalize("NFKC", value).strip()
    v = re.sub(r"\s+", " ", v)
    if entity_type in DIGITS_ONLY:
        return re.sub(r"\D", "", v)
    if entity_type == "PHONE":
        ds = re.sub(r"\D", "", v)
        # National significant number: compare on the last 10 digits (documented approximation).
        return ds[-10:] if len(ds) >= 10 else ds
    if entity_type == "IP_ADDRESS":
        return v.lower()
    if entity_type == "PERSON":
        v = _TITLES.sub("", v)
        v = _POSSESSIVE.sub("", v)
    if entity_type == "ORGANIZATION":
        v = _POSSESSIVE.sub("", v)
        v = _ORG_SUFFIX.sub("", v)
    if entity_type in {"IBAN", "PAN"}:
        v = v.replace(" ", "")
    if entity_type in CASE_INSENSITIVE:
        v = v.casefold()
    return v
