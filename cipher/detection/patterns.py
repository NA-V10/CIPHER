"""Layer 1: pattern detection with validation and contextual keywords.

Scores here are *raw* scores; the calibrator turns them into probabilities.
A pattern that fails its checksum is either dropped or kept with a low raw score
when strong context words are present (e.g. "card number").

Fail-closed for labelled identifiers: if a value fails its checksum/format check but is
explicitly labelled as that identifier ("my Aadhaar number is ...", "PAN: ..."), it is still
emitted (``context_rescue`` score, ``checksum_failed`` attribute). A mistyped or fake ID that is
labelled as an ID is still sensitive; missing it would leak it.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from cipher.core.models import Detection
from cipher.detection import validators as v
from cipher.detection.base import DetectionContext, make, window


@dataclass(frozen=True)
class PatternRule:
    entity_type: str
    regex: re.Pattern[str]
    base: float                                  # raw score when pattern matches without validation
    validator: Callable[[str], bool] | None = None
    validated: float = 0.97                      # raw score when validator passes
    invalid: float | None = None                 # raw score when validator fails (None = drop)
    context: tuple[str, ...] = ()
    context_boost: float = 0.15
    group: int = 0                               # regex group holding the value
    context_rescue: float | None = None          # raw score when validation fails but a keyword labels it


def _rx(p: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(p, flags)


# Boundaries: not preceded/followed by word chars so we don't match inside larger tokens.
B = r"(?<![\w@.-])"
E = r"(?![\w@-])"
_MONTH_FULL = r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"
_MONTH = r"(?:" + _MONTH_FULL[3:-1] + r"|(?:Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)\.?)"
#: a year followed by these is a count, not a date: "in 2000 cases", "by 1500 euros"
_NOT_QUANTITY = (r"(?!\s*(?:%|percent\b|per\b|euros?\b|EUR\b|USD\b|dollars?\b|pounds?\b|rupees?\b|people\b|persons\b|"
                 r"cases\b|km\b|kg\b|metres?\b|meters?\b|units\b|items\b|employees\b|users\b|times\b|hours\b|minutes\b|"
                 r"words\b|copies\b|tons?\b|tonnes?\b))")
#: optional time after a date (times on their own are not treated as personal data)
_TIME = (r"(?:(?:[T ]|,?\s+(?:at\s+)?)(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d{1,9})?)?"
         r"(?:\s?[AaPp]\.?[Mm]\.?)?(?:Z|[+-]\d{2}:?\d{2})?)?")

RULES: list[PatternRule] = [
    PatternRule("EMAIL", _rx(B + r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}" + r"(?![\w-])"),
                0.97, context=("email", "e-mail", "mail", "contact", "ईमेल", "மின்னஞ்சல்")),
    PatternRule("CREDIT_CARD", _rx(B + r"(?:\d[ -]?){12,18}\d" + E), 0.2, v.luhn_valid, 0.95, 0.35,
                context=("card", "credit", "debit", "visa", "mastercard", "amex", "cc"), context_rescue=0.9),
    # Any leading digit is matched; the validator rejects 0/1 starts and bad checksums, and only a
    # labelling keyword can then rescue the value.
    PatternRule("AADHAAR", _rx(B + r"\d{4}[ -]?\d{4}[ -]?\d{4}" + E), 0.25, v.aadhaar_valid, 0.96, 0.4,
                context=("aadhaar", "aadhar", "uidai", "uid", "आधार", "ஆதார்"), context_rescue=0.95),
    PatternRule("PAN", _rx(B + r"[A-Z]{5}\d{4}[A-Z]" + E), 0.4, v.pan_valid, 0.9, None,
                context=("pan", "income tax", "permanent account", "पैन"), context_rescue=0.95),
    PatternRule("US_SSN", _rx(B + r"\d{3}-\d{2}-\d{4}" + E), 0.4, v.ssn_valid, 0.85, None,
                context=("ssn", "social security"), context_rescue=0.9),
    PatternRule("IBAN", _rx(B + r"[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?" + E), 0.3, v.iban_valid, 0.97, None,
                context=("iban", "bank"), context_rescue=0.9),
    PatternRule("IP_ADDRESS", _rx(B + r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)" + E), 0.6,
                v.ip_valid, 0.85, None, context=("ip", "address", "host", "server", "client")),
    PatternRule("IP_ADDRESS", _rx(B + r"(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}" + E), 0.5, v.ip_valid, 0.85, None,
                context=("ip", "ipv6", "host")),
    PatternRule("PHONE", _rx(B + r"(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{2,6}[\s.-]?\d{3,5}(?:[\s.-]?\d{3,4})?" + E),
                0.45, v.phone_plausible, 0.75, None,
                context=("phone", "mobile", "call", "tel", "contact", "whatsapp", "cell", "फ़ोन", "फोन", "मोबाइल", "தொலைபேசி", "கைபேசி")),
    PatternRule("URL", _rx(r"\bhttps?://[^\s<>\"')\]]+", re.I), 0.9),
    # numeric dates: 25/09/1994, 25-09-1994, 25.09.1994 (dotted: two-digit day and month, so "v1.2.2020" is not one), 2016-09-20, 2016/09/20, 2016.09.20 (one separator
    # throughout), optionally followed by a time: 1973-08-16T21:15:53.506Z, 01/08/2018 01:55 AM
    PatternRule("DATE", _rx(B + r"(?:\d{1,2}([/-])\d{1,2}\1(?:19|20)\d{2}|\d{2}\.\d{2}\.(?:19|20)\d{2}|(?:19|20)\d{2}([/.-])\d{1,2}\2\d{1,2})"
                            + _TIME + r"(?!\.\d)" + E), 0.6, v.date_plausible, 0.6, None,
                context=("born", "dob", "date of birth", "birthday", "जन्म", "பிறந்த")),
    PatternRule("DATE", _rx(r"\b\d{1,2}(?:st|nd|rd|th)?\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?,?\s+(?:19|20)\d{2}\b"
                            + _TIME), 0.6, context=("born", "dob", "birthday")),
    PatternRule("DATE", _rx(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+(?:19|20)\d{2}\b"
                            + _TIME), 0.6, context=("born", "dob", "birthday")),
    # ---- dates written in prose (all need a month name, a temporal word or a decade form) ----
    # "12-13 March 1998", "3rd of March 1998", "1 and 2 May 2000"
    PatternRule("DATE", _rx(r"\b\d{1,2}(?:st|nd|rd|th)?\s*(?:-|–|to|and|&)\s*\d{1,2}(?:st|nd|rd|th)?\s+(?:of\s+)?" + _MONTH
                            + r",?\s+(?:19|20)\d{2}\b|\b\d{1,2}(?:st|nd|rd|th)?\s+of\s+" + _MONTH + r",?\s+(?:19|20)\d{2}\b"),
                0.6),
    # "March 3-5, 1998"
    PatternRule("DATE", _rx(r"\b" + _MONTH + r"\s+\d{1,2}(?:st|nd|rd|th)?\s*(?:-|–|to|and)\s*\d{1,2}(?:st|nd|rd|th)?,?\s+(?:19|20)\d{2}\b"), 0.6),
    # "March 1998", "Sept. 2003", "March and April 1998"
    PatternRule("DATE", _rx(r"\b" + _MONTH + r"(?:\s+(?:and|to|or|-|–)\s+" + _MONTH + r")?,?\s+(?:19|20)\d{2}\b"), 0.6),
    # "on 3 June", "3rd of June", "June 3" with no year
    PatternRule("DATE", _rx(r"\b\d{1,2}(?:st|nd|rd|th)?\s+(?:of\s+)?" + _MONTH + r"\b(?!\.?,?\s*(?:19|20)\d{2})"), 0.6),
    PatternRule("DATE", _rx(r"(?<![\w.])" + _MONTH_FULL + r"\s+\d{1,2}(?:st|nd|rd|th)?\b(?![,.]?\s*(?:19|20)\d{2})(?![\d:])"), 0.6),
    # "in 1998", "since 2003", "between 1994 and 1997", "from 1998 to 2001", "early 2004", "the summer of 1999"
    PatternRule("DATE", _rx(r"(?i:\b(?:in|since|until|till|by|during|before|after|between|from|early|late|mid|around|circa|"
                            r"throughout|(?:spring|summer|autumn|fall|winter|end|beginning|start|middle)\s+of|year)\s+)"
                            r"((?:19|20)\d{2}(?:\s*(?:-|–|to|and)\s*(?:19|20)\d{2})?)\b" + _NOT_QUANTITY), 0.6, group=1),
    # "the 1990s", "1980s"
    PatternRule("DATE", _rx(r"\b(?:19|20)\d0s\b"), 0.6),
    # "in March", "since January", "by early June": a month name after a temporal word, no day or year
    PatternRule("DATE", _rx(r"(?:\b(?:in|since|until|till|by|during|early|late|mid|(?:end|beginning|start|middle)\s+of)\s+)("
                            + _MONTH_FULL + r")\b(?!\s+\d)"), 0.6, group=1),
    PatternRule("BANK_ACCOUNT", _rx(r"(?i:\b(?:a/c|acct|account)(?:\s*(?:no|number|#))?\.?\s*[:#-]?\s*)(\d{9,18})\b"), 0.85, group=1),
    PatternRule("PASSPORT", _rx(r"(?i:\bpassport(?:\s*(?:no|number|#))?\.?\s*[:#-]?\s*)([A-Z][0-9]{7})\b"), 0.9, group=1),
]


PLAUSIBILITY_ONLY = {"PHONE", "IP_ADDRESS"}


class PatternDetector:
    name = "regex"

    def __init__(self, rules: list[PatternRule] | None = None) -> None:
        self.rules = rules or RULES

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]:
        out: list[Detection] = []
        for rule in self.rules:
            for m in rule.regex.finditer(text):
                start, end = m.span(rule.group)
                value = m.group(rule.group)
                score = rule.base
                validated = None
                before, after = window(text, start, end)
                hits = [k for k in rule.context if k in before or k in after]
                rescued = False
                if rule.validator is not None:
                    validated = rule.validator(value)
                    if validated:
                        score = rule.validated
                    elif rule.context_rescue is not None and _labelled(rule.context, before, after):
                        score, rescued = rule.context_rescue, True
                    elif rule.invalid is not None:
                        score = rule.invalid
                    else:
                        continue
                if hits and not rescued:
                    score = min(0.99, score + rule.context_boost)
                # Only checksum/format validators count as "validated" (which bypasses the threshold);
                # phone and IP checks are plausibility tests.
                checksum = validated and rule.entity_type not in PLAUSIBILITY_ONLY
                d = make(rule.entity_type, start, end, text, score, self.name, validated=checksum)
                d.context_signals = [f"keyword:{h}" for h in hits]
                if rescued:
                    d.attributes["checksum_failed"] = True
                    d.context_signals.append("checksum_failed:labelled")
                if rule.entity_type == "PHONE":
                    if _looks_like_other_number(value):
                        continue
                    if value.isdigit() and not hits:
                        # an unformatted digit run with no phone context is weak evidence
                        d.confidence = d.raw_score = 0.45
                out.append(d)
        return out


def _labelled(keywords: tuple[str, ...], before: str, after: str) -> bool:
    """A keyword names the identifier as a whole word ("pan" in "PAN no", not in "company").
    Keywords in non-Latin scripts are matched as substrings."""
    for k in keywords:
        pat = rf"(?<![a-z]){re.escape(k)}(?![a-z])" if k.isascii() else re.escape(k)
        if re.search(pat, before) or re.search(pat, after):
            return True
    return False


def _looks_like_other_number(value: str) -> bool:
    ds = v.digits(value)
    # 12-digit run with Aadhaar grouping or a Luhn-valid 16-digit run is handled by other rules.
    return (len(ds) == 12 and re.fullmatch(r"\d{4}[ -]?\d{4}[ -]?\d{4}", value.strip()) is not None) or \
           (len(ds) >= 13 and v.luhn_valid(ds))
