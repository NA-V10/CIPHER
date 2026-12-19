"""Layer 1 (rules): identifiers introduced by a label, or carrying an identity prefix.

    "Medical Record Number: MRN-637898"     -> MEDICAL_RECORD
    "**Customer ID:** A-296342-K"           -> CUSTOMER_ID
    "license plate L90-4677-462-28"         -> VEHICLE_ID
    "my device identifier is 427321252954408" -> DEVICE_ID
    "Account numbers B73771122830 and ACCT-4893111683" -> BANK_ACCOUNT (both)
    "MED46041578", "EMP290587", "LIC-I1207175"  (the prefix is the label)

The value must look like an identifier (letters/digits with at least two digits, or a known
national-ID shape), so "Customer: Jane" or "ID verification" never match. Labels are generic English
form vocabulary; nothing here is derived from a benchmark dataset.
"""
from __future__ import annotations

import re

from cipher.detection.base import DetectionContext, make

_LABELS: dict[str, tuple[str, ...]] = {
    "MEDICAL_RECORD": ("medical record number", "medical record no", "medical record", "mrn", "patient id",
                       "patient number", "patient no", "health record number", "chart number"),
    "CUSTOMER_ID": ("customer id", "customer number", "customer no", "customer", "client id", "client number",
                    "member id", "membership number", "membership no", "subscriber id", "account id"),
    "EMPLOYEE_ID": ("employee id", "employee number", "employee no", "employee", "staff id", "staff number",
                    "emp id", "emp no", "badge number", "badge id", "personnel number", "worker id"),
    "VEHICLE_ID": ("license plate number", "licence plate number", "license plate", "licence plate", "plate number",
                   "number plate", "vehicle registration", "registration number", "vehicle identification number",
                   "vehicle identifier", "vehicle id", "vin", "chassis number", "vehicle"),
    "DEVICE_ID": ("device identifier", "device id", "device_id", "deviceid", "device serial", "serial number",
                  "serial no", "imei", "udid", "hardware id", "device"),
    "NATIONAL_ID": ("national identification number", "national id number", "national id", "national insurance number",
                    "national insurance no", "ni number", "nino", "citizen id", "identity card number",
                    "id card number", "identity number", "id number"),
    "TAX_ID": ("taxpayer identification number", "tax identification number", "taxpayer id", "tax id", "tax number",
               "tax reference", "vat number", "itin", "ein", "tin"),
    "BANK_ACCOUNT": ("bank routing number", "routing number", "aba number", "bank account number", "bank account",
                     "account number", "account no", "acct no", "acct", "sort code"),
    "US_SSN": ("social security number", "social insurance number", "ssn", "sin"),
    "ID_NUMBER": ("health plan beneficiary number", "certificate license number", "certificate number",
                  "license number", "licence number", "license no", "licence no", "biometric identifier",
                  "biometric id", "unique identifier", "unique id", "uid", "beneficiary number", "beneficiary id",
                  "health plan id", "policy number", "policy no", "insurance id", "member number", "system id",
                  "driver id", "certificate", "id"),
}
_LABEL_TYPE = {lab: t for t, labs in _LABELS.items() for lab in labs}
_LABEL_RE = re.compile(
    r"(?<![A-Za-z])(" + "|".join(re.escape(x).replace(r"\ ", r"[\s_-]+")
                                  for x in sorted(_LABEL_TYPE, key=len, reverse=True)) + r")s?(?![A-Za-z])",
    re.I)
#: text allowed between a label and its value: punctuation, markdown and a few glue words
_GLUE = re.compile(r"(?:\s|\*\*|__|[:#=(\"'`]|-(?=\s)|\b(?:is|was|of|no|num|number|numbers|ids?|identifiers?|"
                   r"such as|like|as|code|nr|used|with|issued)\b\.?)*", re.I)
_VALUE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9]|[-/.](?=[A-Za-z0-9])){3,40}(?![A-Za-z0-9])")
#: national-ID shapes with spaces: "032 744 385", "ZZ 10 91 53 T", "ZZ 109153 T"
_SPACED = re.compile(r"\d{3}[ -]\d{2,3}[ -]\d{3,4}(?![\d-])|[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-Z](?![A-Za-z0-9])")
_LIST_GLUE = re.compile(r"\s*(?:,|&|/|\band\b|\bor\b)\s*(?:\*\*)?\s*")
#: identity prefixes that act as their own label: MRN-120277, MED46041578, EMP290587, LIC-I1207175
_PREFIX = re.compile(r"(?<![A-Za-z0-9-])(MRN|MED|PAT|EMP|CID|CUST|ACCT|LIC|CERT|BIO|UID|HPBN|VIN)"
                     r"-?(?=[A-Z0-9]*\d[A-Z0-9]*\d)[A-Z0-9]{4,20}(?![A-Za-z0-9])")
_PREFIX_TYPE = {"MRN": "MEDICAL_RECORD", "MED": "MEDICAL_RECORD", "PAT": "MEDICAL_RECORD", "EMP": "EMPLOYEE_ID",
                "CID": "CUSTOMER_ID", "CUST": "CUSTOMER_ID", "ACCT": "BANK_ACCOUNT", "VIN": "VEHICLE_ID"}
_NINO = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-D](?![A-Za-z0-9])")
#: usernames need an explicit label and either quotes or ':'/'=': "user 'connor.moran'", "username: meyer1287"
_USERNAME = re.compile(
    r"(?<![A-Za-z])(?:user(?:[\s_-]?name)?|login|handle|screen[\s_-]?name|user[\s_-]?id)"
    r"(?:\s*(?:\*\*)?\s*[:=]\s*(?:\*\*)?\s*['\"`]?|\s+['\"`])"
    r"([A-Za-z][A-Za-z0-9._-]{2,31})(?<![._-])", re.I)
#: a bare "ID" after these names a business record, not a person: "Order ID", "Transaction ID"
_BUSINESS = frozenset("""
order transaction invoice ticket request session batch product item job task build commit shipment tracking
reference ref sku part model release version event message thread trace span correlation process run report
""".split())
_WORD_BEFORE = re.compile(r"([A-Za-z]+)[\s_-]*$")
_DATEISH = re.compile(r"(?:\d{1,4}[./-]){2}\d{1,4}$")
_YEAR = re.compile(r"(?:19|20)\d{2}$")


def _id_like(v: str) -> bool:
    digits = sum(c.isdigit() for c in v)
    return digits >= 2 and len(v) >= 4 and not _DATEISH.match(v) and not _YEAR.match(v)


class LabelledIdDetector:
    name = "identifier"

    def detect(self, text: str, ctx: DetectionContext):
        out = []
        taken: list[tuple[int, int]] = []

        def add(etype: str, s: int, e: int, score: float, signal: str) -> None:
            if any(a < e and s < b for a, b in taken):
                return
            d = make(etype, s, e, text, score, self.name)
            d.context_signals = [signal]
            if signal.startswith("label:"):
                d.attributes["labelled"] = True
            out.append(d)
            taken.append((s, e))

        for m in _LABEL_RE.finditer(text):
            label = re.sub(r"[\s_-]+", " ", m.group(1).lower())
            etype = _LABEL_TYPE.get(label)
            if etype is None:
                continue
            if label == "id":
                w = _WORD_BEFORE.search(text, max(0, m.start() - 20), m.start())
                if w and w.group(1).lower() in _BUSINESS:
                    continue
            pos = _GLUE.match(text, m.end()).end()
            for n in range(5):            # a label may introduce a list of values
                v = (_SPACED.match(text, pos) if etype in ("US_SSN", "NATIONAL_ID", "TAX_ID") else None) \
                    or _VALUE.match(text, pos)
                if not v or not (_id_like(v.group()) or _SPACED.fullmatch(v.group())):
                    break
                # an explicit label outranks a bare shape ("National ID: 349-84-5656" is not an SSN)
                add(etype, v.start(), v.end(), 0.95 if n == 0 else 0.9, f"label:{label}")
                g = _LIST_GLUE.match(text, v.end())
                if not g or g.end() == v.end():
                    break
                pos = g.end()
        for m in _USERNAME.finditer(text):
            v = m.group(1)
            if v.lower() not in {"name", "id", "unknown", "none", "null", "admin", "user", "guest", "root"}:
                add("USERNAME", m.start(1), m.end(1), 0.9, "label:username")
        for m in _PREFIX.finditer(text):
            add(_PREFIX_TYPE.get(m.group(1), "ID_NUMBER"), m.start(), m.end(), 0.8, f"prefix:{m.group(1)}")
        for m in _NINO.finditer(text):
            add("NATIONAL_ID", m.start(), m.end(), 0.7, "shape:national_insurance")
        return out
