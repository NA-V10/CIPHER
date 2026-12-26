"""Shared enumerations and entity-type taxonomy."""
from __future__ import annotations

from enum import Enum


class StrEnum(str, Enum):
    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value


class EntityType(StrEnum):
    PERSON = "PERSON"
    ORGANIZATION = "ORGANIZATION"
    LOCATION = "LOCATION"
    ADDRESS = "ADDRESS"
    DATE = "DATE"
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    CREDIT_CARD = "CREDIT_CARD"
    IBAN = "IBAN"
    BANK_ACCOUNT = "BANK_ACCOUNT"
    IP_ADDRESS = "IP_ADDRESS"
    URL = "URL"
    US_SSN = "US_SSN"
    AADHAAR = "AADHAAR"
    PAN = "PAN"
    PASSPORT = "PASSPORT"
    API_KEY = "API_KEY"
    PASSWORD = "PASSWORD"
    AUTH_TOKEN = "AUTH_TOKEN"
    PRIVATE_KEY = "PRIVATE_KEY"
    MEDICAL = "MEDICAL"
    PROJECT = "PROJECT"
    EMPLOYEE_ID = "EMPLOYEE_ID"
    CUSTOMER_ID = "CUSTOMER_ID"
    MEDICAL_RECORD = "MEDICAL_RECORD"
    VEHICLE_ID = "VEHICLE_ID"
    DEVICE_ID = "DEVICE_ID"
    NATIONAL_ID = "NATIONAL_ID"
    TAX_ID = "TAX_ID"
    ID_NUMBER = "ID_NUMBER"
    USERNAME = "USERNAME"
    NRP = "NRP"                    # nationality, ethnic group or religion
    CUSTOM = "CUSTOM"


#: Types that are secrets. These are always removed (fail-closed), never pseudonymised.
SECRET_TYPES = frozenset({EntityType.API_KEY, EntityType.PASSWORD, EntityType.AUTH_TOKEN, EntityType.PRIVATE_KEY})

#: Types that can be resolved to a stable identity across documents.
RESOLVABLE_TYPES = frozenset({
    EntityType.PERSON, EntityType.ORGANIZATION, EntityType.EMAIL, EntityType.PHONE,
    EntityType.LOCATION, EntityType.ADDRESS, EntityType.PROJECT, EntityType.EMPLOYEE_ID,
    EntityType.CUSTOMER_ID, EntityType.BANK_ACCOUNT, EntityType.IBAN, EntityType.CREDIT_CARD,
    EntityType.US_SSN, EntityType.AADHAAR, EntityType.PAN, EntityType.PASSPORT, EntityType.IP_ADDRESS,
    EntityType.CUSTOM, EntityType.MEDICAL_RECORD, EntityType.VEHICLE_ID, EntityType.DEVICE_ID,
    EntityType.NATIONAL_ID, EntityType.TAX_ID, EntityType.ID_NUMBER, EntityType.USERNAME,
})

#: Short token prefixes, e.g. ``PERSON:p_8f21``.
TOKEN_PREFIX: dict[str, str] = {
    "PERSON": "p", "ORGANIZATION": "o", "LOCATION": "l", "ADDRESS": "a", "DATE": "d",
    "EMAIL": "e", "PHONE": "ph", "CREDIT_CARD": "cc", "IBAN": "ib", "BANK_ACCOUNT": "ba",
    "IP_ADDRESS": "ip", "URL": "u", "US_SSN": "ssn", "AADHAAR": "ad", "PAN": "pan",
    "PASSPORT": "pp", "MEDICAL": "m", "PROJECT": "pr", "EMPLOYEE_ID": "emp",
    "CUSTOMER_ID": "cu", "CUSTOM": "x", "MEDICAL_RECORD": "mrn", "VEHICLE_ID": "veh", "DEVICE_ID": "dev",
    "NATIONAL_ID": "nid", "TAX_ID": "tax", "ID_NUMBER": "id", "USERNAME": "usr", "NRP": "nrp",
}

#: Display labels used in protected text (``ORG:o_124a``).
TOKEN_LABEL: dict[str, str] = {"ORGANIZATION": "ORG"}

#: Aliases from external detectors (Presidio, GLiNER, spaCy) to canonical types.
TYPE_ALIASES: dict[str, str] = {
    "PER": "PERSON", "PERSON": "PERSON", "NAME": "PERSON",
    "ORG": "ORGANIZATION", "ORGANIZATION": "ORGANIZATION", "COMPANY": "ORGANIZATION",
    "NRP": "NRP", "NORP": "NRP", "NATIONALITY": "NRP",
    "LOC": "LOCATION", "GPE": "LOCATION", "LOCATION": "LOCATION", "CITY": "LOCATION",
    "ADDRESS": "ADDRESS", "STREET_ADDRESS": "ADDRESS",
    "DATE_TIME": "DATE", "DATE": "DATE",
    "EMAIL_ADDRESS": "EMAIL", "EMAIL": "EMAIL",
    "PHONE_NUMBER": "PHONE", "PHONE": "PHONE",
    "CREDIT_CARD": "CREDIT_CARD", "IBAN_CODE": "IBAN", "IBAN": "IBAN",
    "IP_ADDRESS": "IP_ADDRESS", "URL": "URL", "US_SSN": "US_SSN",
    "IN_AADHAAR": "AADHAAR", "AADHAAR": "AADHAAR", "IN_PAN": "PAN", "PAN": "PAN",
    "US_PASSPORT": "PASSPORT", "PASSPORT": "PASSPORT",
    "US_BANK_NUMBER": "BANK_ACCOUNT", "BANK_ACCOUNT": "BANK_ACCOUNT",
    "MEDICAL_LICENSE": "MEDICAL", "MEDICAL_CONDITION": "MEDICAL", "MEDICAL": "MEDICAL",
}


def normalize_type(label: str) -> str:
    """Map a detector-specific label onto the canonical taxonomy."""
    key = label.strip().upper().replace(" ", "_").replace("-", "_")
    return TYPE_ALIASES.get(key, key)


def token_label(entity_type: str) -> str:
    return TOKEN_LABEL.get(entity_type, entity_type)


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


DEFAULT_RISK: dict[str, RiskLevel] = {
    "PERSON": RiskLevel.MEDIUM, "ORGANIZATION": RiskLevel.LOW, "LOCATION": RiskLevel.LOW,
    "ADDRESS": RiskLevel.HIGH, "DATE": RiskLevel.LOW, "EMAIL": RiskLevel.HIGH, "PHONE": RiskLevel.HIGH,
    "CREDIT_CARD": RiskLevel.CRITICAL, "IBAN": RiskLevel.CRITICAL, "BANK_ACCOUNT": RiskLevel.CRITICAL,
    "IP_ADDRESS": RiskLevel.MEDIUM, "URL": RiskLevel.LOW, "US_SSN": RiskLevel.CRITICAL,
    "AADHAAR": RiskLevel.CRITICAL, "PAN": RiskLevel.HIGH, "PASSPORT": RiskLevel.CRITICAL,
    "API_KEY": RiskLevel.CRITICAL, "PASSWORD": RiskLevel.CRITICAL, "AUTH_TOKEN": RiskLevel.CRITICAL,
    "PRIVATE_KEY": RiskLevel.CRITICAL, "MEDICAL": RiskLevel.HIGH, "PROJECT": RiskLevel.LOW,
    "EMPLOYEE_ID": RiskLevel.MEDIUM, "CUSTOMER_ID": RiskLevel.MEDIUM, "CUSTOM": RiskLevel.MEDIUM,
    "MEDICAL_RECORD": RiskLevel.HIGH, "VEHICLE_ID": RiskLevel.MEDIUM, "DEVICE_ID": RiskLevel.MEDIUM,
    "NATIONAL_ID": RiskLevel.CRITICAL, "TAX_ID": RiskLevel.CRITICAL, "ID_NUMBER": RiskLevel.MEDIUM,
    "USERNAME": RiskLevel.MEDIUM, "NRP": RiskLevel.HIGH,
}


def risk_for(entity_type: str) -> RiskLevel:
    return DEFAULT_RISK.get(entity_type, RiskLevel.MEDIUM)


class Action(StrEnum):
    STABLE_TOKENIZE = "stable_tokenize"
    REDACT = "redact"
    GENERALIZE = "generalize"
    REMOVE = "remove"
    KEEP = "keep"


class SourceType(StrEnum):
    TEXT = "text"
    MARKDOWN = "markdown"
    HTML = "html"
    JSON = "json"
    CSV = "csv"
    PDF = "pdf"
    DOCX = "docx"
    RECORD = "record"
    CHAT = "chat"
    API_PAYLOAD = "api_payload"
    QUERY = "query"
