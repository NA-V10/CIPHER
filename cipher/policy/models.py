"""Privacy policy schema (validated with Pydantic)."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from cipher.core.types import SECRET_TYPES, Action, RiskLevel, normalize_type, risk_for

ActionName = Literal["stable_tokenize", "redact", "generalize", "remove", "keep"]
SENSITIVITY_LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}


class EntityRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: ActionName = "stable_tokenize"
    preserve_semantics: bool = False
    min_confidence: float | None = Field(default=None, ge=0, le=1)
    generalize_to: str | None = None          # e.g. "year", "domain", "country", "last4"


class ReidentificationPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    allowed_roles: list[str] = Field(default_factory=lambda: ["privacy_officer"])
    purposes: list[str] = Field(default_factory=lambda: ["legal_obligation", "data_subject_request", "fraud_investigation"])
    max_entities_per_request: int = Field(default=20, ge=1, le=1000)
    emergency_access_enabled: bool = False
    emergency_roles: list[str] = Field(default_factory=list)


class OutputPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    allow_tokens_in_output: bool = True       # protected tokens may appear in answers
    block_types: list[str] = Field(default_factory=lambda: sorted(SECRET_TYPES))
    mask_unauthorized_originals: bool = True


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = "default"
    description: str = ""
    default_action: ActionName = "stable_tokenize"
    min_confidence: float = Field(default=0.5, ge=0, le=1)
    entities: dict[str, EntityRule] = Field(default_factory=dict)
    sensitivity_overrides: dict[str, dict[str, EntityRule]] = Field(default_factory=dict)
    role_overrides: dict[str, dict[str, EntityRule]] = Field(default_factory=dict)
    reidentification: ReidentificationPolicy = Field(default_factory=ReidentificationPolicy)
    output: OutputPolicy = Field(default_factory=OutputPolicy)
    custom_recognizers: list[dict[str, Any]] = Field(default_factory=list)
    allowlist: list[str] = Field(default_factory=list)
    retention_days: int = Field(default=365, ge=1, le=3650)

    @field_validator("entities", mode="before")
    @classmethod
    def _norm_types(cls, v: dict[str, Any]) -> dict[str, Any]:
        return {normalize_type(k): r for k, r in (v or {}).items()}

    @field_validator("sensitivity_overrides")
    @classmethod
    def _known_levels(cls, v: dict[str, Any]) -> dict[str, Any]:
        unknown = set(v) - set(SENSITIVITY_LEVELS)
        if unknown:
            raise ValueError(f"unknown sensitivity level(s): {sorted(unknown)}")
        return v

    @model_validator(mode="after")
    def _invariants(self) -> "PolicyDocument":
        """Non-overridable safety invariants."""
        rule_sets = [self.entities, *self.sensitivity_overrides.values(), *self.role_overrides.values()]
        for rules in rule_sets:
            for etype, rule in rules.items():
                if etype in {t.value for t in SECRET_TYPES} and rule.action != Action.REMOVE.value:
                    raise ValueError(f"{etype} is a secret and must use action 'remove'")
                if rule.action == "keep" and risk_for(etype) == RiskLevel.CRITICAL:
                    raise ValueError(f"{etype} is critical-risk and cannot use action 'keep'")
        return self


DEFAULT_POLICY: dict[str, Any] = {
    "name": "cipher-default",
    "description": "Secure-by-default baseline: tokenise identities, redact government IDs, remove secrets.",
    "default_action": "stable_tokenize",
    "min_confidence": 0.5,
    "entities": {
        "PERSON": {"action": "stable_tokenize", "preserve_semantics": True},
        "ORGANIZATION": {"action": "stable_tokenize", "preserve_semantics": True},
        "LOCATION": {"action": "stable_tokenize", "preserve_semantics": True},
        "PROJECT": {"action": "stable_tokenize", "preserve_semantics": True},
        "EMAIL": {"action": "stable_tokenize"},
        "PHONE": {"action": "stable_tokenize"},
        "ADDRESS": {"action": "redact"},
        "DATE": {"action": "generalize", "generalize_to": "year"},
        "URL": {"action": "generalize", "generalize_to": "domain"},
        "IP_ADDRESS": {"action": "stable_tokenize"},
        "AADHAAR": {"action": "redact"},
        "US_SSN": {"action": "redact"},
        "PAN": {"action": "redact"},
        "PASSPORT": {"action": "redact"},
        "CREDIT_CARD": {"action": "redact"},
        "IBAN": {"action": "redact"},
        "BANK_ACCOUNT": {"action": "redact"},
        "MEDICAL": {"action": "redact"},
        "NRP": {"action": "redact"},
        "EMPLOYEE_ID": {"action": "stable_tokenize"},
        "CUSTOMER_ID": {"action": "stable_tokenize"},
        "MEDICAL_RECORD": {"action": "stable_tokenize"},
        "VEHICLE_ID": {"action": "stable_tokenize"},
        "DEVICE_ID": {"action": "stable_tokenize"},
        "ID_NUMBER": {"action": "stable_tokenize"},
        "USERNAME": {"action": "stable_tokenize"},
        "NATIONAL_ID": {"action": "redact"},
        "TAX_ID": {"action": "redact"},
        "API_KEY": {"action": "remove"},
        "PASSWORD": {"action": "remove"},
        "AUTH_TOKEN": {"action": "remove"},
        "PRIVATE_KEY": {"action": "remove"},
    },
    "sensitivity_overrides": {
        "restricted": {
            "PERSON": {"action": "stable_tokenize", "preserve_semantics": False},
            "LOCATION": {"action": "redact"},
            "DATE": {"action": "redact"},
        },
    },
}
