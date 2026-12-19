"""Request/response schemas. Responses never carry original sensitive values."""
from __future__ import annotations

import base64
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SourceType = Literal["text", "markdown", "html", "json", "csv", "record", "chat", "api_payload", "docx", "pdf"]
Sensitivity = Literal["public", "internal", "confidential", "restricted"]
MAX_TEXT = 1_000_000


class InputPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str | None = Field(default=None, max_length=MAX_TEXT)
    source_type: SourceType = "text"
    payload: Any = None
    encoding: Literal["utf-8", "base64"] = "utf-8"
    metadata: dict[str, Any] = Field(default_factory=dict)
    conversation_history: list[str] = Field(default_factory=list, max_length=50)

    def resolved_payload(self) -> Any:
        if self.text is not None:
            return self.text
        if self.payload is None:
            raise ValueError("either 'text' or 'payload' is required")
        if self.encoding == "base64":
            if not isinstance(self.payload, str):
                raise ValueError("base64 payload must be a string")
            raw = base64.b64decode(self.payload, validate=True)
            if len(raw) > 25 * 1024 * 1024:
                raise ValueError("payload too large")
            return raw
        return self.payload


class DetectionOut(BaseModel):
    entity_type: str
    start: int
    end: int
    confidence: float
    detection_method: str
    methods: list[str]
    risk_level: str
    source: str
    action: str | None
    context_signals: list[str] = []
    field_path: str | None = None
    entity_id: str | None = None
    policy_rule: str | None = None
    location: dict[str, Any] = {}


class DetectRequest(InputPayload):
    sensitivity: Sensitivity = "internal"


class DetectResponse(BaseModel):
    detections: list[DetectionOut]
    language: str
    detectors: list[str]
    timings_ms: dict[str, float]


class TransformRequest(InputPayload):
    sensitivity: Sensitivity = "internal"
    role: str | None = None


class ChunkViewOut(BaseModel):
    chunk_id: str
    protected_text: str
    semantic_view: str
    entity_view: str
    entity_ids: list[str]


class TransformResponse(BaseModel):
    document_id: str
    protected_text: str
    chunks: list[ChunkViewOut]
    detections: list[DetectionOut]
    entities: list[dict[str, Any]]
    relationships: list[dict[str, Any]]
    summary: dict[str, Any]
    policy_version: int
    timings_ms: dict[str, float]


class IngestRequest(InputPayload):
    sensitivity: Sensitivity = "internal"
    access_level: int | None = Field(default=None, ge=0, le=3)
    external_ref: str | None = Field(default=None, max_length=500)


class IngestResponse(BaseModel):
    document_id: str
    chunks: int
    summary: dict[str, Any]
    policy_version: int
    injection_risk: str


class Filters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_types: list[str] | None = None
    metadata_equals: dict[str, str] = Field(default_factory=dict)
    metadata_boost: dict[str, str] = Field(default_factory=dict)


class QueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=4000)
    k: int = Field(default=5, ge=1, le=50)
    fusion: Literal["weighted", "rrf"] = "weighted"
    weights: dict[str, float] | None = None
    filters: Filters = Field(default_factory=Filters)
    generate_answer: bool = True
    include_flagged: bool = False
    conversation_history: list[str] = Field(default_factory=list, max_length=50)

    @field_validator("weights")
    @classmethod
    def _w(cls, v: dict[str, float] | None) -> dict[str, float] | None:
        if v and (set(v) - {"dense", "bm25", "graph", "entity", "metadata"} or any(x < 0 or x > 10 for x in v.values())):
            raise ValueError("weights must be among dense,bm25,graph,entity,metadata within [0,10]")
        return v


class ResolveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=1, max_length=4000)


class ReidentifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    entity_ids: list[str] = Field(min_length=1, max_length=1000)
    purpose: str = Field(min_length=3, max_length=60)
    justification: str = Field(default="", max_length=2000)
    emergency: bool = False

    @field_validator("entity_ids")
    @classmethod
    def _ids(cls, v: list[str]) -> list[str]:
        import re
        for e in v:
            if not re.fullmatch(r"[a-z]{1,4}_[0-9a-f]{8,32}", e):
                raise ValueError("malformed entity id")
        return v


class PolicyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy: dict[str, Any] | None = None
    policy_yaml: str | None = Field(default=None, max_length=200_000)
    activate: bool = True


class GuardRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=200_000)
    allowed_entity_ids: list[str] | None = None


class RotateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    purpose: Literal["tokenization", "vault"]


class ErrorOut(BaseModel):
    error: str
    message: str
    correlation_id: str
