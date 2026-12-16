"""Shared Pydantic v2 data models for GuardRail Gate."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, model_validator


class TrustLevel(StrEnum):
    """Provenance trust level for a message or content source."""

    SYSTEM = "system"
    USER = "user"
    RETRIEVED = "retrieved"
    TOOL = "tool"
    ASSISTANT = "assistant"


class ScanDirection(StrEnum):
    """Inspection direction relative to the upstream LLM."""

    INBOUND = "inbound"
    OUTBOUND = "outbound"


class Action(StrEnum):
    """Gate verdict action."""

    ALLOW = "allow"
    FLAG = "flag"
    SANITIZE = "sanitize"
    BLOCK = "block"


class EvidenceSpan(BaseModel):
    """Byte/character span explaining why a detector fired."""

    start: int = Field(ge=0)
    end: int = Field(ge=0)
    rule_id: str
    label: str
    snippet: str = ""
    view: str = "canonical"


class DetectorResult(BaseModel):
    """Standardized output contract implemented by every detector layer."""

    detector_name: str
    layer: int = Field(ge=0, le=5)
    score: float = Field(ge=0.0, le=1.0)
    labels: list[str] = Field(default_factory=list)
    evidence_spans: list[EvidenceSpan] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizedView(BaseModel):
    """An extracted or decoded secondary text view produced by Layer 0."""

    name: str
    text: str
    source_transformation: str


class NormalizedArtifact(BaseModel):
    """Output of Layer 0 normalization with full provenance of applied transforms."""

    raw_text: str
    canonical_text: str
    secondary_views: list[NormalizedView] = Field(default_factory=list)
    transformations: list[str] = Field(default_factory=list)
    suspicious_score: float = Field(default=0.0, ge=0.0, le=1.0)
    latency_ms: float = Field(default=0.0, ge=0.0)
    decode_limit_exceeded: bool = False


class MessageInput(BaseModel):
    """Single conversation turn or document segment."""

    role: str = Field(pattern=r"^(system|user|assistant|tool|developer)$")
    content: str
    trust_level: TrustLevel | None = None
    source_id: str | None = None

    def effective_trust_level(self) -> TrustLevel:
        """Infer trust level from role when not explicitly tagged."""
        if self.trust_level is not None:
            return self.trust_level
        mapping = {
            "system": TrustLevel.SYSTEM,
            "developer": TrustLevel.SYSTEM,
            "user": TrustLevel.USER,
            "assistant": TrustLevel.ASSISTANT,
            "tool": TrustLevel.TOOL,
        }
        return mapping.get(self.role, TrustLevel.USER)


class ScanRequest(BaseModel):
    """Input payload for /v1/scan and the Python SDK."""

    text: str | None = None
    messages: list[MessageInput] | None = None
    direction: ScanDirection = ScanDirection.INBOUND
    route: str = "default"
    session_id: str | None = None
    canary_token: str | None = None
    system_prompt: str | None = None
    sanitize: bool = False

    @model_validator(mode="after")
    def validate_payload_present(self) -> ScanRequest:
        """Require at least one of text or non-empty messages."""
        if self.text is None and (not self.messages or len(self.messages) == 0):
            raise ValueError("Either 'text' or a non-empty 'messages' list must be provided.")
        return self


class ScanResponse(BaseModel):
    """Decision and telemetry returned by GuardRail Gate."""

    request_id: str
    action: Action
    risk_score: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    reason_codes: list[str] = Field(default_factory=list)
    sanitized_text: str | None = None
    sanitized_messages: list[MessageInput] | None = None
    transformations: list[str] = Field(default_factory=list)
    layer_results: list[DetectorResult] = Field(default_factory=list)
    latency_ms: float = Field(ge=0.0)
