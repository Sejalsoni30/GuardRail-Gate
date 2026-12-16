"""Common Detector contract and scan context shared across Layers 0-5."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from guardrail_gate.models import (
    DetectorResult,
    NormalizedArtifact,
    ScanDirection,
    TrustLevel,
)


@dataclass(slots=True)
class ScanContext:
    """Shared contextual state passed through the detector pipeline."""

    request_id: str
    direction: ScanDirection = ScanDirection.INBOUND
    trust_level: TrustLevel = TrustLevel.USER
    route: str = "default"
    tenant_id: str = "default"
    session_id: str | None = None
    canary_token: str | None = None
    artifact: NormalizedArtifact | None = None
    prior_scores: dict[str, float] = field(default_factory=dict)


@runtime_checkable
class Detector(Protocol):
    """Protocol implemented by every GuardRail Gate detector."""

    name: str
    layer: int

    def inspect(self, text: str, context: ScanContext) -> DetectorResult:
        """Analyze input text/context and return a standardized DetectorResult."""
        ...


class TimedExecution:
    """Helper context manager to measure sub-millisecond detector latency."""

    def __init__(self) -> None:
        self._start = time.perf_counter()
        self.elapsed_ms = 0.0

    def stop(self) -> float:
        """Compute elapsed milliseconds since creation."""
        self.elapsed_ms = (time.perf_counter() - self._start) * 1000.0
        return self.elapsed_ms
