"""Observability: Prometheus metrics, OpenTelemetry tracing, and structured JSON logging."""

from __future__ import annotations

import json
import logging
import time
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

from guardrail_gate.models import ScanResponse
from guardrail_gate.security import sanitize_log_field

# Dedicated registry avoids duplicate-metric collisions across test app instances.
METRICS_REGISTRY = CollectorRegistry(auto_describe=True)

REQUESTS_TOTAL = Counter(
    "guardrailgate_requests_total",
    "Total scan and proxy decisions by action, route, and direction.",
    labelnames=("action", "route", "direction"),
    registry=METRICS_REGISTRY,
)

REQUEST_LATENCY_SECONDS = Histogram(
    "guardrailgate_request_latency_seconds",
    "End-to-end GuardRail Gate inspection latency in seconds.",
    labelnames=("route", "direction"),
    buckets=(0.001, 0.003, 0.005, 0.01, 0.025, 0.05, 0.1, 0.15, 0.25, 0.5, 0.8, 1.5),
    registry=METRICS_REGISTRY,
)

DETECTOR_LATENCY_SECONDS = Histogram(
    "guardrailgate_detector_latency_seconds",
    "Individual detector layer execution latency in seconds.",
    labelnames=("detector", "layer"),
    buckets=(0.0005, 0.001, 0.003, 0.005, 0.01, 0.025, 0.05, 0.1, 0.3, 0.8),
    registry=METRICS_REGISTRY,
)

RULE_TRIGGERS_TOTAL = Counter(
    "guardrailgate_rule_triggers_total",
    "Counts of triggered reason codes across detectors.",
    labelnames=("reason_code",),
    registry=METRICS_REGISTRY,
)

PENDING_REVIEWS_GAUGE = Gauge(
    "guardrailgate_pending_reviews",
    "Number of flagged items currently awaiting human review.",
    registry=METRICS_REGISTRY,
)

_TRACER_INITIALIZED = False


def get_tracer() -> trace.Tracer:
    """Return configured OpenTelemetry tracer for GuardRail Gate."""
    global _TRACER_INITIALIZED
    if not _TRACER_INITIALIZED:
        provider = TracerProvider(resource=Resource.create({"service.name": "guardrail-gate"}))
        trace.set_tracer_provider(provider)
        _TRACER_INITIALIZED = True
    return trace.get_tracer("guardrail_gate")


def observe_scan(
    resp: ScanResponse,
    *,
    route: str,
    direction: str,
    pending_reviews: int | None = None,
) -> None:
    """Record Prometheus counters and latency histograms for a completed scan."""
    REQUESTS_TOTAL.labels(action=resp.action.value, route=route, direction=direction).inc()
    REQUEST_LATENCY_SECONDS.labels(route=route, direction=direction).observe(
        max(0.0, resp.latency_ms / 1000.0)
    )
    for layer_res in resp.layer_results:
        DETECTOR_LATENCY_SECONDS.labels(
            detector=layer_res.detector_name,
            layer=str(layer_res.layer),
        ).observe(max(0.0, layer_res.latency_ms / 1000.0))
    for code in resp.reason_codes:
        RULE_TRIGGERS_TOTAL.labels(reason_code=code).inc()
    if pending_reviews is not None:
        PENDING_REVIEWS_GAUGE.set(pending_reviews)


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Return Prometheus exposition payload and content-type."""
    return generate_latest(METRICS_REGISTRY), CONTENT_TYPE_LATEST


class StructuredJsonFormatter(logging.Formatter):
    """PII-safe single-line JSON log formatter."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": round(time.time(), 3),
            "level": record.levelname,
            "logger": record.name,
            "message": sanitize_log_field(record.getMessage(), max_len=500),
        }
        for attr in ("request_id", "action", "route", "latency_ms"):
            val = getattr(record, attr, None)
            if val is not None:
                payload[attr] = sanitize_log_field(str(val), max_len=120)
        return json.dumps(payload, ensure_ascii=False)


def configure_json_logging(level: str = "INFO") -> None:
    """Configure root GuardRail Gate logger to emit single-line JSON logs."""
    grg_logger = logging.getLogger("guardrail_gate")
    grg_logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not grg_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(StructuredJsonFormatter())
        grg_logger.addHandler(handler)
    else:
        for h in grg_logger.handlers:
            h.setFormatter(StructuredJsonFormatter())
