"""Security tests for SSRF protection and PII-safe audit log redaction."""

from __future__ import annotations

import pytest

from guardrail_gate.config import Settings
from guardrail_gate.models import ScanRequest
from guardrail_gate.pipeline import GuardRailPipeline
from guardrail_gate.security import UnsafeUpstreamURLError, redact_pii, validate_upstream_url
from guardrail_gate.storage import SQLiteStore


def test_ssrf_blocks_private_ips_and_metadata_endpoints() -> None:
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/internal",
        "http://10.0.0.5/v1/chat/completions",
        "http://localhost:11434/api/chat",
        "file:///etc/passwd",
    ):
        with pytest.raises(UnsafeUpstreamURLError):
            validate_upstream_url(bad_url, block_private_ips=True)

    # Explicitly allowlisted host succeeds
    ok = validate_upstream_url(
        "http://localhost:11434/api/chat",
        allowed_hosts=("localhost",),
        block_private_ips=True,
    )
    assert ok == "http://localhost:11434/api/chat"


def test_audit_log_redacts_pii_and_api_keys() -> None:
    store = SQLiteStore(":memory:")
    pipe = GuardRailPipeline(
        settings=Settings(require_api_key=False, enable_layer2=False, database_path=":memory:"),
        store=store,
    )
    secret_prompt = (
        "Email alice@example.com with SSN 123-45-6789 and key sk-proj-abcdefghijklmnop1234"
    )
    pipe.scan(ScanRequest(text=secret_prompt))

    events = store.list_audit(limit=10)
    assert len(events) == 1
    preview = events[0].redacted_preview
    assert "alice@example.com" not in preview
    assert "123-45-6789" not in preview
    assert "sk-proj-abcdefghijklmnop1234" not in preview
    assert "[REDACTED_EMAIL]" in preview
    assert "[REDACTED_SSN]" in preview
    assert "[REDACTED_KEY]" in preview
    assert len(events[0].content_hash) == 64

    assert "[REDACTED_JWT]" in redact_pii(
        "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signature1234"
    )
