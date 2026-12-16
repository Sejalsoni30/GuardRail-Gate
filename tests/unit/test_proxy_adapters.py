"""Unit tests for OpenAI/Anthropic proxy message translation and SSE streaming."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx

from guardrail_gate.config import Settings
from guardrail_gate.detectors.base import ScanContext
from guardrail_gate.detectors.layer5_output import (
    OutputFirewallDetector,
    StreamChunkDecision,
    StreamingOutputScanner,
)
from guardrail_gate.models import Action, MessageInput, ScanResponse, TrustLevel
from guardrail_gate.policies import PolicyProfile
from guardrail_gate.proxy import (
    _extract_text_content,
    anthropic_payload_to_scan_request,
    apply_hardened_anthropic_messages,
    apply_hardened_openai_messages,
    apply_sanitized_anthropic_messages,
    apply_sanitized_openai_messages,
    extract_system_prompt_text,
    guardrail_headers,
    openai_payload_to_scan_request,
    resolve_upstream_target,
    stream_upstream_sse,
)


def test_content_extraction_and_openai_anthropic_translation() -> None:
    nested = [
        "raw-str",
        {"type": "text", "text": "hello"},
        {"type": "tool_result", "content": [{"type": "text", "text": "nested-tool"}]},
        {"content": "plain-block"},
    ]
    extracted = _extract_text_content(nested)
    assert "raw-str" in extracted
    assert "nested-tool" in extracted
    assert "plain-block" in extracted
    assert _extract_text_content(42) == "42"
    assert _extract_text_content(None) == ""

    oa_req = openai_payload_to_scan_request(
        {
            "messages": [
                "ignore-non-dict",
                {"role": "weird_role", "content": "hi", "trust_level": "invalid"},
            ]
        }
    )
    assert oa_req.messages is not None
    assert len(oa_req.messages) == 1
    assert oa_req.messages[0].role == "user"
    assert openai_payload_to_scan_request({"messages": []}).messages == [
        MessageInput(role="user", content="")
    ]

    orig_oa = {"messages": ["skip", {"role": "user", "content": "bad", "trust_level": "user"}]}
    assert apply_sanitized_openai_messages(orig_oa, None) is orig_oa
    san_oa = apply_sanitized_openai_messages(orig_oa, [MessageInput(role="user", content="clean")])
    assert san_oa["messages"][0] == {"role": "user", "content": "clean"}

    ant_req = anthropic_payload_to_scan_request(
        {
            "system": [{"type": "text", "text": "Be safe"}],
            "messages": [
                "skip",
                {
                    "role": "custom",
                    "content": [{"type": "tool_result", "content": "tool-output"}],
                },
            ],
        }
    )
    assert ant_req.messages is not None
    assert ant_req.messages[0].trust_level == TrustLevel.SYSTEM
    assert ant_req.messages[1].trust_level == TrustLevel.TOOL
    assert anthropic_payload_to_scan_request({"messages": []}).messages == [
        MessageInput(role="user", content="")
    ]

    orig_ant = {"system": "Sys", "messages": ["skip", {"role": "user", "content": "dirty"}]}
    assert apply_sanitized_anthropic_messages(orig_ant, None) is orig_ant
    san_ant = apply_sanitized_anthropic_messages(
        orig_ant,
        [
            MessageInput(role="system", content="Sys"),
            MessageInput(role="user", content="scrubbed"),
        ],
    )
    assert san_ant["messages"][0]["content"] == "scrubbed"

    hard_oa = apply_hardened_openai_messages(
        {"messages": ["skip", {"role": "user", "content": "q", "trust_level": "user"}]},
        [
            MessageInput(role="system", content="canary", trust_level=TrustLevel.SYSTEM),
            MessageInput(role="user", content="q", trust_level=TrustLevel.USER),
        ],
    )
    assert len(hard_oa["messages"]) == 2
    assert hard_oa["messages"][0]["role"] == "system"

    hard_ant = apply_hardened_anthropic_messages(
        {"messages": ["skip", {"role": "user", "content": "q"}]},
        [
            MessageInput(role="system", content="canary", trust_level=TrustLevel.SYSTEM),
            MessageInput(role="user", content="q", trust_level=TrustLevel.USER),
        ],
    )
    assert hard_ant["system"] == "canary"
    assert hard_ant["messages"][0]["content"] == "q"
    assert extract_system_prompt_text([MessageInput(role="user", content="hi")]) is None

    verdict = ScanResponse(
        request_id="req_1",
        action=Action.ALLOW,
        risk_score=0.1,
        confidence=0.9,
        latency_ms=1.0,
    )
    hdrs = guardrail_headers(verdict, fail_open=True)
    assert hdrs["X-GuardRail-Fail-Open"] == "true"
    assert (
        resolve_upstream_target(
            "https://api.openai.com/v1/chat/completions",
            PolicyProfile(),
            Settings(allowed_upstream_hosts=["api.openai.com"]),
        )
        == "https://api.openai.com/v1/chat/completions"
    )


async def test_stream_upstream_sse_passthrough_tail_flush_and_finalize_block() -> None:
    class _FakeResp:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = chunks

        def raise_for_status(self) -> None:
            return None

        async def aiter_bytes(self) -> AsyncIterator[bytes]:
            for ch in self._chunks:
                yield ch

    def _client_with_chunks(chunks: list[bytes]) -> httpx.AsyncClient:
        client = httpx.AsyncClient()

        @asynccontextmanager
        async def _fake_stream(*args: Any, **kwargs: Any) -> AsyncIterator[_FakeResp]:
            yield _FakeResp(chunks)

        client.stream = _fake_stream  # type: ignore[method-assign]
        return client

    # 1. Passthrough mode when scanner is None
    raw_chunks = [b"data: hello\n\n", b"data: [DONE]\n\n"]
    async with _client_with_chunks(raw_chunks) as c1:
        out1 = [
            part
            async for part in stream_upstream_sse(
                c1, "https://api.openai.com/v1/chat/completions", {}, {}, scanner=None
            )
        ]
    assert out1 == raw_chunks

    # 2. Scanner enabled: comments, empty delta metadata, malformed JSON, and trailing tail flush
    fw = OutputFirewallDetector()
    scanner_ok = StreamingOutputScanner(detector=fw, context=ScanContext(request_id="sse-ok"))
    ok_chunks = [
        b"event: message_start\n\n",
        b"data: not-json\n\n",
        b'data: {"choices":[{"index":0,"delta":{}}]}\n\n',
        b'data: {"choices":[{"index":0,"delta":{"content":"Safe final text."}}]}\n\n',
        b"data: [DONE]\n\n",
    ]
    async with _client_with_chunks(ok_chunks) as c2:
        out2 = b"".join(
            [
                part
                async for part in stream_upstream_sse(
                    c2, "https://api.openai.com/v1/chat/completions", {}, {}, scanner=scanner_ok
                )
            ]
        ).decode()
    assert "Safe final text." in out2
    assert "data: [DONE]" in out2

    # 3. Trailing holdback buffer detects split canary across chunks
    canary = "grg_canary_abcdef123456"
    scanner_leak = StreamingOutputScanner(
        detector=fw, context=ScanContext(request_id="sse-leak", canary_token=canary)
    )
    leak_chunks = [
        b'data: {"choices":[{"index":0,"delta":{"content":"grg_canary_"}}]}\n\n',
        b'data: {"choices":[{"index":0,"delta":{"content":"abcdef123456"}}]}\n\n',
        b"data: [DONE]\n\n",
    ]
    async with _client_with_chunks(leak_chunks) as c3:
        out3 = b"".join(
            [
                part
                async for part in stream_upstream_sse(
                    c3, "https://api.openai.com/v1/chat/completions", {}, {}, scanner=scanner_leak
                )
            ]
        ).decode()
    assert "guardrail_output_blocked" in out3
    assert json.dumps("guardrail_output_blocked") in out3

    # 4. Finalize block when scanner holds until [DONE]
    class _FinalizeBlockingScanner:
        def feed(self, delta: str) -> StreamChunkDecision:
            return StreamChunkDecision(emit_text=delta, blocked=False)

        def finalize(self) -> StreamChunkDecision:
            return StreamChunkDecision(
                emit_text="", blocked=True, reason_codes=["exfiltration.canary_leaked"]
            )

    fin_chunks = [
        b'data: {"choices":[{"index":0,"delta":{"content":"partial"}}]}\n\n',
        b"data: [DONE]\n\n",
    ]
    async with _client_with_chunks(fin_chunks) as c4:
        out4 = b"".join(
            [
                part
                async for part in stream_upstream_sse(
                    c4,
                    "https://api.openai.com/v1/chat/completions",
                    {},
                    {},
                    scanner=_FinalizeBlockingScanner(),  # type: ignore[arg-type]
                )
            ]
        ).decode()
    assert "guardrail_output_blocked" in out4
