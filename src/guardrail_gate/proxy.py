"""Reverse-proxy adapters for OpenAI /v1/chat/completions and Anthropic /v1/messages."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import httpx

from guardrail_gate.config import Settings
from guardrail_gate.models import MessageInput, ScanDirection, ScanRequest, ScanResponse, TrustLevel
from guardrail_gate.policies import PolicyProfile
from guardrail_gate.security import validate_upstream_url


def _extract_text_content(content: Any) -> str:
    """Flatten string or OpenAI/Anthropic content-block arrays into scannable text."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, dict):
                btype = block.get("type")
                if btype == "text" and isinstance(block.get("text"), str):
                    parts.append(block["text"])
                elif btype == "tool_result":
                    inner = block.get("content")
                    parts.append(_extract_text_content(inner))
                elif isinstance(block.get("content"), str):
                    parts.append(block["content"])
            elif isinstance(block, str):
                parts.append(block)
        return "\n".join(p for p in parts if p)
    return str(content) if content is not None else ""


def openai_payload_to_scan_request(
    body: dict[str, Any],
    *,
    route: str = "default",
    session_id: str | None = None,
) -> ScanRequest:
    """Convert an OpenAI /v1/chat/completions JSON body into a ScanRequest."""
    raw_messages = body.get("messages", [])
    messages: list[MessageInput] = []
    for item in raw_messages:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role", "user"))
        if role not in {"system", "user", "assistant", "tool", "developer"}:
            role = "user"
        trust_raw = item.get("trust_level")
        trust: TrustLevel | None = None
        if isinstance(trust_raw, str):
            try:
                trust = TrustLevel(trust_raw)
            except ValueError:
                trust = None
        messages.append(
            MessageInput(
                role=role,
                content=_extract_text_content(item.get("content", "")),
                trust_level=trust,
            )
        )
    if not messages:
        messages = [MessageInput(role="user", content="")]
    return ScanRequest(
        messages=messages,
        direction=ScanDirection.INBOUND,
        route=route,
        session_id=session_id,
    )


def apply_sanitized_openai_messages(
    body: dict[str, Any],
    sanitized: list[MessageInput] | None,
) -> dict[str, Any]:
    """Return a shallow-copied OpenAI request payload with sanitized message contents."""
    if not sanitized:
        return body
    updated = dict(body)
    orig_msgs = list(body.get("messages", []))
    new_msgs: list[dict[str, Any]] = []
    for idx, orig in enumerate(orig_msgs):
        if not isinstance(orig, dict):
            continue
        copy_msg = dict(orig)
        copy_msg.pop("trust_level", None)
        if idx < len(sanitized):
            copy_msg["content"] = sanitized[idx].content
        new_msgs.append(copy_msg)
    updated["messages"] = new_msgs
    return updated


def anthropic_payload_to_scan_request(
    body: dict[str, Any],
    *,
    route: str = "default",
    session_id: str | None = None,
) -> ScanRequest:
    """Convert an Anthropic /v1/messages JSON body into a ScanRequest."""
    messages: list[MessageInput] = []
    system_val = body.get("system")
    if system_val:
        messages.append(
            MessageInput(
                role="system",
                content=_extract_text_content(system_val),
                trust_level=TrustLevel.SYSTEM,
            )
        )

    for item in body.get("messages", []):
        if not isinstance(item, dict):
            continue
        role = str(item.get("role", "user"))
        if role not in {"user", "assistant"}:
            role = "user"
        raw_content = item.get("content", "")
        # Anthropic tool_result blocks arrive inside user turns and carry tool trust level.
        trust = TrustLevel.USER
        if isinstance(raw_content, list) and any(
            isinstance(b, dict) and b.get("type") == "tool_result" for b in raw_content
        ):
            trust = TrustLevel.TOOL
        messages.append(
            MessageInput(
                role=role,
                content=_extract_text_content(raw_content),
                trust_level=trust,
            )
        )

    if not messages:
        messages = [MessageInput(role="user", content="")]
    return ScanRequest(
        messages=messages,
        direction=ScanDirection.INBOUND,
        route=route,
        session_id=session_id,
    )


def apply_sanitized_anthropic_messages(
    body: dict[str, Any],
    sanitized: list[MessageInput] | None,
) -> dict[str, Any]:
    """Return a shallow-copied Anthropic request payload with sanitized user/tool contents."""
    if not sanitized:
        return body
    updated = dict(body)
    has_system = bool(body.get("system"))
    offset = 1 if has_system else 0
    orig_msgs = list(body.get("messages", []))
    new_msgs: list[dict[str, Any]] = []
    for idx, orig in enumerate(orig_msgs):
        if not isinstance(orig, dict):
            continue
        copy_msg = dict(orig)
        san_idx = idx + offset
        if san_idx < len(sanitized):
            copy_msg["content"] = sanitized[san_idx].content
        new_msgs.append(copy_msg)
    updated["messages"] = new_msgs
    return updated


def resolve_upstream_target(
    default_url: str,
    policy: PolicyProfile,
    settings: Settings,
) -> str:
    """Resolve and SSRF-validate the target upstream URL."""
    target = policy.upstream_url or default_url
    return validate_upstream_url(
        target,
        allowed_hosts=tuple(settings.allowed_upstream_hosts),
        block_private_ips=settings.block_private_upstream_ips,
    )


def guardrail_headers(verdict: ScanResponse, *, fail_open: bool = False) -> dict[str, str]:
    """Standard diagnostic headers attached to proxied responses."""
    headers = {
        "X-GuardRail-Request-Id": verdict.request_id,
        "X-GuardRail-Action": verdict.action.value,
        "X-GuardRail-Risk-Score": str(verdict.risk_score),
    }
    if fail_open:
        headers["X-GuardRail-Fail-Open"] = "true"
    return headers


async def stream_upstream_sse(
    client: httpx.AsyncClient,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
) -> AsyncIterator[bytes]:
    """Stream upstream SSE response chunks safely."""
    async with client.stream("POST", url, headers=headers, json=payload) as resp:
        resp.raise_for_status()
        async for chunk in resp.aiter_bytes():
            yield chunk
