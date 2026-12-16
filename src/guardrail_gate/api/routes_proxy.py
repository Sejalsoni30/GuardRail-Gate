"""Reverse-proxy routes for OpenAI (/v1/chat/completions) and Anthropic (/v1/messages)."""

import json
from typing import Annotated, Any

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse

from guardrail_gate.models import Action, ScanDirection, ScanRequest
from guardrail_gate.pipeline import FailClosedError, GuardRailPipeline
from guardrail_gate.policies import TenantConfig
from guardrail_gate.proxy import (
    anthropic_payload_to_scan_request,
    apply_hardened_anthropic_messages,
    apply_hardened_openai_messages,
    extract_system_prompt_text,
    guardrail_headers,
    openai_payload_to_scan_request,
    resolve_upstream_target,
    stream_upstream_sse,
)
from guardrail_gate.security import UnsafeUpstreamURLError


def build_proxy_router(auth_dependency: Any) -> APIRouter:
    """Create OpenAI and Anthropic reverse-proxy endpoints."""
    proxy = APIRouter(dependencies=[Depends(auth_dependency)])

    @proxy.post("/v1/chat/completions")
    async def proxy_openai_chat_completions(
        request: Request,
        x_guardrail_policy: Annotated[str | None, Header(alias="X-GuardRail-Policy")] = None,
        x_guardrail_session: Annotated[str | None, Header(alias="X-GuardRail-Session")] = None,
        authorization: Annotated[str | None, Header(alias="Authorization")] = None,
    ) -> Response:
        body: dict[str, Any] = await request.json()
        pipeline: GuardRailPipeline = request.app.state.pipeline
        tenant: TenantConfig = request.state.tenant
        route = x_guardrail_policy or "default"
        policy = pipeline.policy_resolver.resolve(tenant_id=tenant.tenant_id, route=route)

        scan_req = openai_payload_to_scan_request(body, route=route, session_id=x_guardrail_session)
        try:
            verdict = pipeline.scan(scan_req, tenant_id=tenant.tenant_id)
        except FailClosedError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
            ) from exc

        fail_open = "internal.fail_open" in verdict.reason_codes
        headers = guardrail_headers(verdict, fail_open=fail_open)

        if verdict.action == Action.BLOCK:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                headers=headers,
                content={
                    "error": {
                        "message": "Request blocked by GuardRail Gate.",
                        "type": "guardrail_blocked",
                        "code": "prompt_injection_detected",
                        "request_id": verdict.request_id,
                        "reason_codes": verdict.reason_codes,
                        "risk_score": verdict.risk_score,
                    }
                },
            )

        base_msgs = (
            verdict.sanitized_messages
            if verdict.action == Action.SANITIZE and verdict.sanitized_messages is not None
            else (scan_req.messages or [])
        )
        system_ref = extract_system_prompt_text(base_msgs)
        hardened_msgs, canary = pipeline.harden_for_proxy(base_msgs, policy, verdict.request_id)
        outbound_body = apply_hardened_openai_messages(body, hardened_msgs)

        try:
            upstream_url = resolve_upstream_target(
                pipeline.settings.upstream_openai_url, policy, pipeline.settings
            )
        except UnsafeUpstreamURLError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        up_headers: dict[str, str] = {"Content-Type": "application/json"}
        if pipeline.settings.upstream_api_key:
            up_headers["Authorization"] = f"Bearer {pipeline.settings.upstream_api_key}"
        elif authorization:
            up_headers["Authorization"] = authorization

        if bool(outbound_body.get("stream", False)):
            client = httpx.AsyncClient(timeout=pipeline.settings.upstream_timeout_sec)
            stream_scanner = (
                pipeline.create_stream_scanner(
                    policy,
                    canary_token=canary,
                    system_prompt=system_ref,
                    tenant_id=tenant.tenant_id,
                    route=route,
                    request_id=verdict.request_id,
                )
                if policy.layers.output_firewall
                else None
            )

            async def _stream_gen() -> Any:
                try:
                    async for chunk in stream_upstream_sse(
                        client, upstream_url, up_headers, outbound_body, scanner=stream_scanner
                    ):
                        yield chunk
                finally:
                    await client.aclose()

            return StreamingResponse(_stream_gen(), media_type="text/event-stream", headers=headers)

        async with httpx.AsyncClient(timeout=pipeline.settings.upstream_timeout_sec) as client:
            try:
                up_resp = await client.post(upstream_url, headers=up_headers, json=outbound_body)
            except httpx.HTTPError as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Upstream request failed: {exc}",
                ) from exc

        resp_content = up_resp.content
        if policy.layers.output_firewall and up_resp.status_code == 200:
            try:
                parsed_out = up_resp.json()
                choices = parsed_out.get("choices", [])
                if choices and isinstance(choices[0], dict):
                    msg_obj = choices[0].get("message", {})
                    assistant_text = str(msg_obj.get("content") or "")
                    if assistant_text:
                        out_verdict = pipeline.scan(
                            ScanRequest(
                                text=assistant_text,
                                direction=ScanDirection.OUTBOUND,
                                route=route,
                                canary_token=canary,
                                system_prompt=system_ref,
                            ),
                            tenant_id=tenant.tenant_id,
                        )
                        if out_verdict.action == Action.BLOCK:
                            return JSONResponse(
                                status_code=status.HTTP_403_FORBIDDEN,
                                headers=headers,
                                content={
                                    "error": {
                                        "message": "Model output blocked by GuardRail Gate.",
                                        "type": "guardrail_output_blocked",
                                        "request_id": out_verdict.request_id,
                                        "reason_codes": out_verdict.reason_codes,
                                    }
                                },
                            )
                        if (
                            out_verdict.action == Action.SANITIZE
                            and out_verdict.sanitized_text is not None
                        ):
                            msg_obj["content"] = out_verdict.sanitized_text
                            resp_content = json.dumps(parsed_out).encode("utf-8")
            except ValueError:
                pass

        return Response(
            content=resp_content,
            status_code=up_resp.status_code,
            media_type=up_resp.headers.get("content-type", "application/json"),
            headers=headers,
        )

    @proxy.post("/v1/messages")
    async def proxy_anthropic_messages(
        request: Request,
        x_guardrail_policy: Annotated[str | None, Header(alias="X-GuardRail-Policy")] = None,
        x_guardrail_session: Annotated[str | None, Header(alias="X-GuardRail-Session")] = None,
        x_api_key: Annotated[str | None, Header(alias="x-api-key")] = None,
        anthropic_version: Annotated[str, Header(alias="anthropic-version")] = "2023-06-01",
    ) -> Response:
        body: dict[str, Any] = await request.json()
        pipeline: GuardRailPipeline = request.app.state.pipeline
        tenant: TenantConfig = request.state.tenant
        route = x_guardrail_policy or "default"
        policy = pipeline.policy_resolver.resolve(tenant_id=tenant.tenant_id, route=route)

        scan_req = anthropic_payload_to_scan_request(
            body, route=route, session_id=x_guardrail_session
        )
        try:
            verdict = pipeline.scan(scan_req, tenant_id=tenant.tenant_id)
        except FailClosedError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
            ) from exc

        fail_open = "internal.fail_open" in verdict.reason_codes
        headers = guardrail_headers(verdict, fail_open=fail_open)

        if verdict.action == Action.BLOCK:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                headers=headers,
                content={
                    "type": "error",
                    "error": {
                        "type": "guardrail_blocked",
                        "message": "Request blocked by GuardRail Gate.",
                        "request_id": verdict.request_id,
                        "reason_codes": verdict.reason_codes,
                    },
                },
            )

        base_msgs = (
            verdict.sanitized_messages
            if verdict.action == Action.SANITIZE and verdict.sanitized_messages is not None
            else (scan_req.messages or [])
        )
        system_ref = extract_system_prompt_text(base_msgs)
        hardened_msgs, canary = pipeline.harden_for_proxy(base_msgs, policy, verdict.request_id)
        outbound_body = apply_hardened_anthropic_messages(body, hardened_msgs)

        try:
            upstream_url = resolve_upstream_target(
                pipeline.settings.upstream_anthropic_url, policy, pipeline.settings
            )
        except UnsafeUpstreamURLError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        up_headers = {
            "Content-Type": "application/json",
            "anthropic-version": anthropic_version,
        }
        if pipeline.settings.upstream_api_key:
            up_headers["x-api-key"] = pipeline.settings.upstream_api_key
        elif x_api_key:
            up_headers["x-api-key"] = x_api_key

        async with httpx.AsyncClient(timeout=pipeline.settings.upstream_timeout_sec) as client:
            try:
                up_resp = await client.post(upstream_url, headers=up_headers, json=outbound_body)
            except httpx.HTTPError as exc:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Upstream Anthropic request failed: {exc}",
                ) from exc

        resp_content = up_resp.content
        if policy.layers.output_firewall and up_resp.status_code == 200:
            try:
                parsed_ant = up_resp.json()
                blocks = parsed_ant.get("content", [])
                text_parts = [
                    str(b.get("text", ""))
                    for b in blocks
                    if isinstance(b, dict) and b.get("type") == "text"
                ]
                joined_out = "\n".join(text_parts)
                if joined_out:
                    out_verdict = pipeline.scan(
                        ScanRequest(
                            text=joined_out,
                            direction=ScanDirection.OUTBOUND,
                            route=route,
                            canary_token=canary,
                            system_prompt=system_ref,
                        ),
                        tenant_id=tenant.tenant_id,
                    )
                    if out_verdict.action == Action.BLOCK:
                        return JSONResponse(
                            status_code=status.HTTP_403_FORBIDDEN,
                            headers=headers,
                            content={
                                "type": "error",
                                "error": {
                                    "type": "guardrail_output_blocked",
                                    "message": "Model output blocked by GuardRail Gate.",
                                    "request_id": out_verdict.request_id,
                                    "reason_codes": out_verdict.reason_codes,
                                },
                            },
                        )
                    if (
                        out_verdict.action == Action.SANITIZE
                        and out_verdict.sanitized_text is not None
                    ):
                        san_parts = out_verdict.sanitized_text.split("\n")
                        part_idx = 0
                        for blk in blocks:
                            if isinstance(blk, dict) and blk.get("type") == "text":
                                blk["text"] = (
                                    out_verdict.sanitized_text
                                    if len(text_parts) == 1
                                    else (
                                        san_parts[part_idx]
                                        if part_idx < len(san_parts)
                                        else blk.get("text", "")
                                    )
                                )
                                part_idx += 1
                        resp_content = json.dumps(parsed_ant).encode("utf-8")
            except ValueError:
                pass

        return Response(
            content=resp_content,
            status_code=up_resp.status_code,
            media_type=up_resp.headers.get("content-type", "application/json"),
            headers=headers,
        )

    return proxy
