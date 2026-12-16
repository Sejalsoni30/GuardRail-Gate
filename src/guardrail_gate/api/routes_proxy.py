"""Reverse-proxy routes for OpenAI (/v1/chat/completions) and Anthropic (/v1/messages)."""

from typing import Annotated, Any

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse

from guardrail_gate.models import Action
from guardrail_gate.pipeline import FailClosedError, GuardRailPipeline
from guardrail_gate.policies import TenantConfig
from guardrail_gate.proxy import (
    anthropic_payload_to_scan_request,
    apply_sanitized_anthropic_messages,
    apply_sanitized_openai_messages,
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

        outbound_body = (
            apply_sanitized_openai_messages(body, verdict.sanitized_messages)
            if verdict.action == Action.SANITIZE
            else body
        )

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

            async def _stream_gen() -> Any:
                try:
                    async for chunk in stream_upstream_sse(
                        client, upstream_url, up_headers, outbound_body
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

        resp_headers = dict(headers)
        return Response(
            content=up_resp.content,
            status_code=up_resp.status_code,
            media_type=up_resp.headers.get("content-type", "application/json"),
            headers=resp_headers,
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

        outbound_body = (
            apply_sanitized_anthropic_messages(body, verdict.sanitized_messages)
            if verdict.action == Action.SANITIZE
            else body
        )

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

        return Response(
            content=up_resp.content,
            status_code=up_resp.status_code,
            media_type=up_resp.headers.get("content-type", "application/json"),
            headers=headers,
        )

    return proxy
