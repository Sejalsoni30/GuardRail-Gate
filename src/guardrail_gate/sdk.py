"""Importable Python SDK providing synchronous and asynchronous GuardRail Gate clients."""

from __future__ import annotations

from typing import Any

import httpx

from guardrail_gate.config import Settings
from guardrail_gate.models import MessageInput, ScanDirection, ScanRequest, ScanResponse
from guardrail_gate.pipeline import GuardRailPipeline


def _build_scan_request(
    text: str | None = None,
    *,
    messages: list[MessageInput] | list[dict[str, Any]] | None = None,
    direction: ScanDirection = ScanDirection.INBOUND,
    route: str = "default",
    session_id: str | None = None,
    sanitize: bool = False,
    canary_token: str | None = None,
) -> ScanRequest:
    parsed_msgs = (
        [m if isinstance(m, MessageInput) else MessageInput.model_validate(m) for m in messages]
        if messages is not None
        else None
    )
    return ScanRequest(
        text=text,
        messages=parsed_msgs,
        direction=direction,
        route=route,
        session_id=session_id,
        sanitize=sanitize,
        canary_token=canary_token,
    )


class GuardRailClient:
    """Synchronous GuardRail Gate client supporting in-process or HTTP gateway modes."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str = "grg-dev-key",
        timeout: float = 10.0,
        settings: Settings | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/") if base_url else None
        self.api_key = api_key
        self._http: httpx.Client | None = None
        self._pipeline: GuardRailPipeline | None = None
        if self.base_url is not None:
            self._http = httpx.Client(
                base_url=self.base_url,
                headers={"X-API-Key": api_key},
                timeout=timeout,
            )
        else:
            self._pipeline = GuardRailPipeline(settings=settings or Settings(require_api_key=False))

    def scan(
        self,
        text: str | None = None,
        *,
        messages: list[MessageInput] | list[dict[str, Any]] | None = None,
        direction: ScanDirection = ScanDirection.INBOUND,
        route: str = "default",
        session_id: str | None = None,
        sanitize: bool = False,
        canary_token: str | None = None,
    ) -> ScanResponse:
        """Scan text or multi-turn messages and return a typed ScanResponse."""
        req = _build_scan_request(
            text=text,
            messages=messages,
            direction=direction,
            route=route,
            session_id=session_id,
            sanitize=sanitize,
            canary_token=canary_token,
        )
        if self._http is not None:
            resp = self._http.post("/v1/scan", json=req.model_dump(mode="json"))
            resp.raise_for_status()
            return ScanResponse.model_validate(resp.json())
        if self._pipeline is None:
            raise RuntimeError("Local GuardRailPipeline is not initialized.")
        return self._pipeline.scan(req)

    def close(self) -> None:
        if self._http is not None:
            self._http.close()

    def __enter__(self) -> GuardRailClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class AsyncGuardRailClient:
    """Asynchronous GuardRail Gate client supporting in-process or HTTP gateway modes."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str = "grg-dev-key",
        timeout: float = 10.0,
        settings: Settings | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/") if base_url else None
        self.api_key = api_key
        self._http: httpx.AsyncClient | None = None
        self._pipeline: GuardRailPipeline | None = None
        if self.base_url is not None:
            self._http = httpx.AsyncClient(
                base_url=self.base_url,
                headers={"X-API-Key": api_key},
                timeout=timeout,
            )
        else:
            self._pipeline = GuardRailPipeline(settings=settings or Settings(require_api_key=False))

    async def scan(
        self,
        text: str | None = None,
        *,
        messages: list[MessageInput] | list[dict[str, Any]] | None = None,
        direction: ScanDirection = ScanDirection.INBOUND,
        route: str = "default",
        session_id: str | None = None,
        sanitize: bool = False,
        canary_token: str | None = None,
    ) -> ScanResponse:
        """Asynchronously scan text or multi-turn messages."""
        req = _build_scan_request(
            text=text,
            messages=messages,
            direction=direction,
            route=route,
            session_id=session_id,
            sanitize=sanitize,
            canary_token=canary_token,
        )
        if self._http is not None:
            resp = await self._http.post("/v1/scan", json=req.model_dump(mode="json"))
            resp.raise_for_status()
            return ScanResponse.model_validate(resp.json())
        if self._pipeline is None:
            raise RuntimeError("Local GuardRailPipeline is not initialized.")
        return self._pipeline.scan(req)

    async def aclose(self) -> None:
        if self._http is not None:
            await self._http.aclose()

    async def __aenter__(self) -> AsyncGuardRailClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()
