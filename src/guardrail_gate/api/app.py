"""FastAPI gateway factory and Phase 1 endpoints (/healthz, /readyz, /v1/scan)."""

import hashlib
import hmac
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse

from guardrail_gate import __version__
from guardrail_gate.api.landing import LANDING_HTML
from guardrail_gate.config import Settings, get_settings
from guardrail_gate.detectors.layer0_normalizer import InputLimitExceededError
from guardrail_gate.models import ScanRequest, ScanResponse
from guardrail_gate.pipeline import GuardRailPipeline


def _verify_api_key(
    request: Request,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> str:
    cfg: Settings = request.app.state.settings
    if not cfg.require_api_key:
        return "default"
    candidate = x_api_key
    if not candidate and authorization and authorization.lower().startswith("bearer "):
        candidate = authorization[7:].strip()
    if not candidate:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key.",
        )
    expected_digest = str(request.app.state.default_key_digest)
    candidate_digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(candidate_digest, expected_digest):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
        )
    return "default"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct a configured FastAPI application instance."""
    cfg = settings or get_settings()
    pipeline = GuardRailPipeline(settings=cfg)

    app = FastAPI(
        title="GuardRail Gate",
        version=__version__,
        description="Real-time prompt injection and jailbreak protection for any LLM.",
    )
    app.state.settings = cfg
    app.state.pipeline = pipeline
    app.state.default_key_digest = hashlib.sha256(cfg.default_api_key.encode("utf-8")).hexdigest()

    @app.middleware("http")
    async def enforce_content_length(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > cfg.max_input_bytes * 2:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"detail": "Request payload exceeds configured byte limit."},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": "Invalid Content-Length header."},
                )
        return await call_next(request)

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def landing_page() -> str:
        return LANDING_HTML

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/readyz")
    async def readyz() -> dict[str, str | int | bool]:
        return {
            "status": "ready",
            "rules_version": pipeline.heuristics.rules_version,
            "rule_count": pipeline.heuristics.rule_count,
            "ml_loaded": pipeline.ml_classifier is not None,
            "vector_loaded": pipeline.vector_detector is not None,
        }

    @app.post("/v1/scan", response_model=ScanResponse)
    async def scan_endpoint(
        payload: ScanRequest,
        tenant_id: Annotated[str, Depends(_verify_api_key)],
    ) -> ScanResponse:
        try:
            return pipeline.scan(payload, tenant_id=tenant_id)
        except InputLimitExceededError as exc:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=str(exc),
            ) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    return app


app = create_app()
