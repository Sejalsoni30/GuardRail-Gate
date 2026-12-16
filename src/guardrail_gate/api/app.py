"""FastAPI gateway factory mounting scan, reverse-proxy, and admin/policy endpoints."""

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse

from guardrail_gate import __version__
from guardrail_gate.api.landing import LANDING_HTML
from guardrail_gate.api.routes_admin import build_admin_router
from guardrail_gate.api.routes_proxy import build_proxy_router
from guardrail_gate.config import Settings, get_settings
from guardrail_gate.detectors.layer0_normalizer import InputLimitExceededError
from guardrail_gate.models import ScanRequest, ScanResponse
from guardrail_gate.pipeline import FailClosedError, GuardRailPipeline
from guardrail_gate.policies import TenantConfig


def _verify_tenant_and_rate_limit(
    request: Request,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> TenantConfig:
    cfg: Settings = request.app.state.settings
    pipeline: GuardRailPipeline = request.app.state.pipeline

    if not cfg.require_api_key:
        tenant = pipeline.policy_resolver.get_tenant("default")
        if tenant is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Default tenant unavailable.",
            )
    else:
        candidate = x_api_key
        if not candidate and authorization and authorization.lower().startswith("bearer "):
            candidate = authorization[7:].strip()
        if not candidate:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing API key.",
            )
        tenant = pipeline.policy_resolver.authenticate(candidate)
        if tenant is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key.",
            )

    rl = pipeline.cache.check_rate_limit(tenant.tenant_id, tenant.rate_limit_rpm)
    request.state.tenant = tenant
    request.state.rate_limit = rl
    if not rl.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Tenant rate limit exceeded.",
            headers={"Retry-After": str(rl.reset_seconds)},
        )
    return tenant


def create_app(
    settings: Settings | None = None,
    pipeline: GuardRailPipeline | None = None,
) -> FastAPI:
    """Construct a configured FastAPI application instance."""
    cfg = settings or get_settings()
    pipe = pipeline or GuardRailPipeline(settings=cfg)

    app = FastAPI(
        title="GuardRail Gate",
        version=__version__,
        description="Real-time prompt injection and jailbreak protection for any LLM.",
    )
    app.state.settings = cfg
    app.state.pipeline = pipe

    @app.middleware("http")
    async def enforce_bounds_and_headers(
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
        response = await call_next(request)
        rl = getattr(request.state, "rate_limit", None)
        if rl is not None:
            response.headers["X-RateLimit-Limit"] = str(rl.limit)
            response.headers["X-RateLimit-Remaining"] = str(rl.remaining)
        return response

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
            "rules_version": pipe.heuristics.rules_version,
            "rule_count": pipe.heuristics.rule_count,
            "ml_loaded": pipe.ml_classifier is not None,
            "vector_loaded": pipe.vector_detector is not None,
        }

    @app.post("/v1/scan", response_model=ScanResponse)
    async def scan_endpoint(
        payload: ScanRequest,
        tenant: Annotated[TenantConfig, Depends(_verify_tenant_and_rate_limit)],
    ) -> ScanResponse:
        try:
            return pipe.scan(payload, tenant_id=tenant.tenant_id)
        except InputLimitExceededError as exc:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=str(exc),
            ) from exc
        except FailClosedError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            ) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    app.include_router(build_proxy_router(_verify_tenant_and_rate_limit))
    app.include_router(build_admin_router(_verify_tenant_and_rate_limit))
    return app


app = create_app()
