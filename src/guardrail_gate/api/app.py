"""FastAPI gateway factory mounting scan, reverse-proxy, and admin/policy endpoints."""

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, Response, Security, status
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles

from guardrail_gate import __version__
from guardrail_gate.api.landing import LANDING_HTML, LOGO_SVG, wrap_swagger_ui_html
from guardrail_gate.api.routes_admin import build_admin_router
from guardrail_gate.api.routes_proxy import build_proxy_router
from guardrail_gate.config import Settings, get_settings
from guardrail_gate.detectors.layer0_normalizer import InputLimitExceededError
from guardrail_gate.models import ScanRequest, ScanResponse
from guardrail_gate.observability import configure_json_logging, render_prometheus_metrics
from guardrail_gate.pipeline import FailClosedError, GuardRailPipeline
from guardrail_gate.policies import TenantConfig

_API_KEY_SCHEME = APIKeyHeader(name="X-API-Key", auto_error=False)
_BEARER_SCHEME = HTTPBearer(auto_error=False)


def _resolve_dashboard_dist() -> Path:
    source_dist = Path(__file__).resolve().parents[3] / "dashboard" / "dist"
    if source_dist.exists():
        return source_dist
    cwd_dist = Path.cwd() / "dashboard" / "dist"
    if cwd_dist.exists():
        return cwd_dist
    return source_dist


def _verify_tenant_and_rate_limit(
    request: Request,
    x_api_key: Annotated[str | None, Security(_API_KEY_SCHEME)] = None,
    bearer: Annotated[HTTPAuthorizationCredentials | None, Security(_BEARER_SCHEME)] = None,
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
        if not candidate and bearer is not None and bearer.credentials:
            candidate = bearer.credentials.strip()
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
    configure_json_logging(cfg.log_level)
    pipe = pipeline or GuardRailPipeline(settings=cfg)

    app = FastAPI(
        title="GuardRail Gate",
        version=__version__,
        description="Real-time prompt injection and jailbreak protection for any LLM.",
        docs_url=None,
        redoc_url=None,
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
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/v1/"):
            response.headers["Cache-Control"] = "no-store"
        rl = getattr(request.state, "rate_limit", None)
        if rl is not None:
            response.headers["X-RateLimit-Limit"] = str(rl.limit)
            response.headers["X-RateLimit-Remaining"] = str(rl.remaining)
        return response

    dashboard_dist = _resolve_dashboard_dist()
    assets_dir = dashboard_dist / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="dashboard-assets")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        return Response(content=LOGO_SVG, media_type="image/svg+xml")

    @app.get("/docs", include_in_schema=False)
    async def themed_swagger_docs() -> HTMLResponse:
        raw = get_swagger_ui_html(
            openapi_url=app.openapi_url or "/openapi.json",
            title=f"{app.title} — OpenAPI Docs",
            swagger_favicon_url="/favicon.ico",
        )
        body = bytes(raw.body).decode("utf-8")
        return HTMLResponse(content=wrap_swagger_ui_html(body))

    @app.get("/redoc", include_in_schema=False)
    async def themed_redoc_docs() -> HTMLResponse:
        return get_redoc_html(
            openapi_url=app.openapi_url or "/openapi.json",
            title=f"{app.title} — API Reference",
            redoc_favicon_url="/favicon.ico",
        )

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def landing_page() -> Response:
        index_file = dashboard_dist / "index.html"
        if index_file.exists():
            return FileResponse(str(index_file), media_type="text/html")
        return HTMLResponse(content=LANDING_HTML)

    @app.get("/metrics", include_in_schema=False)
    async def prometheus_metrics() -> Response:
        payload, content_type = render_prometheus_metrics()
        return Response(content=payload, media_type=content_type)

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
