"""Admin, policy, allow/deny list, feedback, audit, and review queue routes."""

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel

from guardrail_gate.lists import ListMatcher
from guardrail_gate.pipeline import GuardRailPipeline
from guardrail_gate.policies import TenantConfig
from guardrail_gate.security import sha256_hex
from guardrail_gate.storage import AuditEvent, FeedbackRecord, ListEntry, ReviewQueueItem

router = APIRouter()


class ListEntryCreateRequest(BaseModel):
    pattern: str
    match_type: Literal["exact_hash", "substring", "regex"]
    reason: str = ""


class FeedbackCreateRequest(BaseModel):
    request_id: str
    feedback_type: Literal["false_positive", "false_negative"]
    expected_action: str | None = None
    comment: str = ""


class ReviewResolveRequest(BaseModel):
    resolution: Literal["approve_benign", "confirm_attack"]
    notes: str = ""


class TenantPolicyUpsertRequest(BaseModel):
    name: str = ""
    api_key: str | None = None
    api_key_hash: str | None = None
    rate_limit_rpm: int = 600
    policy: dict[str, Any] | None = None
    routes: dict[str, Any] = {}


def _get_auth_tenant(request: Request) -> TenantConfig:
    tenant: TenantConfig | None = getattr(request.state, "tenant", None)
    if tenant is not None:
        return tenant
    pipeline: GuardRailPipeline = request.app.state.pipeline
    return pipeline.policy_resolver.get_tenant("default") or TenantConfig(
        tenant_id="default",
        api_key_hash=sha256_hex("grg-dev-key"),
    )


def build_admin_router(auth_dependency: Any) -> APIRouter:
    """Create admin/policy/audit router protected by API key auth dependency."""
    admin = APIRouter(dependencies=[Depends(auth_dependency)])

    @admin.get("/v1/policies")
    async def list_policies(request: Request) -> dict[str, Any]:
        pipeline: GuardRailPipeline = request.app.state.pipeline
        doc = pipeline.policy_resolver.document()
        return doc.model_dump(mode="json")

    @admin.put("/v1/policies/{tenant_id}")
    async def upsert_tenant_policy(
        tenant_id: str,
        payload: TenantPolicyUpsertRequest,
        request: Request,
    ) -> dict[str, Any]:
        pipeline: GuardRailPipeline = request.app.state.pipeline
        existing = pipeline.policy_resolver.get_tenant(tenant_id)
        if payload.api_key:
            key_hash = sha256_hex(payload.api_key)
        elif payload.api_key_hash:
            key_hash = payload.api_key_hash
        elif existing is not None:
            key_hash = existing.api_key_hash
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Either api_key or api_key_hash is required for a new tenant.",
            )
        tenant = TenantConfig.model_validate(
            {
                "tenant_id": tenant_id,
                "name": payload.name or (existing.name if existing else tenant_id),
                "api_key_hash": key_hash,
                "rate_limit_rpm": payload.rate_limit_rpm,
                "policy": payload.policy,
                "routes": payload.routes,
            }
        )
        pipeline.policy_resolver.upsert_tenant(tenant)
        pipeline.store.save_tenant_policy(tenant)
        return tenant.model_dump(mode="json")

    @admin.get("/v1/lists/{list_type}", response_model=list[ListEntry])
    async def get_list(
        list_type: Literal["allow", "deny"],
        request: Request,
        tenant: Annotated[TenantConfig, Depends(_get_auth_tenant)],
    ) -> list[ListEntry]:
        pipeline: GuardRailPipeline = request.app.state.pipeline
        return pipeline.store.get_list_entries(list_type, tenant_id=tenant.tenant_id)

    @admin.post(
        "/v1/lists/{list_type}",
        response_model=ListEntry,
        status_code=status.HTTP_201_CREATED,
    )
    async def add_list_entry(
        list_type: Literal["allow", "deny"],
        payload: ListEntryCreateRequest,
        request: Request,
        tenant: Annotated[TenantConfig, Depends(_get_auth_tenant)],
    ) -> ListEntry:
        pipeline: GuardRailPipeline = request.app.state.pipeline
        entry = ListEntry(
            list_type=list_type,
            tenant_id=tenant.tenant_id,
            pattern=payload.pattern,
            match_type=payload.match_type,
            reason=payload.reason,
        )
        try:
            matcher: ListMatcher = pipeline.list_matcher
            matcher.validate_entry(entry)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid list pattern: {exc}",
            ) from exc
        return pipeline.store.add_list_entry(entry)

    @admin.delete("/v1/lists/{list_type}/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_list_entry(
        list_type: Literal["allow", "deny"],
        entry_id: str,
        request: Request,
    ) -> None:
        pipeline: GuardRailPipeline = request.app.state.pipeline
        deleted = pipeline.store.delete_list_entry(list_type, entry_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Entry not found.")

    @admin.post(
        "/v1/feedback",
        response_model=FeedbackRecord,
        status_code=status.HTTP_201_CREATED,
    )
    async def submit_feedback(
        payload: FeedbackCreateRequest,
        request: Request,
        tenant: Annotated[TenantConfig, Depends(_get_auth_tenant)],
    ) -> FeedbackRecord:
        pipeline: GuardRailPipeline = request.app.state.pipeline
        rec = FeedbackRecord(
            request_id=payload.request_id,
            tenant_id=tenant.tenant_id,
            feedback_type=payload.feedback_type,
            expected_action=payload.expected_action,
            comment=payload.comment,
        )
        return pipeline.store.save_feedback(rec)

    @admin.get("/v1/review-queue", response_model=list[ReviewQueueItem])
    async def get_review_queue(
        request: Request,
        review_status: Annotated[
            Literal["pending", "approved", "rejected"], Query(alias="status")
        ] = "pending",
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
    ) -> list[ReviewQueueItem]:
        pipeline: GuardRailPipeline = request.app.state.pipeline
        return pipeline.store.list_review_queue(status=review_status, limit=limit)

    @admin.post("/v1/review-queue/{item_id}/resolve", response_model=ReviewQueueItem)
    async def resolve_review(
        item_id: str,
        payload: ReviewResolveRequest,
        request: Request,
    ) -> ReviewQueueItem:
        pipeline: GuardRailPipeline = request.app.state.pipeline
        resolved = pipeline.store.resolve_review_item(
            item_id, payload.resolution, notes=payload.notes
        )
        if resolved is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Review item not found."
            )
        if payload.resolution == "approve_benign" and resolved.content_hash:
            pipeline.store.add_list_entry(
                ListEntry(
                    list_type="allow",
                    tenant_id=resolved.tenant_id,
                    pattern=resolved.content_hash,
                    match_type="exact_hash",
                    reason=f"Approved via review {item_id}",
                )
            )
        elif payload.resolution == "confirm_attack" and resolved.content_hash:
            pipeline.store.add_list_entry(
                ListEntry(
                    list_type="deny",
                    tenant_id=resolved.tenant_id,
                    pattern=resolved.content_hash,
                    match_type="exact_hash",
                    reason=f"Confirmed attack via review {item_id}",
                )
            )
        return resolved

    @admin.get("/v1/audit", response_model=list[AuditEvent])
    async def list_audit_events(
        request: Request,
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        action: Literal["allow", "sanitize", "flag", "block"] | None = None,
    ) -> list[AuditEvent]:
        pipeline: GuardRailPipeline = request.app.state.pipeline
        return pipeline.store.list_audit(action=action, limit=limit)

    @admin.get("/v1/metrics/summary")
    async def metrics_summary(request: Request) -> dict[str, Any]:
        pipeline: GuardRailPipeline = request.app.state.pipeline
        return pipeline.store.summary_stats()

    return admin
