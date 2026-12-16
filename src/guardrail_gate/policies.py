"""Policy models, YAML loader, tenant authentication, and per-route resolution."""

from __future__ import annotations

import hashlib
import hmac
import threading
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from guardrail_gate.models import TrustLevel


class ThresholdsConfig(BaseModel):
    """Score thresholds controlling Gate actions and short-circuiting."""

    flag: float = Field(default=0.45, ge=0.0, le=1.0)
    sanitize: float = Field(default=0.65, ge=0.0, le=1.0)
    block: float = Field(default=0.80, ge=0.0, le=1.0)
    short_circuit_block: float = Field(default=0.92, ge=0.0, le=1.0)
    escalate_low: float = Field(default=0.42, ge=0.0, le=1.0)
    escalate_high: float = Field(default=0.78, ge=0.0, le=1.0)


class LayerTogglesConfig(BaseModel):
    """Per-layer enable/disable flags."""

    normalizer: bool = True
    heuristics: bool = True
    ml_classifier: bool = True
    vector_similarity: bool = True
    llm_judge: bool = False
    context_controls: bool = True
    output_firewall: bool = True


class TrustMultipliersConfig(BaseModel):
    """Risk score multipliers by message source trust level."""

    system: float = Field(default=0.25, ge=0.0, le=2.0)
    user: float = Field(default=1.0, ge=0.0, le=2.0)
    retrieved: float = Field(default=1.25, ge=0.0, le=2.0)
    tool: float = Field(default=1.30, ge=0.0, le=2.0)
    assistant: float = Field(default=0.60, ge=0.0, le=2.0)

    def for_trust(self, trust: TrustLevel) -> float:
        mapping: dict[TrustLevel, float] = {
            TrustLevel.SYSTEM: self.system,
            TrustLevel.USER: self.user,
            TrustLevel.RETRIEVED: self.retrieved,
            TrustLevel.TOOL: self.tool,
            TrustLevel.ASSISTANT: self.assistant,
        }
        return mapping.get(trust, self.user)


class PolicyProfile(BaseModel):
    """Resolved effective policy applied to a single request."""

    fail_mode: Literal["closed", "open"] = "closed"
    sanitization_mode: Literal["off", "prefer_sanitize", "fallback_block"] = "fallback_block"
    thresholds: ThresholdsConfig = Field(default_factory=ThresholdsConfig)
    layers: LayerTogglesConfig = Field(default_factory=LayerTogglesConfig)
    trust_multipliers: TrustMultipliersConfig = Field(default_factory=TrustMultipliersConfig)
    spotlight_untrusted: bool = True
    inject_canary: bool = True
    redact_pii_output: bool = True
    audit_redact_content: bool = True
    max_input_bytes: int = Field(default=262_144, ge=1024, le=4_194_304)
    upstream_url: str | None = None


class RoutePolicyOverride(BaseModel):
    """Partial policy override bound to a route or tenant profile."""

    fail_mode: Literal["closed", "open"] | None = None
    sanitization_mode: Literal["off", "prefer_sanitize", "fallback_block"] | None = None
    thresholds: ThresholdsConfig | None = None
    layers: LayerTogglesConfig | None = None
    trust_multipliers: TrustMultipliersConfig | None = None
    upstream_url: str | None = None
    spotlight_untrusted: bool | None = None
    inject_canary: bool | None = None
    redact_pii_output: bool | None = None
    audit_redact_content: bool | None = None
    max_input_bytes: int | None = None


class TenantConfig(BaseModel):
    """Tenant API credentials, rate limits, and optional policy overrides."""

    tenant_id: str
    name: str = ""
    api_key_hash: str
    rate_limit_rpm: int = Field(default=600, ge=1)
    policy: RoutePolicyOverride | None = None
    routes: dict[str, RoutePolicyOverride] = Field(default_factory=dict)


class PolicyDocument(BaseModel):
    """Top-level policy document matching `docs/policy-schema.json`."""

    version: str = "1.0"
    default_policy: PolicyProfile = Field(default_factory=PolicyProfile)
    routes: dict[str, RoutePolicyOverride] = Field(default_factory=dict)
    tenants: dict[str, TenantConfig] = Field(default_factory=dict)


def _merge_override(base: PolicyProfile, override: RoutePolicyOverride | None) -> PolicyProfile:
    if override is None:
        return base
    updates: dict[str, Any] = {}
    for field_name in (
        "fail_mode",
        "sanitization_mode",
        "thresholds",
        "layers",
        "trust_multipliers",
        "upstream_url",
        "spotlight_untrusted",
        "inject_canary",
        "redact_pii_output",
        "audit_redact_content",
        "max_input_bytes",
    ):
        val = getattr(override, field_name)
        if val is not None:
            updates[field_name] = val
    return base.model_copy(update=updates)


class PolicyResolver:
    """Thread-safe YAML + runtime store policy manager and tenant authenticator."""

    def __init__(
        self, policy_path: Path | None = None, default_api_key: str = "grg-dev-key"
    ) -> None:
        self.policy_path = policy_path
        self.default_api_key = default_api_key
        self._lock = threading.RLock()
        self._doc = PolicyDocument()
        self._file_sha256 = ""
        self._last_mtime_ns = -1
        if policy_path is not None and policy_path.exists():
            self.load_from_file()
        else:
            self._ensure_default_tenant()

    def _ensure_default_tenant(self) -> None:
        if "default" not in self._doc.tenants:
            digest = hashlib.sha256(self.default_api_key.encode("utf-8")).hexdigest()
            self._doc.tenants["default"] = TenantConfig(
                tenant_id="default",
                name="Default Tenant",
                api_key_hash=digest,
                rate_limit_rpm=12000,
            )

    def load_from_file(self) -> None:
        """Load and validate YAML policy file."""
        if self.policy_path is None or not self.policy_path.exists():
            return
        raw_bytes = self.policy_path.read_bytes()
        sha = hashlib.sha256(raw_bytes).hexdigest()
        stat = self.policy_path.stat()
        parsed = yaml.safe_load(raw_bytes.decode("utf-8")) or {}
        doc = PolicyDocument.model_validate(parsed)
        with self._lock:
            self._doc = doc
            self._ensure_default_tenant()
            self._file_sha256 = sha
            self._last_mtime_ns = stat.st_mtime_ns

    def reload_if_changed(self) -> bool:
        """Hot-reload YAML policy if modified on disk."""
        if self.policy_path is None or not self.policy_path.exists():
            return False
        stat = self.policy_path.stat()
        if stat.st_mtime_ns == self._last_mtime_ns:
            return False
        raw_bytes = self.policy_path.read_bytes()
        new_sha = hashlib.sha256(raw_bytes).hexdigest()
        if new_sha == self._file_sha256:
            with self._lock:
                self._last_mtime_ns = stat.st_mtime_ns
            return False
        self.load_from_file()
        return True

    def authenticate(self, raw_api_key: str) -> TenantConfig | None:
        """Constant-time API key lookup returning matched TenantConfig or None."""
        self.reload_if_changed()
        candidate_digest = hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()
        with self._lock:
            for tenant in self._doc.tenants.values():
                if hmac.compare_digest(candidate_digest, tenant.api_key_hash):
                    return tenant
            # Also support runtime override via Settings.default_api_key
            default_digest = hashlib.sha256(self.default_api_key.encode("utf-8")).hexdigest()
            if hmac.compare_digest(candidate_digest, default_digest):
                return self._doc.tenants.get("default")
        return None

    def get_tenant(self, tenant_id: str) -> TenantConfig | None:
        with self._lock:
            return self._doc.tenants.get(tenant_id)

    def upsert_tenant(self, tenant: TenantConfig) -> None:
        """Register or update a tenant policy at runtime."""
        with self._lock:
            self._doc.tenants[tenant.tenant_id] = tenant

    def list_tenants(self) -> dict[str, TenantConfig]:
        with self._lock:
            return dict(self._doc.tenants)

    def document(self) -> PolicyDocument:
        with self._lock:
            return self._doc.model_copy(deep=True)

    def resolve(self, tenant_id: str = "default", route: str = "default") -> PolicyProfile:
        """Merge default -> route -> tenant -> tenant route overrides deterministically."""
        self.reload_if_changed()
        with self._lock:
            profile = self._doc.default_policy.model_copy(deep=True)
            profile = _merge_override(profile, self._doc.routes.get(route))
            tenant = self._doc.tenants.get(tenant_id)
            if tenant is not None:
                profile = _merge_override(profile, tenant.policy)
                profile = _merge_override(profile, tenant.routes.get(route))
            return profile
