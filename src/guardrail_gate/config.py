"""Application configuration via GUARDRAILGATE_ environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _project_root() -> Path:
    # Resolves project root for editable source checkouts and non-editable container installs.
    source_root = Path(__file__).resolve().parents[2]
    if (source_root / "config").exists():
        return source_root
    if (Path.cwd() / "config").exists():
        return Path.cwd()
    return source_root


class Settings(BaseSettings):
    """Runtime settings for GuardRail Gate."""

    model_config = SettingsConfigDict(
        env_prefix="GUARDRAILGATE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = "0.0.0.0"  # noqa: S104
    port: int = 8080
    log_level: str = "INFO"

    # Paths to policy, rule, and Layer 2 ML model definitions
    rules_path: Path = Field(default_factory=lambda: _project_root() / "config" / "rules.v1.yaml")
    policy_path: Path = Field(
        default_factory=lambda: _project_root() / "config" / "policy.default.yaml"
    )
    models_dir: Path = Field(default_factory=lambda: _project_root() / "models")
    enable_layer2: bool = True
    require_ml_models: bool = False
    classifier_model_path: Path = Field(
        default_factory=lambda: _project_root() / "models" / "classifier.int8.onnx"
    )
    classifier_tokenizer_path: Path = Field(
        default_factory=lambda: _project_root() / "models" / "classifier_tokenizer.json"
    )
    embedder_model_path: Path = Field(
        default_factory=lambda: _project_root() / "models" / "embedder.int8.onnx"
    )
    embedder_tokenizer_path: Path = Field(
        default_factory=lambda: _project_root() / "models" / "embedder_tokenizer.json"
    )
    vector_index_path: Path = Field(
        default_factory=lambda: _project_root() / "models" / "attack_index.faiss"
    )
    vector_metadata_path: Path = Field(
        default_factory=lambda: _project_root() / "models" / "attack_metadata.json"
    )
    calibration_path: Path = Field(
        default_factory=lambda: _project_root() / "models" / "calibration.json"
    )
    ml_max_length: int = Field(default=256, ge=32, le=512)
    onnx_intra_op_threads: int = Field(default=2, ge=1, le=16)

    # Security bounds against resource exhaustion / decompression bombs / ReDoS
    max_input_bytes: int = Field(default=262_144, ge=1024, le=4_194_304)
    max_messages: int = Field(default=64, ge=1, le=512)
    max_decode_depth: int = Field(default=3, ge=0, le=8)
    max_decode_expansion_ratio: float = Field(default=4.0, ge=1.0, le=16.0)
    max_decoded_bytes: int = Field(default=524_288, ge=1024, le=4_194_304)
    regex_timeout_ms: float = Field(default=15.0, ge=1.0, le=500.0)

    # Default decision thresholds (overridable by YAML policy)
    flag_threshold: float = Field(default=0.45, ge=0.0, le=1.0)
    sanitize_threshold: float = Field(default=0.65, ge=0.0, le=1.0)
    block_threshold: float = Field(default=0.80, ge=0.0, le=1.0)
    short_circuit_threshold: float = Field(default=0.92, ge=0.0, le=1.0)
    fail_mode: Literal["closed", "open"] = "closed"

    # Auth: disable only for local unit tests or explicit open demos
    require_api_key: bool = True
    default_api_key: str = "grg-dev-key"
    audit_salt: str = "guardrail-gate-dev-salt"

    # Storage & cache backends (SQLite + in-memory defaults; Redis/Postgres for production)
    database_path: str = "guardrail_gate.db"
    database_url: str | None = None
    redis_url: str | None = None
    enable_decision_cache: bool = True

    # Reverse-proxy upstream & Layer 3 LLM judge settings
    upstream_openai_url: str = "https://api.openai.com/v1/chat/completions"
    upstream_anthropic_url: str = "https://api.anthropic.com/v1/messages"
    upstream_api_key: str | None = None
    upstream_timeout_sec: float = Field(default=30.0, ge=1.0, le=300.0)
    allowed_upstream_hosts: list[str] = Field(default_factory=list)
    block_private_upstream_ips: bool = True

    enable_llm_judge: bool = False
    judge_provider: Literal["openai", "anthropic"] = "openai"
    judge_url: str | None = None
    judge_model: str = "gpt-4o-mini"
    judge_api_key: str | None = None
    judge_timeout_ms: float = Field(default=650.0, ge=50.0, le=5000.0)
    spotlight_mode: Literal["envelope", "datamark"] = "envelope"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
