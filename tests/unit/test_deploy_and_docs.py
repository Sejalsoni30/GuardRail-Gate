"""Static validation tests for Docker/Helm deployment manifests, configs, and schemas."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_yaml_and_json_configs_valid() -> None:
    yaml_files = [
        ROOT / "config" / "rules.v1.yaml",
        ROOT / "config" / "policy.default.yaml",
        ROOT / "docs" / "openapi.yaml",
        ROOT / "deploy" / "docker-compose.yml",
        ROOT / "deploy" / "prometheus.yml",
        ROOT / "docker-compose.yml",
        ROOT / "deploy" / "helm" / "guardrail-gate" / "Chart.yaml",
        ROOT / "deploy" / "helm" / "guardrail-gate" / "values.yaml",
    ]
    for path in yaml_files:
        assert path.exists(), f"Missing manifest: {path}"
        parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)

    schema = json.loads((ROOT / "docs" / "policy-schema.json").read_text(encoding="utf-8"))
    assert schema["title"] == "GuardRail Gate Policy Configuration"

    dockerfile = (ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    assert "USER guardrail" in dockerfile
    assert "EXPOSE 8080" in dockerfile
