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

    vercel_df = (ROOT / "Dockerfile.vercel").read_text(encoding="utf-8")
    assert "USER guardrail" in vercel_df
    assert "EXPOSE 80" in vercel_df
    assert "GUARDRAILGATE_DATABASE_PATH=/tmp/guardrail_gate.db" in vercel_df

    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert "dashboard/node_modules/" in dockerignore

    ci_cfg = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    assert {"quality-and-tests", "supply-chain", "dashboard-build"} <= set(ci_cfg["jobs"].keys())

    logo_svg = (ROOT / "docs" / "logo.svg").read_text(encoding="utf-8")
    assert "#F59E0B" in logo_svg

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "How GuardRail Gate Works" in readme
    assert "Dockerfile.vercel" in readme
