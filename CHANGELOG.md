# Changelog

All notable changes to GuardRail Gate are documented in this file.

## [0.1.0] - 2026-12-16
### Added
- Step 2 design architecture (`docs/ARCHITECTURE.md`), OpenAPI 3.1 spec (`docs/openapi.yaml`), policy JSON Schema (`docs/policy-schema.json`), default YAML policy, and threat model (`docs/THREAT_MODEL.md`).
- Phase 1 core skeleton: `guardrail_gate` package, `guardrailgate` / `grg` CLI, Layer 0 normalizer (NFKC, zero-width/bidi stripping, mixed-script homoglyph folding, HTML/Markdown hidden smuggling extraction, bounded Base64/Hex/URL/ROT13/leetspeak decoding), Layer 1 ReDoS-safe hot-reloadable YAML heuristics, `/v1/scan`, `/healthz`, `/readyz`, `eval/` harness, and GitHub Actions CI.
