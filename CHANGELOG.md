# Changelog

All notable changes to GuardRail Gate are documented in this file.

## [0.7.0] - 2026-12-16 (Hardening Phases 1–3)
### Added & Fixed
- **Phase 1 (PostgreSQL Storage Backend)**: Implemented `PostgresStore` and `create_store()` factory in `src/guardrail_gate/storage/store.py` parameterized across SQLite/Postgres dialects, wired `GUARDRAILGATE_DATABASE_URL` in `config.py`, `pipeline.py`, `.env.example`, and `deploy/docker-compose.yml`.
- **Phase 2 (Proxy, SDK, CLI & API Hardening)**: Fixed non-dict message alignment across `proxy.py`, extracted `_build_scan_request` in `sdk.py`, added Anthropic `/v1/messages` outbound PII/risk sanitization parity in `routes_proxy.py`, and expanded proxy/SSE/CLI/SDK/API error tests (raising overall coverage above `91%`).
- **Phase 3 (Packaging, Dashboard CI & Deployment Checks)**: Updated `pyproject.toml` to SPDX `license = "Apache-2.0"` (`setuptools>=77.0.0`) with `postgres` extra, added a `dashboard-build` CI job verifying design tokens + Vite/TypeScript build in `.github/workflows/ci.yml`, and expanded deployment manifest/doc validation tests.
- Also previously completed on `main`: Warm-Dark/Amber design tokens + light toggle, Swagger UI OpenAPI auth & theme, CLI Rich styling, `Dockerfile.vercel` container config, `tokenizers >= 1.0.0` compatibility fix, and comprehensive `README.md`.

## [0.6.0] - 2026-12-16 (Phase 6)
### Added
- Multi-stage non-root `deploy/Dockerfile`, `deploy/docker-compose.yml`, root `docker-compose.yml`, `deploy/prometheus.yml`, and Kubernetes Helm chart (`deploy/helm/guardrail-gate/`).
- Complete quickstart `README.md`, final consolidated hard-target scorecard in `BENCHMARKS.md`, and static manifest/config validation tests (`tests/unit/test_deploy_and_docs.py`).

## [0.5.0] - 2026-12-16 (Phase 5)
### Added
- Prometheus metrics (`GET /metrics`), OpenTelemetry tracing spans, and PII-safe structured JSON logging (`src/guardrail_gate/observability.py`).
- React + Vite + TypeScript Security Operations Admin Dashboard (`dashboard/`) featuring live traffic KPIs, top triggered rules, latency histograms, interactive `/v1/scan` tester, allow/deny list CRUD, audit log viewer, and flagged review queue triage.
- HTTP security response headers (`nosniff`, `DENY`, `no-referrer`, `no-store`) and SQLite WAL `synchronous=NORMAL` optimization.
- Locust (`eval/locustfile.py`) and k6 (`eval/k6_load_test.js`) load test suites with measured multi-worker benchmarks.

## [0.4.0] - 2026-12-16 (Phase 4)
### Added
- Layer 3 hardened LLM-as-Judge (`src/guardrail_gate/detectors/layer3_judge.py`) with per-call cryptographic nonce delimiters, strict JSON parsing + score clamping, timeout guard (`650 ms`), thread-safe circuit breaker, and OpenAI/Anthropic/callable adapters.
- Layer 4 context-aware controls (`src/guardrail_gate/detectors/layer4_context.py`) providing HMAC per-request canary token injection and untrusted `retrieved`/`tool` spotlighting (`envelope` & `datamark` modes).
- Layer 5 output firewall (`src/guardrail_gate/detectors/layer5_output.py`) scanning outbound responses & incremental SSE streams (sliding lookback + holdback buffer) for split canaries, prompt disclosure, markdown image/URL exfiltration, and PII/secrets.
- End-to-end proxy integration in `/v1/chat/completions` and `/v1/messages` (`src/guardrail_gate/api/routes_proxy.py`).

## [0.3.0] - 2026-12-16 (Phase 3)
### Added
- YAML + runtime policy engine (`src/guardrail_gate/policies.py`) with hot reload, multi-tenant SHA-256 key authentication (`hmac.compare_digest`), and per-route `fail_mode` (`open` / `closed`).
- Storage & cache backends (`src/guardrail_gate/storage/store.py`, `cache.py`): SQLite repository for PII-redacted audit events, feedback, review queue, allow/deny lists, and tenant policies; sliding-window rate limiter, LRU cache, and Redis adapter.
- OpenAI `/v1/chat/completions` and Anthropic `/v1/messages` reverse-proxy endpoints (`src/guardrail_gate/proxy.py`, `api/routes_proxy.py`) with sanitization, streaming passthrough, and SSRF validation (`src/guardrail_gate/security.py`).
- Admin endpoints (`src/guardrail_gate/api/routes_admin.py`) for policies, lists, feedback, audit, and review queue resolution.
- Sync & async Python SDK (`src/guardrail_gate/sdk.py`) and RAG/tool-agent/LangChain/LlamaIndex examples (`examples/`).

## [0.2.0] - 2026-12-16 (Phase 2)
### Added
- Layer 2 CPU-optimized INT8 ONNX sequence classifier (`src/guardrail_gate/detectors/layer2_ml.py`) with Platt/temperature calibration and non-Latin/OOV damping guard.
- Layer 2 ONNX sentence embedder + FAISS `IndexFlatIP` contrastive similarity detector (`src/guardrail_gate/detectors/layer2_vector.py`).
- Cross-version `tokenizers` compatibility wrapper (`src/guardrail_gate/detectors/tokenizer_compat.py`) with dynamic batch padding.
- Training, INT8 quantization, FAISS indexing, and validation calibration pipeline (`scripts/build_layer2_models.py`) plus deterministic CI ONNX unit fixtures (`scripts/make_test_fixtures.py`, `tests/unit/test_layer2.py`).
- Fast-path short-circuiting in `GuardRailPipeline` skipping Layer 2 when Layer 1 already crosses `short_circuit_threshold`, and live landing page (`GET /`) in FastAPI.

## [0.1.0] - 2026-12-16 (Phase 1)
### Added
- Step 2 design architecture (`docs/ARCHITECTURE.md`), OpenAPI 3.1 spec (`docs/openapi.yaml`), policy JSON Schema (`docs/policy-schema.json`), default YAML policy, and threat model (`docs/THREAT_MODEL.md`).
- Phase 1 core skeleton: `guardrail_gate` package, `guardrailgate` / `grg` CLI, Layer 0 normalizer, Layer 1 ReDoS-safe hot-reloadable YAML heuristics, `/v1/scan`, `/healthz`, `/readyz`, `eval/` harness, and GitHub Actions CI.
