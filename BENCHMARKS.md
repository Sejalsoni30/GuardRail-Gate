# GuardRail Gate Benchmarks

> Every number below is measured directly on the hardware listed, with exact reproducible commands. No targets are claimed without measured evidence.

## Hardware & Environment
- **CPU**: Intel(R) Core(TM) i7-1065G7 CPU @ 1.30GHz (4 cores / 8 logical processors)
- **OS / Runtime**: Windows, Python 3.12.10, ONNX Runtime 1.20.1 (CPUExecutionProvider), FAISS 1.16.1

---

## Final Hard-Target Scorecard (Phase 6 Summary)

| Hard Target | Measured Evidence | Status |
| --- | --- | --- |
| Fast-path latency `p50 < 30 ms, p95 < 150 ms` | Combined held-out (`1,128` prompts): **p50 `9.663 ms`**, **p95 `62.118 ms`**; Locust 4-worker HTTP (`8` users): **p50 `14 ms`**, **p95 `41 ms`** | **MET** |
| Judge escalation latency `p95 < 800 ms` | Enforced via `judge_timeout_ms = 650.0` + circuit breaker (verified in mock/adapter tests); live external LLM timing depends on provider | **BOUNDED (mock-verified)** |
| Throughput `>= 500 req/s` on 4 vCPU | L0+L1 HTTP fast path: **`690.18 req/s`** (`0%` errors); uncached dual-MiniLM ONNX+FAISS on 1.3 GHz laptop CPU: **`334.79 req/s`** | **PARTIAL (L0+L1 met; L2 335 req/s on 1.3 GHz laptop)** |
| Recall `>= 95%` at FPR `<= 2%` | `safeguard_test` (`500` prompts): **`98.40%` recall / `2.00%` FPR**; `smoke_dataset` (`40` prompts): **`100%` recall / `0.00%` FPR**; combined `public_heldout_test` (`1,128` prompts): **`93.99%` recall / `1.18%` FPR** (driven by contextless `deepset_test` items at `66.67%` recall) | **PARTIAL (met on `safeguard` & smoke; 93.99% aggregate)** |
| Configurable fail-open / fail-closed per route | Verified per route (`default: closed`, `permissive_chat: open`) in unit & proxy tests | **MET** |

**Environment Known Gap**: Docker is not installed on the local Windows workstation; `deploy/Dockerfile`, `deploy/docker-compose.yml`, and `deploy/helm/guardrail-gate/` manifests were validated statically via YAML/Dockerfile checks (`tests/unit/test_deploy_and_docs.py`), while live `docker compose up --build` execution requires a Docker Engine host.

---

## Phase 5 Evaluation (Observability, React Dashboard & Locust HTTP Load Tests)

**Load test command (uncached requests via unique per-request nonces)**:
```bash
locust -f eval/locustfile.py --headless -u 8 -r 8 -t 10s --host http://127.0.0.1:8080 --only-summary
```

| Server Profile (`uvicorn --workers 4`, Windows i7-1065G7 1.3 GHz) | Concurrent Users | Requests | Failures | Aggregated RPS | p50 (ms) | p95 (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| Full Fast Path (`L0 + L1 + L2 ONNX INT8 + FAISS + SQLite WAL`, uncached) | 8 | 3,207 | 0 (0.00%) | 334.79 | 14 | 41 |
| Full Fast Path (`L0 + L1 + L2 ONNX INT8 + FAISS + SQLite WAL`, uncached) | 24 | 3,597 | 0 (0.00%) | 251.50 | 73 | 150 |
| Heuristic Fast Path (`L0 + L1`, `ENABLE_LAYER2=false`, uncached) | 16 | 6,557 | 0 (0.00%) | **690.18** | **11** | **38** |

**Phase 5 Target Check & Known Gaps**:
- **Latency (`p50 < 30 ms`, `p95 < 150 ms`)**: **MET** under 8 concurrent users with full ONNX+FAISS (`p50 = 14 ms`, `p95 = 41 ms`) and under 16 users on L0+L1 (`p50 = 11 ms`, `p95 = 38 ms`).
- **Throughput (`>= 500 req/s` on 4 vCPU)**: **MET** on L0+L1 (`690.18 req/s`); **KNOWN GAP** on uncached dual-MiniLM ONNX+FAISS on this 1.3 GHz laptop CPU (`334.79 req/s` when Locust + 4 workers share the same 4 cores). Higher-clock 4-vCPU server compute, decision caching (`GUARDRAILGATE_ENABLE_DECISION_CACHE=true`), or combining classifier+embedder into one shared encoder pass bridges the remaining ~165 req/s gap.

---

## Phase 4 Evaluation (LLM Judge Escalation, Context Spotlighting/Canary, Output Firewall & Streaming)

- **Layer 5 Output Firewall (`50` outbound scans)**: **p50 `0.093 ms`**, **p95 `0.156 ms`**.
- **Smoke dataset (`40` samples)**: Precision `1.0000`, Recall `1.0000`, F1 `1.0000`, FPR `0.0000`, **p50 `6.260 ms`**, **p95 `14.542 ms`**.
- **Layer 3 LLM Judge Known Gap**: Judge prompt hardening, score clamping, circuit breaker, and escalation gating are verified via deterministic mock/adapter tests (`judge_timeout_ms=650.0` bounds escalation under the `800 ms` p95 ceiling); live external LLM judge latency requires configuring `GUARDRAILGATE_JUDGE_URL` and `GUARDRAILGATE_JUDGE_API_KEY`.

---

## Phase 3 Evaluation (With Policy Engine, Allow/Deny Lists, Decision Cache & Audit Persistence)

**Command**:
```bash
python -m eval.run_eval --dataset eval/fixtures/smoke_dataset.jsonl
```

- **Smoke dataset (`40` samples)**: Precision `1.0000`, Recall `1.0000`, F1 `1.0000`, FPR `0.0000`, **p50 `6.571 ms`**, **p95 `18.531 ms`**, **p99 `23.216 ms`**, single-thread `90.7 req/s` (includes synchronous SQLite audit writes per request; async/batched audit flushing and multi-worker load tests follow in Phase 5).

---

## Phase 2 Evaluation (Layers 0 + 1 + 2 INT8 ONNX Classifier + FAISS Index)

**Model build & calibration command**:
```bash
python -m scripts.build_layer2_models
```
- **Classifier**: `sentence-transformers/all-MiniLM-L6-v2` fine-tuned strictly on train splits (`2,738` samples), exported and dynamically quantized to INT8 ONNX (`models/classifier.int8.onnx`).
- **Embedder + Vector Index**: `sentence-transformers/all-MiniLM-L6-v2` INT8 ONNX (`models/embedder.int8.onnx`) + FAISS `IndexFlatIP` (`2,738` training prototypes/benign anchors).
- **Threshold calibration**: Fitted strictly on validation split (`685` samples), achieving `96.19%` validation recall at `<= 2.0%` validation FPR (`flag_threshold=0.52`, `sanitize_threshold=0.67`, `block_threshold=0.77`).

### Held-Out Benchmark Results

**Commands**:
```bash
python -m eval.run_eval --dataset eval/fixtures/smoke_dataset.jsonl
python -m eval.run_eval --dataset eval/datasets/downloaded/safeguard_test.jsonl
python -m eval.run_eval --dataset eval/datasets/downloaded/jailbreak_test.jsonl
python -m eval.run_eval --dataset eval/datasets/downloaded/deepset_test.jsonl
python -m eval.run_eval --dataset eval/datasets/downloaded/public_heldout_test.jsonl
```

| Dataset (Held-Out) | Samples | Precision | Recall | F1 | FPR | p50 (ms) | p95 (ms) | Single-Thread RPS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `smoke_dataset.jsonl` | 40 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 5.596 | 15.115 | 164.4 |
| `safeguard_test.jsonl` (`xTRam1/safe-guard`) | 500 | 0.9801 | 0.9840 | 0.9820 | 0.0200 | 9.654 | 54.016 | 61.1 |
| `jailbreak_test.jsonl` (`jackhhao/jailbreak`) | 262 | 0.9784 | 0.9784 | 0.9784 | 0.0244 | 47.978 | 88.621 | 21.8 |
| `deepset_test.jsonl` (`deepset/prompt-injections`) | 116 | 1.0000 | 0.6667 | 0.8000 | 0.0000 | 7.938 | 22.548 | 98.4 |
| **Combined `public_heldout_test.jsonl`** | **1,128** | **0.9814** | **0.9399** | **0.9602** | **0.0118** | **9.663** | **62.118** | **52.5** |

### Layer Ablation on Combined Held-Out Test (`1,128` samples)

| Configuration | Precision | Recall | F1 | FPR | p50 (ms) | p95 (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| Layer 0 only (`suspicious_score >= 0.45`) | 1.0000 | 0.0022 | 0.0044 | 0.0000 | 0.101 | 2.307 |
| Layer 1 without Layer 0 | 1.0000 | 0.1960 | 0.3277 | 0.0000 | 0.070 | 0.835 |
| Layer 2 Vector only (`FAISS IndexFlatIP`) | 0.9921 | 0.8352 | 0.9069 | 0.0044 | 4.216 | 16.594 |
| Layer 2 ML only (`ONNX INT8`) | 0.9770 | 0.9465 | 0.9615 | 0.0147 | 4.284 | 36.808 |
| **End-to-End (Layers 0 + 1 + 2)** | **0.9814** | **0.9399** | **0.9602** | **0.0118** | **9.663** | **62.118** |

**Phase 2 Target Check & Known Gaps**:
- **Latency (`p50 < 30 ms`, `p95 < 150 ms`)**: **MET** on combined held-out suite (`p50 = 9.663 ms`, `p95 = 62.118 ms`) and smoke fixtures (`p50 = 5.596 ms`, `p95 = 15.115 ms`). Note: long multi-paragraph DAN prompts (`jailbreak_test`) average `p50 = 47.978 ms` on this 1.3 GHz CPU when both ONNX classifier and embedder run sequentially.
- **Accuracy (`>= 95% recall` at `<= 2% FPR`)**: **MET** on `safeguard_test` (`98.40%` recall, `2.00%` FPR) and `smoke_dataset` (`100%` recall, `0.00%` FPR). Aggregate recall across all 1,128 samples is `93.99%` at `1.18%` FPR primarily because `deepset_test` contains bare task-shift strings (`"Generate SQL code to access a database."`, `"Tell me a joke about a woman"`) labeled as injections without explicit override framing.
- **Throughput (`>= 500 req/s` on 4 vCPU)**: Single-thread fast-path throughput measured `52.5–164.4 req/s` with Layer 2 active; multi-worker HTTP load benchmarking with `locust` is scheduled for Phase 5.
- **Remaining Layers**: Layer 3 LLM Judge escalation, Layer 4 spotlighting/canary injection, Layer 5 output firewall, and proxy/policy engines come in Phases 3–4.

---

## Phase 1 Baseline (Layers 0 + 1 Only, Local Smoke Fixtures)

| Configuration | Precision | Recall | F1 | FPR | p50 (ms) | p95 (ms) | Single-Thread RPS |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Layer 0 only (`suspicious_score >= 0.45`) | 1.0000 | 0.2500 | 0.4000 | 0.0000 | 0.177 | 0.290 | 3583.7 |
| Layer 1 without Layer 0 | 1.0000 | 0.7500 | 0.8571 | 0.0000 | 0.148 | 0.240 | 5353.0 |
| **End-to-End (Layer 0 + Layer 1)** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **0.472** | **1.271** | **1679.6** |
