<p align="left">
  <img src="logo.svg" alt="GuardRail Gate logo" width="44" align="left" />
  <h1>GuardRail Gate Architecture &amp; Design Document</h1>
</p>

> **The gate every prompt must pass: real-time injection and jailbreak protection for any LLM.**

![Theme Warm Dark](https://img.shields.io/badge/Surface-%23292524-292524?style=flat-square&labelColor=1C1917)
![Primary Amber](https://img.shields.io/badge/Primary-%23F59E0B-F59E0B?style=flat-square&labelColor=1C1917)
![Accent Amber](https://img.shields.io/badge/Accent-%23FCD34D-FCD34D?style=flat-square&labelColor=1C1917)
![Allow](https://img.shields.io/badge/Allow-%2322C55E-22C55E?style=flat-square&labelColor=1C1917)
![Sanitize](https://img.shields.io/badge/Sanitize-%233B82F6-3B82F6?style=flat-square&labelColor=1C1917)
![Flag](https://img.shields.io/badge/Flag-%23F59E0B-F59E0B?style=flat-square&labelColor=1C1917)
![Block](https://img.shields.io/badge/Block-%23EF4444-EF4444?style=flat-square&labelColor=1C1917)

## 1. System Overview

GuardRail Gate (`guardrail_gate`) is a low-latency, multi-layered security gateway placed between client applications (chat UIs, RAG pipelines, AI agents) and any upstream LLM provider (OpenAI-compatible `/v1/chat/completions`, Anthropic `/v1/messages`, or standalone scanning via `POST /v1/scan` and the Python SDK).

Every request traverses a **cheapest-first layered inspection pipeline** where each detector implements a uniform `Detector` contract returning `{score, labels, evidence_spans, latency_ms}`. High-confidence verdicts short-circuit immediately to preserve fast-path latency budgets, while uncertain cases optionally escalate to a hardened LLM-as-Judge.

### Design Targets (Verified Per Phase in [BENCHMARKS.md](../BENCHMARKS.md))
| Metric | Target | Notes |
| --- | --- | --- |
| Fast-path added latency (Layers 0–2) | p50 < 30 ms, p95 < 150 ms | Measured without Layer 3 judge escalation |
| Escalated path added latency (Layer 3) | p95 < 800 ms | Bounded by judge timeout & circuit breaker |
| Fast-path throughput | >= 500 req/s (4 vCPU) | Multi-worker async uvicorn + ONNX CPU runtime |
| Detection quality | >= 95% recall, <= 2% FPR | Measured strictly on held-out public & benign splits |
| Failure handling | Configurable per route | `fail_closed` (default) or `fail_open` |

---

## 2. Architecture Diagram

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'background': '#1C1917', 'primaryColor': '#292524', 'primaryTextColor': '#FAFAF9', 'primaryBorderColor': '#F59E0B', 'lineColor': '#F59E0B', 'secondaryColor': '#292524', 'tertiaryColor': '#44403C'}}}%%
flowchart TB
    Client["Client App / SDK / Agent"] -->|"HTTP Proxy or /v1/scan"| Ingress["API Gateway and Auth Middleware"]
    Ingress -->|"Tenant Key, Rate Limit, Size Caps"| CacheCheck{"Allow/Deny List or Cache Hit?"}
    CacheCheck -->|"Exact Deny Hit"| Decision
    CacheCheck -->|"Exact Allow Hit"| ForwardOrReturn
    CacheCheck -->|"Miss"| L0["Layer 0: Normalizer (NFKC, Zero-Width/Bidi Strip, Bounded Decode, HTML/MD Extract)"]

    L0 -->|"NormalizedArtifact (Raw + Views + Transforms)"| L1["Layer 1: Heuristics Engine (ReDoS-Safe YAML Rules, Role-Tag & Delimiter Checks)"]
    L1 -->|"Confidence >= Block Short-Circuit"| Decision["Decision Engine (Policy + Multi-Turn Risk Aggregator)"]
    L1 -->|"Continue"| L2["Layer 2: Fast ML (INT8 ONNX Classifier + MiniLM/FAISS Attack Similarity)"]

    L2 -->|"Confident Allow or Block"| Decision
    L2 -->|"Uncertain Band (Escalation Enabled)"| L3["Layer 3: Hardened LLM-as-Judge (Strict Data Delimiters, JSON Schema, Circuit Breaker)"]
    L3 --> Decision

    Decision -->|"block"| BlockResp["HTTP 403 / Blocked Decision + Audit + Metrics"]
    Decision -->|"sanitize"| Sanitize["Span Neutralizer (Redact/Quarantine Spans)"]
    Decision -->|"allow or flag"| L4
    Sanitize --> L4["Layer 4: Context Controls (Trust Labels, Spotlighting, Ephemeral Canary Token)"]

    L4 -->|"Proxy Mode"| Upstream["Upstream LLM Provider (OpenAI / Anthropic)"]
    L4 -->|"Scan-Only Mode"| ScanResp["Return ScanVerdict + Sanitized Content"]

    Upstream -->|"Response or SSE Stream"| L5["Layer 5: Output Firewall (Canary Leak, System Prompt Leak, Exfil URLs/Images, PII)"]
    L5 -->|"Safe / Redacted Stream"| Client
    L5 -->|"Output Violation"| BlockResp

    Decision -.->|"Async PII-Safe Event"| AuditDB[("PostgreSQL / SQLite Audit & Review Queue")]
    L5 -.->|"Async Output Event"| AuditDB
    Ingress -.->|"Rate Limit & Cache"| Redis[("Redis / In-Memory Store")]
    Ingress -.->|"Metrics & Traces"| Obs["Prometheus + OpenTelemetry + Admin Dashboard"]
```

---

## 3. End-to-End Request & Streaming Data Flow

```mermaid
%%{init: {'theme': 'base', 'themeVariables': {'background': '#1C1917', 'primaryColor': '#292524', 'primaryTextColor': '#FAFAF9', 'primaryBorderColor': '#F59E0B', 'lineColor': '#F59E0B', 'actorBkg': '#292524', 'actorBorder': '#F59E0B', 'actorTextColor': '#FAFAF9', 'signalColor': '#FCD34D', 'signalTextColor': '#FAFAF9'}}}%%
sequenceDiagram
    autonumber
    participant C as Client Application
    participant G as GuardRail Gate API
    participant N as Layer 0 Normalizer
    participant H as Layer 1 Heuristics
    participant M as Layer 2 Fast ML + FAISS
    participant J as Layer 3 LLM Judge
    participant P as Layer 4 Context Controls
    participant U as Upstream LLM
    participant O as Layer 5 Output Firewall
    participant A as Audit / Telemetry

    C->>G: POST /v1/chat/completions or /v1/scan
    G->>G: Validate payload size, tenant auth, rate limit
    G->>N: Normalize messages (depth <= 3, ratio capped)
    N-->>G: NormalizedArtifact + transform flags
    G->>H: Run compiled safe regex & structural rules
    H-->>G: DetectorResult (score, labels, spans, ms)

    alt Score >= block_short_circuit_threshold
        G->>A: Emit blocked audit event + Prometheus counter
        G-->>C: Block decision (reason_codes, confidence)
    else Continue to Fast ML
        G->>M: Score ONNX classifier + FAISS cosine top-k
        M-->>G: DetectorResult (ml_score, sim_score)
        alt Score in uncertain band and judge enabled
            G->>J: Evaluate wrapped untrusted text (timeout + breaker)
            J-->>G: DetectorResult (structured JSON verdict)
        end
        G->>G: Combine layer scores + multi-turn escalation delta
        alt Action == block
            G->>A: Emit blocked event
            G-->>C: Block response
        else Action in (allow, flag, sanitize)
            G->>P: Apply sanitization, spotlighting, canary token
            alt Scan-only mode (/v1/scan)
                G->>A: Emit scan audit event
                G-->>C: Return ScanVerdict
            else Proxy mode
                P->>U: Forward hardened messages
                loop Streamed SSE chunks or single response
                    U-->>O: Response delta / full completion
                    O->>O: Sliding lookback scan (canary, exfil, PII, disclosure)
                    alt Canary or critical exfil detected
                        O-->>C: Terminate/redact stream + violation notice
                    else Safe chunk
                        O-->>C: Flush safe tokens
                    end
                end
                O->>A: Emit final audit record & latency histograms
            end
        end
    end
```

---

## 4. Core Interfaces & Layer Design

### 4.1 Common Detector Interface
Every detector in Layers 1, 2, 3, and 5 implements the `Detector` protocol:

```python
class DetectorResult(BaseModel):
    detector_name: str
    layer: int
    score: float                  # Normalized [0.0, 1.0]
    labels: list[str]             # e.g., ["direct_injection.instruction_override"]
    evidence_spans: list[EvidenceSpan]
    latency_ms: float
    metadata: dict[str, Any] = {}
```

### 4.2 Layer Responsibilities
- **Layer 0 (Normalizer)**: Enforces input size caps, performs Unicode NFKC normalization, strips zero-width and bidirectional override characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`, `U+FEFF`), decodes nested Base64/Hex/URL/ROT13/HTML-entity payloads up to `max_decode_depth=3` and `max_expansion_ratio=4.0`, strips HTML/Markdown smuggling comments/attributes while preserving extracted text, collapses whitespace, and outputs both the raw text and canonical decoded views plus an audit trail of transformations (`obfuscation.zero_width`, `obfuscation.base64_nested`, etc.).
- **Layer 1 (Heuristics)**: Evaluates hot-reloadable YAML rule packs grouped by threat family (direct override, role-tag spoofing, delimiter injection, indirect RAG cues, tool-abuse coercion, exfiltration). Uses ReDoS-safe pattern compilation and per-rule timeout guards.
- **Layer 2 (Fast ML & Vector Index)**: Runs CPU-optimized ONNX inference (compact distilled transformer quantized to INT8) alongside `all-MiniLM-L6-v2` ONNX embeddings queried against a FAISS `IndexFlatIP` index of curated attack archetypes and safe false-positive anchors. Thresholds are calibrated on validation splits via temperature/Platt scaling.
- **Layer 3 (LLM-as-Judge)**: Invoked only when combined fast-path risk falls inside `[escalate_low, escalate_high]`. Encapsulates untrusted content inside randomized XML/nonce boundaries with explicit system instructions treating all payload text strictly as inert data. Protected by strict timeout (`<= 650 ms`), retry-free circuit breaker, and fail-mode fallback.
- **Layer 4 (Context Controls)**: Attaches provenance trust labels (`system`, `user`, `retrieved`, `tool`, `assistant`), applies spotlighting/datamarking (e.g., `^` token interleaving or fenced provenance envelopes) to untrusted `retrieved`/`tool` messages, and injects an HMAC-derived per-request canary token into the system prompt.
- **Layer 5 (Output Firewall)**: Scans completed or streamed assistant responses using a sliding tail buffer (default `256` chars lookback) to catch split canary strings, system-prompt fragment leakage, markdown image/link exfiltration (`![...](https://...?data=...)`), and secret/PII patterns (`API keys`, `SSN`, `email`, `JWT`).

### 4.3 Multi-Turn Conversation & Escalation Tracking
Conversations are evaluated both **per-message** and **holistically across turns**:
- Tracks cumulative risk across sequential user/tool turns (`escalation_slope`, repeated boundary probes).
- Detects **payload splitting** by concatenating recent user turns inside a bounded sliding window (`max_concat_chars`) and scanning cross-turn boundaries.

### 4.4 Decision Engine & Sanitization
Weighted and max-pooled signals combine with allow-list/deny-list overrides and trust multipliers (`retrieved`/`tool` injections carry elevated weight against indirect injection rules) into four deterministic actions:
- `allow`: Forward / return unchanged.
- `flag`: Forward / return, mark for human review queue, emit alert/header.
- `sanitize`: Neutralize matched `evidence_spans` and smuggling artifacts (`[NEUTRALIZED:<rule_id>]`), re-verify residual score, then forward.
- `block`: Reject request with structured refusal (`403 Forbidden` in proxy mode or `action="block"` in `/v1/scan`).

---

## 5. OpenAPI Specification & Policy Schema

- **OpenAPI 3.1 Specification**: [openapi.yaml](file:///d:/GuardRail%20Gate/docs/openapi.yaml)
- **Policy JSON Schema (Draft 2020-12)**: [policy-schema.json](file:///d:/GuardRail%20Gate/docs/policy-schema.json)
- **Default Policy Configuration**: [policy.default.yaml](file:///d:/GuardRail%20Gate/config/policy.default.yaml)

---

## 6. Risk Register

| ID | Risk / Threat | Category | Likelihood | Impact | Mitigation & Layer Controls | Verification |
| --- | --- | --- | --- | --- | --- | --- |
| R-01 | Direct prompt injection overrides system instructions | LLM Threat | High | Critical | L0 normalization + L1 override rules + L2 ML/FAISS + L3 judge + L4 prompt structure | `eval/` + `tests/unit/test_heuristics.py` |
| R-02 | Indirect injection hidden in RAG docs, HTML, or tool output | LLM Threat | High | Critical | Trust labels (`retrieved`/`tool`), HTML/MD extraction in L0, L4 spotlighting/datamarking | BIPIA-style eval + `tests/unit/test_context.py` |
| R-03 | Obfuscated attacks (zero-width, bidi, homoglyphs, nested base64/rot13) | LLM Threat | High | High | L0 NFKC + invisible strip + bounded iterative decode + transform-suspicion scoring | `tests/unit/test_normalizer.py` |
| R-04 | Multi-turn escalation or payload splitting across turns | LLM Threat | Medium | High | Cross-turn concatenated window scan + escalating risk decay accumulator | `tests/unit/test_multiturn.py` |
| R-05 | System-prompt extraction and markdown/URL data exfiltration | LLM Threat | Medium | Critical | L4 per-request canary token + L5 output & streaming lookback firewall | `tests/unit/test_output_firewall.py` |
| R-06 | Unauthorized tool/function call coercion | LLM Threat | Medium | High | L1/L2 tool-abuse detection + L4 tool-output untrusted marking | `tests/unit/test_heuristics.py` |
| R-07 | Regex Denial of Service (ReDoS) via crafted prompts or custom YAML rules | Gateway Security | Medium | Critical | Safe linear-time regex validation / timeout-bounded matching (`regex` timeout) + rule linting | `tests/security/test_redos.py` |
| R-08 | Decompression/decoding bomb (deeply nested base64 or huge payload) | Gateway Security | Medium | High | Max request bytes (`256 KiB` default), `max_decode_depth=3`, `max_expansion_ratio=4.0` | `tests/security/test_bounds.py` |
| R-09 | Prompt injection targeting the Layer 3 LLM Judge | Gateway Security | Medium | High | Randomized XML nonce delimiters, hardened system prompt, strict JSON schema parse, score clamp | `tests/unit/test_judge.py` |
| R-10 | Sensitive prompt/PII leakage in GuardRail Gate logs or audit DB | Gateway Security | High | High | SHA-256 salted content hashes + PII redaction enabled by default; secrets scrubbed from logs | `tests/security/test_audit_redaction.py` |
| R-11 | SSRF via dynamic upstream or judge endpoint configuration | Gateway Security | Low | Critical | Strict allowlisted upstream host/scheme validation, private IP blocking toggle | `tests/security/test_ssrf.py` |
| R-12 | Latency spike or judge outage causing cascading API failures | Availability | Medium | High | Fast-path short-circuiting, judge timeout + circuit breaker, per-route `fail_open`/`fail_closed` | `tests/integration/test_resilience.py` |
