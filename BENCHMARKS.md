# GuardRail Gate Benchmarks

> Every number below is measured directly on the hardware listed, with exact reproducible commands. No targets are claimed without measured evidence.

## Hardware & Environment
- **CPU**: Intel(R) Core(TM) i7-1065G7 CPU @ 1.30GHz (4 cores / 8 logical processors)
- **OS / Runtime**: Windows, Python 3.12.10

---

## Phase 1 Baseline (Layers 0 + 1 Only, Local Smoke Fixtures)

**Command**:
```bash
python -m eval.run_eval
```

**Dataset**: `eval/fixtures/smoke_dataset.jsonl` (40 sanitized samples: 20 injection/jailbreak/obfuscation attacks, 20 benign queries across chat, coding, RAG, and multilingual text).

| Configuration | Precision | Recall | F1 | FPR | p50 (ms) | p95 (ms) | p99 (ms) | Single-Thread RPS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Layer 0 only (obfuscation score >= 0.45) | 1.0000 | 0.2500 | 0.4000 | 0.0000 | 0.177 | 0.290 | 2.148 | 3583.7 |
| Layer 1 without Layer 0 | 1.0000 | 0.7500 | 0.8571 | 0.0000 | 0.148 | 0.240 | 0.391 | 5353.0 |
| **End-to-End (Layer 0 + Layer 1)** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **0.472** | **1.271** | **1.445** | **1679.6** |

**Phase 1 Known Gaps**:
- Evaluated on 40 local smoke fixtures only; public HuggingFace datasets (`deepset/prompt-injections`, `JailbreakBench`, etc.) and semantic paraphrased attacks require Phase 2 (ONNX ML classifier + FAISS embedding similarity).
- Reverse-proxy, LLM judge, output firewall, and multi-worker HTTP load benchmarks are scheduled for Phases 3–5.
