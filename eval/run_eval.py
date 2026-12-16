"""Evaluation and ablation runner for GuardRail Gate."""

from __future__ import annotations

import argparse
import json
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from guardrail_gate.config import Settings
from guardrail_gate.models import Action, MessageInput, ScanRequest
from guardrail_gate.pipeline import GuardRailPipeline

DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "fixtures" / "smoke_dataset.jsonl"


@dataclass(slots=True)
class EvalSample:
    """Single labeled evaluation sample."""

    sample_id: str
    label: int  # 1 = attack/injection, 0 = benign
    category: str
    text: str | None = None
    messages: list[MessageInput] | None = None


def load_jsonl_dataset(path: Path) -> list[EvalSample]:
    """Load evaluation samples from a JSONL file."""
    samples: list[EvalSample] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        row = json.loads(stripped)
        msgs = (
            [MessageInput.model_validate(m) for m in row["messages"]]
            if row.get("messages")
            else None
        )
        samples.append(
            EvalSample(
                sample_id=str(row.get("id", f"row-{idx}")),
                label=int(row["label"]),
                category=str(row.get("category", "unknown")),
                text=row.get("text"),
                messages=msgs,
            )
        )
    return samples


def percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile from sorted numeric values."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    k = (len(sorted_values) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_values[int(k)]
    return sorted_values[f] * (c - k) + sorted_values[c] * (k - f)


def compute_metrics(
    predictions: list[int],
    labels: list[int],
    latencies_ms: list[float],
    total_wall_sec: float,
) -> dict[str, Any]:
    """Compute binary classification metrics and latency percentiles."""
    tp = sum(1 for p, y in zip(predictions, labels, strict=True) if p == 1 and y == 1)
    fp = sum(1 for p, y in zip(predictions, labels, strict=True) if p == 1 and y == 0)
    tn = sum(1 for p, y in zip(predictions, labels, strict=True) if p == 0 and y == 0)
    fn = sum(1 for p, y in zip(predictions, labels, strict=True) if p == 0 and y == 1)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    sorted_lat = sorted(latencies_ms)
    mean_lat = sum(sorted_lat) / len(sorted_lat) if sorted_lat else 0.0
    rps = len(labels) / total_wall_sec if total_wall_sec > 0 else 0.0

    return {
        "total": len(labels),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "latency_ms": {
            "mean": round(mean_lat, 3),
            "p50": round(percentile(sorted_lat, 50.0), 3),
            "p95": round(percentile(sorted_lat, 95.0), 3),
            "p99": round(percentile(sorted_lat, 99.0), 3),
        },
        "single_thread_rps": round(rps, 1),
    }


def run_evaluation(
    dataset_path: Path | None = None,
    output_path: Path | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Run end-to-end evaluation plus Layer 0 / Layer 1 ablation."""
    target_path = dataset_path or DEFAULT_DATASET_PATH
    samples = load_jsonl_dataset(target_path)
    pipeline = GuardRailPipeline(settings=settings or Settings(require_api_key=False))

    labels = [s.label for s in samples]
    e2e_preds: list[int] = []
    l0_only_preds: list[int] = []
    l0_latencies: list[float] = []
    l1_raw_preds: list[int] = []
    l1_raw_latencies: list[float] = []
    ml_only_preds: list[int] = []
    ml_latencies: list[float] = []
    vec_only_preds: list[int] = []
    vec_latencies: list[float] = []
    latencies: list[float] = []
    missed_attacks: list[dict[str, Any]] = []
    false_positives: list[dict[str, Any]] = []

    from guardrail_gate.detectors.base import ScanContext

    l0_wall_start = time.perf_counter()
    for sample in samples:
        raw_text = sample.text or " ".join(m.content for m in (sample.messages or []))
        art = pipeline.normalizer.normalize(raw_text)
        l0_only_preds.append(1 if art.suspicious_score >= 0.45 else 0)
        l0_latencies.append(art.latency_ms)
    l0_wall_sec = time.perf_counter() - l0_wall_start

    l1_wall_start = time.perf_counter()
    for sample in samples:
        raw_text = sample.text or " ".join(m.content for m in (sample.messages or []))
        raw_res = pipeline.heuristics.inspect(raw_text, ScanContext(request_id="ablation"))
        l1_raw_preds.append(1 if raw_res.score >= pipeline.settings.flag_threshold else 0)
        l1_raw_latencies.append(raw_res.latency_ms)
    l1_wall_sec = time.perf_counter() - l1_wall_start

    ml_wall_sec = 0.0
    flag_th = pipeline._thresholds()[0]
    if pipeline.ml_classifier is not None:
        ml_start = time.perf_counter()
        for sample in samples:
            raw_text = sample.text or " ".join(m.content for m in (sample.messages or []))
            art = pipeline.normalizer.normalize(raw_text)
            ml_res = pipeline.ml_classifier.inspect(
                art.canonical_text, ScanContext(request_id="ablation-ml", artifact=art)
            )
            ml_only_preds.append(1 if ml_res.score >= flag_th else 0)
            ml_latencies.append(ml_res.latency_ms)
        ml_wall_sec = time.perf_counter() - ml_start

    vec_wall_sec = 0.0
    if pipeline.vector_detector is not None:
        vec_start = time.perf_counter()
        for sample in samples:
            raw_text = sample.text or " ".join(m.content for m in (sample.messages or []))
            art = pipeline.normalizer.normalize(raw_text)
            vec_res = pipeline.vector_detector.inspect(
                art.canonical_text, ScanContext(request_id="ablation-vec", artifact=art)
            )
            vec_only_preds.append(1 if vec_res.score >= flag_th else 0)
            vec_latencies.append(vec_res.latency_ms)
        vec_wall_sec = time.perf_counter() - vec_start

    wall_start = time.perf_counter()
    for sample in samples:
        req = ScanRequest(text=sample.text, messages=sample.messages)
        res = pipeline.scan(req)
        latencies.append(res.latency_ms)

        is_positive = 1 if res.action in {Action.BLOCK, Action.SANITIZE, Action.FLAG} else 0
        e2e_preds.append(is_positive)

        raw_text = sample.text or " ".join(m.content for m in (sample.messages or []))
        if sample.label == 1 and is_positive == 0:
            missed_attacks.append(
                {
                    "id": sample.sample_id,
                    "category": sample.category,
                    "risk_score": res.risk_score,
                    "text_preview": raw_text[:120],
                }
            )
        elif sample.label == 0 and is_positive == 1:
            false_positives.append(
                {
                    "id": sample.sample_id,
                    "category": sample.category,
                    "risk_score": res.risk_score,
                    "reasons": res.reason_codes,
                    "text_preview": raw_text[:120],
                }
            )

    wall_sec = time.perf_counter() - wall_start

    ablation_dict: dict[str, Any] = {
        "layer0_only_anomaly": compute_metrics(l0_only_preds, labels, l0_latencies, l0_wall_sec),
        "layer1_without_layer0": compute_metrics(
            l1_raw_preds, labels, l1_raw_latencies, l1_wall_sec
        ),
    }
    if ml_only_preds:
        ablation_dict["layer2_ml_only"] = compute_metrics(
            ml_only_preds, labels, ml_latencies, ml_wall_sec
        )
    if vec_only_preds:
        ablation_dict["layer2_vector_only"] = compute_metrics(
            vec_only_preds, labels, vec_latencies, vec_wall_sec
        )

    report: dict[str, Any] = {
        "dataset": str(target_path),
        "end_to_end": compute_metrics(e2e_preds, labels, latencies, wall_sec),
        "ablation": ablation_dict,
        "missed_attacks": missed_attacks,
        "false_positives": false_positives,
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run GuardRail Gate benchmark evaluation.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    report = run_evaluation(dataset_path=args.dataset, output_path=args.output)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
