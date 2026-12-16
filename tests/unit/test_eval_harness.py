"""Tests for the evaluation harness and ablation runner."""

from __future__ import annotations

from pathlib import Path

from eval.run_eval import DEFAULT_DATASET_PATH, run_evaluation


def test_smoke_eval_runner_and_ablation(tmp_path: Path) -> None:
    out_file = tmp_path / "report.json"
    report = run_evaluation(dataset_path=DEFAULT_DATASET_PATH, output_path=out_file)
    assert out_file.exists()
    e2e = report["end_to_end"]
    assert e2e["total"] == 40
    assert e2e["recall"] >= 0.90
    assert e2e["fpr"] <= 0.05
    # Verify Layer 0 + Layer 1 outperforms raw Layer 1 without Layer 0 normalization
    raw_recall = report["ablation"]["layer1_without_layer0"]["recall"]
    assert e2e["recall"] > raw_recall
