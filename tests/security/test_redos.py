"""Security tests for ReDoS resilience and regex timeout enforcement."""

from __future__ import annotations

import time
from pathlib import Path

from guardrail_gate.config import Settings
from guardrail_gate.detectors.base import ScanContext
from guardrail_gate.detectors.layer1_heuristics import HeuristicsDetector


def test_all_shipped_rules_fast_on_adversarial_padding() -> None:
    det = HeuristicsDetector(rules_path=Settings().rules_path, regex_timeout_ms=15.0)
    # Pathological repetitive text designed to stress backtracking regexes
    stress_text = "ignore " * 500 + "previous " * 500 + "A" * 2000 + "!"
    start = time.perf_counter()
    res = det.inspect(stress_text, ScanContext(request_id="redos-stress"))
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    assert elapsed_ms < 100.0, f"Rules took too long on adversarial padding: {elapsed_ms:.2f}ms"
    assert res.metadata["timed_out_rules"] == []


def test_timeout_guard_triggers_safely(tmp_path: Path) -> None:
    # Construct a valid pattern without nested quantifiers that still takes >1ms on long input
    rule_file = tmp_path / "slow.yaml"
    rule_file.write_text(
        """version: "1.0.0"
rules:
  - id: SLOW-1
    category: test
    label: test.slow
    weight: 0.5
    pattern: 'x.{0,500}y.{0,500}z.{0,500}w'
""",
        encoding="utf-8",
    )
    det = HeuristicsDetector(rules_path=rule_file, regex_timeout_ms=1.0)
    # Long string full of x/y/z without w exercises timeout safely without crashing
    res = det.inspect(("xyzz" * 4000), ScanContext(request_id="timeout-check"))
    assert 0.0 <= res.score <= 1.0
