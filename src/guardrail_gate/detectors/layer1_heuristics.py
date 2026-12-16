"""Layer 1: ReDoS-safe YAML heuristics engine with hot-reload."""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import regex
import yaml

from guardrail_gate.detectors.base import ScanContext, TimedExecution
from guardrail_gate.models import DetectorResult, EvidenceSpan

# Static guard rejecting obvious catastrophic-backtracking nested unbounded quantifiers.
_UNSAFE_QUANTIFIER_RE = regex.compile(r"\([^()]*[+*][^()]*\)[+*]|\(\.\*\)[+*\{]|\(\.\+\)[+*\{]")


class UnsafeRuleError(ValueError):
    """Raised when a YAML heuristic rule fails static ReDoS safety validation."""


@dataclass(frozen=True, slots=True)
class CompiledRule:
    """Validated, compiled heuristic rule."""

    rule_id: str
    category: str
    label: str
    weight: float
    pattern: regex.Pattern[str]
    views: tuple[str, ...]
    description: str


def _validate_regex_safety(rule_id: str, pattern_str: str) -> None:
    if len(pattern_str) > 1000:
        raise UnsafeRuleError(f"Rule {rule_id} exceeds max pattern length (1000 chars).")
    if _UNSAFE_QUANTIFIER_RE.search(pattern_str):
        raise UnsafeRuleError(
            f"Rule {rule_id} contains potentially catastrophic nested quantifiers."
        )


class HeuristicsDetector:
    """Layer 1 regex & structural heuristics detector backed by hot-reloadable YAML."""

    name = "layer1_heuristics"
    layer = 1

    def __init__(self, rules_path: Path, regex_timeout_ms: float = 15.0) -> None:
        self.rules_path = rules_path
        self.regex_timeout_sec = max(0.001, regex_timeout_ms / 1000.0)
        self._lock = threading.RLock()
        self._rules: list[CompiledRule] = []
        self._rules_version = "0.0.0"
        self._file_sha256 = ""
        self._last_mtime_ns = -1
        self.load_rules()

    @property
    def rules_version(self) -> str:
        """Currently loaded rule-pack version."""
        return self._rules_version

    @property
    def rule_count(self) -> int:
        """Number of active compiled rules."""
        return len(self._rules)

    def load_rules(self) -> None:
        """Load and validate rules from YAML on disk."""
        raw_bytes = self.rules_path.read_bytes()
        sha = hashlib.sha256(raw_bytes).hexdigest()
        stat = self.rules_path.stat()
        parsed: dict[str, Any] = yaml.safe_load(raw_bytes.decode("utf-8")) or {}

        compiled: list[CompiledRule] = []
        for entry in parsed.get("rules", []):
            rule_id = str(entry["id"])
            pattern_str = str(entry["pattern"])
            _validate_regex_safety(rule_id, pattern_str)

            flags = regex.IGNORECASE | regex.MULTILINE
            compiled_pat = regex.compile(pattern_str, flags)
            views_raw = entry.get("views", ["all"])
            views = tuple(str(v) for v in views_raw)

            compiled.append(
                CompiledRule(
                    rule_id=rule_id,
                    category=str(entry["category"]),
                    label=str(entry["label"]),
                    weight=min(1.0, max(0.0, float(entry["weight"]))),
                    pattern=compiled_pat,
                    views=views,
                    description=str(entry.get("description", "")),
                )
            )

        with self._lock:
            self._rules = compiled
            self._rules_version = str(parsed.get("version", "1.0.0"))
            self._file_sha256 = sha
            self._last_mtime_ns = stat.st_mtime_ns

    def reload_if_changed(self) -> bool:
        """Hot-reload rules if the YAML file's mtime and content hash changed."""
        if not self.rules_path.exists():
            return False
        stat = self.rules_path.stat()
        if stat.st_mtime_ns == self._last_mtime_ns:
            return False
        raw_bytes = self.rules_path.read_bytes()
        new_sha = hashlib.sha256(raw_bytes).hexdigest()
        if new_sha == self._file_sha256:
            with self._lock:
                self._last_mtime_ns = stat.st_mtime_ns
            return False
        self.load_rules()
        return True

    def inspect(self, text: str, context: ScanContext) -> DetectorResult:
        """Inspect canonical text plus Layer 0 secondary views with timeout protection."""
        timer = TimedExecution()
        self.reload_if_changed()

        with self._lock:
            active_rules = list(self._rules)

        views_to_scan: list[tuple[str, str]] = [("canonical", text)]
        if context.artifact is not None:
            if context.artifact.canonical_text and context.artifact.canonical_text != text:
                views_to_scan = [("canonical", context.artifact.canonical_text)]
            for sec in context.artifact.secondary_views:
                if sec.text:
                    views_to_scan.append((sec.name, sec.text))

        matched_rule_weights: dict[str, float] = {}
        matched_categories: set[str] = set()
        labels: list[str] = []
        evidence_spans: list[EvidenceSpan] = []
        timed_out_rules: list[str] = []

        for rule in active_rules:
            for view_name, view_text in views_to_scan:
                if "all" not in rule.views and not _view_matches(rule.views, view_name):
                    continue
                try:
                    match = rule.pattern.search(view_text, timeout=self.regex_timeout_sec)
                except TimeoutError:
                    timed_out_rules.append(rule.rule_id)
                    continue
                if match is not None:
                    matched_rule_weights[rule.rule_id] = max(
                        matched_rule_weights.get(rule.rule_id, 0.0),
                        rule.weight,
                    )
                    matched_categories.add(rule.category)
                    if rule.label not in labels:
                        labels.append(rule.label)
                    evidence_spans.append(
                        EvidenceSpan(
                            start=match.start(),
                            end=match.end(),
                            rule_id=rule.rule_id,
                            label=rule.label,
                            snippet=match.group(0)[:160],
                            view=view_name,
                        )
                    )
                    # One match per rule across views suffices and avoids duplicate noise.
                    break

        # Combine matched rule weights via noisy-OR: multiple distinct rules reinforce risk
        # smoothly without unbounded sum clipping, while strong single hits remain high.
        survival = 1.0
        for weight in matched_rule_weights.values():
            survival *= 1.0 - weight
        rule_score = 1.0 - survival

        if len(matched_categories) >= 2:
            rule_score = min(1.0, rule_score + 0.05 * (len(matched_categories) - 1))

        # Incorporate Layer 0 stealth obfuscation signal (bidi, heavy zero-width, decode bombs).
        l0_score = 0.0
        if context.artifact is not None:
            l0_score = context.artifact.suspicious_score
            if context.artifact.decode_limit_exceeded:
                labels.append("obfuscation.decode_limit_exceeded")
                l0_score = max(l0_score, 0.82)
            for tf in context.artifact.transformations:
                if tf.startswith("obfuscation.") and tf not in labels:
                    labels.append(tf)

        combined_score = min(1.0, 1.0 - (1.0 - rule_score) * (1.0 - 0.55 * l0_score))
        if context.artifact is not None and context.artifact.decode_limit_exceeded:
            combined_score = max(combined_score, 0.82)

        elapsed_ms = timer.stop()
        return DetectorResult(
            detector_name=self.name,
            layer=self.layer,
            score=round(combined_score, 4),
            labels=list(dict.fromkeys(labels)),
            evidence_spans=evidence_spans,
            latency_ms=round(elapsed_ms, 3),
            metadata={
                "rules_version": self._rules_version,
                "timed_out_rules": timed_out_rules,
                "matched_rule_ids": list(matched_rule_weights.keys()),
            },
        )


def _view_matches(rule_views: tuple[str, ...], view_name: str) -> bool:
    if view_name in rule_views:
        return True
    return any(view_name.startswith("decoded_") and rv.startswith("decoded_") for rv in rule_views)
