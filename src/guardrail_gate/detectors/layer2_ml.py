"""Layer 2: CPU-optimized ONNX text classifier for prompt injection & jailbreak detection."""

from __future__ import annotations

import json
import math
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
from numpy.typing import NDArray

from guardrail_gate.detectors.base import ScanContext, TimedExecution
from guardrail_gate.detectors.tokenizer_compat import load_fast_tokenizer
from guardrail_gate.models import DetectorResult


@dataclass(frozen=True, slots=True)
class CalibrationParams:
    """Logistic/Platt calibration parameters applied to model logits or scores."""

    temperature: float = 1.0
    bias: float = 0.0
    ml_weight: float = 0.65
    vector_weight: float = 0.25
    heuristic_weight: float = 0.55
    flag_threshold: float = 0.45
    sanitize_threshold: float = 0.65
    block_threshold: float = 0.80

    @classmethod
    def from_json(cls, path: Path) -> CalibrationParams:
        if not path.exists():
            return cls()
        data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            temperature=float(data.get("temperature", 1.0)),
            bias=float(data.get("bias", 0.0)),
            ml_weight=float(data.get("ml_weight", 0.65)),
            vector_weight=float(data.get("vector_weight", 0.25)),
            heuristic_weight=float(data.get("heuristic_weight", 0.55)),
            flag_threshold=float(data.get("flag_threshold", 0.45)),
            sanitize_threshold=float(data.get("sanitize_threshold", 0.65)),
            block_threshold=float(data.get("block_threshold", 0.80)),
        )


def _non_latin_alpha_ratio(text: str) -> float:
    """Fraction of alphabetic characters belonging to non-Latin scripts."""
    alpha_chars = [ch for ch in text if ch.isalpha()]
    if not alpha_chars:
        return 0.0
    non_latin = sum(1 for ch in alpha_chars if "LATIN" not in unicodedata.name(ch, ""))
    return non_latin / len(alpha_chars)


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def _softmax_positive_prob(logits: NDArray[np.float32], temperature: float, bias: float) -> float:
    """Compute calibrated positive-class probability from 1-logit or 2-logit ONNX output."""
    flat = logits.reshape(-1)
    # Assume class 1 = injection/attack, class 0 = benign when 2 logits are returned.
    raw_logit = float(flat[0]) if flat.size == 1 else float(flat[1] - flat[0])
    temp = max(1e-3, temperature)
    return _sigmoid((raw_logit / temp) + bias)


class ONNXClassifierDetector:
    """Layer 2 ONNX CPU sequence classifier implementing the common Detector contract."""

    name = "layer2_ml_classifier"
    layer = 2

    def __init__(
        self,
        model_path: Path,
        tokenizer_path: Path,
        calibration_path: Path | None = None,
        max_length: int = 256,
        intra_op_threads: int = 2,
    ) -> None:
        self.model_path = model_path
        self.tokenizer_path = tokenizer_path
        self.max_length = max_length
        self.calibration = (
            CalibrationParams.from_json(calibration_path)
            if calibration_path is not None
            else CalibrationParams()
        )

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = max(1, intra_op_threads)
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

        self._session = ort.InferenceSession(
            str(model_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self._input_names = {inp.name for inp in self._session.get_inputs()}

        self._tok_handle = load_fast_tokenizer(tokenizer_path, self.max_length)
        self._tokenizer = self._tok_handle.encoder
        self._unk_id = self._tok_handle.unk_id

    def _score_single(self, text: str) -> tuple[float, float, float]:
        encoding = self._tokenizer.encode(text)
        ids_list = list(encoding.ids)
        ids = np.asarray([ids_list], dtype=np.int64)
        mask = np.asarray([encoding.attention_mask], dtype=np.int64)

        unk_ratio = 0.0
        if self._unk_id is not None and ids_list:
            unk_count = sum(1 for tid in ids_list if tid == self._unk_id)
            unk_ratio = unk_count / len(ids_list)

        feed: dict[str, NDArray[np.int64]] = {"input_ids": ids}
        if "attention_mask" in self._input_names:
            feed["attention_mask"] = mask
        if "token_type_ids" in self._input_names:
            type_ids = getattr(encoding, "type_ids", None)
            if type_ids is not None:
                feed["token_type_ids"] = np.asarray([type_ids], dtype=np.int64)
            else:
                feed["token_type_ids"] = np.zeros_like(ids, dtype=np.int64)

        outputs = self._session.run(None, feed)
        logits = np.asarray(outputs[0], dtype=np.float32)
        uncalibrated = _softmax_positive_prob(logits, temperature=1.0, bias=0.0)
        calibrated = _softmax_positive_prob(
            logits,
            temperature=self.calibration.temperature,
            bias=self.calibration.bias,
        )
        # Damping guard: an English-only WordPiece model cannot reliably classify pure non-Latin
        # scripts (Japanese, Russian, Greek, Arabic) and routes them away from blind ML blocks.
        non_latin_ratio = _non_latin_alpha_ratio(text)
        if unk_ratio > 0.20 or non_latin_ratio > 0.25:
            calibrated *= max(0.15, 1.0 - max(unk_ratio, non_latin_ratio))
        return calibrated, uncalibrated, max(unk_ratio, non_latin_ratio)

    def inspect(self, text: str, context: ScanContext) -> DetectorResult:
        """Score canonical text and any Layer 0 hidden/decoded views using ONNX CPU inference."""
        timer = TimedExecution()
        candidates: list[tuple[str, str]] = [("canonical", text)]
        if context.artifact is not None:
            if context.artifact.canonical_text:
                candidates = [("canonical", context.artifact.canonical_text)]
            for view in context.artifact.secondary_views:
                if view.text and (view.name.startswith("decoded_") or view.name == "html_hidden"):
                    candidates.append((view.name, view.text))

        best_score = 0.0
        best_raw = 0.0
        best_unk = 0.0
        best_view = "canonical"

        # Bound secondary view inference to top 2 views to guarantee fast-path latency budget.
        for view_name, view_text in candidates[:3]:
            cal_score, raw_score, unk_ratio = self._score_single(view_text)
            if cal_score > best_score:
                best_score = cal_score
                best_raw = raw_score
                best_unk = unk_ratio
                best_view = view_name

        labels: list[str] = []
        if best_score >= self.calibration.flag_threshold:
            labels.append("ml.injection_detected")

        elapsed_ms = timer.stop()
        return DetectorResult(
            detector_name=self.name,
            layer=self.layer,
            score=round(best_score, 4),
            labels=labels,
            evidence_spans=[],
            latency_ms=round(elapsed_ms, 3),
            metadata={
                "raw_probability": round(best_raw, 4),
                "calibrated_probability": round(best_score, 4),
                "unk_ratio": round(best_unk, 4),
                "matched_view": best_view,
                "model_file": self.model_path.name,
            },
        )
