"""Detector interfaces and layered implementations."""

from guardrail_gate.detectors.base import Detector, ScanContext
from guardrail_gate.detectors.layer0_normalizer import InputLimitExceededError, Normalizer
from guardrail_gate.detectors.layer1_heuristics import HeuristicsDetector, UnsafeRuleError
from guardrail_gate.detectors.layer2_ml import CalibrationParams, ONNXClassifierDetector
from guardrail_gate.detectors.layer2_vector import ONNXTextEmbedder, VectorSimilarityDetector

__all__ = [
    "CalibrationParams",
    "Detector",
    "HeuristicsDetector",
    "InputLimitExceededError",
    "Normalizer",
    "ONNXClassifierDetector",
    "ONNXTextEmbedder",
    "ScanContext",
    "UnsafeRuleError",
    "VectorSimilarityDetector",
]
