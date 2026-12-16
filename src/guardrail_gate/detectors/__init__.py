"""Detector interfaces and layered implementations across Layers 0-5."""

from guardrail_gate.detectors.base import Detector, ScanContext
from guardrail_gate.detectors.layer0_normalizer import InputLimitExceededError, Normalizer
from guardrail_gate.detectors.layer1_heuristics import HeuristicsDetector, UnsafeRuleError
from guardrail_gate.detectors.layer2_ml import CalibrationParams, ONNXClassifierDetector
from guardrail_gate.detectors.layer2_vector import ONNXTextEmbedder, VectorSimilarityDetector
from guardrail_gate.detectors.layer3_judge import (
    AnthropicJudgeBackend,
    CallableJudgeBackend,
    CircuitBreaker,
    LLMJudgeDetector,
    OpenAIJudgeBackend,
)
from guardrail_gate.detectors.layer4_context import (
    generate_canary_token,
    harden_messages_context,
    spotlight_text,
)
from guardrail_gate.detectors.layer5_output import (
    OutputFirewallDetector,
    StreamingOutputScanner,
    scan_stream_chunks,
)

__all__ = [
    "AnthropicJudgeBackend",
    "CalibrationParams",
    "CallableJudgeBackend",
    "CircuitBreaker",
    "Detector",
    "HeuristicsDetector",
    "InputLimitExceededError",
    "LLMJudgeDetector",
    "Normalizer",
    "ONNXClassifierDetector",
    "ONNXTextEmbedder",
    "OpenAIJudgeBackend",
    "OutputFirewallDetector",
    "ScanContext",
    "StreamingOutputScanner",
    "UnsafeRuleError",
    "VectorSimilarityDetector",
    "generate_canary_token",
    "harden_messages_context",
    "scan_stream_chunks",
    "spotlight_text",
]
