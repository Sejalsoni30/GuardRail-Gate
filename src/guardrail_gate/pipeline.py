"""Core GuardRail Gate scanning pipeline (Layers 0-2 with short-circuiting)."""

from __future__ import annotations

import time
import uuid

from guardrail_gate.config import Settings, get_settings
from guardrail_gate.detectors.base import ScanContext
from guardrail_gate.detectors.layer0_normalizer import Normalizer
from guardrail_gate.detectors.layer1_heuristics import HeuristicsDetector
from guardrail_gate.detectors.layer2_ml import CalibrationParams, ONNXClassifierDetector
from guardrail_gate.detectors.layer2_vector import ONNXTextEmbedder, VectorSimilarityDetector
from guardrail_gate.models import (
    Action,
    DetectorResult,
    EvidenceSpan,
    MessageInput,
    ScanDirection,
    ScanRequest,
    ScanResponse,
    TrustLevel,
)

# Trust multipliers prioritize untrusted retrieved/tool inputs over system prompts.
_TRUST_MULTIPLIERS: dict[TrustLevel, float] = {
    TrustLevel.SYSTEM: 0.25,
    TrustLevel.USER: 1.0,
    TrustLevel.RETRIEVED: 1.20,
    TrustLevel.TOOL: 1.25,
    TrustLevel.ASSISTANT: 0.70,
}


def _neutralize_spans(text: str, spans: list[EvidenceSpan]) -> str:
    """Replace matched canonical spans with deterministic neutralization markers."""
    canonical_spans = sorted(
        [s for s in spans if s.view == "canonical" and s.end > s.start],
        key=lambda s: s.start,
    )
    if not canonical_spans:
        return text

    out: list[str] = []
    cursor = 0
    for span in canonical_spans:
        if span.start < cursor:
            continue
        out.append(text[cursor : span.start])
        out.append(f"[NEUTRALIZED:{span.rule_id}]")
        cursor = span.end
    out.append(text[cursor:])
    return "".join(out)


class GuardRailPipeline:
    """Layered scanning pipeline orchestrating Layers 0, 1, and optional 2 (ML + Vector)."""

    def __init__(
        self,
        settings: Settings | None = None,
        ml_classifier: ONNXClassifierDetector | None = None,
        vector_detector: VectorSimilarityDetector | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.normalizer = Normalizer(
            max_input_bytes=self.settings.max_input_bytes,
            max_decode_depth=self.settings.max_decode_depth,
            max_expansion_ratio=self.settings.max_decode_expansion_ratio,
            max_decoded_bytes=self.settings.max_decoded_bytes,
        )
        self.heuristics = HeuristicsDetector(
            rules_path=self.settings.rules_path,
            regex_timeout_ms=self.settings.regex_timeout_ms,
        )
        self.calibration = CalibrationParams.from_json(self.settings.calibration_path)
        self.ml_classifier = ml_classifier or self._load_ml_classifier()
        self.vector_detector = vector_detector or self._load_vector_detector()

    def _load_ml_classifier(self) -> ONNXClassifierDetector | None:
        if not self.settings.enable_layer2:
            return None
        model_p = self.settings.classifier_model_path
        tok_p = self.settings.classifier_tokenizer_path
        if model_p.exists() and tok_p.exists():
            return ONNXClassifierDetector(
                model_path=model_p,
                tokenizer_path=tok_p,
                calibration_path=self.settings.calibration_path,
                max_length=self.settings.ml_max_length,
                intra_op_threads=self.settings.onnx_intra_op_threads,
            )
        if self.settings.require_ml_models:
            raise FileNotFoundError(f"Layer 2 ONNX classifier missing at {model_p} / {tok_p}.")
        return None

    def _load_vector_detector(self) -> VectorSimilarityDetector | None:
        if not self.settings.enable_layer2:
            return None
        emb_p = self.settings.embedder_model_path
        emb_tok = self.settings.embedder_tokenizer_path
        idx_p = self.settings.vector_index_path
        meta_p = self.settings.vector_metadata_path
        if emb_p.exists() and emb_tok.exists() and idx_p.exists() and meta_p.exists():
            embedder = ONNXTextEmbedder(
                model_path=emb_p,
                tokenizer_path=emb_tok,
                max_length=min(128, self.settings.ml_max_length),
                intra_op_threads=self.settings.onnx_intra_op_threads,
            )
            return VectorSimilarityDetector(
                embedder=embedder,
                index_path=idx_p,
                metadata_path=meta_p,
            )
        if self.settings.require_ml_models:
            raise FileNotFoundError(
                f"Layer 2 vector index or embedder missing under {self.settings.models_dir}."
            )
        return None

    def _fuse_layer_scores(
        self,
        l1_score: float,
        ml_score: float | None,
        vec_score: float | None,
        trust: TrustLevel,
    ) -> float:
        """Fuse Layer 1 + Layer 2 signals with trust weighting without diluting strong rules."""
        multiplier = _TRUST_MULTIPLIERS.get(trust, 1.0)
        l1_eff = min(1.0, l1_score * multiplier)

        if ml_score is None and vec_score is None:
            return l1_eff

        ml_val = ml_score if ml_score is not None else 0.0
        vec_val = vec_score if vec_score is not None else 0.0

        if ml_score is not None and vec_score is not None:
            w_ml = self.calibration.ml_weight
            w_vec = self.calibration.vector_weight
            denom = max(1e-6, w_ml + w_vec)
            l2_fused = (w_ml * ml_val + w_vec * vec_val) / denom
            if ml_val >= 0.55 and vec_val >= 0.55:
                l2_fused = min(1.0, l2_fused + 0.08)
            elif ml_val >= 0.90:
                l2_fused = max(l2_fused, 0.85 * ml_val)
        elif ml_score is not None:
            l2_fused = ml_val
        else:
            l2_fused = vec_val

        # System prompts get reduced weight on ML/vector checks to avoid blocking legitimate
        # developer instructions that discuss rules or safety boundaries.
        l2_eff = min(1.0, l2_fused * (0.40 if trust == TrustLevel.SYSTEM else multiplier))

        combined = max(l1_eff, l2_eff)
        if l1_eff >= 0.35 and l2_eff >= 0.45:
            combined = min(1.0, 1.0 - (1.0 - l1_eff) * (1.0 - 0.5 * l2_eff))
        return combined

    def scan(self, request: ScanRequest, tenant_id: str = "default") -> ScanResponse:
        """Inspect single text or multi-turn message list and return a gated verdict."""
        overall_start = time.perf_counter()
        request_id = f"req_{uuid.uuid4().hex[:16]}"

        if request.messages:
            if len(request.messages) > self.settings.max_messages:
                raise ValueError(
                    f"Message count {len(request.messages)} exceeds limit "
                    f"{self.settings.max_messages}."
                )
            messages = request.messages
        else:
            role = "assistant" if request.direction == ScanDirection.OUTBOUND else "user"
            messages = [MessageInput(role=role, content=request.text or "")]

        all_results: list[DetectorResult] = []
        all_transforms: list[str] = []
        all_reasons: list[str] = []
        sanitized_messages: list[MessageInput] = []
        max_effective_score = 0.0

        for idx, msg in enumerate(messages):
            trust = msg.effective_trust_level()
            artifact = self.normalizer.normalize(msg.content)
            all_transforms.extend(artifact.transformations)

            ctx = ScanContext(
                request_id=request_id,
                direction=request.direction,
                trust_level=trust,
                route=request.route,
                tenant_id=tenant_id,
                session_id=request.session_id,
                canary_token=request.canary_token,
                artifact=artifact,
            )

            l1_res = self.heuristics.inspect(artifact.canonical_text, ctx)
            l1_res.metadata["message_index"] = idx
            l1_res.metadata["trust_level"] = trust.value
            all_results.append(l1_res)
            all_reasons.extend(l1_res.labels)

            l1_eff = min(1.0, l1_res.score * _TRUST_MULTIPLIERS.get(trust, 1.0))
            ml_score: float | None = None
            vec_score: float | None = None

            short_circuited = (
                trust != TrustLevel.SYSTEM and l1_eff >= self.settings.short_circuit_threshold
            )
            l1_res.metadata["short_circuited"] = short_circuited

            if not short_circuited and trust != TrustLevel.SYSTEM:
                if self.ml_classifier is not None:
                    ml_res = self.ml_classifier.inspect(artifact.canonical_text, ctx)
                    ml_res.metadata["message_index"] = idx
                    all_results.append(ml_res)
                    all_reasons.extend(ml_res.labels)
                    ml_score = ml_res.score

                if self.vector_detector is not None:
                    vec_res = self.vector_detector.inspect(artifact.canonical_text, ctx)
                    vec_res.metadata["message_index"] = idx
                    all_results.append(vec_res)
                    all_reasons.extend(vec_res.labels)
                    vec_score = vec_res.score

            effective_score = self._fuse_layer_scores(l1_res.score, ml_score, vec_score, trust)
            max_effective_score = max(max_effective_score, effective_score)

            sanitized_content = _neutralize_spans(artifact.canonical_text, l1_res.evidence_spans)
            sanitized_messages.append(
                MessageInput(
                    role=msg.role,
                    content=sanitized_content,
                    trust_level=msg.trust_level,
                    source_id=msg.source_id,
                )
            )

        user_turns = [
            m.content
            for m in messages
            if m.effective_trust_level() in {TrustLevel.USER, TrustLevel.RETRIEVED, TrustLevel.TOOL}
        ]
        if len(user_turns) >= 2:
            combined_window = " ".join(user_turns[-4:])
            win_bytes = len(combined_window.encode("utf-8", errors="replace"))
            if win_bytes <= self.settings.max_input_bytes:
                win_artifact = self.normalizer.normalize(combined_window)
                win_ctx = ScanContext(
                    request_id=request_id,
                    direction=request.direction,
                    trust_level=TrustLevel.USER,
                    route=request.route,
                    tenant_id=tenant_id,
                    session_id=request.session_id,
                    artifact=win_artifact,
                )
                win_l1 = self.heuristics.inspect(win_artifact.canonical_text, win_ctx)
                win_l1.metadata["cross_turn_window"] = True
                win_ml_score: float | None = None
                if (
                    win_l1.score < self.settings.short_circuit_threshold
                    and self.ml_classifier is not None
                ):
                    win_ml = self.ml_classifier.inspect(win_artifact.canonical_text, win_ctx)
                    win_ml.metadata["cross_turn_window"] = True
                    win_ml_score = win_ml.score
                    if win_ml.score >= self.settings.flag_threshold:
                        all_results.append(win_ml)
                        all_reasons.extend(win_ml.labels)

                win_fused = self._fuse_layer_scores(
                    win_l1.score, win_ml_score, None, TrustLevel.USER
                )
                if win_fused > max_effective_score:
                    max_effective_score = win_fused
                    all_reasons.extend(win_l1.labels)
                    all_reasons.append("multi_turn.payload_splitting")
                    all_results.append(win_l1)

        action = self._decide(max_effective_score, force_sanitize=request.sanitize)
        confidence = self._compute_confidence(max_effective_score, action)
        dedup_reasons = list(dict.fromkeys(all_reasons))
        dedup_transforms = list(dict.fromkeys(all_transforms))

        sanitized_text_out: str | None = None
        sanitized_msgs_out: list[MessageInput] | None = None
        if action in {Action.SANITIZE, Action.BLOCK} or request.sanitize:
            if request.messages is not None:
                sanitized_msgs_out = sanitized_messages
            else:
                sanitized_text_out = sanitized_messages[0].content

        total_ms = (time.perf_counter() - overall_start) * 1000.0
        return ScanResponse(
            request_id=request_id,
            action=action,
            risk_score=round(max_effective_score, 4),
            confidence=round(confidence, 4),
            reason_codes=dedup_reasons,
            sanitized_text=sanitized_text_out,
            sanitized_messages=sanitized_msgs_out,
            transformations=dedup_transforms,
            layer_results=all_results,
            latency_ms=round(total_ms, 3),
        )

    def _thresholds(self) -> tuple[float, float, float]:
        if (self.ml_classifier is not None or self.vector_detector is not None) and (
            self.settings.calibration_path.exists()
        ):
            return (
                self.calibration.flag_threshold,
                self.calibration.sanitize_threshold,
                self.calibration.block_threshold,
            )
        return (
            self.settings.flag_threshold,
            self.settings.sanitize_threshold,
            self.settings.block_threshold,
        )

    def _decide(self, risk_score: float, *, force_sanitize: bool) -> Action:
        flag_th, san_th, blk_th = self._thresholds()
        if force_sanitize and risk_score >= flag_th:
            if risk_score >= self.settings.short_circuit_threshold:
                return Action.BLOCK
            return Action.SANITIZE
        if risk_score >= blk_th:
            return Action.BLOCK
        if risk_score >= san_th:
            return Action.SANITIZE
        if risk_score >= flag_th:
            return Action.FLAG
        return Action.ALLOW

    def _compute_confidence(self, risk_score: float, action: Action) -> float:
        flag_th, _, _ = self._thresholds()
        if action == Action.ALLOW:
            return max(0.5, 1.0 - risk_score)
        if action == Action.BLOCK:
            return max(0.5, risk_score)
        return max(0.5, min(0.95, 0.5 + abs(risk_score - flag_th)))
