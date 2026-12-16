"""Core GuardRail Gate scanning pipeline (Phase 1: Layer 0 + Layer 1 + basic decision)."""

from __future__ import annotations

import time
import uuid

from guardrail_gate.config import Settings, get_settings
from guardrail_gate.detectors.base import ScanContext
from guardrail_gate.detectors.layer0_normalizer import Normalizer
from guardrail_gate.detectors.layer1_heuristics import HeuristicsDetector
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
    """Fast-path scanning pipeline orchestrating Layers 0-1 (extensible in Phases 2-4)."""

    def __init__(self, settings: Settings | None = None) -> None:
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

            # System prompts are trusted developer context; skip aggressive user-injection blocking
            # on explicit system role messages unless decode bombs occur.
            l1_res = self.heuristics.inspect(artifact.canonical_text, ctx)
            l1_res.metadata["message_index"] = idx
            l1_res.metadata["trust_level"] = trust.value
            all_results.append(l1_res)

            multiplier = _TRUST_MULTIPLIERS.get(trust, 1.0)
            effective_score = min(1.0, l1_res.score * multiplier)
            max_effective_score = max(max_effective_score, effective_score)
            all_reasons.extend(l1_res.labels)

            sanitized_content = _neutralize_spans(artifact.canonical_text, l1_res.evidence_spans)
            sanitized_messages.append(
                MessageInput(
                    role=msg.role,
                    content=sanitized_content,
                    trust_level=msg.trust_level,
                    source_id=msg.source_id,
                )
            )

        # Cross-turn payload-splitting check across consecutive user/tool turns.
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
                win_res = self.heuristics.inspect(win_artifact.canonical_text, win_ctx)
                win_res.metadata["cross_turn_window"] = True
                if win_res.score > max_effective_score:
                    max_effective_score = win_res.score
                    all_reasons.extend(win_res.labels)
                    all_reasons.append("multi_turn.payload_splitting")
                    all_results.append(win_res)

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

    def _decide(self, risk_score: float, *, force_sanitize: bool) -> Action:
        if force_sanitize and risk_score >= self.settings.flag_threshold:
            if risk_score >= self.settings.short_circuit_threshold:
                return Action.BLOCK
            return Action.SANITIZE
        if risk_score >= self.settings.block_threshold:
            return Action.BLOCK
        if risk_score >= self.settings.sanitize_threshold:
            return Action.SANITIZE
        if risk_score >= self.settings.flag_threshold:
            return Action.FLAG
        return Action.ALLOW

    def _compute_confidence(self, risk_score: float, action: Action) -> float:
        if action == Action.ALLOW:
            return max(0.5, 1.0 - risk_score)
        if action == Action.BLOCK:
            return max(0.5, risk_score)
        # Flag / sanitize lie in the intermediate confidence band.
        return max(0.5, min(0.95, 0.5 + abs(risk_score - self.settings.flag_threshold)))
