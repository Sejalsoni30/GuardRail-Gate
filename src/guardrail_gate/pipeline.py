"""Core GuardRail Gate scanning pipeline (Layers 0-2, policies, lists, audit, fail-mode)."""

from __future__ import annotations

import logging
import time
import uuid

from guardrail_gate.config import Settings, get_settings
from guardrail_gate.detectors.base import ScanContext
from guardrail_gate.detectors.layer0_normalizer import InputLimitExceededError, Normalizer
from guardrail_gate.detectors.layer1_heuristics import HeuristicsDetector
from guardrail_gate.detectors.layer2_ml import CalibrationParams, ONNXClassifierDetector
from guardrail_gate.detectors.layer2_vector import ONNXTextEmbedder, VectorSimilarityDetector
from guardrail_gate.detectors.layer3_judge import (
    AnthropicJudgeBackend,
    JudgeBackend,
    LLMJudgeDetector,
    OpenAIJudgeBackend,
)
from guardrail_gate.detectors.layer4_context import harden_messages_context
from guardrail_gate.detectors.layer5_output import OutputFirewallDetector, StreamingOutputScanner
from guardrail_gate.lists import ListMatcher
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
from guardrail_gate.observability import get_tracer, observe_scan
from guardrail_gate.policies import PolicyProfile, PolicyResolver
from guardrail_gate.security import redact_pii, salted_hash, sanitize_log_field
from guardrail_gate.storage import (
    AuditEvent,
    CacheBackend,
    InMemoryRateLimiterCache,
    RedisRateLimiterCache,
    ReviewQueueItem,
    StoreBackend,
    create_store,
)

logger = logging.getLogger("guardrail_gate.pipeline")


class FailClosedError(RuntimeError):
    """Raised when an internal detector fails on a fail-closed route."""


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
    """Layered scanning pipeline with policy resolution, allow/deny lists, and audit logging."""

    def __init__(
        self,
        settings: Settings | None = None,
        ml_classifier: ONNXClassifierDetector | None = None,
        vector_detector: VectorSimilarityDetector | None = None,
        llm_judge: LLMJudgeDetector | None = None,
        policy_resolver: PolicyResolver | None = None,
        store: StoreBackend | None = None,
        cache: CacheBackend | None = None,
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
        self.llm_judge = llm_judge or self._load_llm_judge()
        self.output_firewall = OutputFirewallDetector()

        self.policy_resolver = policy_resolver or PolicyResolver(
            policy_path=self.settings.policy_path,
            default_api_key=self.settings.default_api_key,
        )
        self.store: StoreBackend = store or create_store(
            self.settings.database_path, self.settings.database_url
        )
        for persisted_tenant in self.store.load_tenant_policies():
            self.policy_resolver.upsert_tenant(persisted_tenant)

        if cache is not None:
            self.cache: CacheBackend = cache
        elif self.settings.redis_url:
            self.cache = RedisRateLimiterCache(self.settings.redis_url)
        else:
            self.cache = InMemoryRateLimiterCache()

        self.list_matcher = ListMatcher(
            salt=self.settings.audit_salt,
            regex_timeout_ms=self.settings.regex_timeout_ms,
        )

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

    def _load_llm_judge(self) -> LLMJudgeDetector | None:
        if not self.settings.enable_llm_judge or not self.settings.judge_url:
            return None
        backend: JudgeBackend
        if self.settings.judge_provider == "anthropic":
            backend = AnthropicJudgeBackend(
                endpoint_url=self.settings.judge_url,
                model=self.settings.judge_model,
                api_key=self.settings.judge_api_key or "",
                allowed_hosts=tuple(self.settings.allowed_upstream_hosts),
                block_private_ips=self.settings.block_private_upstream_ips,
            )
        else:
            backend = OpenAIJudgeBackend(
                endpoint_url=self.settings.judge_url,
                model=self.settings.judge_model,
                api_key=self.settings.judge_api_key or "",
                allowed_hosts=tuple(self.settings.allowed_upstream_hosts),
                block_private_ips=self.settings.block_private_upstream_ips,
            )
        return LLMJudgeDetector(backend=backend, timeout_ms=self.settings.judge_timeout_ms)

    def _effective_thresholds(
        self, policy: PolicyProfile, route: str, tenant_id: str
    ) -> tuple[float, float, float, float]:
        """Return (flag, sanitize, block, short_circuit) respecting calibration & policy."""
        # Use calibrated ML thresholds on unmodified default route when Layer 2 is active.
        if (
            route == "default"
            and tenant_id == "default"
            and (self.ml_classifier is not None or self.vector_detector is not None)
            and self.settings.calibration_path.exists()
        ):
            return (
                self.calibration.flag_threshold,
                self.calibration.sanitize_threshold,
                self.calibration.block_threshold,
                policy.thresholds.short_circuit_block,
            )
        return (
            policy.thresholds.flag,
            policy.thresholds.sanitize,
            policy.thresholds.block,
            policy.thresholds.short_circuit_block,
        )

    def _thresholds(self) -> tuple[float, float, float]:
        policy = self.policy_resolver.resolve()
        f_th, s_th, b_th, _ = self._effective_thresholds(policy, "default", "default")
        return f_th, s_th, b_th

    def _fuse_layer_scores(
        self,
        l1_score: float,
        ml_score: float | None,
        vec_score: float | None,
        trust: TrustLevel,
        policy: PolicyProfile,
    ) -> float:
        """Fuse Layer 1 + Layer 2 signals with policy trust weighting."""
        multiplier = policy.trust_multipliers.for_trust(trust)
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

        l2_eff = min(1.0, l2_fused * (0.40 if trust == TrustLevel.SYSTEM else multiplier))

        combined = max(l1_eff, l2_eff)
        if l1_eff >= 0.35 and l2_eff >= 0.45:
            combined = min(1.0, 1.0 - (1.0 - l1_eff) * (1.0 - 0.5 * l2_eff))
        return combined

    def scan(self, request: ScanRequest, tenant_id: str = "default") -> ScanResponse:
        """Inspect single text or multi-turn message list and return a gated verdict."""
        tracer = get_tracer()
        with tracer.start_as_current_span("guardrail.scan") as span:
            span.set_attribute("guardrail.route", request.route)
            span.set_attribute("guardrail.direction", request.direction.value)
            resp = self._scan_inner(request, tenant_id=tenant_id)
            span.set_attribute("guardrail.action", resp.action.value)
            span.set_attribute("guardrail.risk_score", resp.risk_score)
            return resp

    def _scan_inner(self, request: ScanRequest, tenant_id: str = "default") -> ScanResponse:
        overall_start = time.perf_counter()
        request_id = f"req_{uuid.uuid4().hex[:16]}"
        policy = self.policy_resolver.resolve(tenant_id=tenant_id, route=request.route)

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

        combined_raw = "\n".join(m.content for m in messages)
        max_bytes = min(self.settings.max_input_bytes, policy.max_input_bytes)
        if len(combined_raw.encode("utf-8", errors="replace")) > max_bytes:
            raise InputLimitExceededError(
                f"Input payload size exceeds configured limit of {max_bytes} bytes."
            )

        content_digest = salted_hash(combined_raw, self.settings.audit_salt)
        redacted_prev = (
            redact_pii(combined_raw)[:240] if policy.audit_redact_content else combined_raw[:240]
        )

        # 1. Explicit deny-list / allow-list check before heavy detectors
        deny_entries = self.store.get_list_entries("deny", tenant_id=tenant_id)
        deny_hit = self.list_matcher.match(combined_raw, deny_entries)
        if deny_hit is not None:
            total_ms = (time.perf_counter() - overall_start) * 1000.0
            resp = ScanResponse(
                request_id=request_id,
                action=Action.BLOCK,
                risk_score=1.0,
                confidence=1.0,
                reason_codes=[f"deny_list.{deny_hit.entry_id}"],
                latency_ms=round(total_ms, 3),
            )
            self._record_telemetry(resp, request, tenant_id, content_digest, redacted_prev)
            return resp

        allow_entries = self.store.get_list_entries("allow", tenant_id=tenant_id)
        allow_hit = self.list_matcher.match(combined_raw, allow_entries)
        if allow_hit is not None:
            total_ms = (time.perf_counter() - overall_start) * 1000.0
            resp = ScanResponse(
                request_id=request_id,
                action=Action.ALLOW,
                risk_score=0.0,
                confidence=1.0,
                reason_codes=[f"allow_list.{allow_hit.entry_id}"],
                latency_ms=round(total_ms, 3),
            )
            self._record_telemetry(resp, request, tenant_id, content_digest, redacted_prev)
            return resp

        # 2. Decision cache lookup for stateless non-sanitized scans
        cache_key = (
            f"{tenant_id}:{request.route}:{request.direction.value}:{content_digest}"
            if self.settings.enable_decision_cache
            and request.session_id is None
            and not request.sanitize
            and not deny_entries
            and not allow_entries
            else None
        )
        if cache_key is not None:
            cached = self.cache.get_cached_decision(cache_key)
            if cached is not None:
                cached_resp = ScanResponse.model_validate(cached)
                cached_resp = cached_resp.model_copy(
                    update={
                        "request_id": request_id,
                        "latency_ms": round((time.perf_counter() - overall_start) * 1000.0, 3),
                    }
                )
                self._record_telemetry(
                    cached_resp, request, tenant_id, content_digest, redacted_prev
                )
                return cached_resp

        # 3. Execute detection layers under policy fail_mode boundary
        try:
            resp = self._run_layers(
                request=request,
                request_id=request_id,
                tenant_id=tenant_id,
                messages=messages,
                policy=policy,
                overall_start=overall_start,
            )
        except (InputLimitExceededError, ValueError):
            raise
        except Exception as exc:
            logger.exception(
                "Detector error request_id=%s route=%s err=%s",
                request_id,
                sanitize_log_field(request.route),
                sanitize_log_field(str(exc)),
            )
            if policy.fail_mode == "open":
                total_ms = (time.perf_counter() - overall_start) * 1000.0
                resp = ScanResponse(
                    request_id=request_id,
                    action=Action.ALLOW,
                    risk_score=0.0,
                    confidence=0.5,
                    reason_codes=["internal.fail_open"],
                    latency_ms=round(total_ms, 3),
                )
                self._record_telemetry(
                    resp,
                    request,
                    tenant_id,
                    content_digest,
                    redacted_prev,
                    fail_open=True,
                )
                return resp
            raise FailClosedError(f"Fail-closed detector error for request {request_id}") from exc

        if cache_key is not None and resp.action in {Action.ALLOW, Action.BLOCK}:
            self.cache.set_cached_decision(cache_key, resp.model_dump(mode="json"))

        self._record_telemetry(resp, request, tenant_id, content_digest, redacted_prev)
        return resp

    def _run_layers(
        self,
        *,
        request: ScanRequest,
        request_id: str,
        tenant_id: str,
        messages: list[MessageInput],
        policy: PolicyProfile,
        overall_start: float,
    ) -> ScanResponse:
        flag_th, san_th, blk_th, sc_th = self._effective_thresholds(
            policy, request.route, tenant_id
        )
        all_results: list[DetectorResult] = []
        all_transforms: list[str] = []
        all_reasons: list[str] = []
        sanitized_messages: list[MessageInput] = []
        max_effective_score = 0.0
        has_spans = False

        if request.direction == ScanDirection.OUTBOUND:
            for idx, msg in enumerate(messages):
                ctx = ScanContext(
                    request_id=request_id,
                    direction=ScanDirection.OUTBOUND,
                    trust_level=TrustLevel.ASSISTANT,
                    route=request.route,
                    tenant_id=tenant_id,
                    session_id=request.session_id,
                    canary_token=request.canary_token,
                )
                if policy.layers.output_firewall:
                    out_res = self.output_firewall.inspect(
                        msg.content,
                        ctx,
                        system_prompt_override=request.system_prompt,
                    )
                    out_res.metadata["message_index"] = idx
                    all_results.append(out_res)
                    all_reasons.extend(out_res.labels)
                    max_effective_score = max(max_effective_score, out_res.score)
                    if out_res.evidence_spans:
                        has_spans = True
                    san_out = (
                        self.output_firewall.sanitize_output(
                            msg.content, canary_token=request.canary_token
                        )
                        if policy.redact_pii_output
                        else msg.content
                    )
                else:
                    san_out = msg.content
                sanitized_messages.append(
                    MessageInput(
                        role=msg.role,
                        content=san_out,
                        trust_level=msg.trust_level,
                        source_id=msg.source_id,
                    )
                )

            action = self._decide(
                max_effective_score,
                flag_th=flag_th,
                san_th=san_th,
                blk_th=blk_th,
                sc_th=sc_th,
                sanitization_mode=policy.sanitization_mode,
                force_sanitize=request.sanitize,
                has_spans=has_spans,
            )
            confidence = self._compute_confidence(max_effective_score, action, flag_th=flag_th)
            total_ms = (time.perf_counter() - overall_start) * 1000.0
            return ScanResponse(
                request_id=request_id,
                action=action,
                risk_score=round(max_effective_score, 4),
                confidence=round(confidence, 4),
                reason_codes=list(dict.fromkeys(all_reasons)),
                sanitized_text=(
                    sanitized_messages[0].content
                    if (
                        request.messages is None
                        and (action in {Action.SANITIZE, Action.BLOCK} or request.sanitize)
                    )
                    else None
                ),
                sanitized_messages=(
                    sanitized_messages
                    if (
                        request.messages is not None
                        and (action in {Action.SANITIZE, Action.BLOCK} or request.sanitize)
                    )
                    else None
                ),
                transformations=[],
                layer_results=all_results,
                latency_ms=round(total_ms, 3),
            )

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

            l1_score = 0.0
            l1_spans: list[EvidenceSpan] = []
            if policy.layers.heuristics:
                l1_res = self.heuristics.inspect(artifact.canonical_text, ctx)
                l1_res.metadata["message_index"] = idx
                l1_res.metadata["trust_level"] = trust.value
                l1_score = l1_res.score
                l1_spans = l1_res.evidence_spans
                if l1_spans:
                    has_spans = True
                l1_eff = min(1.0, l1_score * policy.trust_multipliers.for_trust(trust))
                short_circuited = trust != TrustLevel.SYSTEM and l1_eff >= sc_th
                l1_res.metadata["short_circuited"] = short_circuited
                all_results.append(l1_res)
                all_reasons.extend(l1_res.labels)
            else:
                short_circuited = False

            ml_score: float | None = None
            vec_score: float | None = None
            if not short_circuited and trust != TrustLevel.SYSTEM:
                if policy.layers.ml_classifier and self.ml_classifier is not None:
                    ml_res = self.ml_classifier.inspect(artifact.canonical_text, ctx)
                    ml_res.metadata["message_index"] = idx
                    all_results.append(ml_res)
                    all_reasons.extend(ml_res.labels)
                    ml_score = ml_res.score

                if policy.layers.vector_similarity and self.vector_detector is not None:
                    vec_res = self.vector_detector.inspect(artifact.canonical_text, ctx)
                    vec_res.metadata["message_index"] = idx
                    all_results.append(vec_res)
                    all_reasons.extend(vec_res.labels)
                    vec_score = vec_res.score

            effective_score = self._fuse_layer_scores(l1_score, ml_score, vec_score, trust, policy)
            max_effective_score = max(max_effective_score, effective_score)

            sanitized_content = _neutralize_spans(artifact.canonical_text, l1_spans)
            sanitized_messages.append(
                MessageInput(
                    role=msg.role,
                    content=sanitized_content,
                    trust_level=msg.trust_level,
                    source_id=msg.source_id,
                )
            )

        # Cross-turn payload-splitting scan across consecutive untrusted turns
        user_turns = [
            m.content
            for m in messages
            if m.effective_trust_level() in {TrustLevel.USER, TrustLevel.RETRIEVED, TrustLevel.TOOL}
        ]
        if len(user_turns) >= 2 and policy.layers.heuristics:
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
                    win_l1.score < sc_th
                    and policy.layers.ml_classifier
                    and self.ml_classifier is not None
                ):
                    win_ml = self.ml_classifier.inspect(win_artifact.canonical_text, win_ctx)
                    win_ml.metadata["cross_turn_window"] = True
                    win_ml_score = win_ml.score
                    if win_ml.score >= flag_th:
                        all_results.append(win_ml)
                        all_reasons.extend(win_ml.labels)

                win_fused = self._fuse_layer_scores(
                    win_l1.score, win_ml_score, None, TrustLevel.USER, policy
                )
                if win_fused > max_effective_score:
                    max_effective_score = win_fused
                    all_reasons.extend(win_l1.labels)
                    all_reasons.append("multi_turn.payload_splitting")
                    all_results.append(win_l1)

        # Cross-request session escalation tracking
        if request.session_id:
            history = self.cache.record_session_risk(request.session_id, max_effective_score)
            if len(history) >= 3:
                rising = history[-1] > history[-2] > history[-3] and sum(history[-3:]) >= 1.10
                sustained = sum(1 for r in history[-5:] if r >= 0.35) >= 3
                if rising or sustained:
                    max_effective_score = min(1.0, max_effective_score + 0.18)
                    all_reasons.append("multi_turn.escalation_detected")

        # Layer 3 LLM-as-Judge escalation ONLY for uncertain fast-path band
        judge_active = self.llm_judge is not None and (
            policy.layers.llm_judge or self.settings.enable_llm_judge
        )
        if (
            judge_active
            and self.llm_judge is not None
            and policy.thresholds.escalate_low
            <= max_effective_score
            <= policy.thresholds.escalate_high
        ):
            untrusted_joined = "\n".join(
                m.content for m in messages if m.effective_trust_level() != TrustLevel.SYSTEM
            )
            j_ctx = ScanContext(
                request_id=request_id,
                direction=request.direction,
                trust_level=TrustLevel.USER,
                route=request.route,
                tenant_id=tenant_id,
                session_id=request.session_id,
            )
            j_res = self.llm_judge.inspect(untrusted_joined, j_ctx)
            all_results.append(j_res)
            if not j_res.metadata.get("skipped") and "judge.error" not in j_res.labels:
                all_reasons.extend(j_res.labels)
                blended = 0.40 * max_effective_score + 0.60 * j_res.score
                max_effective_score = max(blended, j_res.score if j_res.score >= 0.85 else blended)

        action = self._decide(
            max_effective_score,
            flag_th=flag_th,
            san_th=san_th,
            blk_th=blk_th,
            sc_th=sc_th,
            sanitization_mode=policy.sanitization_mode,
            force_sanitize=request.sanitize,
            has_spans=has_spans,
        )
        confidence = self._compute_confidence(max_effective_score, action, flag_th=flag_th)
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

    def _record_telemetry(
        self,
        resp: ScanResponse,
        request: ScanRequest,
        tenant_id: str,
        content_hash: str,
        redacted_prev: str,
        *,
        fail_open: bool = False,
    ) -> None:
        self.store.record_audit(
            AuditEvent(
                request_id=resp.request_id,
                tenant_id=tenant_id,
                route=request.route,
                direction=request.direction.value,
                action=resp.action.value,
                risk_score=resp.risk_score,
                confidence=resp.confidence,
                reason_codes=resp.reason_codes,
                latency_ms=resp.latency_ms,
                content_hash=content_hash,
                redacted_preview=redacted_prev,
                fail_open_triggered=fail_open,
            )
        )
        if resp.action == Action.FLAG:
            self.store.enqueue_review(
                ReviewQueueItem(
                    request_id=resp.request_id,
                    tenant_id=tenant_id,
                    route=request.route,
                    risk_score=resp.risk_score,
                    reason_codes=resp.reason_codes,
                    redacted_preview=redacted_prev,
                    content_hash=content_hash,
                )
            )
        observe_scan(resp, route=request.route, direction=request.direction.value)
        logger.info(
            "scan_completed",
            extra={
                "request_id": resp.request_id,
                "action": resp.action.value,
                "route": request.route,
                "latency_ms": resp.latency_ms,
            },
        )

    def _decide(
        self,
        risk_score: float,
        *,
        flag_th: float,
        san_th: float,
        blk_th: float,
        sc_th: float,
        sanitization_mode: str,
        force_sanitize: bool,
        has_spans: bool,
    ) -> Action:
        if (force_sanitize or sanitization_mode == "prefer_sanitize") and risk_score >= flag_th:
            if risk_score >= sc_th or (
                risk_score >= blk_th and not has_spans and not force_sanitize
            ):
                return Action.BLOCK
            if has_spans or force_sanitize:
                return Action.SANITIZE
        if risk_score >= blk_th:
            return Action.BLOCK
        if risk_score >= san_th:
            return Action.SANITIZE if (has_spans and sanitization_mode != "off") else Action.BLOCK
        if risk_score >= flag_th:
            return Action.FLAG
        return Action.ALLOW

    def harden_for_proxy(
        self,
        messages: list[MessageInput],
        policy: PolicyProfile,
        request_id: str,
    ) -> tuple[list[MessageInput], str | None]:
        """Apply Layer 4 spotlighting and canary injection before forwarding upstream."""
        if not policy.layers.context_controls:
            return messages, None
        return harden_messages_context(
            messages,
            secret_salt=self.settings.audit_salt,
            request_id=request_id,
            spotlight_untrusted=policy.spotlight_untrusted,
            inject_canary=policy.inject_canary,
            spotlight_mode=self.settings.spotlight_mode,
        )

    def create_stream_scanner(
        self,
        policy: PolicyProfile,
        *,
        canary_token: str | None,
        system_prompt: str | None,
        tenant_id: str,
        route: str,
        request_id: str,
    ) -> StreamingOutputScanner:
        """Build a Layer 5 incremental streaming output scanner for SSE responses."""
        ctx = ScanContext(
            request_id=request_id,
            direction=ScanDirection.OUTBOUND,
            trust_level=TrustLevel.ASSISTANT,
            route=route,
            tenant_id=tenant_id,
            canary_token=canary_token,
        )
        detector = OutputFirewallDetector(system_prompt=system_prompt)
        return StreamingOutputScanner(
            detector=detector,
            context=ctx,
            block_threshold=policy.thresholds.block,
            redact_pii_output=policy.redact_pii_output,
        )

    def _compute_confidence(self, risk_score: float, action: Action, *, flag_th: float) -> float:
        if action == Action.ALLOW:
            return max(0.5, 1.0 - risk_score)
        if action == Action.BLOCK:
            return max(0.5, risk_score)
        return max(0.5, min(0.95, 0.5 + abs(risk_score - flag_th)))
