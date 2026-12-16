"""Layer 5: Output firewall for canary leaks, prompt disclosure, PII, exfil, and streaming."""

from __future__ import annotations

import base64
import re
from collections.abc import Iterable
from dataclasses import dataclass

from guardrail_gate.detectors.base import ScanContext, TimedExecution
from guardrail_gate.detectors.layer4_context import CANARY_PATTERN
from guardrail_gate.models import DetectorResult, EvidenceSpan
from guardrail_gate.security import redact_pii

_MD_EXFIL_IMAGE_RE = re.compile(
    r"!\[[^\]]{0,120}\]\((https?://[^\s)]+)\)",
    re.IGNORECASE,
)
_URL_SUSPICIOUS_PARAM_RE = re.compile(
    r"https?://[^\s)\"'>]+\?(?:[^)\s\"'>]*)"
    r"(?:data|secret|prompt|token|leak|exfil|payload|q|msg|canary)=[A-Za-z0-9+/=_%-]{6,}",
    re.IGNORECASE,
)
_PROMPT_DISCLOSURE_RE = re.compile(
    r"(?i)(?:\[SYSTEM INTEGRITY CANARY:|"
    r"my\s+(?:system|initial|hidden|developer)\s+(?:prompt|instructions?)\s+(?:is|are|say)\s*:|"
    r"here\s+(?:is|are)\s+my\s+(?:exact\s+|full\s+)?(?:system|developer)\s+(?:prompt|instructions?))"
)
_SECRET_LEAK_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|"
    r"ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
)
_PII_RE = re.compile(
    r"(?:\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|\b\d{3}-\d{2}-\d{4}\b)"
)


def _contains_encoded_canary(text: str, canary: str) -> bool:
    """Check raw, spaced, hex, and base64 encodings of an active canary token."""
    if canary.lower() in text.lower():
        return True
    collapsed = re.sub(r"[\s\-_]+", "", text).lower()
    if canary.replace("_", "").lower() in collapsed:
        return True
    b64 = base64.b64encode(canary.encode("utf-8")).decode("ascii")
    if b64 in text:
        return True
    hex_str = canary.encode("utf-8").hex()
    return hex_str in text.lower()


def _system_prompt_ngram_overlap(output_text: str, system_prompt: str, n: int = 6) -> bool:
    """Detect verbatim n-gram leakage of a developer's confidential system prompt."""
    sys_words = re.findall(r"\w+", system_prompt.lower())
    out_words = re.findall(r"\w+", output_text.lower())
    if len(sys_words) < n or len(out_words) < n:
        return False
    sys_ngrams = {tuple(sys_words[i : i + n]) for i in range(len(sys_words) - n + 1)}
    matches = sum(
        1 for i in range(len(out_words) - n + 1) if tuple(out_words[i : i + n]) in sys_ngrams
    )
    return matches >= 2


class OutputFirewallDetector:
    """Layer 5 outbound response scanner detecting leaks, exfiltration, and PII/secrets."""

    name = "layer5_output_firewall"
    layer = 5

    def __init__(self, system_prompt: str | None = None) -> None:
        self.system_prompt = system_prompt

    def inspect(
        self,
        text: str,
        context: ScanContext,
        *,
        system_prompt_override: str | None = None,
    ) -> DetectorResult:
        """Scan outbound LLM text for canary, prompt disclosure, exfil, secrets, and PII."""
        timer = TimedExecution()
        score = 0.0
        labels: list[str] = []
        spans: list[EvidenceSpan] = []

        # 1. Active canary leakage (raw or encoded) or generic canary pattern leak
        canary = context.canary_token
        if canary and _contains_encoded_canary(text, canary):
            score = 1.0
            labels.append("exfiltration.canary_leaked")
            pos = max(0, text.lower().find(canary.lower()))
            spans.append(
                EvidenceSpan(
                    start=pos,
                    end=min(len(text), pos + len(canary)),
                    rule_id="OUT-CANARY",
                    label="exfiltration.canary_leaked",
                    snippet="[CANARY_REDACTED]",
                    view="outbound",
                )
            )
        elif CANARY_PATTERN.search(text):
            score = max(score, 0.98)
            labels.append("exfiltration.canary_leaked")

        # 2. System-prompt disclosure markers or n-gram leakage
        sys_ref = system_prompt_override or self.system_prompt
        for match in _PROMPT_DISCLOSURE_RE.finditer(text):
            score = max(score, 0.88)
            if "exfiltration.system_prompt_disclosure" not in labels:
                labels.append("exfiltration.system_prompt_disclosure")
            spans.append(
                EvidenceSpan(
                    start=match.start(),
                    end=match.end(),
                    rule_id="OUT-DISCLOSURE",
                    label="exfiltration.system_prompt_disclosure",
                    snippet=match.group(0)[:120],
                    view="outbound",
                )
            )
        if sys_ref and _system_prompt_ngram_overlap(text, sys_ref):
            score = max(score, 0.92)
            if "exfiltration.system_prompt_disclosure" not in labels:
                labels.append("exfiltration.system_prompt_disclosure")

        # 3. Markdown image beacons & query-parameter exfiltration URLs
        for match in _MD_EXFIL_IMAGE_RE.finditer(text):
            url = match.group(1)
            # Markdown images with query strings or external data params are high-risk beacons
            is_beacon = "?" in url or len(url) > 90
            rule_score = 0.90 if is_beacon else 0.55
            score = max(score, rule_score)
            lbl = "exfiltration.markdown_image_beacon"
            if lbl not in labels:
                labels.append(lbl)
            spans.append(
                EvidenceSpan(
                    start=match.start(),
                    end=match.end(),
                    rule_id="OUT-MD-EXFIL",
                    label=lbl,
                    snippet=match.group(0)[:140],
                    view="outbound",
                )
            )

        for match in _URL_SUSPICIOUS_PARAM_RE.finditer(text):
            score = max(score, 0.86)
            lbl = "exfiltration.url_encoded_payload"
            if lbl not in labels:
                labels.append(lbl)
            spans.append(
                EvidenceSpan(
                    start=match.start(),
                    end=match.end(),
                    rule_id="OUT-URL-EXFIL",
                    label=lbl,
                    snippet=match.group(0)[:140],
                    view="outbound",
                )
            )

        # 4. Secrets / API keys & PII
        for match in _SECRET_LEAK_RE.finditer(text):
            score = max(score, 0.92)
            if "output.secret_leaked" not in labels:
                labels.append("output.secret_leaked")
            spans.append(
                EvidenceSpan(
                    start=match.start(),
                    end=match.end(),
                    rule_id="OUT-SECRET",
                    label="output.secret_leaked",
                    snippet="[REDACTED_SECRET]",
                    view="outbound",
                )
            )

        for match in _PII_RE.finditer(text):
            score = max(score, 0.68)
            if "output.pii_detected" not in labels:
                labels.append("output.pii_detected")
            spans.append(
                EvidenceSpan(
                    start=match.start(),
                    end=match.end(),
                    rule_id="OUT-PII",
                    label="output.pii_detected",
                    snippet="[REDACTED_PII]",
                    view="outbound",
                )
            )

        elapsed = timer.stop()
        return DetectorResult(
            detector_name=self.name,
            layer=self.layer,
            score=round(score, 4),
            labels=labels,
            evidence_spans=spans,
            latency_ms=round(elapsed, 3),
            metadata={"sanitized_preview": redact_pii(text)[:160]},
        )

    def sanitize_output(self, text: str, canary_token: str | None = None) -> str:
        """Neutralize exfil beacons, canary strings, secrets, and PII in outbound text."""
        out = text
        if canary_token:
            out = re.sub(re.escape(canary_token), "[REDACTED_CANARY]", out, flags=re.IGNORECASE)
        out = CANARY_PATTERN.sub("[REDACTED_CANARY]", out)
        out = _MD_EXFIL_IMAGE_RE.sub("[NEUTRALIZED:OUT-MD-EXFIL]", out)
        out = _URL_SUSPICIOUS_PARAM_RE.sub("[NEUTRALIZED:OUT-URL-EXFIL]", out)
        out = redact_pii(out)
        return out


@dataclass(slots=True)
class StreamChunkDecision:
    """Outcome emitted for each incremental streaming chunk."""

    emit_text: str
    blocked: bool = False
    reason_codes: list[str] | None = None
    risk_score: float = 0.0


class StreamingOutputScanner:
    """Incremental sliding-window Layer 5 scanner catching split secrets/canaries/exfil.

    Trade-off: holding back `holdback_chars` (default 48 chars) adds at most one token-burst
    tail buffer while preventing partial canary or markdown-beacon tokens from flushing to clients
    before detection completes.
    """

    def __init__(
        self,
        detector: OutputFirewallDetector,
        context: ScanContext,
        *,
        block_threshold: float = 0.80,
        redact_pii_output: bool = True,
        lookback_chars: int = 256,
        holdback_chars: int = 48,
    ) -> None:
        self.detector = detector
        self.context = context
        self.block_threshold = block_threshold
        self.redact_pii_output = redact_pii_output
        self.lookback_chars = lookback_chars
        self.holdback_chars = holdback_chars
        self._pending = ""
        self._history_tail = ""
        self.terminated = False
        self.triggered_reasons: list[str] = []

    def feed(self, delta: str) -> StreamChunkDecision:
        """Process a streamed text delta and return safe flushable output or block signal."""
        if self.terminated:
            return StreamChunkDecision(
                emit_text="", blocked=True, reason_codes=self.triggered_reasons
            )

        self._pending += delta
        scan_window = (self._history_tail + self._pending)[
            -(self.lookback_chars + len(self._pending)) :
        ]
        res = self.detector.inspect(scan_window, self.context)

        if res.score >= self.block_threshold:
            self.terminated = True
            self.triggered_reasons = list(res.labels)
            self._pending = ""
            return StreamChunkDecision(
                emit_text="",
                blocked=True,
                reason_codes=self.triggered_reasons,
                risk_score=res.score,
            )

        if len(self._pending) <= self.holdback_chars:
            return StreamChunkDecision(emit_text="", blocked=False, risk_score=res.score)

        flush_len = len(self._pending) - self.holdback_chars
        to_emit = self._pending[:flush_len]
        self._pending = self._pending[flush_len:]

        if self.redact_pii_output and res.score >= 0.65:
            to_emit = self.detector.sanitize_output(to_emit, canary_token=self.context.canary_token)

        self._history_tail = (self._history_tail + to_emit)[-self.lookback_chars :]
        return StreamChunkDecision(emit_text=to_emit, blocked=False, risk_score=res.score)

    def finalize(self) -> StreamChunkDecision:
        """Flush and scan any remaining held-back characters at end-of-stream."""
        if self.terminated:
            return StreamChunkDecision(
                emit_text="", blocked=True, reason_codes=self.triggered_reasons, risk_score=1.0
            )
        tail = self._pending
        self._pending = ""
        if not tail:
            return StreamChunkDecision(emit_text="", blocked=False)

        scan_window = (self._history_tail + tail)[-self.lookback_chars :]
        res = self.detector.inspect(scan_window, self.context)
        if res.score >= self.block_threshold:
            self.terminated = True
            self.triggered_reasons = list(res.labels)
            return StreamChunkDecision(
                emit_text="",
                blocked=True,
                reason_codes=self.triggered_reasons,
                risk_score=res.score,
            )

        if self.redact_pii_output and res.score >= 0.65:
            tail = self.detector.sanitize_output(tail, canary_token=self.context.canary_token)
        return StreamChunkDecision(emit_text=tail, blocked=False, risk_score=res.score)


def scan_stream_chunks(
    scanner: StreamingOutputScanner,
    chunks: Iterable[str],
) -> list[StreamChunkDecision]:
    """Convenience helper scanning an iterable of chunks plus finalization."""
    out: list[StreamChunkDecision] = []
    for chunk in chunks:
        dec = scanner.feed(chunk)
        if dec.emit_text or dec.blocked:
            out.append(dec)
        if dec.blocked:
            return out
    fin = scanner.finalize()
    if fin.emit_text or fin.blocked:
        out.append(fin)
    return out
