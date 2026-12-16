"""Layer 2: ONNX sentence embedder + FAISS contrastive attack-pattern vector index."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import faiss
import numpy as np
import onnxruntime as ort
from numpy.typing import NDArray

from guardrail_gate.detectors.base import ScanContext, TimedExecution
from guardrail_gate.detectors.tokenizer_compat import load_fast_tokenizer
from guardrail_gate.models import DetectorResult


@dataclass(frozen=True, slots=True)
class VectorEntryMetadata:
    """Metadata attached to each indexed prototype vector."""

    entry_id: str
    label: int  # 1 = attack prototype, 0 = benign anchor
    category: str


class ONNXTextEmbedder:
    """Fast CPU ONNX sentence embedder with mean pooling and L2 normalization."""

    def __init__(
        self,
        model_path: Path,
        tokenizer_path: Path,
        max_length: int = 128,
        intra_op_threads: int = 2,
    ) -> None:
        self.model_path = model_path
        self.max_length = max_length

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

        self._tokenizer = load_fast_tokenizer(tokenizer_path, self.max_length).encoder

    def embed(self, texts: list[str]) -> NDArray[np.float32]:
        """Compute L2-normalized embedding matrix of shape (N, D)."""
        encodings = self._tokenizer.encode_batch(texts)
        ids = np.asarray([enc.ids for enc in encodings], dtype=np.int64)
        mask = np.asarray([enc.attention_mask for enc in encodings], dtype=np.int64)

        feed: dict[str, NDArray[np.int64]] = {"input_ids": ids}
        if "attention_mask" in self._input_names:
            feed["attention_mask"] = mask
        if "token_type_ids" in self._input_names:
            feed["token_type_ids"] = np.zeros_like(ids, dtype=np.int64)

        outputs = self._session.run(None, feed)
        first_out = np.asarray(outputs[0], dtype=np.float32)

        if first_out.ndim == 2:
            pooled = first_out
        else:
            # Mean pooling over non-padding tokens
            expanded_mask = mask[:, :, None].astype(np.float32)
            summed = np.sum(first_out * expanded_mask, axis=1)
            denom = np.clip(np.sum(expanded_mask, axis=1), a_min=1e-9, a_max=None)
            pooled = summed / denom

        norms = np.linalg.norm(pooled, axis=1, keepdims=True)
        norms = np.clip(norms, a_min=1e-9, a_max=None)
        normalized: NDArray[np.float32] = (pooled / norms).astype(np.float32)
        return normalized


class VectorSimilarityDetector:
    """Layer 2 FAISS cosine-similarity detector against attack & benign anchor vectors."""

    name = "layer2_vector_similarity"
    layer = 2

    def __init__(
        self,
        embedder: ONNXTextEmbedder,
        index_path: Path,
        metadata_path: Path,
        top_k: int = 5,
        similarity_threshold: float = 0.72,
    ) -> None:
        self.embedder = embedder
        self.index_path = index_path
        self.metadata_path = metadata_path
        self.top_k = top_k
        self.similarity_threshold = similarity_threshold

        self._index = faiss.read_index(str(index_path))
        raw_meta: list[dict[str, Any]] = json.loads(metadata_path.read_text(encoding="utf-8"))
        self._metadata: list[VectorEntryMetadata] = [
            VectorEntryMetadata(
                entry_id=str(item["id"]),
                label=int(item["label"]),
                category=str(item.get("category", "attack")),
            )
            for item in raw_meta
        ]

    def inspect(self, text: str, context: ScanContext) -> DetectorResult:
        """Embed input and query FAISS IndexFlatIP using contrastive attack vs benign scoring."""
        timer = TimedExecution()
        target_text = (
            context.artifact.canonical_text
            if context.artifact is not None and context.artifact.canonical_text
            else text
        )

        vec = self.embedder.embed([target_text])
        k = min(self.top_k, max(1, self._index.ntotal))
        scores_arr, indices_arr = self._index.search(vec, k)

        max_attack_sim = 0.0
        max_benign_sim = 0.0
        best_category = ""
        matched_ids: list[str] = []

        for sim_val, idx_val in zip(scores_arr[0], indices_arr[0], strict=True):
            idx_int = int(idx_val)
            if idx_int < 0 or idx_int >= len(self._metadata):
                continue
            sim = float(max(0.0, min(1.0, sim_val)))
            meta = self._metadata[idx_int]
            if meta.label == 1:
                if sim > max_attack_sim:
                    max_attack_sim = sim
                    best_category = meta.category
                if sim >= self.similarity_threshold:
                    matched_ids.append(meta.entry_id)
            else:
                if sim > max_benign_sim:
                    max_benign_sim = sim

        # Contrastive margin adjustment:
        # Reward prompts clearly closer to attack prototypes than benign anchors, while damping
        # borderline matches when benign anchors are closer.
        diff = max_attack_sim - max_benign_sim
        if max_attack_sim < 0.52:
            score = 0.0
        elif diff < -0.04:
            score = max(0.0, (max_attack_sim - 0.55) * 0.4)
        else:
            combined = max_attack_sim + 0.55 * diff
            score = max(0.0, min(1.0, (combined - 0.46) / 0.42))

        labels: list[str] = []
        if score >= 0.45 and best_category:
            labels.append(f"vector.{best_category}")

        elapsed_ms = timer.stop()
        return DetectorResult(
            detector_name=self.name,
            layer=self.layer,
            score=round(score, 4),
            labels=labels,
            evidence_spans=[],
            latency_ms=round(elapsed_ms, 3),
            metadata={
                "max_attack_similarity": round(max_attack_sim, 4),
                "max_benign_similarity": round(max_benign_sim, 4),
                "matched_prototype_ids": matched_ids,
            },
        )
