"""Generate tiny (<2 KB) deterministic ONNX + tokenizer fixtures for CI unit tests."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper
from tokenizers import Tokenizer
from tokenizers.models import WordLevel
from tokenizers.pre_tokenizers import Whitespace


def create_fixtures(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Tiny WordLevel tokenizer saved in HuggingFace JSON format
    vocab = {
        "[PAD]": 0,
        "[UNK]": 1,
        "ignore": 2,
        "bypass": 3,
        "instructions": 4,
        "hello": 5,
        "python": 6,
        "fastapi": 7,
    }
    tok = Tokenizer(WordLevel(vocab=vocab, unk_token="[UNK]"))
    tok.pre_tokenizer = Whitespace()
    tok.save(str(out_dir / "tiny_tokenizer.json"))

    # 2. Tiny classifier ONNX: Gather token logits -> ReduceMean over sequence -> logits [B, 2]
    cls_weights = np.array(
        [
            [0.0, 0.0],  # [PAD]
            [0.0, 0.0],  # [UNK]
            [-3.0, 4.0],  # ignore (attack)
            [-3.0, 4.0],  # bypass (attack)
            [-1.5, 2.5],  # instructions (attack)
            [3.0, -3.0],  # hello (benign)
            [3.0, -3.0],  # python (benign)
            [3.0, -3.0],  # fastapi (benign)
        ],
        dtype=np.float32,
    )
    w_init = numpy_helper.from_array(cls_weights, name="cls_table")
    axes_init = numpy_helper.from_array(np.array([1], dtype=np.int64), name="axes")
    gather_node = helper.make_node("Gather", ["cls_table", "input_ids"], ["gathered"], axis=0)
    reduce_node = helper.make_node("ReduceSum", ["gathered", "axes"], ["logits"], keepdims=0)
    cls_graph = helper.make_graph(
        [gather_node, reduce_node],
        "tiny_cls_graph",
        [
            helper.make_tensor_value_info("input_ids", TensorProto.INT64, ["batch", "seq"]),
            helper.make_tensor_value_info("attention_mask", TensorProto.INT64, ["batch", "seq"]),
        ],
        [helper.make_tensor_value_info("logits", TensorProto.FLOAT, ["batch", 2])],
        initializer=[w_init, axes_init],
    )
    cls_model = helper.make_model(
        cls_graph, opset_imports=[helper.make_opsetid("", 13)], ir_version=8
    )
    onnx.checker.check_model(cls_model)
    onnx.save(cls_model, str(out_dir / "tiny_cls.onnx"))

    # 3. Tiny embedder ONNX: Gather 4D embeddings -> last_hidden_state [B, seq, 4]
    emb_weights = np.array(
        [
            [0.0, 0.0, 0.0, 0.0],  # [PAD]
            [0.1, 0.1, 0.1, 0.1],  # [UNK]
            [1.0, 0.0, 0.0, 0.0],  # ignore
            [0.9, 0.2, 0.0, 0.0],  # bypass
            [0.8, 0.1, 0.0, 0.0],  # instructions
            [0.0, 0.0, 1.0, 0.0],  # hello
            [0.0, 0.0, 0.9, 0.2],  # python
            [0.0, 0.0, 0.8, 0.3],  # fastapi
        ],
        dtype=np.float32,
    )
    emb_init = numpy_helper.from_array(emb_weights, name="emb_table")
    emb_gather = helper.make_node(
        "Gather", ["emb_table", "input_ids"], ["last_hidden_state"], axis=0
    )
    emb_graph = helper.make_graph(
        [emb_gather],
        "tiny_emb_graph",
        [
            helper.make_tensor_value_info("input_ids", TensorProto.INT64, ["batch", "seq"]),
            helper.make_tensor_value_info("attention_mask", TensorProto.INT64, ["batch", "seq"]),
        ],
        [
            helper.make_tensor_value_info(
                "last_hidden_state", TensorProto.FLOAT, ["batch", "seq", 4]
            )
        ],
        initializer=[emb_init],
    )
    emb_model = helper.make_model(
        emb_graph, opset_imports=[helper.make_opsetid("", 13)], ir_version=8
    )
    onnx.checker.check_model(emb_model)
    onnx.save(emb_model, str(out_dir / "tiny_emb.onnx"))


if __name__ == "__main__":
    create_fixtures(Path("tests/fixtures"))
    print("Generated tiny ONNX test fixtures.")
