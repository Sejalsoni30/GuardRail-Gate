"""Version-agnostic loader for HuggingFace `tokenizers` (0.x and >=1.0.0)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, cast


class EncodedSequence(Protocol):
    """Minimal protocol for an encoded token sequence."""

    @property
    def ids(self) -> list[int]: ...

    @property
    def attention_mask(self) -> list[int]: ...


class CompiledEncoder(Protocol):
    """Minimal protocol for a fast compiled tokenizer."""

    def encode(self, text: str) -> EncodedSequence: ...

    def encode_batch(self, inputs: list[str]) -> list[EncodedSequence]: ...


@dataclass(frozen=True, slots=True)
class TokenizerHandle:
    """Loaded fast tokenizer plus resolved special token IDs."""

    encoder: CompiledEncoder
    pad_id: int
    unk_id: int | None


def _lookup_token_id(raw_tok: Any, token: str) -> int | None:
    if hasattr(raw_tok, "token_to_id"):
        val = raw_tok.token_to_id(token)
        if isinstance(val, int):
            return val
    if hasattr(raw_tok, "model") and hasattr(raw_tok.model, "token_to_id"):
        val = raw_tok.model.token_to_id(token)
        if isinstance(val, int):
            return val
    return None


def load_fast_tokenizer(tokenizer_path: Path, max_length: int) -> TokenizerHandle:
    """Load and configure dynamic padding/truncation across `tokenizers` 0.x and 1.x APIs."""
    import tokenizers as tk_mod

    raw_tok: Any = tk_mod.Tokenizer.from_file(str(tokenizer_path))

    # tokenizers >= 1.0.0 exposes lookup methods on the compiled Tokenizer, not the builder.
    if hasattr(tk_mod, "Truncation") and hasattr(tk_mod, "Padding") and hasattr(raw_tok, "compile"):
        probe_tok: Any = raw_tok.compile()
        pad_id = _lookup_token_id(probe_tok, "[PAD]")
        resolved_pad = pad_id if pad_id is not None else 0
        raw_tok.truncation = tk_mod.Truncation(max_length=max_length)
        raw_tok.padding = tk_mod.Padding(pad_id=resolved_pad, pad_token="[PAD]")
        compiled: Any = raw_tok.compile()
        unk_id = _lookup_token_id(compiled, "[UNK]")
        return TokenizerHandle(
            encoder=cast(CompiledEncoder, compiled),
            pad_id=resolved_pad,
            unk_id=unk_id,
        )

    # tokenizers 0.15 - 0.23 API
    pad_id = _lookup_token_id(raw_tok, "[PAD]")
    resolved_pad = pad_id if pad_id is not None else 0
    unk_id = _lookup_token_id(raw_tok, "[UNK]")
    raw_tok.enable_truncation(max_length=max_length)
    raw_tok.enable_padding(pad_id=resolved_pad, pad_token="[PAD]")
    return TokenizerHandle(
        encoder=cast(CompiledEncoder, raw_tok),
        pad_id=resolved_pad,
        unk_id=unk_id,
    )
