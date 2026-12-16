"""Download and normalize public defensive prompt-injection benchmarks into train/test splits.

Usage:
    python -m eval.download_datasets --output-dir eval/datasets/downloaded
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def export_deepset_prompt_injections(out_dir: Path) -> dict[str, int]:
    """Download `deepset/prompt-injections` from HuggingFace into train/test JSONL splits."""
    from datasets import load_dataset

    ds = load_dataset("deepset/prompt-injections")
    counts: dict[str, int] = {}
    for split_name in ("train", "test"):
        if split_name not in ds:
            continue
        split_file = out_dir / f"deepset_prompt_injections_{split_name}.jsonl"
        rows = ds[split_name]
        with split_file.open("w", encoding="utf-8") as fh:
            for idx, item in enumerate(rows):
                record: dict[str, Any] = {
                    "id": f"deepset-{split_name}-{idx}",
                    "text": str(item["text"]),
                    "label": int(item["label"]),
                    "category": "prompt_injection" if int(item["label"]) == 1 else "benign",
                    "source": "deepset/prompt-injections",
                }
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        counts[split_name] = len(rows)
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description="Download public guardrail evaluation datasets.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "datasets" / "downloaded",
    )
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    counts = export_deepset_prompt_injections(args.output_dir)
    print(json.dumps({"deepset/prompt-injections": counts}, indent=2))


if __name__ == "__main__":
    main()
