# Layer 2 Model Artifacts

Large binary weights (`.onnx`, `.faiss`) are ignored by git and built or downloaded via:

```bash
python -m scripts.build_layer2_models
```

Expected artifacts in this directory:
- `classifier.int8.onnx` & `classifier_tokenizer.json` — distilled prompt-injection transformer exported to INT8 ONNX
- `embedder.int8.onnx` & `embedder_tokenizer.json` — `sentence-transformers/all-MiniLM-L6-v2` exported to INT8 ONNX
- `attack_index.faiss` & `attack_metadata.json` — FAISS `IndexFlatIP` index of attack prototypes and benign anchors
- `calibration.json` — temperature/Platt scaling and threshold calibration metadata
