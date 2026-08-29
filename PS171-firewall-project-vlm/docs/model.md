# Local model status

The extension runs `HuggingFaceTB/SmolVLM-256M-Instruct` via Transformers.js. The model revision is pinned in `ml/models/model-manifest.json`, with q4 ONNX vision and decoder weights and fp32 token embeddings. The browser downloads the weights on first use and stores them in its local model cache.

The adapter uses WebGPU when the runtime exposes it and WASM as the compatibility path. A missing or failing model cannot bypass policy; the extension continues with deterministic DOM/rules and can require confirmation or block on uncertainty. VLM text is treated as untrusted evidence and is never used as an action command.
