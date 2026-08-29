import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
const directory = path.join(process.cwd(), "ml", "models");
await mkdir(directory, { recursive: true });
const manifest = {
  model: "HuggingFaceTB/SmolVLM-256M-Instruct",
  revision: "efe4fd703e2b0188a2f0925326514d11c0e0a34e",
  status: "REMOTE_CACHED_ON_FIRST_USE",
  runtime: "@huggingface/transformers 3.8.1",
  quantization: "q4 vision encoder and decoder; fp32 token embeddings",
  note: "The extension downloads this pinned model revision on first use and caches it locally in the browser. Page images are never uploaded for inference."
};
await writeFile(
  path.join(directory, "model-manifest.json"),
  `${JSON.stringify(manifest, null, 2)}\n`,
  "utf8"
);
console.log(
  "SmolVLM is configured; its pinned weights download and cache on first extension use."
);
