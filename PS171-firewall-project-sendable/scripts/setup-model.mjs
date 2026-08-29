import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
const directory = path.join(process.cwd(), "ml", "models");
await mkdir(directory, { recursive: true });
const manifest = {
  model: "HuggingFaceTB/SmolVLM-256M-Instruct",
  revision: "efe4fd703e2b0188a2f0925326514d11c0e0a34e",
  status: "BUNDLED_LOCAL_OFFLINE",
  runtime: "@huggingface/transformers 3.8.1",
  quantization: "q4 vision encoder and decoder; fp32 token embeddings",
  note: "The q4 ONNX files are bundled in dist/extension/model. Remote model loading is disabled and page images remain on-device."
};
await writeFile(
  path.join(directory, "model-manifest.json"),
  `${JSON.stringify(manifest, null, 2)}\n`,
  "utf8"
);
console.log("SmolVLM is configured as a bundled local offline model.");
