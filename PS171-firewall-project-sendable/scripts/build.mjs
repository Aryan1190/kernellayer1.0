import { build } from "esbuild";
import { cp, mkdir, rm } from "node:fs/promises";
import path from "node:path";
const root = process.cwd();
const out = path.join(root, "dist", "extension");
await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });
await cp(
  path.join(root, "extension", "manifest.json"),
  path.join(out, "manifest.json")
);
await cp(
  path.join(root, "extension", "popup.html"),
  path.join(out, "popup.html")
);
await cp(
  path.join(root, "extension", "popup.css"),
  path.join(out, "popup.css")
);
await cp(path.join(root, "extension", "icons"), path.join(out, "icons"), {
  recursive: true
});
// Bundle the pinned SmolVLM ONNX assets so inference remains local/offline.
await cp(
  path.join(root, "ml", "models", "HuggingFaceTB"),
  path.join(out, "model", "HuggingFaceTB"),
  { recursive: true }
);
// Transformers.js deliberately leaves the ONNX WebAssembly runtime next to
// the extension bundle when running in a service worker. Without these files,
// the first local SmolVLM inference fails with an opaque "Failed to fetch".
for (const file of [
  "ort-wasm-simd-threaded.jsep.mjs",
  "ort-wasm-simd-threaded.jsep.wasm"
]) {
  await cp(
    path.join(
      root,
      "node_modules",
      "@huggingface",
      "transformers",
      "dist",
      file
    ),
    path.join(out, file)
  );
}
const entries = {
  content: "extension/src/content/content.ts",
  background: "extension/src/background/background.ts",
  popup: "extension/src/popup/popup.ts"
};
await build({
  entryPoints: entries,
  bundle: true,
  format: "iife",
  platform: "browser",
  target: "es2022",
  outdir: out,
  // Source maps are development-only and are not loaded by the extension.
  // Omitting them reduces the shipped package without changing runtime code.
  sourcemap: false,
  logLevel: "info"
});
console.log(`Built extension at ${out}`);
