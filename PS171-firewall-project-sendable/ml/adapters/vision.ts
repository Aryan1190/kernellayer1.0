import { detectCapabilities } from "../../extension/src/perception/capabilities";
import type { Rect } from "../../extension/src/types/domain";
import {
  AutoModelForVision2Seq,
  AutoProcessor,
  RawImage,
  env,
  type Tensor
} from "@huggingface/transformers";

export const SMOL_VLM_MODEL_ID = "HuggingFaceTB/SmolVLM-256M-Instruct";
export const SMOL_VLM_MODEL_REVISION =
  "efe4fd703e2b0188a2f0925326514d11c0e0a34e";
export interface VisionResult {
  label: string;
  text?: string;
  model: string;
  confidence: number;
  target?: { label: string; x: number; y: number; confidence: number };
  backend: "WebGPU" | "WASM" | "NONE";
  latencyMs: number;
  available: boolean;
  reason?: string;
}
export interface VisionPerception {
  initialize(): Promise<void>;
  isAvailable(): boolean;
  analyze(
    image: ImageData | Blob | string,
    instruction: string
  ): Promise<VisionResult>;
  dispose(): Promise<void>;
}
export interface VisionModelConfig {
  modelId: string;
  modelRevision: string;
  maxInputPixels: number;
}
export class SmolVLMAdapter implements VisionPerception {
  private ready = false;
  private backend: VisionResult["backend"] = "NONE";
  private readonly config: VisionModelConfig;
  private processor:
    Awaited<ReturnType<typeof AutoProcessor.from_pretrained>> | undefined;
  private model:
    | Awaited<ReturnType<typeof AutoModelForVision2Seq.from_pretrained>>
    | undefined;
  constructor(config: VisionModelConfig) {
    this.config = config;
  }
  async initialize(): Promise<void> {
    const capabilities = detectCapabilities();
    this.backend = capabilities.backend;
    this.ready = false;
    if (
      !capabilities.wasm ||
      !this.config.modelId ||
      !this.config.modelRevision
    )
      return;
    // The extension ships the pinned model under dist/extension/model. Keep
    // remote loading disabled so page data and model requests never leave the
    // browser. Browser cache is still allowed for the runtime's local assets.
    const localModelPath =
      typeof chrome !== "undefined" && chrome.runtime?.getURL
        ? chrome.runtime.getURL("model/")
        : "./model/";
    env.localModelPath = localModelPath;
    env.allowRemoteModels = false;
    env.allowLocalModels = true;
    env.useBrowserCache = typeof caches !== "undefined";
    const wasmBackend = env.backends?.onnx?.wasm as
      { wasmPaths?: string } | undefined;
    if (wasmBackend) wasmBackend.wasmPaths = chrome.runtime.getURL("");
    const device = capabilities.webgpu ? "webgpu" : "wasm";
    this.processor = await AutoProcessor.from_pretrained(this.config.modelId, {
      revision: this.config.modelRevision
    });
    this.model = await AutoModelForVision2Seq.from_pretrained(
      this.config.modelId,
      {
        revision: this.config.modelRevision,
        device,
        // SmolVLM's official browser export is published as one q4 variant.
        // Passing component-specific dtypes makes Transformers.js look for
        // export names that are not present in the pinned model revision.
        dtype: "q4"
      }
    );
    this.ready = true;
  }
  isAvailable(): boolean {
    return this.ready;
  }
  async analyze(
    image: ImageData | Blob | string,
    instruction: string
  ): Promise<VisionResult> {
    const started = performance.now();
    if (!this.ready)
      return {
        label: "unavailable",
        model: this.config.modelId,
        confidence: 0,
        backend: this.backend,
        latencyMs: performance.now() - started,
        available: false,
        reason: "SmolVLM is not initialized."
      };
    if (!this.processor || !this.model)
      throw new Error("SmolVLM runtime is missing its processor or model.");
    const decodedImage =
      typeof image === "string" || image instanceof Blob
        ? await RawImage.read(image)
        : new RawImage(
            new Uint8ClampedArray(image.data),
            image.width,
            image.height,
            4
          );
    const pixelCount = decodedImage.width * decodedImage.height;
    const scale = Math.min(
      1,
      Math.sqrt(this.config.maxInputPixels / Math.max(1, pixelCount))
    );
    const rawImage =
      scale < 1
        ? await decodedImage.resize(
            Math.max(1, Math.round(decodedImage.width * scale)),
            Math.max(1, Math.round(decodedImage.height * scale))
          )
        : decodedImage;
    const messages = [
      {
        role: "user",
        content: [{ type: "image" }, { type: "text", text: instruction }]
      }
    ] as unknown as Parameters<typeof this.processor.apply_chat_template>[0];
    const prompt = this.processor.apply_chat_template(messages, {
      add_generation_prompt: true,
      tokenize: false
    });
    const inputs = await this.processor(prompt, [rawImage], {
      do_image_splitting: false
    });
    const generated = await this.model.generate({
      ...inputs,
      max_new_tokens: 96,
      do_sample: false
    });
    const generatedTensor = (
      typeof generated === "object" &&
      generated !== null &&
      "sequences" in generated
        ? generated.sequences
        : generated
    ) as Tensor;
    const inputLength = inputs.input_ids?.dims?.at(-1) ?? 0;
    const decoded = this.processor
      .batch_decode(
        inputLength
          ? generatedTensor.slice(null, [inputLength, null])
          : generatedTensor,
        { skip_special_tokens: true }
      )[0]
      ?.trim();
    if (!decoded) throw new Error("SmolVLM returned no text.");
    return {
      label: "visual-analysis-complete",
      text: decoded,
      model: this.config.modelId,
      confidence: 0.5,
      backend: this.backend,
      latencyMs: performance.now() - started,
      available: true
    };
  }
  async dispose(): Promise<void> {
    this.ready = false;
    this.processor = undefined;
    this.model = undefined;
    this.backend = "NONE";
  }
}
export function validateVisionTarget(
  target: { x: number; y: number; confidence: number },
  region: Rect
): boolean {
  return (
    target.confidence >= 0.8 &&
    target.x >= region.x &&
    target.y >= region.y &&
    target.x <= region.x + region.width &&
    target.y <= region.y + region.height
  );
}
