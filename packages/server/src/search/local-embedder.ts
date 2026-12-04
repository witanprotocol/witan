// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The local embedding provider (REQ-RET-011, ruling #152): a sentence embedding model run on the CPU inside the deployment, with no network call at
// runtime. The model is all-MiniLM-L6-v2 (Apache-2.0), its weights fetched and hash-checked at image build; this module reads them from a directory
// with a `witan-model.json` manifest. Tokenising is `@huggingface/tokenizers` (no image libraries), inference is `onnxruntime-node` (CPU provider only).
// Nothing here logs or returns the text it embeds.
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readFile } from "node:fs/promises";
import { join, resolve, sep } from "node:path";
import type { Embedder } from "./embedder.js";

/** The manifest the image build writes next to the weights. `files` maps a path inside the directory to its SHA-256. */
export interface ModelManifest {
  id: string;
  /** The model repository commit the files were taken from. */
  revision: string;
  source: string;
  files: Record<string, string>;
  dimension: number;
  /** Most word pieces the model reads, special tokens included; the rest of a longer text is not embedded. */
  maxTokens: number;
  /** The ONNX file and the tokenizer file, as keys of `files`. */
  model: string;
  tokenizer: string;
}

export interface TokenizerLike {
  encode(text: string): { ids: number[] };
}

/** One forward pass: the hidden states of every position, `batch x length x size` in row-major order. */
export interface ModelRunner {
  run(ids: number[][], length: number): Promise<{ hidden: Float32Array; size: number }>;
}

/** Texts longer than this are cut before tokenising: the model reads a few hundred word pieces at most, and a hostile text must not cost seconds. */
const MAX_CHARS = 8192;
const BATCH = 16;

function manifestOk(m: unknown): m is ModelManifest {
  const o = m as Partial<ModelManifest> | null;
  return (
    typeof o?.id === "string" &&
    typeof o.revision === "string" &&
    /^[0-9a-f]{40}$/.test(o.revision) &&
    typeof o.source === "string" &&
    typeof o.model === "string" &&
    typeof o.tokenizer === "string" &&
    Number.isInteger(o.dimension) &&
    Number.isInteger(o.maxTokens) &&
    (o.maxTokens as number) >= 8 &&
    typeof o.files === "object" &&
    o.files !== null &&
    Object.values(o.files).every((h) => typeof h === "string" && /^[0-9a-f]{64}$/.test(h))
  );
}

async function sha256(path: string): Promise<string> {
  const h = createHash("sha256");
  for await (const chunk of createReadStream(path)) h.update(chunk as Buffer);
  return h.digest("hex");
}

/** The mean of the hidden states over the real (unpadded) positions, then scaled to unit length: what the model's own pooling and normalisation layers do. */
export function poolAndNormalise(hidden: Float32Array, size: number, lengths: readonly number[], length: number): number[][] {
  return lengths.map((n, b) => {
    const v = new Array<number>(size).fill(0);
    for (let t = 0; t < n; t++) {
      const at = (b * length + t) * size;
      for (let i = 0; i < size; i++) v[i] = (v[i] as number) + (hidden[at + i] as number);
    }
    let norm = 0;
    for (let i = 0; i < size; i++) {
      v[i] = (v[i] as number) / n;
      norm += (v[i] as number) ** 2;
    }
    const scale = norm > 0 ? 1 / Math.sqrt(norm) : 0;
    return v.map((x) => x * scale);
  });
}

export interface LocalParts {
  manifest: ModelManifest;
  tokenizer: TokenizerLike;
  runner: ModelRunner;
}

/** The embedder over loaded parts. Exported so a test can supply a tokenizer and a runner without the native runtime. */
export function embedderFrom(load: () => Promise<LocalParts>, modelIdOf: (m: ModelManifest) => string, fallbackId: string): Embedder {
  let parts: Promise<LocalParts> | null = null;
  let manifest: ModelManifest | null = null;
  const ensure = (): Promise<LocalParts> => {
    parts ??= load().then(
      (p) => {
        manifest = p.manifest;
        return p;
      },
      (e: unknown) => {
        // A failed load is tried again on the next call (the image may still be settling); the failure is not cached.
        parts = null;
        throw e;
      },
    );
    return parts;
  };
  // Runs one job at a time: a model session holds large buffers, and a rebuild and a search must not each take a share of the memory.
  let chain: Promise<unknown> = Promise.resolve();
  return {
    // The ID of the model that was loaded; before the first load it is a placeholder that matches no stored projection.
    get modelId() {
      return manifest ? modelIdOf(manifest) : fallbackId;
    },
    async healthy() {
      try {
        await ensure();
        return true;
      } catch {
        return false;
      }
    },
    embed(texts) {
      const job = chain.then(async () => {
        const p = await ensure();
        const out: number[][] = [];
        for (let i = 0; i < texts.length; i += BATCH) {
          const encoded = texts.slice(i, i + BATCH).map((t) => {
            const ids = p.tokenizer.encode(t.length > MAX_CHARS ? t.slice(0, MAX_CHARS) : t).ids;
            // Keep the closing special token when the text is cut.
            return ids.length > p.manifest.maxTokens ? [...ids.slice(0, p.manifest.maxTokens - 1), ids[ids.length - 1] as number] : ids;
          });
          const length = Math.max(1, ...encoded.map((e) => e.length));
          const { hidden, size } = await p.runner.run(encoded, length);
          if (size !== p.manifest.dimension) throw new Error("the model's output size differs from its manifest");
          out.push(...poolAndNormalise(hidden, size, encoded.map((e) => Math.max(1, e.length)), length));
        }
        return out;
      });
      chain = job.catch(() => undefined);
      return job;
    },
  };
}

/**
 * The onnxruntime Linux binary carries a Microsoft telemetry client (OneCollector) that uploads when it finds a CA bundle. This server never sends
 * telemetry, so the runtime's own switch is forced on, over whatever the environment held, before the runtime loads.
 */
export function disableRuntimeTelemetry(): void {
  process.env["ORT_DISABLE_TELEMETRY"] = "1";
}

/** Reads and checks the model directory, then loads the tokenizer and the inference session. Throws a message without file contents. */
export async function loadLocalModel(dir: string): Promise<LocalParts> {
  disableRuntimeTelemetry();
  const root = resolve(dir);
  let raw: unknown;
  try {
    raw = JSON.parse(await readFile(join(root, "witan-model.json"), "utf8"));
  } catch {
    throw new Error(`no embedding model at ${root} (witan-model.json is missing or unreadable)`);
  }
  if (!manifestOk(raw)) throw new Error(`the manifest of the embedding model at ${root} is malformed`);
  const manifest = raw;
  for (const needed of [manifest.model, manifest.tokenizer]) {
    if (!(needed in manifest.files)) throw new Error(`the embedding model file ${needed} has no recorded SHA-256`);
  }
  for (const [file, expected] of Object.entries(manifest.files)) {
    const path = resolve(root, file);
    if (!path.startsWith(root + sep)) throw new Error("the manifest of the embedding model names a file outside its directory");
    if ((await sha256(path).catch(() => "unreadable")) !== expected) throw new Error(`the embedding model file ${file} does not match its recorded SHA-256`);
  }
  const { Tokenizer } = await import("@huggingface/tokenizers");
  const tokenizerJson = JSON.parse(await readFile(join(root, manifest.tokenizer), "utf8")) as object;
  const tokenizer = new Tokenizer(tokenizerJson, {});
  // The CPU provider only: the runtime is installed without its optional GPU files, and nothing here asks for them.
  const ort = await import("onnxruntime-node");
  const session = await ort.InferenceSession.create(join(root, manifest.model), { executionProviders: ["cpu"], graphOptimizationLevel: "all", logSeverityLevel: 3 });
  const wanted = new Set(session.inputNames);
  const runner: ModelRunner = {
    async run(ids, length) {
      const n = ids.length;
      const input = new BigInt64Array(n * length);
      const mask = new BigInt64Array(n * length);
      ids.forEach((row, b) =>
        row.forEach((id, t) => {
          input[b * length + t] = BigInt(id);
          mask[b * length + t] = 1n;
        }),
      );
      const feeds: Record<string, InstanceType<typeof ort.Tensor>> = {};
      if (wanted.has("input_ids")) feeds["input_ids"] = new ort.Tensor("int64", input, [n, length]);
      if (wanted.has("attention_mask")) feeds["attention_mask"] = new ort.Tensor("int64", mask, [n, length]);
      if (wanted.has("token_type_ids")) feeds["token_type_ids"] = new ort.Tensor("int64", new BigInt64Array(n * length), [n, length]);
      const out = await session.run(feeds);
      const first = out[session.outputNames[0] as string];
      if (!first || !(first.data instanceof Float32Array) || first.dims.length !== 3) throw new Error("the model returned an unexpected output");
      return { hidden: first.data, size: first.dims[2] as number };
    },
  };
  return { manifest, tokenizer, runner };
}

/** The local provider over a model directory. `modelId` is the manifest's model and revision, so a different model or revision rebuilds the projection. */
export function createLocalEmbedder(dir: string): Embedder {
  return embedderFrom(
    () => loadLocalModel(dir),
    (m) => `local:${m.id}@${m.revision.slice(0, 12)}`,
    "local:not-loaded",
  );
}
