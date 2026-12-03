// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createHash } from "node:crypto";
import dns from "node:dns";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createLocalEmbedder, disableRuntimeTelemetry, embedderFrom, loadLocalModel, poolAndNormalise, type LocalParts, type ModelManifest } from "../../src/search/local-embedder.js";

// The local embedding provider (ruling #152, REQ-RET-011).
const manifest = (over: Partial<ModelManifest> = {}): ModelManifest => ({
  id: "stub-model",
  revision: "a".repeat(40),
  source: "https://example.invalid/stub",
  files: {},
  dimension: 4,
  maxTokens: 8,
  model: "model.onnx",
  tokenizer: "tokenizer.json",
  ...over,
});

/** A tokenizer that gives each word one ID (its length) between a start token (101) and an end token (102), and a runner whose hidden state at a position is a function of its ID. */
function stubParts(over: Partial<ModelManifest> = {}, log: Array<{ batch: number; length: number }> = []): LocalParts {
  return {
    manifest: manifest(over),
    tokenizer: { encode: (t) => ({ ids: [101, ...t.split(/\s+/).filter(Boolean).map((w) => w.length), 102] }) },
    runner: {
      async run(ids, length) {
        log.push({ batch: ids.length, length });
        const size = over.dimension ?? 4;
        const hidden = new Float32Array(ids.length * length * size);
        ids.forEach((row, b) => row.forEach((id, t) => hidden.set(Array.from({ length: size }, (_, i) => (id + 1) * (i + 1)), (b * length + t) * size)));
        return { hidden, size };
      },
    },
  };
}
const make = (parts: LocalParts = stubParts()) => embedderFrom(async () => parts, (m) => `local:${m.id}@${m.revision.slice(0, 12)}`, "local:not-loaded");

// The onnxruntime Linux binary carries a Microsoft telemetry client (OneCollector) that uploads whenever it finds a CA bundle. A governed brain must not
// phone home, so the server switches it off before the runtime loads, whatever the environment held (found in the Task 8 image check).
describe("the runtime's telemetry", () => {
  const was = process.env["ORT_DISABLE_TELEMETRY"];
  afterEach(() => {
    if (was === undefined) delete process.env["ORT_DISABLE_TELEMETRY"];
    else process.env["ORT_DISABLE_TELEMETRY"] = was;
  });

  it("is switched off by the server, over an unset, an empty and an operator-set value", () => {
    for (const before of [undefined, "", "0", "false"]) {
      if (before === undefined) delete process.env["ORT_DISABLE_TELEMETRY"];
      else process.env["ORT_DISABLE_TELEMETRY"] = before;
      disableRuntimeTelemetry();
      expect(process.env["ORT_DISABLE_TELEMETRY"], String(before)).toBe("1");
    }
  });

  it("is switched off before a model directory is read, so before the runtime loads", async () => {
    process.env["ORT_DISABLE_TELEMETRY"] = "0";
    await expect(loadLocalModel("/nonexistent-witan-model-dir")).rejects.toThrow(/no embedding model/);
    expect(process.env["ORT_DISABLE_TELEMETRY"]).toBe("1");
  });
});

describe("pooling", () => {
  it("averages over the real positions only and scales to unit length", () => {
    // Two rows of length 3, hidden size 2: row 0 uses 2 positions, row 1 uses 3. The padding value 99 must not count.
    const h = new Float32Array([1, 0, 3, 0, 99, 99, /* row 1 */ 0, 2, 0, 2, 0, 2]);
    const [a, b] = poolAndNormalise(h, 2, [2, 3], 3) as [number[], number[]];
    expect(a).toEqual([1, 0]);
    expect(b[0]).toBeCloseTo(0, 6);
    expect(b[1]).toBeCloseTo(1, 6);
    for (const v of [a, b]) expect(Math.hypot(...v)).toBeCloseTo(1, 6);
  });

  it("never divides by zero: an all-zero state stays the zero vector", () => {
    expect(poolAndNormalise(new Float32Array(4), 2, [2], 2)).toEqual([[0, 0]]);
  });
});

describe("the embedder over loaded parts", () => {
  it("is deterministic, one vector per text in order, all of the manifest's dimension and unit length", async () => {
    const e = make();
    const a = await e.embed(["one two three", "x", "one two three"]);
    expect(a).toHaveLength(3);
    for (const v of a) {
      expect(v).toHaveLength(4);
      expect(Math.hypot(...v)).toBeCloseTo(1, 6);
    }
    expect(a[0]).toEqual(a[2]);
    expect(a[0]).not.toEqual(a[1]);
    expect(await e.embed(["one two three"])).toEqual([a[0]]);
    expect(await e.embed([])).toEqual([]);
  });

  it("an empty text is embedded from its special tokens, never an empty or NaN vector", async () => {
    const [v] = await make().embed([""]);
    expect(v).toHaveLength(4);
    expect(v?.every(Number.isFinite)).toBe(true);
  });

  it("works through batches of 16, and pads a batch to its longest text", async () => {
    const log: Array<{ batch: number; length: number }> = [];
    const e = make(stubParts({}, log));
    const out = await e.embed(Array.from({ length: 35 }, (_, i) => (i === 20 ? "a b c d" : "a")));
    expect(out).toHaveLength(35);
    expect(log.map((l) => l.batch)).toEqual([16, 16, 3]);
    expect(log.map((l) => l.length)).toEqual([3, 6, 3]);
  });

  it("cuts a long text to maxTokens and keeps the closing token", async () => {
    const seen: number[][] = [];
    const parts = stubParts({ maxTokens: 8 });
    const run = parts.runner.run;
    parts.runner.run = (ids, length) => {
      seen.push(...ids);
      return run(ids, length);
    };
    await make(parts).embed(["w ww www wwww wwwww wwwwww wwwwwww wwwwwwww wwwwwwwww"]);
    expect(seen[0]).toEqual([101, 1, 2, 3, 4, 5, 6, 102]);
  });

  it("cuts a very long text before it is tokenised", async () => {
    const lengths: number[] = [];
    const parts = stubParts();
    const encode = parts.tokenizer.encode;
    parts.tokenizer.encode = (t) => {
      lengths.push(t.length);
      return encode(t);
    };
    await make(parts).embed(["x".repeat(1_000_000)]);
    expect(lengths).toEqual([8192]);
  });

  it("runs one job at a time, so a rebuild and a search never run two forward passes at once", async () => {
    let active = 0;
    let peak = 0;
    const parts = stubParts();
    const run = parts.runner.run;
    parts.runner.run = async (ids, length) => {
      active++;
      peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, 5));
      try {
        return await run(ids, length);
      } finally {
        active--;
      }
    };
    const e = make(parts);
    await Promise.all([e.embed(["a"]), e.embed(["b"]), e.embed(["c"])]);
    expect(peak).toBe(1);
  });

  it("refuses a model whose output size is not the manifest's", async () => {
    const parts = stubParts({ dimension: 4 });
    parts.runner.run = async (ids, length) => ({ hidden: new Float32Array(ids.length * length * 3), size: 3 });
    await expect(make(parts).embed(["a"])).rejects.toThrow(/output size/);
  });

  it("its model ID names the model and the first 12 characters of the revision, once loaded; before that it matches no projection", async () => {
    const e = make();
    expect(e.modelId).toBe("local:not-loaded");
    expect(await e.healthy?.()).toBe(true);
    expect(e.modelId).toBe("local:stub-model@aaaaaaaaaaaa");
  });

  it("is not healthy while the model cannot load, says so without detail, and loads when it can", async () => {
    let fail = true;
    const e = embedderFrom(async () => (fail ? Promise.reject(new Error("disk")) : stubParts()), (m) => m.id, "none");
    expect(await e.healthy?.()).toBe(false);
    await expect(e.embed(["a"])).rejects.toThrow("disk");
    fail = false;
    expect(await e.healthy?.()).toBe(true);
    expect(await e.embed(["a"])).toHaveLength(1);
  });

  it("makes no network call while it embeds", async () => {
    const e = make();
    await e.healthy?.();
    const guard = (name: string) => vi.fn(() => {
      throw new Error(`network use: ${name}`);
    });
    const spies = [vi.spyOn(net.Socket.prototype, "connect").mockImplementation(guard("connect")), vi.spyOn(dns, "lookup").mockImplementation(guard("dns") as never), vi.spyOn(globalThis, "fetch").mockImplementation(guard("fetch") as never)];
    try {
      expect(await e.embed(["offline text"])).toHaveLength(1);
    } finally {
      for (const s of spies) s.mockRestore();
    }
  });
});

describe("loading a model directory", () => {
  const dirs: string[] = [];
  afterEach(async () => {
    for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true });
  });
  const sha = (s: string) => createHash("sha256").update(s).digest("hex");
  async function dir(files: Record<string, string>, man: Partial<ModelManifest> | string | null = {}): Promise<string> {
    const d = await mkdtemp(join(tmpdir(), "witan-model-"));
    dirs.push(d);
    for (const [name, text] of Object.entries(files)) {
      await mkdir(join(d, name, ".."), { recursive: true });
      await writeFile(join(d, name), text);
    }
    if (man !== null) {
      const body = typeof man === "string" ? man : JSON.stringify(manifest({ files: Object.fromEntries(Object.entries(files).map(([n, t]) => [n, sha(t)])), ...man }));
      await writeFile(join(d, "witan-model.json"), body);
    }
    return d;
  }

  it("refuses a directory with no manifest, naming the directory and nothing from inside any file", async () => {
    const d = await dir({}, null);
    await expect(loadLocalModel(d)).rejects.toThrow(/no embedding model at .*witan-model\.json is missing/);
    await expect(loadLocalModel(join(d, "nope"))).rejects.toThrow(/no embedding model/);
  });

  it("refuses a malformed manifest", async () => {
    for (const body of ["not json", "{}", JSON.stringify({ ...manifest(), revision: "main" }), JSON.stringify({ ...manifest(), files: { "model.onnx": "abc" } }), JSON.stringify({ ...manifest(), maxTokens: 1 })]) {
      await expect(loadLocalModel(await dir({}, body))).rejects.toThrow(/manifest .* is malformed|no embedding model/);
    }
  });

  it("refuses a file whose SHA-256 differs from the manifest's, and one the manifest does not list", async () => {
    const files = { "model.onnx": "weights", "tokenizer.json": "{}" };
    const d = await dir(files);
    await writeFile(join(d, "model.onnx"), "other weights");
    await expect(loadLocalModel(d)).rejects.toThrow(/model\.onnx does not match its recorded SHA-256/);
    const d2 = await dir(files, { files: { "tokenizer.json": sha("{}") } });
    await expect(loadLocalModel(d2)).rejects.toThrow(/model\.onnx has no recorded SHA-256/);
    const d3 = await dir(files, { files: { "model.onnx": sha("weights"), "tokenizer.json": sha("{}"), "gone.bin": sha("x") } });
    await expect(loadLocalModel(d3)).rejects.toThrow(/gone\.bin does not match/);
  });

  it("refuses a manifest that names a file outside its directory", async () => {
    const files = { "model.onnx": "w", "tokenizer.json": "{}" };
    const d = await dir(files, { files: { "model.onnx": sha("w"), "tokenizer.json": sha("{}"), "../outside": sha("x") } });
    await expect(loadLocalModel(d)).rejects.toThrow(/outside its directory/);
  });

  it("a server pointed at a missing model reports not healthy and every embed fails, without throwing at construction", async () => {
    const e = createLocalEmbedder(join(tmpdir(), "witan-no-such-model"));
    expect(await e.healthy?.()).toBe(false);
    await expect(e.embed(["a"])).rejects.toThrow(/no embedding model/);
  });
});

// The real model. Runs only where the weights are present: in the image build check, or on a machine that fetched them to
// packages/server/.models/all-MiniLM-L6-v2 (the Dockerfile's fetch stage shows how). A skipped test is never a pass: the release image check requires it to run.
const MODEL_DIR = process.env["WITAN_TEST_MODEL_DIR"] ?? resolve(import.meta.dirname, "../../.models/all-MiniLM-L6-v2");
describe.skipIf(!existsSync(join(MODEL_DIR, "witan-model.json")))("the real all-MiniLM-L6-v2 model (integration)", () => {
  const dot = (a: number[], b: number[]) => a.reduce((s, x, i) => s + x * (b[i] as number), 0);

  it("loads with its hashes verified and embeds deterministically at 384 dimensions, unit length, with no network", async () => {
    const e = createLocalEmbedder(MODEL_DIR);
    expect(await e.healthy?.()).toBe(true);
    expect(e.modelId).toMatch(/^local:all-MiniLM-L6-v2@[0-9a-f]{12}$/);
    const spies = [vi.spyOn(net.Socket.prototype, "connect").mockImplementation(() => {
      throw new Error("network use");
    })];
    try {
      const [a, b, c, a2] = await e.embed(["The quarterly finance plan", "Budget planning for the next quarter", "A recipe for pancakes", "The quarterly finance plan"]);
      expect(a).toHaveLength(384);
      expect(a).toEqual(a2);
      expect(Math.hypot(...(a as number[]))).toBeCloseTo(1, 4);
      // Related text is nearer than unrelated text.
      expect(dot(a as number[], b as number[])).toBeGreaterThan(dot(a as number[], c as number[]) + 0.3);
    } finally {
      for (const s of spies) s.mockRestore();
    }
  });

  // Only the env value is asserted here. That the runtime is then silent on the network is proved by scripts/check-no-egress.sh (Cass T-1), nowhere else.
  it("sets the telemetry switch before loading the runtime", async () => {
    process.env["ORT_DISABLE_TELEMETRY"] = "0";
    expect(await createLocalEmbedder(MODEL_DIR).healthy?.()).toBe(true);
    expect(process.env["ORT_DISABLE_TELEMETRY"]).toBe("1");
  });

  it("embeds a text of a million characters (cut) and an empty text", async () => {
    const e = createLocalEmbedder(MODEL_DIR);
    const [long, empty] = await e.embed(["word ".repeat(200_000), ""]);
    expect(long).toHaveLength(384);
    expect(empty).toHaveLength(384);
    expect(empty?.every(Number.isFinite)).toBe(true);
  });
});
