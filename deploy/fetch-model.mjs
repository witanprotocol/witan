// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Image build only (packages/server/Dockerfile, stage `model`): fetches the local embedding model at a pinned revision, checks every file against its
// pinned SHA-256, and writes the manifest the server verifies again at startup (`witan-model.json`) with an attribution note next to the weights.
// The weights are never committed to the repository and never fetched while the server runs. Usage: node deploy/fetch-model.mjs <target directory>
/* global fetch, AbortSignal */
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

const MODEL = {
  id: "all-MiniLM-L6-v2",
  repository: "sentence-transformers/all-MiniLM-L6-v2",
  revision: "1110a243fdf4706b3f48f1d95db1a4f5529b4d41",
  dimension: 384,
  maxTokens: 256,
  model: "onnx/model.onnx",
  tokenizer: "tokenizer.json",
  files: {
    "onnx/model.onnx": "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452",
    "tokenizer.json": "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037",
  },
};

const target = process.argv[2];
if (!target) {
  console.error("usage: node deploy/fetch-model.mjs <target directory>");
  process.exit(2);
}
const root = resolve(target);

for (const [file, expected] of Object.entries(MODEL.files)) {
  const url = `https://huggingface.co/${MODEL.repository}/resolve/${MODEL.revision}/${file}`;
  const res = await fetch(url, { signal: AbortSignal.timeout(600_000) });
  if (!res.ok) throw new Error(`fetching ${file} failed with status ${res.status}`);
  const bytes = Buffer.from(await res.arrayBuffer());
  const actual = createHash("sha256").update(bytes).digest("hex");
  if (actual !== expected) throw new Error(`${file} does not match its pinned SHA-256 (got ${actual})`);
  const path = join(root, file);
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, bytes);
  console.log(`${file} ${actual}`);
}

const source = `https://huggingface.co/${MODEL.repository}`;
const manifest = {
  id: MODEL.id,
  revision: MODEL.revision,
  source,
  dimension: MODEL.dimension,
  maxTokens: MODEL.maxTokens,
  model: MODEL.model,
  tokenizer: MODEL.tokenizer,
  files: MODEL.files,
};
await writeFile(join(root, "witan-model.json"), `${JSON.stringify(manifest, null, 2)}\n`);
await writeFile(
  join(root, "ATTRIBUTION.txt"),
  [
    `${MODEL.id}, created by the sentence-transformers authors.`,
    `Source: ${source}, revision ${MODEL.revision}.`,
    "Licence: Apache License, Version 2.0 (the model card at that revision declares apache-2.0). The licence text is in LICENSE next to this file.",
    "The files are unchanged from that revision; their SHA-256 digests are in witan-model.json.",
    "",
  ].join("\n"),
);
