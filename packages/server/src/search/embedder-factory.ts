// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Picks the embedding provider from the configuration (ruling #152) and says, at startup, what an external choice means.
import type { Config } from "../config.js";
import type { Embedder } from "./embedder.js";
import { createLocalEmbedder } from "./local-embedder.js";
import { createOpenAiEmbedder, externalEmbedderWarning } from "./openai-embedder.js";

export function createEmbedder(cfg: Config["embedder"], log: (m: string) => void): Embedder {
  if (cfg.provider === "local") return createLocalEmbedder(cfg.modelDir);
  log(externalEmbedderWarning(cfg.baseUrl));
  return createOpenAiEmbedder({ baseUrl: cfg.baseUrl, model: cfg.model, apiKeyFile: cfg.apiKeyFile });
}
