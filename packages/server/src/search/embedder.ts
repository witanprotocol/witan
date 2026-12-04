// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The embedding model seam (REQ-RET-011). Task 6 uses the interface; Task 8 adds the local model behind it. Item text and query text go through
// `embed` and nowhere else: a configured embedder runs inside the deployment, and no remote embedder is configurable in slice 2a.

export interface Embedder {
  /** Whether the model can run now. Absent means it can (a test double). A request that needs the embedder is `unavailable` when this is false. */
  healthy?(): boolean | Promise<boolean>;
  /** Identifies the model and its version. A projection built by another model ID is not ready: it is rebuilt (REQ-CRYPT-126). */
  readonly modelId: string;
  /** One vector per text, in order, all of the same dimension, deterministic for the same text. Rejects when the model cannot run. */
  embed(texts: readonly string[]): Promise<number[][]>;
}

/** The embedder of a server with no model configured (until Task 8 adds the local one): every request that needs it is `unavailable`. */
export const unconfiguredEmbedder: Embedder = {
  modelId: "unconfigured",
  healthy: () => false,
  embed: () => Promise.reject(new Error("no embedding model is configured")),
};
