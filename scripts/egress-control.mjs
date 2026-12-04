// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The positive control of scripts/check-no-egress.sh: loads onnxruntime-node directly (not through the server, which switches the runtime's telemetry off),
// runs the shipped model once, and stays alive so the runtime's telemetry client, if it is on, has time to reach out. The check starts this with
// ORT_DISABLE_TELEMETRY removed from the environment and requires its detector to see the connection; a detector that stays silent here is broken.
// Usage (inside the release image, from /app): node egress-control.mjs [seconds to wait]
/* global setTimeout */
const wait = Number(process.argv[2] ?? "60");
const ort = await import("onnxruntime-node");
const session = await ort.InferenceSession.create("/opt/witan/models/all-MiniLM-L6-v2/onnx/model.onnx", { executionProviders: ["cpu"], logSeverityLevel: 3 });
const n = 3;
await session.run({
  input_ids: new ort.Tensor("int64", new BigInt64Array([101n, 7592n, 102n]), [1, n]),
  attention_mask: new ort.Tensor("int64", new BigInt64Array([1n, 1n, 1n]), [1, n]),
  token_type_ids: new ort.Tensor("int64", new BigInt64Array(n), [1, n]),
});
console.log("control session ran");
await new Promise((resolve) => setTimeout(resolve, wait * 1000));
