// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Entry point of the test image only: node dist/test-seam/main.js
import { createServer } from "../bootstrap.js";
import { OffsetClock } from "../clock.js";
import { createKeyringOwner } from "../keyring/store.js";
import { harnessCimdDeps } from "./harness-cimd.js";
import { registerTestSeam } from "./index.js";

async function main(): Promise<void> {
  const env = process.env;
  const clock = new OffsetClock();
  // The harness host and its per-run CA come together or not at all (REQ-SEC-068 items 2 and 3).
  const host = env["WITAN_TEST_HARNESS_HOST"];
  const ca = env["WITAN_TEST_HARNESS_CA"];
  const cimd = host && ca ? harnessCimdDeps({ host, ca }) : undefined;
  const { cfg, app, pool, sessions, signer, keys } = await createServer(env, clock, cimd ? { cimd } : {});
  const hookToken = env["WITAN_TEST_HOOK_TOKEN"];
  // The seam's own keyring connection (the owner pool): it writes and reads `key_log`, which the app role cannot select from.
  const ring = await createKeyringOwner(cfg);
  app.addHook("onClose", async () => ring.close());
  registerTestSeam(app, { pool, clock, env: env["WITAN_ENV"], sessions, signer, ring, keys, ...(hookToken ? { hookToken } : {}) });
  await app.listen({ port: cfg.port, host: "0.0.0.0" });
}

main().catch((err: unknown) => {
  console.error("startup failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
