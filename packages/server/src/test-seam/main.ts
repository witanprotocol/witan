// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Entry point of the test image only: node dist/test-seam/main.js
import { createServer } from "../bootstrap.js";
import { OffsetClock } from "../clock.js";
import { registerTestSeam } from "./index.js";

async function main(): Promise<void> {
  const clock = new OffsetClock();
  const { cfg, app, pool, sessions } = await createServer(process.env, clock);
  registerTestSeam(app, { pool, clock, env: process.env["WITAN_ENV"], sessions });
  await app.listen({ port: cfg.port, host: "0.0.0.0" });
}

main().catch((err: unknown) => {
  console.error("startup failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
