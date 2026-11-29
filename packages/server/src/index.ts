// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createServer } from "./bootstrap.js";
import { systemClock } from "./clock.js";

async function main(): Promise<void> {
  const { cfg, app } = await createServer(process.env, systemClock);
  await app.listen({ port: cfg.port, host: "0.0.0.0" });
}

main().catch((err: unknown) => {
  console.error("startup failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
