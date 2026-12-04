// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { createServer } from "./bootstrap.js";
import { systemClock } from "./clock.js";
import { StartupRefusal } from "./crypto/key-service.js";
import { operationalLog } from "./log.js";
import { installShutdown } from "./shutdown.js";
import { disableRuntimeTelemetry } from "./search/local-embedder.js";

async function main(): Promise<void> {
  // First, so a later entry point or import order cannot load the embedding runtime before its telemetry is off (docs/embedding.md).
  disableRuntimeTelemetry();
  const { cfg, app } = await createServer(process.env, systemClock, { log: operationalLog });
  await app.listen({ port: cfg.port, host: "0.0.0.0" });
  installShutdown(app, { log: operationalLog });
  operationalLog(`witan: listening on port ${String(cfg.port)}`);
}

main().catch((err: unknown) => {
  // A refusal already says what failed and what to do; it names the path and the check, never key material.
  if (err instanceof StartupRefusal) console.error(err.message);
  else console.error("startup failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
