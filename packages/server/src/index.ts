// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { loadConfig } from "./config.js";
import { createPool } from "./db/pool.js";
import { runMigrations } from "./db/migrate.js";
import { createSessions } from "./auth/sessions.js";
import { systemClock } from "./clock.js";
import { BuiltinDirectory } from "./directory/builtin.js";
import { buildApp } from "./http/app.js";

async function main(): Promise<void> {
  const cfg = loadConfig(process.env);
  await runMigrations(cfg);
  const pool = createPool(cfg);
  const clock = systemClock;
  const app = buildApp({
    cfg,
    pool,
    clock,
    directory: new BuiltinDirectory(pool),
    sessions: createSessions(pool, clock),
  });
  await app.listen({ port: cfg.port, host: "0.0.0.0" });
}

main().catch((err: unknown) => {
  console.error("startup failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
