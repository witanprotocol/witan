// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Entry point of the test image only: node dist/test-seam/main.js
import { createServer } from "../bootstrap.js";
import { OffsetClock } from "../clock.js";
import pg from "pg";
import { createPool } from "../db/pool.js";
import { createKeyringOwner } from "../keyring/store.js";
import { operationalLog } from "../log.js";
import { installShutdown } from "../shutdown.js";
import { disableRuntimeTelemetry } from "../search/local-embedder.js";
import { BuiltinDirectory } from "../directory/builtin.js";
import { withErasureBlock } from "../directory/erasure-block.js";
import { AuditSeamControl, auditHooks } from "./audit-seam.js";
import { Faults, wrapDirectory, wrapEmbedder, wrapHealth, wrapPdp, wrapProvider } from "./faults.js";
import { harnessCimdDeps } from "./harness-cimd.js";
import { registerTestSeam } from "./index.js";

async function main(): Promise<void> {
  disableRuntimeTelemetry(); // as in src/index.ts: the embedding runtime's telemetry is off before anything can load it
  const env = process.env;
  const clock = new OffsetClock();
  // The harness host and its per-run CA come together or not at all (REQ-SEC-068 items 2 and 3).
  const host = env["WITAN_TEST_HARNESS_HOST"];
  const ca = env["WITAN_TEST_HARNESS_CA"];
  const cimd = host && ca ? harnessCimdDeps({ host, ca }) : undefined;
  // The faults a case switches on over `/__test/faults`: each wrapper reads them on every call, so switching one on or off needs no restart.
  const faults = new Faults();
  const control = new AuditSeamControl();
  const { cfg, app, sessions, signer, keys, embedder, audit, gate, pool: appPool } = await createServer(env, clock, {
    auditHooks: auditHooks(faults, control),
    ...(cimd ? { cimd } : {}),
    wrapPdp: wrapPdp(faults),
    wrapDirectory: wrapDirectory(faults),
    wrapEmbedder: wrapEmbedder(faults),
    wrapProvider: wrapProvider(faults),
    wrapHealth: wrapHealth(faults),
    log: operationalLog,
    notice: "Test build: this server has test-only routes and is not for production use.",
  });
  const hookToken = env["WITAN_TEST_HOOK_TOKEN"];
  // The seam's own connections, as the owner role (the test build only): the item store, to seed and inspect, and the keyring, whose `key_log` the
  // app role cannot select from. In the release build no owner connection exists after startup.
  const pool = createPool(cfg);
  const ring = await createKeyringOwner(cfg);
  const keyringPool = new pg.Pool({ connectionString: cfg.keyringDatabaseUrl, max: 2, connectionTimeoutMillis: 2000, statement_timeout: 10_000 });
  keyringPool.on("error", () => undefined);
  app.addHook("onClose", async () => {
    await ring.close();
    await keyringPool.end().catch(() => undefined);
    await pool.end().catch(() => undefined);
  });
  registerTestSeam(app, {
    pool,
    clock,
    env: env["WITAN_ENV"],
    sessions,
    signer,
    ring,
    keys,
    embedder,
    faults,
    keyringPool,
    audit: { audit, control, appPool, ring, gate, directory: withErasureBlock(new BuiltinDirectory(appPool), appPool) },
    ...(hookToken ? { hookToken } : {}),
  });
  await app.listen({ port: cfg.port, host: "0.0.0.0" });
  installShutdown(app, { log: operationalLog });
}

main().catch((err: unknown) => {
  console.error("startup failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
