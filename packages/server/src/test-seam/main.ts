// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// Entry point of the test image only: node dist/test-seam/main.js
import { SETUP_VOID_AFTER } from "../accounts/setup-code.js";
import { setAlertWriteStep } from "../alerts/queue.js";
import { createServer } from "../bootstrap.js";
import { loadConfig } from "../config.js";
import type { ThrottleConfig } from "../accounts/waits.js";
import { guardedSweep } from "../items/wrap-sweep.js";
import { sweepOrphanEntries } from "../directory/entry-sweep.js";
import { writesPausedUntil } from "../items/read-log.js";
import { OffsetClock } from "../clock.js";
import pg from "pg";
import { createPool } from "../db/pool.js";
import { createKeyringOwner } from "../keyring/store.js";
import { operationalLog } from "../log.js";
import { installShutdown } from "../shutdown.js";
import { disableRuntimeTelemetry } from "../search/local-embedder.js";
import { AccountRecordStore } from "../accounts/store.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { BuiltinDirectory } from "../directory/builtin.js";
import { withErasureBlock } from "../directory/erasure-block.js";
import { AuditSeamControl, auditHooks } from "./audit-seam.js";
import { Faults, type StepName, upgradeFaultsFromEnv, wrapDirectory, wrapEmbedder, wrapHealth, wrapPdp, wrapProvider } from "./faults.js";
import { harnessCimdDeps } from "./harness-cimd.js";
import { uncheckedEntryRecords } from "./entry-unchecked.js";
import { registerTestSeam } from "./index.js";
import { testToolLimits } from "./limits.js";

/**
 * The throttle values of this test build: short waits, so a case can cross them with the seam clock. They come from this entry point only (the release
 * build has no switch for them); the trusted proxies stay as configured. `WITAN_TEST_WAITS_SECONDS` (comma separated), `WITAN_TEST_MAX_FAILURES`, `WITAN_TEST_FACTOR_MAX_FAILURES` (below the password cap) and
 * `WITAN_TEST_SOURCE_LIMIT` set them, the defaults are chosen so L is above N + 1 and every wait is longer than the one before it.
 */
function testThrottle(env: NodeJS.ProcessEnv, base: ThrottleConfig): ThrottleConfig {
  const int = (name: string, fallback: number): number => {
    const v = env[name];
    const n = v === undefined || v === "" ? fallback : Number(v);
    if (!Number.isInteger(n) || n < 1) throw new Error(`${name} must be a positive integer`);
    return n;
  };
  const waits = (env["WITAN_TEST_WAITS_SECONDS"] ?? "2,4,6,8").split(",").map((x) => Number(x.trim()));
  if (waits.length === 0 || waits.some((w, i) => !Number.isInteger(w) || w < 1 || (i > 0 && w < (waits[i - 1] as number)))) {
    throw new Error("WITAN_TEST_WAITS_SECONDS must be non-decreasing positive integers");
  }
  return { ...base, waitsSeconds: waits, maxFailures: int("WITAN_TEST_MAX_FAILURES", 6), factorMaxFailures: int("WITAN_TEST_FACTOR_MAX_FAILURES", 4), sourceFailureLimit: int("WITAN_TEST_SOURCE_LIMIT", 5) };
}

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
  const production = loadConfig(env).signin;
  const throttle = testThrottle(env, production);
  // The hold after the first binding (REQ-SEC-080 item 5): 3600 seconds in the test build, so it is shorter than the 24 hour page session and differs from the
  // recovery hold, which no setting shortens. Declared by `/__test/limits`.
  const firstBindingHoldSeconds = Math.max(60, Number(env["WITAN_TEST_FIRST_BINDING_HOLD_SECONDS"] ?? 3600) || 3600);
  const toolLimits = testToolLimits();
  const step = (name: StepName): Promise<void> => faults.steps.hook(name);
  const control = new AuditSeamControl();
  setAlertWriteStep(() => step("alert_before_write"));
  // Set once the seam's own connections exist, below; the fault reads it only while it is on.
  const unchecked: { scan?: { pool: pg.Pool; store: AccountRecordStore } } = {};
  const upgradeFaults = upgradeFaultsFromEnv(env);
  const { cfg, app, sessions, signer, keys, embedder, audit, gate, readAudit, pool: appPool } = await createServer(env, clock, {
    throttle,
    toolLimits,
    firstBindingHoldMs: firstBindingHoldSeconds * 1000,
    transitionStep: step,
    readStep: () => step("read_before_wrap_lookup"),
    guardStep: step,
    accountStep: (name) => (name === "after_row_read" ? undefined : step(name)),
    adminStep: step,
    setupStep: (name) => step(name === "after_code_verified" ? "setup_after_code_verified" : "setup_in_locked_change"),
    wrapAccounts: (accounts) => uncheckedEntryRecords(accounts, () => faults.get("sign_in_entry_handle_unchecked") !== undefined, () => unchecked.scan),
    auditHooks: auditHooks(faults, control),
    ...(cimd ? { cimd } : {}),
    wrapPdp: wrapPdp(faults),
    wrapDirectory: wrapDirectory(faults),
    wrapEmbedder: wrapEmbedder(faults),
    wrapProvider: wrapProvider(faults),
    ...(upgradeFaults.afterAccount ? { upgradeFault: upgradeFaults.afterAccount } : {}),
    ...(upgradeFaults.afterCutover ? { upgradeAfterCutover: upgradeFaults.afterCutover } : {}),
    ...(upgradeFaults.credentialBackfill ? { credentialBackfillFault: upgradeFaults.credentialBackfill } : {}),
    wrapHealth: wrapHealth(faults),
    ...(env["WITAN_PUBLIC_BASE_URL"] ? { publicOrigin: new URL(env["WITAN_PUBLIC_BASE_URL"]).origin.replace(/^http:/, "https:") } : {}),
    log: operationalLog,
    notice: "Test build: this server has test-only routes and is not for production use.",
  });
  const hookToken = env["WITAN_TEST_HOOK_TOKEN"];
  // The seam's own connections, as the owner role (the test build only): the item store, to seed and inspect, and the keyring, whose `key_log` the
  // app role cannot select from. In the release build no owner connection exists after startup.
  const pool = createPool(cfg);
  const ring = await createKeyringOwner(cfg);
  unchecked.scan = { pool, store: new AccountRecordStore({ pool, keys, ring, clock, report: makeIntegrityReporter({ pool, ring, clock }) }) };
  const keyringPool = new pg.Pool({ connectionString: cfg.keyringDatabaseUrl, max: 2, connectionTimeoutMillis: 2000, statement_timeout: 10_000 });
  keyringPool.on("error", () => undefined);
  app.addHook("onClose", async () => {
    await ring.close();
    await keyringPool.end().catch(() => undefined);
    await pool.end().catch(() => undefined);
  });
  // One pass of the stale wrap sweep with its guards, held at `sweep_after_read` when a case asks for it.
  const sweep = (): Promise<number> =>
    guardedSweep(
      { ring, db: { query: (sql, params) => pool.query(sql, params) }, keys, writesPaused: async () => (await writesPausedUntil(pool, clock)) !== null, log: operationalLog },
      { step },
    );
  registerTestSeam(app, {
    pool, clock, env: env["WITAN_ENV"], sessions, signer, ring, keys, embedder, faults, keyringPool, sweep, forgetReadAuditKey: () => readAudit.forgetKey(),
    entrySweep: () => sweepOrphanEntries({ pool, ring, keys, writesPaused: async () => (await writesPausedUntil(pool, clock)) !== null, log: operationalLog }),
    limits: { throttle, productionThrottle: production, firstBindingHoldSeconds, setupVoidFailures: SETUP_VOID_AFTER, toolLimits },
    audit: { audit, control, appPool, ring, gate, directory: withErasureBlock(new BuiltinDirectory(appPool, { keys, ring, accounts: new AccountRecordStore({ pool: appPool, keys, ring, clock, report: makeIntegrityReporter({ pool: appPool, ring, clock }) }) }), appPool) },
    ...(hookToken ? { hookToken } : {}),
  });
  await app.listen({ port: cfg.port, host: "0.0.0.0" });
  installShutdown(app, { log: operationalLog });
}

main().catch((err: unknown) => {
  console.error("startup failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
