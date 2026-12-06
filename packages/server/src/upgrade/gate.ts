// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The start gate of the sealed directory (REQ-CRYPT-129 items 1 to 12; BP-33 Tasks 11 and 12). Two entry points, both run by `bootstrap.ts` before the
// server listens:
//
//   `checkBeforeMigrations`  runs before any 2c migration, only on a store that still has the earlier layout and no sealed directory marker. It writes
//                            nothing: the collision check and the open of every account record (Cass I2). A refusal leaves a working earlier store.
//   `directoryGate`          runs after the migrations and the key unlock. With the marker the directory is sealed and the server serves; without it and
//                            with plaintext columns the upgrade runs (seal phase, then the cutover and the marker); with neither it writes nothing.
//
// The upgrade holds `UPGRADE_LOCK` from its first read to its end, so two servers started together make one set of records: the second refuses with a message
// that says another start is upgrading and is started again by the operator or the container restart policy.
import pg from "pg";
import { AccountRecordStore } from "../accounts/store.js";
import type { Clock } from "../clock.js";
import type { Config } from "../config.js";
import type { KeyService } from "../crypto/key-service.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { createKeyringOwner } from "../keyring/store.js";
import { planUpgrade, UPGRADE_LOCK, UpgradeRefusal } from "./plan.js";
import { precheckUpgrade } from "./precheck.js";
import { runSealPhase, type SealResult } from "./seal.js";

/** The marker of a keyring that has not run the migration that creates the marker table yet: absent. */
async function markerPresent(ring: { marker(): Promise<boolean> }): Promise<boolean> {
  try {
    return await ring.marker();
  } catch (e) {
    if ((e as { code?: string }).code === "42P01") return false;
    throw e;
  }
}

export interface PreCheckDeps {
  cfg: Config;
  clock: Clock;
  log: (msg: string) => void;
  /** Opens the key service the way the server does (same provider, same options). This function closes it. */
  unlock: () => Promise<KeyService>;
}

/** The checks that write nothing, on an earlier store, before any migration of this release. Throws `UpgradeRefusal` or the key refusals. */
export async function checkBeforeMigrations(d: PreCheckDeps): Promise<void> {
  const owner = new pg.Pool({ connectionString: d.cfg.databaseUrl, max: 2 });
  try {
    const plan = await planUpgrade(owner);
    if (!plan.plaintext) return;
    const ring = await createKeyringOwner(d.cfg);
    try {
      if (await markerPresent(ring)) return;
      const keys = await d.unlock();
      try {
        if (!keys.serving()) return;
        await precheckUpgrade({ owner, ring, keys, report: makeIntegrityReporter({ pool: owner, ring, clock: d.clock }) }, plan);
      } finally {
        await keys.close();
      }
    } finally {
      await ring.close();
    }
  } finally {
    await owner.end();
  }
}

export interface GateDeps {
  cfg: Config;
  clock: Clock;
  log: (msg: string) => void;
  keys: KeyService;
  /** Test build only: stops the seal phase after k accounts (see `src/test-seam/faults.ts`). */
  afterAccount?: (sealedInThisRun: number) => void | Promise<void>;
}

export interface GateResult {
  kind: "serve";
  sealed?: SealResult;
}

/** Runs before the server listens. Throws `UpgradeRefusal` (the process exits non-zero with its message) or lets a test fault through. */
export async function directoryGate(d: GateDeps): Promise<GateResult> {
  const owner = new pg.Pool({ connectionString: d.cfg.databaseUrl, max: 4 });
  const ring = await createKeyringOwner(d.cfg);
  const lock = await owner.connect();
  try {
    if (!(await lock.query<{ ok: boolean }>("select pg_try_advisory_lock($1) as ok", [UPGRADE_LOCK])).rows[0]?.ok) {
      throw new UpgradeRefusal("upgrade_running", "witan: cannot start. Another start is upgrading the account directory right now. Wait for it to finish, then start again.");
    }
    if (await markerPresent(ring)) return { kind: "serve" };
    const plan = await planUpgrade(owner);
    if (!plan.plaintext || !d.keys.serving()) return { kind: "serve" };
    const report = makeIntegrityReporter({ pool: owner, ring, clock: d.clock });
    const store = new AccountRecordStore({ pool: owner, keys: d.keys, ring, clock: d.clock, report, log: d.log });
    const sealed = await runSealPhase({ owner, ring, keys: d.keys, store, clock: d.clock, log: d.log, report, ...(d.afterAccount ? { afterAccount: d.afterAccount } : {}) });
    return { kind: "serve", sealed };
  } finally {
    await lock.query("select pg_advisory_unlock($1)", [UPGRADE_LOCK]).catch(() => undefined);
    lock.release();
    await ring.close();
    await owner.end();
  }
}
