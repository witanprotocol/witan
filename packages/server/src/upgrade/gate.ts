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
import { createKeyringOwner, type KeyringOwner, type KeyringStore } from "../keyring/store.js";
import { planUpgrade, plaintextColumnsPresent, UPGRADE_LOCK, UpgradeRefusal } from "./plan.js";
import { precheckUpgrade } from "./precheck.js";
import { openSetupAudit } from "../audit/setup.js";
import { ownerAuditKeys } from "../crypto/key-service.js";
import { runCutover } from "./cutover.js";
import { rewriteRightsMissing, rewriteStorage } from "./physical.js";
import { runSealPhase, type SealResult } from "./seal.js";
import { backfillCredentialEntries } from "../directory/credential-entries.js";

/** The marker of a keyring that has not run the migration that creates the marker table yet: absent. */
export async function markerPresent(ring: { marker(): Promise<boolean> }): Promise<boolean> {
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

/**
 * The integrity alert of an earlier record that does not open, raised before any migration of this release (REQ-CRYPT-129 items 3 and 5, TC-CRYPT-035 (i)). The
 * store still has the earlier release's alert table (kind, key ID, hour, count) and not yet the raise function of migration 0065, which keeps the row and maps
 * it to an alert about a person record. One `unwrap_failed` key log entry for a new row, holding no person handle (REQ-CRYPT-072). It never throws.
 */
function earlierLayoutReporter(owner: Pick<pg.Pool, "query">, ring: Pick<KeyringStore, "log">, clock: Clock): (reason: "bad_person_record", keyId: string) => Promise<void> {
  return async (reason, keyId) => {
    const at = clock.now();
    try {
      const { rows } = await owner.query<{ inserted: boolean }>(
        `insert into integrity_alerts (kind, key_id, hour) values ($1, $2, date_trunc('hour', $3::timestamptz))
         on conflict (kind, key_id, hour) do update set occurrences = integrity_alerts.occurrences + 1 returning (xmax = 0) as inserted`,
        [reason, keyId, at],
      );
      if (rows[0]?.inserted === true) await ring.log({ event: "unwrap_failed", at, keyId, reason, trigger: "read" });
    } catch {
      // A failure to record must not change the refusal.
    }
  };
}

/** The checks that write nothing, on an earlier store, before any migration of this release. Throws `UpgradeRefusal` or the key refusals. */
export async function checkBeforeMigrations(d: PreCheckDeps): Promise<void> {
  const owner = new pg.Pool({ connectionString: d.cfg.databaseUrl, max: 2 });
  try {
    // Column metadata first: no name or hash is read before the marker is known to be absent (REQ-CRYPT-129 item 9).
    if (!(await plaintextColumnsPresent(owner))) return;
    const ring = await createKeyringOwner(d.cfg);
    try {
      if (await markerPresent(ring)) return;
      const plan = await planUpgrade(owner);
      // The rights the storage rewrite needs, before anything is written (Cass B2): a refusal names the missing right.
      const missing = await rewriteRightsMissing(owner);
      if (missing !== null) {
        throw new UpgradeRefusal("rewrite_rights", `witan: cannot start. The owner role of the database lacks ${missing}. Nothing was changed. Grant it, or run the server with a database owner role that has it.`);
      }
      const keys = await d.unlock();
      try {
        if (!keys.serving()) return;
        await precheckUpgrade({ owner, ring, keys, report: earlierLayoutReporter(owner, ring, d.clock) }, plan);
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
  /** Test build only: stops the seal phase after k accounts. */
  afterAccount?: (sealedInThisRun: number) => void | Promise<void>;
  /** Test build only: runs after the cutover commits and before the storage rewrite (a stop here resumes at the rewrite). */
  afterCutover?: () => void | Promise<void>;
  /** Test only: runs once the credential entry step has started (it may throw `KeyServiceUnavailable`). */
  credentialBackfillFault?: () => void;
  /** Test hooks of the cutover and the rewrite (see `cutover.ts` and `physical.ts`). Absent in the release entry point. */
  cutoverBeforeAppend?: () => void | Promise<void>;
  rewriteRun?: (sql: string) => Promise<void>;
  /** Test hook: stop after the seal phase, with the plaintext still in place (the state a stopped upgrade leaves). Absent in the release entry point. */
  sealOnly?: boolean;
  /** Test hook: called with the name of each step in order (`cutover`, `rewrite`, `marker`). */
  onStep?: (step: "cutover" | "rewrite" | "marker") => void;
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
    const report = makeIntegrityReporter({ pool: owner, ring, clock: d.clock, wait: true });
    const decided = await decide(d, owner, ring, report);
    // Slice 2d: before anything listens, every passkey bound before passkey sign-in gets its `builtin-cred` entry (REQ-CRYPT-111 item 2), with the gate's
    // owner pool and owner keyring, never the serving credentials (#280 item 2). Not on the test hook's half-upgraded store.
    if (!d.sealOnly) {
      const store = new AccountRecordStore({ pool: owner, keys: d.keys, ring, clock: d.clock, report, log: d.log });
      await backfillCredentialEntries({ owner, ring, keys: d.keys, store, report, log: d.log, ...(d.credentialBackfillFault ? { fault: d.credentialBackfillFault } : {}) });
    }
    return decided;
  } finally {
    await lock.query("select pg_advisory_unlock($1)", [UPGRADE_LOCK]).catch(() => undefined);
    lock.release();
    await ring.close();
    await owner.end();
  }
}

/** The gate's decision under the upgrade lock: serve as sealed, or run the upgrade first. */
async function decide(d: GateDeps, owner: pg.Pool, ring: KeyringOwner, report: ReturnType<typeof makeIntegrityReporter>): Promise<GateResult> {
  if (await markerPresent(ring)) {
    // REQ-CRYPT-129 item 9: with the marker the sealed directory is authoritative; a plaintext column found again (restored, or put back with storage
    // access) is ignored, one content-free alert is raised and the server serves.
    if (await plaintextColumnsPresent(owner)) await report("bad_person_record", "directory-plaintext").catch(() => undefined);
    return { kind: "serve" };
  }
  const plan = await planUpgrade(owner);
  if (!d.keys.serving()) {
    // Never serve with plaintext columns and no marker (REQ-CRYPT-129 item 1): keys that are not ready cannot seal them.
    if (plan.plaintext) throw new UpgradeRefusal("keys_not_ready", "witan: cannot start. The account directory still holds plain text names or hashes and the keys are not ready, so the server will not serve. Make the keys available (the key file), then start again. Nothing was changed.");
    return { kind: "serve" };
  }
  let sealed: SealResult | undefined;
  if (plan.plaintext) {
    // A long upgrade must not look like a hang: one line at the start and one at the end, with counts and no names (REQ-CRYPT-129).
    d.log(`witan: upgrading the account directory (${String(plan.accounts.length)} accounts); this can take a few minutes, the server starts when it is done`);
    const store = new AccountRecordStore({ pool: owner, keys: d.keys, ring, clock: d.clock, report, log: d.log });
    sealed = await runSealPhase({ owner, ring, keys: d.keys, store, clock: d.clock, log: d.log, report, ...(d.afterAccount ? { afterAccount: d.afterAccount } : {}) });
    if (d.sealOnly) return { kind: "serve", sealed };
    const auditKeys = await ownerAuditKeys(d.cfg, d.clock, { log: d.log });
    if (!auditKeys) throw new UpgradeRefusal("audit_keys", "witan: cannot start. The keyring holds no audit key for this brain, so the upgrade cannot be recorded. Nothing was removed.");
    const opened = openSetupAudit({ cfg: d.cfg, clock: d.clock, log: d.log, pool: owner }, auditKeys);
    try {
      d.onStep?.("cutover");
      await runCutover({ owner, keys: d.keys, store, audit: opened.audit, actionId: sealed.actionId, log: d.log, ...(d.cutoverBeforeAppend ? { beforeAppend: d.cutoverBeforeAppend } : {}) });
    } finally {
      await opened.close();
    }
    await d.afterCutover?.();
  }
  // The cutover is committed (now, or by an earlier start that stopped here): the storage rewrite, then the marker. Each is safe to repeat.
  d.onStep?.("rewrite");
  await rewriteStorage({ owner, log: d.log, ...(d.rewriteRun ? { run: d.rewriteRun } : {}) });
  d.onStep?.("marker");
  await ring.writeMarker();
  if (sealed) d.log("witan: the account directory upgrade is finished");
  return { kind: "serve", ...(sealed ? { sealed } : {}) };
}
