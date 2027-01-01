// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import pg from "pg";
import { createActors, LocalOperatorUnavailable, OI34 } from "../audit/actor.js";
import { countServingSessions, RestoreRefused, restoreAuditStep, type RestoreAuditHooks } from "../audit/restore.js";
import { takeRestoreLock, type RestoreLock } from "../audit/serving-lock.js";
import { noNoticeChannel, type RestoreNotifier } from "../audit/restore-notice.js";
import type { VerifyResult } from "../audit/schema-types.js";
import { isRfc3339 } from "../audit/vocabulary.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerAuditKeys, StartupRefusal, unlockKeys } from "../crypto/key-service.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import { createPool } from "../db/pool.js";
import { plaintextHeld, restoreDirectory } from "../directory/restore.js";
import { makeIntegrityReporter } from "../items/integrity.js";
import { startPause } from "../items/read-log.js";
import { readLogStoreExists, recreateReadLogStore } from "../items/read-log-store.js";
import { createKeyringOwner } from "../keyring/store.js";
import { markerPresent } from "../upgrade/gate.js";
import { exitAfterFlush } from "../util/exit.js";
import { EXIT } from "./audit.js";

const USAGE = "usage: witan restore --backup-time <RFC 3339>";

export class RestoreCliUsage extends Error {}

/** Strict: exactly `--backup-time <RFC 3339>`. There is no flag that skips a step. */
export function parseRestoreArgs(argv: readonly string[]): { backupTime: string } {
  const usage = (m: string): never => {
    throw new RestoreCliUsage(`${m}\n${USAGE}`);
  };
  const [flag, value, ...rest] = argv;
  if (flag === undefined) return usage("--backup-time is required");
  if (flag !== "--backup-time") return usage(flag.startsWith("-") ? `unknown option: ${flag}` : `unexpected argument: ${flag}`);
  if (value === undefined) return usage("--backup-time needs a time");
  if (!isRfc3339(value)) return usage("--backup-time is not an RFC 3339 time");
  if (rest.length > 0) return usage(`unexpected argument: ${rest[0]}`);
  return { backupTime: value };
}

/** Test pause points between the steps (the release entry point passes none), and the one seam for the serving-session count. */
export interface RestoreHooks extends RestoreAuditHooks {
  /** After the pause's resume time and the item store marker are stored, before the read log store's marker is replaced. */
  afterPause?: () => void | Promise<void>;
  /** After the read log store was emptied, before the audit steps. */
  afterReadLog?: () => void | Promise<void>;
  /** The number of connected serving-role sessions; the default reads it from the activity views. */
  servingSessions?: () => Promise<number>;
  /** The exclusive serving lock of the item store (BP-27 call 26); the default takes the real advisory lock. A test passes `null` for a running server. */
  restoreLock?: (ownerUrl: string) => Promise<RestoreLock | null>;
}

export interface RestoreCliDeps {
  cfg: Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
  notifier?: RestoreNotifier;
  hooks?: RestoreHooks;
  /** Injected for tests: the operating system user lookup. */
  userInfo?: () => { username: string };
}

const NOT_BUILT = [
  "erasure log replay (REQ-SEC-042)",
  "REQ-CRYPT-115 for the brain token signing keys",
  "projection rebuild (only from items whose data key is present)",
  "reading the window in force before the overwrite (REQ-SEC-071 item 5)",
];

const chainLine = (r: VerifyResult): string =>
  r.result === "intact"
    ? `chain: intact, ${r.records_checked} records checked, head at seq ${r.head.seq}`
    : r.result === "broken"
      ? `chain: broken at seq ${r.first_failure.seq} (${r.first_failure.reason}), ${r.records_checked} records checked; the integrity alert is raised and the restore goes on`
      : `chain: verification could not run (${r.error})`;

/**
 * `witan restore --backup-time <RFC 3339>` (REQ-CRYPT-062, REQ-AUD-063): the one documented restore procedure, run on owner credentials before the
 * server serves a request. Steps, in this order: refuse while a serving role is connected; (0) start the write pause and empty the read log store
 * (REQ-SEC-071 items 3, 5, 6; REQ-CRYPT-118 items 2, 3); then the audit steps: verify the restored chain, append `deployment.restore`, set the chain
 * floor to it. Steps that are not built are printed, and the restore is never called complete. Exit status as `witan audit`: 0 done, 1 refused,
 * 2 done but the restored chain is broken, 64 usage.
 */
export async function runRestoreCli(argv: readonly string[], deps: RestoreCliDeps): Promise<number> {
  let backupTime: string;
  try {
    backupTime = parseRestoreArgs(argv).backupTime;
  } catch (e) {
    if (!(e instanceof RestoreCliUsage)) throw e;
    deps.err(e.message);
    return EXIT.usage;
  }
  const hooks = deps.hooks ?? {};
  const refuse = (m: string): number => {
    deps.err(`restore refused: ${m}`);
    return EXIT.failed;
  };
  try {
    await refuseOrdinaryOwner(ownerUrls(deps.cfg));
  } catch (e) {
    if (e instanceof StartupRefusal) return refuse(e.message);
    throw e;
  }

  // Two guards, both before anything changes (BP-27 call 26): the exclusive serving lock a running server's shared lock excludes, held for the whole run,
  // and the count of serving-role sessions.
  const lock = await (hooks.restoreLock ?? takeRestoreLock)(deps.cfg.databaseUrl);
  if (!lock) return refuse("a server is running, or a backup, `witan maintain` or another restore (one of them holds the serving lock); stop the server, or wait for the other to end");
  try {
    return await restoreWithLock(backupTime, deps, hooks, refuse);
  } finally {
    await lock.release();
  }
}

async function restoreWithLock(backupTime: string, deps: RestoreCliDeps, hooks: RestoreHooks, refuse: (m: string) => number): Promise<number> {
  if ((await (hooks.servingSessions ?? (() => countServingSessions(deps.cfg)))()) > 0) {
    return refuse("a session of a serving role (witan_app or witan_indexer) is connected; stop the server first");
  }
  // The actor of the record is resolved now, before anything changes: a host user the system cannot name refuses here, not after the pause started.
  let actor;
  try {
    actor = createActors({ oi34: OI34, ...(deps.userInfo ? { userInfo: deps.userInfo } : {}) }).localOperatorActor();
  } catch (e) {
    if (e instanceof LocalOperatorUnavailable) return refuse("the operating system user running this command cannot be named");
    throw e;
  }
  let keys;
  try {
    keys = await ownerAuditKeys(deps.cfg, deps.clock, { log: deps.err });
  } catch (e) {
    if (!(e instanceof StartupRefusal)) throw e;
    keys = null;
  }
  if (!keys) return refuse("the keyring holds no org key, or it cannot be unlocked");

  const pool = createPool(deps.cfg);
  const owner = await createKeyringOwner(deps.cfg);
  try {
    // REQ-CRYPT-062: a restored item store that holds a plaintext account name, password hash or group name while the restored keyring holds the sealed
    // directory marker is a mixed pair; it is refused before anything is written (no pause, no floor, no entry). Both from before the upgrade, with no marker,
    // is a consistent pair: the restore goes on and the next start upgrades.
    const plaintext = await plaintextHeld(pool);
    if (plaintext && (await markerPresent(owner))) {
      return refuse(
        "the restored item store still holds plaintext account names, password hashes or group names (it is from before the upgrade of the account directory), but the restored keyring says the directory was sealed. Restore a keyring backup from before the upgrade together with this item store, or an item store backup from after the upgrade together with this keyring. Do not start the earlier release on it",
      );
    }
    const tail = (await pool.query<{ epoch: number }>("select epoch from audit_records order by seq desc limit 1")).rows[0];
    if (!tail) return refuse("the restored log holds no record to chain to");
    if (tail.epoch > keys.epoch) return refuse("the restored log was written under a later audit epoch than the keyring holds");
    // Step (0): pause first, then empty, so that no order of stops leaves an emptied read log with writes allowed (Cass). A failure in a later step
    // leaves the pause in force.
    const c = new pg.Client({ connectionString: deps.cfg.databaseUrl });
    await c.connect();
    try {
      // The store is emptied between the two halves of the pause start (after the resume time, before the read log store's marker is written), so the
      // marker a later start compares is never in a store that is then emptied or recreated (fix round 1 item 3).
      const empty = async (): Promise<void> => {
        await hooks.afterPause?.();
        if (!(await readLogStoreExists(c))) await recreateReadLogStore(c);
        await c.query("begin");
        try {
          await c.query("truncate readlog.entries"); // whole storage units, never a row DELETE (REQ-CRYPT-118 items 2, 3)
          await c.query("commit");
        } catch (e) {
          await c.query("rollback").catch(() => undefined);
          throw e;
        }
      };
      const resume = await startPause(c, deps.clock, deps.out, { afterResumeStored: empty });
      deps.out(`read log emptied; writes are paused until ${resume.toISOString()}`);
      // REQ-CRYPT-062: an index that was there before the restore is not the one of the restored items, and a server keeps an index that is ready (#192).
      if ((await c.query<{ there: boolean }>("select to_regclass('search.state') is not null as there")).rows[0]?.there) await c.query("delete from search.state");
      deps.out("search index: marked not ready; the next start of the server builds it again from the restored items");
    } finally {
      await c.end().catch(() => undefined);
    }
    await hooks.afterReadLog?.();

    const notifier = deps.notifier ?? noNoticeChannel;
    let result;
    try {
      result = await restoreAuditStep({
        pool,
        owner,
        keys,
        clock: deps.clock,
        backupTime,
        notifier,
        actor,
        ...(hooks.afterVerify || hooks.afterRecord ? { hooks: { ...(hooks.afterVerify ? { afterVerify: hooks.afterVerify } : {}), ...(hooks.afterRecord ? { afterRecord: hooks.afterRecord } : {}) } } : {}),
      });
    } catch (e) {
      if (!(e instanceof RestoreRefused)) throw e;
      return refuse(e.message);
    }
    deps.out(chainLine(result.verify));
    // The directory (REQ-CRYPT-062, REQ-CRYPT-128 item 7.1, REQ-CRYPT-111 item 4), after the restore record is appended: floors set to the restored records and
    // entries recomputed from them, in one keyring transaction. A store from before the upgrade (plaintext, and no marker in the restored keyring) has no sealed
    // records yet: nothing is set here, and the next start upgrades it.
    if (plaintext) {
      deps.out("directory: not changed. The restored item store is from before the upgrade of the account directory; the next start of the server upgrades it.");
    } else {
      const unlocked = await unlockKeys(deps.cfg, deps.clock, { log: deps.err });
      try {
        const dir = await restoreDirectory({ pool, ring: owner, keys: unlocked, report: makeIntegrityReporter({ pool, ring: owner, clock: deps.clock, wait: true }) });
        deps.out(
          `directory: ${dir.floorsSet} record floors set, ${dir.entriesAdded} lookup entries (names and passkeys) added, ${dir.entriesRemoved} removed` +
            (dir.unreadable.length > 0 ? `; records that do not open (kept fail closed): ${dir.unreadable.join(", ")}` : "") +
            (dir.collided.length > 0 ? `; accounts whose name another account holds (entry not kept): ${dir.collided.join(", ")}` : "") +
            (dir.sharedCredentials > 0 ? `; passkeys that two records hold (no new entry, alert raised): ${String(dir.sharedCredentials)}` : ""),
        );
      } finally {
        await unlocked.close();
      }
    }
    deps.out(`deployment.restore written at seq ${result.recordSeq} (restored head seq ${result.restoredHeadSeq}, floor seq before ${result.floorSeqBefore}); the chain floor is set to it`);
    deps.out(
      notifier.channel
        ? "every admin of the org was notified"
        : "no notice channel exists in this build: no admin was notified of this restore, and the notice clause of TC-AUD-005 is not built",
    );
    deps.out(`not done by this command: ${NOT_BUILT.join("; ")}. This restore is not complete until they are done.`);
    return result.verify.result === "intact" ? EXIT.ok : result.verify.result === "broken" ? EXIT.broken : EXIT.error;
  } finally {
    await owner.close();
    await pool.end().catch(() => undefined);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runRestoreCli(process.argv.slice(2), { cfg: loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => exitAfterFlush(code))
    .catch((err: unknown) => {
      console.error(err instanceof Error ? err.message : err);
      exitAfterFlush(1);
    });
}
