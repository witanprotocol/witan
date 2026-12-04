// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import pg from "pg";
import { countServingSessions, RestoreRefused, restoreAuditStep, type RestoreAuditHooks } from "../audit/restore.js";
import { noNoticeChannel, type RestoreNotifier } from "../audit/restore-notice.js";
import type { VerifyResult } from "../audit/schema-types.js";
import { isRfc3339 } from "../audit/vocabulary.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerAuditKeys, StartupRefusal } from "../crypto/key-service.js";
import { createPool } from "../db/pool.js";
import { startPause } from "../items/read-log.js";
import { readLogStoreExists, recreateReadLogStore } from "../items/read-log-store.js";
import { createKeyringOwner } from "../keyring/store.js";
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
}

export interface RestoreCliDeps {
  cfg: Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
  notifier?: RestoreNotifier;
  hooks?: RestoreHooks;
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

  if ((await (hooks.servingSessions ?? (() => countServingSessions(deps.cfg)))()) > 0) {
    return refuse("a session of a serving role (witan_app or witan_indexer) is connected; stop the server first");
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
    if (((await pool.query("select 1 from audit_records limit 1")).rowCount ?? 0) === 0) return refuse("the restored log holds no record to chain to");

    // Step (0): pause first, then empty, so that no order of stops leaves an emptied read log with writes allowed (Cass). A failure in a later step
    // leaves the pause in force.
    const c = new pg.Client({ connectionString: deps.cfg.databaseUrl });
    await c.connect();
    try {
      const resume = await startPause(c, deps.clock, deps.out, hooks.afterPause ? { afterResumeStored: hooks.afterPause } : {});
      if (!(await readLogStoreExists(c))) await recreateReadLogStore(c);
      await c.query("begin");
      try {
        await c.query("truncate readlog.entries"); // whole storage units, never a row DELETE (REQ-CRYPT-118 items 2, 3)
        await c.query("commit");
      } catch (e) {
        await c.query("rollback").catch(() => undefined);
        throw e;
      }
      deps.out(`read log emptied; writes are paused until ${resume.toISOString()}`);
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
        ...(hooks.afterVerify || hooks.afterRecord ? { hooks: { ...(hooks.afterVerify ? { afterVerify: hooks.afterVerify } : {}), ...(hooks.afterRecord ? { afterRecord: hooks.afterRecord } : {}) } } : {}),
      });
    } catch (e) {
      if (!(e instanceof RestoreRefused)) throw e;
      return refuse(e.message);
    }
    deps.out(chainLine(result.verify));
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
    .then((code) => process.exit(code))
    .catch((err: unknown) => {
      console.error(err instanceof Error ? err.message : err);
      process.exit(1);
    });
}
