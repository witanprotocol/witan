// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { closeSync, fsyncSync, openSync, readdirSync, renameSync, rmSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import pg from "pg";
import { SERVING_LOCK } from "../audit/serving-lock.js";
import { failureClass } from "../authz/context.js";
import { CERTIFICATE_REFUSED, DUMP_ARGS, dumpDatabase, startTool, type StartTool } from "../backup/pg-tools.js";
import { boundCoversInterval, destroyBy, expireKeyringFiles, MAX_ERASURE_BOUND_DAYS, nameOf, PARTIAL, parseErasureBound, removePartials, runMissed, type Expiry } from "../backup/retain.js";
import { BackupError, parseRecipient, readBackupKey, sealToFile, type BackupHeader } from "../backup/seal.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { StartupRefusal } from "../crypto/key-service.js";
import { exitAfterFlush } from "../util/exit.js";
import { RELEASE } from "../version.js";
import { EXIT } from "./audit.js";

const USAGE = "usage: witan backup [--every-hours <hours between two runs, 1 to 720; default 24>]";

/** One backup at a time: the advisory lock key next to the audit lock (7_340_201) and the serving lock (7_340_202). */
const BACKUP_LOCK = 7_340_203;

export interface BackupDeps {
  env: NodeJS.ProcessEnv;
  /** Read only after the expired keyring files are gone, so a broken configuration never keeps one past its bound. */
  cfg: () => Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
  startTool?: StartTool;
}

function parseArgs(argv: readonly string[]): number | null {
  if (argv.length === 0) return 24;
  const [flag, value, ...rest] = argv;
  if (flag !== "--every-hours" || value === undefined || !/^\d{1,3}$/.test(value) || rest.length > 0) return null;
  const hours = Number(value);
  return hours >= 1 && hours <= 720 ? hours : null;
}

/** What went wrong, in words that hold no value of the configuration, the database or a file. */
export function reasonOf(e: unknown): string {
  if (e instanceof BackupError || e instanceof StartupRefusal) return e.message;
  const code = (e as { code?: unknown } | null)?.code;
  if (code === "ENOENT") return "the folder does not exist (ENOENT)";
  if (code === "EACCES" || code === "EPERM" || code === "EROFS") return `the folder cannot be written by the user this command runs as (${code})`;
  if (code === "ENOSPC" || code === "EDQUOT") return `no space is left in the folder (${code})`;
  if (code === "ECONNREFUSED" || code === "ENOTFOUND" || code === "ETIMEDOUT" || code === "ECONNRESET") return `the database could not be reached (${code})`;
  if (typeof code === "string" && /^ERR_TLS_|CERT|^UNABLE_TO_/.test(code)) return CERTIFICATE_REFUSED;
  return `it stopped (${failureClass(e)})`;
}

/**
 * `witan backup` (REQ-CRYPT-012, 060, 061, 118; STAGE5 S5-5). Expired keyring files go first, whatever happens after; then the item store is dumped and
 * then the keyring, so the keyring is never the older of the two. Each dump is streamed into its sealed file under a temporary name, and both get their
 * real names only when both are whole. Exit status: 0 done, 1 failed (or a keyring file needs the operator), 64 usage.
 */
export async function runBackupCli(argv: readonly string[], deps: BackupDeps): Promise<number> {
  const everyHours = parseArgs(argv);
  if (everyHours === null) {
    deps.err(USAGE);
    return EXIT.usage;
  }
  const dir = deps.env["WITAN_BACKUP_DIR"] || "/backups";
  let boundDays = MAX_ERASURE_BOUND_DAYS;
  let refusal: string | null = null;
  try {
    boundDays = parseErasureBound(deps.env);
    if (!boundCoversInterval(boundDays, everyHours)) {
      refusal = `with ${String(everyHours)} hours between runs a keyring file would pass the bound of ${String(boundDays)} days before the next one. Run the backup more often, and say so with --every-hours`;
    }
  } catch (e) {
    refusal = (e as Error).message; // the files already there still go by the bound in their own names
  }

  let expired: Expiry;
  try {
    expired = expireKeyringFiles(dir, { now: deps.clock.now(), boundDays, everyHours });
  } catch (e) {
    deps.err(`backup failed: backup folder: ${reasonOf(e)}. No backup was written and no old keyring file was deleted`);
    return EXIT.failed;
  }
  for (const f of expired.deleted) deps.out(`deleted ${f}: past the erasure bound, or past it before the next run`);
  for (const f of expired.unjudged) deps.err(`ATTENTION: ${f} was not deleted: it is a link or a folder, it could not be deleted, or its age cannot be told from its name. If it is older than ${String(boundDays)} days, destroy it by hand, and what a link leads to with it`);
  if (expired.allLongPast) {
    deps.err("ATTENTION: every keyring backup here was past its bound. Either runs were missed or the clock of this host is wrong. Check the clock, then run the backup again");
  } else if (runMissed(expired.newest, { now: deps.clock.now(), everyHours })) {
    deps.err(`ATTENTION: the backup before this one started at ${(expired.newest as Date).toISOString()}, more than ${String(everyHours)} hours ago. Either a run was missed, or the runs are further apart than --every-hours says, and then a keyring file can stay past its bound`);
  }
  if (refusal !== null) {
    deps.err(`backup refused: ${refusal}`);
    return EXIT.failed;
  }

  let stuck: string[];
  try {
    stuck = await writePair(dir, boundDays, deps);
  } catch (e) {
    deps.err(`backup failed: ${reasonOf(e)}. No backup was written`);
    if (!readdirSync(dir).some((f) => f.startsWith("witan-keyring-") && f.endsWith(".age"))) {
      deps.err(`ATTENTION: no keyring backup is left in the folder. If the database is lost now, the notes are lost`);
    }
    return EXIT.failed;
  }
  for (const f of stuck) deps.err(`ATTENTION: ${f}, left by a stopped run, could not be deleted. Delete it by hand`);
  return expired.unjudged.length > 0 || expired.allLongPast || stuck.length > 0 ? EXIT.failed : EXIT.ok;
}

/** Writes the two files, and names the unfinished files of an earlier run it could not delete. */
async function writePair(dir: string, boundDays: number, deps: BackupDeps): Promise<string[]> {
  const recipient = parseRecipient(deps.env["WITAN_BACKUP_RECIPIENT"]);
  let cfg: Config;
  try {
    cfg = deps.cfg();
  } catch (e) {
    throw new BackupError(`the configuration is not valid: ${e instanceof Error ? e.message : "error"}`);
  }
  const { macKey, kekId } = readBackupKey(cfg.kekFile);
  const keys = { recipient, macKey };
  const start = deps.startTool ?? startTool;
  // Held for the whole run on one connection: no second backup, and no `witan restore` or `witan load` while a dump reads the stores (they take the serving
  // lock alone, a backup shares it with the running server).
  const lock = new pg.Client({ connectionString: cfg.databaseUrl, connectionTimeoutMillis: 10_000, application_name: "witan-backup" });
  lock.on("error", () => undefined);
  await lock.connect();
  const partials: string[] = [];
  try {
    const { rows } = await lock.query<{ one: boolean; serving: boolean }>("select pg_try_advisory_lock($1) as one, pg_try_advisory_lock_shared($2) as serving", [BACKUP_LOCK, SERVING_LOCK]);
    if (rows[0]?.one !== true) throw new BackupError("another backup is running");
    if (rows[0].serving !== true) throw new BackupError("a restore is running");
    const stuck = removePartials(dir);

    const org = await orgOfKeyring(cfg.keyringDatabaseUrl);
    if (org === null) throw new BackupError("the keyring holds no org key: setup has not run, or this is the wrong database");
    // Found out now, not on the day the backup is needed: the load accepts only files tagged under the key file that opens this keyring.
    if (org.kekId !== kekId) throw new BackupError("the key file is not the one that opens this brain's keyring");
    const pair = randomBytes(8).toString("hex");
    const itemsStart = deps.clock.now();
    const items: BackupHeader = { format: "witan-backup/1", release: RELEASE, kind: "items", pair, org_id: org.orgId, items_started_at: itemsStart.toISOString(), erasure_bound_days: boundDays };
    const itemsFile = nameOf(items);
    partials.push(itemsFile);
    const itemsSum = await sealToFile(join(dir, itemsFile + PARTIAL), keys, items, dumpDatabase(start, cfg.databaseUrl, DUMP_ARGS.items));

    // Only now, when the item store dump is complete: every key a dumped note needs is in the keyring by the time its dump starts.
    const keyringStart = deps.clock.now();
    if (keyringStart < itemsStart) throw new BackupError("the clock of this host was set back during the backup");
    const keyring: BackupHeader = { ...items, kind: "keyring", keyring_started_at: keyringStart.toISOString() };
    const keyringFile = nameOf(keyring);
    partials.push(keyringFile);
    const keyringSum = await sealToFile(join(dir, keyringFile + PARTIAL), keys, keyring, dumpDatabase(start, cfg.keyringDatabaseUrl, DUMP_ARGS.keyring));

    // The item file first: alone it opens nothing.
    for (const f of partials) renameSync(join(dir, f + PARTIAL), join(dir, f));
    const fd = openSync(dir, "r");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    deps.out(`written: ${itemsFile}  sha256 ${itemsSum}`);
    deps.out(`written: ${keyringFile}  sha256 ${keyringSum}`);
    deps.out(`Made by release ${RELEASE}. Only that release loads these files: write it down with the lines above.`);
    deps.out(`Destroy every copy of the keyring file you make elsewhere by ${destroyBy(keyringStart, boundDays).toISOString()}; this command deletes only the files in its own folder.`);
    deps.out("The key file (witan-kek) is not in the backup. Without it nobody can read a restored brain: keep a copy of it apart from these files, and apart from the backup's private key.");
    return stuck;
  } finally {
    for (const f of partials) rmSync(join(dir, f + PARTIAL), { force: true });
    await lock.end().catch(() => undefined);
  }
}

/** The org a keyring belongs to and the ID of the key file that opens it, or null when it holds no org key (or does not exist). */
export async function orgOfKeyring(url: string): Promise<{ orgId: string; kekId: string } | null> {
  const c = new pg.Client({ connectionString: url, connectionTimeoutMillis: 10_000 });
  c.on("error", () => undefined);
  try {
    await c.connect();
    const row = (await c.query<{ org_id: string; kek_id: string }>("select org_id, kek_id from org_keys order by version desc limit 1")).rows[0];
    return row ? { orgId: row.org_id, kekId: row.kek_id } : null;
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "3D000" || code === "42P01") return null; // no such database, no such table
    throw e;
  } finally {
    await c.end().catch(() => undefined);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runBackupCli(process.argv.slice(2), { env: process.env, cfg: () => loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => exitAfterFlush(code))
    .catch((e: unknown) => {
      console.error(`backup failed: ${reasonOf(e)}`);
      exitAfterFlush(1);
    });
}
