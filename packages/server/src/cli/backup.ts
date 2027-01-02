// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { closeSync, fsyncSync, openSync, readdirSync, renameSync, rmSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { setTimeout } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import pg from "pg";
import { failureClass } from "../authz/context.js";
import { takeBackupLock } from "../backup/lock.js";
import { CERTIFICATE_REFUSED, DUMP_ARGS, dumpDatabase, startTool, type StartTool } from "../backup/pg-tools.js";
import { boundCoversInterval, destroyBy, expireKeyringFiles, MAX_ERASURE_BOUND_DAYS, nameOf, PARTIAL, parseErasureBound, removePartials, runMissed, stamp, type Expiry } from "../backup/retain.js";
import { BackupError, parseRecipient, readBackupKey, sealToFile, type BackupHeader } from "../backup/seal.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerAuditKeys, StartupRefusal, type OwnerAuditKeys } from "../crypto/key-service.js";
import { DAMAGED, readIfThere, replaceFile, setAside } from "../keyring/erasure-copy.js";
import { absentIn, ERASURE_LOG_FILE, ErasureLogRefused, lostBy, missingIn, saysNothing, uncovered, unnamedIn, type CopyLine } from "../keyring/erasure-log.js";
import { createKeyringOwner, FINISH_RESTORE, type KeyringOwner } from "../keyring/store.js";
import { exitAfterFlush } from "../util/exit.js";
import { RELEASE } from "../version.js";
import { EXIT } from "./audit.js";
import { damagedFiles, filesToUse, taggedReader } from "./restore.js";

const USAGE = "usage: witan backup [--every-hours <hours between two runs, 1 to 720; default 24>]";

export interface BackupDeps {
  env: NodeJS.ProcessEnv;
  /** Read only after the expired keyring files are gone, so a broken configuration never keeps one past its bound. */
  cfg: () => Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
  startTool?: StartTool;
  /** Tests: instead of the real wait between two looks at the server's erasure log file. */
  wait?: (ms: number) => Promise<void>;
}

function parseArgs(argv: readonly string[]): number | null {
  if (argv.length === 0) return 24;
  const [flag, value, ...rest] = argv;
  if (flag !== "--every-hours" || value === undefined || !/^\d{1,3}$/.test(value) || rest.length > 0) return null;
  const hours = Number(value);
  return hours >= 1 && hours <= 720 ? hours : null;
}

/** The configuration, or a `BackupError` that names the wrong setting. */
export function validConfig(read: () => Config): Config {
  try {
    return read();
  } catch (e) {
    throw new BackupError(`the configuration is not valid: ${e instanceof Error ? e.message : "error"}`);
  }
}

/** What went wrong, in words that hold no value of the configuration, the database or a file. */
export function reasonOf(e: unknown): string {
  if (e instanceof BackupError || e instanceof StartupRefusal || e instanceof ErasureLogRefused) return e.message;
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
 * real names only when both are whole. Last, the file copy of the erasure log goes beside them (REQ-CRYPT-132). Exit status: 0 done, 1 failed (or a keyring file
 * or the erasure log needs the operator), 64 usage.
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

  let written: Written;
  try {
    written = await writePair(dir, boundDays, deps);
  } catch (e) {
    deps.err(`backup failed: ${reasonOf(e)}. No backup was written`);
    if (!readdirSync(dir).some((f) => f.startsWith("witan-keyring-") && f.endsWith(".age"))) {
      deps.err(`ATTENTION: no keyring backup is left in the folder. If the database is lost now, the notes are lost`);
    }
    return EXIT.failed;
  }
  for (const f of written.stuck) deps.err(`ATTENTION: ${f}, left by a stopped run, could not be deleted. Delete it by hand`);
  return expired.unjudged.length > 0 || expired.allLongPast || written.stuck.length > 0 || !written.erasureLog || !written.finished ? EXIT.failed : EXIT.ok;
}

/**
 * How often, and after how many milliseconds, the command looks again at the server's file: `times` for a delete that is not in it yet, because the server writes just
 * after each delete, and `setup` for a file that is not there or has a line without a right tag, because after `witan setup` the server first has to pick up the keys,
 * and only then sets the file of an earlier brain aside.
 */
const LOOK_AGAIN = { times: 5, setup: 20, ms: 500 };

/**
 * Copies the erasure log's file into the backup folder. Returns false, and says why, when the operator has to act; the pair is written all the same. A file that
 * lacks a delete of the keyring is never a success. The copy there is replaced only when nothing in it would be lost: after a restore without a copy it can be the
 * only file that still knows some deletes. Only entries with a right tag count, so the copy of a brain that was here before is set aside.
 */
async function copyErasureLog(dir: string, cfg: Config, start: Date, deps: BackupDeps): Promise<boolean> {
  const attention = (m: string): false => {
    deps.err(`ATTENTION: ${m}. The two backup files are written`);
    return false;
  };
  try {
    // The keyring first: what it has now must be in the file a moment later.
    const { table, tagged } = await withKeyring(cfg, deps, async (owner, keys) => ({ table: await owner.erasureLog(), tagged: taggedReader(keys) }));
    const server = cfg.erasureLogDir === undefined ? null : join(cfg.erasureLogDir, ERASURE_LOG_FILE);
    let text: string | null = null;
    let lines: CopyLine[] = [];
    for (let n = 0; server !== null && n <= (text === null || lines.some((l) => !l.entry) ? LOOK_AGAIN.setup : LOOK_AGAIN.times); n++) {
      if (n > 0) await (deps.wait ?? setTimeout)(LOOK_AGAIN.ms);
      text = await readIfThere(server);
      lines = text === null ? [] : tagged(text);
      if (text !== null && lines.every((l) => l.entry) && missingIn(lines, table).length === 0) break;
    }
    if (table.length > 0 && lines.length === 0) {
      return attention("notes were deleted, but the server has no erasure log file to copy. After a restore of this backup, notes deleted later can be read again. Check WITAN_ERASURE_LOG_DIR and the log of the server");
    }
    if (text === null) {
      if (server === null) return true;
      return attention(`the server has not written its erasure log file (${server}), so there is none in the backup folder. Nothing was deleted so far, but notes deleted later can be read again after a restore of this backup. Check that the server runs, WITAN_ERASURE_LOG_DIR and the log of the server, and then run the backup again`);
    }
    const entries = lines.flatMap((l) => (l.entry ? [l.entry] : []));
    const damaged = entries.length < lines.length;
    const heldText = await readIfThere(join(dir, ERASURE_LOG_FILE));
    let held = heldText === null ? [] : tagged(heldText);
    const useless = saysNothing(held);
    // Entries that a restore added later have other numbers now (REQ-CRYPT-132 item 8): the old copy knows nothing more, except under a damaged line.
    const known = unnamedIn(held, entries).length === 0;
    // A held copy with a damaged line is never written over. Here something explains the line: `damagedAside` took the others.
    const anyDamaged = !damaged && !useless && known && (held.some((l) => !l.entry) || absentIn(held).length > 0);
    if (!damaged && (useless || anyDamaged || (known && lostBy(held, entries).length > 0))) {
      const now = `It is now called ${await setAside(dir, start)}`;
      deps.out(`the ${ERASURE_LOG_FILE} that was in the backup folder ${useless ? "belongs to another brain or is damaged" : anyDamaged ? "has damaged or missing lines, and the log has all that can be read in it" : "has the same deletes under other numbers"}. ${now}`);
      held = [];
    }
    if (damaged || lostBy(held, entries).length > 0 || uncovered(held, entries)) {
      const beside = `witan-erasure-log-${stamp(start)}.jsonl`;
      await replaceFile(dir, beside, text);
      return attention(
        damaged
          ? `the server's erasure log file has a damaged line or no right end, or belongs to another brain. It is copied as ${beside}, and ${ERASURE_LOG_FILE} in the backup folder is left as it is. See the log of the server`
          : `${ERASURE_LOG_FILE} in the backup folder has deletes that the server's file does not have, so it is left as it is, and the server's file is copied as ${beside}. This is so after a restore without a copy. Leave both where they are`,
      );
    }
    if (heldText !== text) await replaceFile(dir, ERASURE_LOG_FILE, text);
    deps.out(`written: ${ERASURE_LOG_FILE}, the notes deleted so far (${String(entries.length)}). A restore needs the newest one: copy it off this host with the other files. It holds IDs and times, no names or notes`);
    const missing = missingIn(lines, table).length;
    if (missing === 0) return true;
    return attention(`the server's erasure log file lacks ${String(missing)} of the ${String(table.length)} deletes that the keyring has. After a restore with this copy, those notes can be read again. See the log of the server, and then run the backup again`);
  } catch (e) {
    return attention(`the erasure log file was not copied: ${reasonOf(e)}`);
  }
}

/**
 * Names every file in the backup folder with a damaged or missing line that nothing explains, whatever the file is called, and gives it another name after that, so that it is
 * said once (one that only has to be unpacked, each day): nothing on record names the file when its loss was stated, so a message of each day would never end. Returns false when there is one. It runs before
 * `copyErasureLog`, which then finds no such copy to write over.
 */
async function damagedAside(dir: string, cfg: Config, start: Date, deps: BackupDeps): Promise<boolean> {
  try {
    const found = (await withKeyring(cfg, deps, (owner, keys) => damagedFiles({ erasureLogDir: cfg.erasureLogDir, backupDir: dir }, keys, owner))).filter((f) => dirname(f.path) === join(dir) && !basename(f.path).startsWith(DAMAGED));
    for (const f of found) {
      deps.err(f.says);
      // Another name would hide that it only has to be unpacked.
      if (!f.path.endsWith(".jsonl")) {
        deps.err("It can hold deletes. Unpack it, or give it a name that ends in .jsonl");
        continue;
      }
      await setAside(dir, start, undefined, basename(f.path), DAMAGED).then(
        (name) => deps.err(`It is now called ${name}, and this is not said again`),
        (e: unknown) => deps.err(`It could not be given another name, so this is said again: ${reasonOf(e)}`),
      );
    }
    return found.length === 0;
  } catch (e) {
    deps.err(`ATTENTION: nobody looked for damaged lines in the erasure logs of the backup folder: ${reasonOf(e)}`);
    return false;
  }
}

/** Names every erasure log in the two folders that knows a delete which the keyring does not, each day until it is used: the server cannot see the backup folder. Returns false when there is one. */
async function filesUsed(dir: string, cfg: Config, deps: BackupDeps): Promise<boolean> {
  const left = await withKeyring(cfg, deps, (owner, keys) => filesToUse({ erasureLogDir: cfg.erasureLogDir, backupDir: dir }, keys, owner)).catch(
    (e: unknown) => `the erasure logs in the two folders could not be compared with the keyring: ${reasonOf(e)}`,
  );
  if (left !== null) deps.err(`ATTENTION: ${left}`);
  return left === null;
}

async function withKeyring<T>(cfg: Config, deps: BackupDeps, f: (owner: KeyringOwner, keys: OwnerAuditKeys) => Promise<T>): Promise<T> {
  const keys = await ownerAuditKeys(cfg, deps.clock, { log: deps.err });
  if (!keys) throw new BackupError("the keyring holds no org key, or it cannot be unlocked");
  const owner = await createKeyringOwner(cfg);
  try {
    return await f(owner, keys);
  } finally {
    await owner.close();
  }
}

interface Written {
  /** The unfinished files of an earlier run that could not be deleted. */
  stuck: string[];
  erasureLog: boolean;
  /** No load or restore is open. */
  finished: boolean;
}

/** Writes the two files and the copy of the erasure log. */
async function writePair(dir: string, boundDays: number, deps: BackupDeps): Promise<Written> {
  const recipient = parseRecipient(deps.env["WITAN_BACKUP_RECIPIENT"]);
  const cfg = validConfig(deps.cfg);
  const { macKey, kekId } = readBackupKey(cfg.kekFile);
  const keys = { recipient, macKey };
  const start = deps.startTool ?? startTool;
  const lock = await takeBackupLock(cfg.databaseUrl, "witan-backup");
  const partials: string[] = [];
  try {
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
    const whole = await damagedAside(dir, cfg, itemsStart, deps);
    const copied = await copyErasureLog(dir, cfg, itemsStart, deps);
    const erasureLog = (await filesUsed(dir, cfg, deps)) && copied && whole;
    return { stuck, erasureLog, finished: await noRestoreOpen(cfg, deps) };
  } finally {
    for (const f of partials) rmSync(join(dir, f + PARTIAL), { force: true });
    await lock.end().catch(() => undefined);
  }
}

/** Says when a load or a restore is not finished, or when nobody can tell. Returns true when there is none. */
async function noRestoreOpen(cfg: Config, deps: BackupDeps): Promise<boolean> {
  try {
    const open = await withKeyring(cfg, deps, (owner) => owner.restoreOpen());
    if (open) deps.err(`ATTENTION: a load or a restore of ${open.at.toISOString()} is not finished, and the server does not start before that. The two backup files are written, but they can lack notes: keep the older ones. Finish it with the server stopped, in the service backup: ${FINISH_RESTORE}`);
    return open === null;
  } catch (e) {
    deps.err(`ATTENTION: nobody could tell whether a load or a restore is unfinished: ${reasonOf(e)}. The two backup files are written`);
    return false;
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
