// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { basename } from "node:path";
import { pathToFileURL } from "node:url";
import pg from "pg";
import { countServingSessions } from "../audit/restore.js";
import { takeRestoreLock, type RestoreLock } from "../audit/serving-lock.js";
import { restoreDatabase, startTool, type StartTool } from "../backup/pg-tools.js";
import { destroyBy, nameOf } from "../backup/retain.js";
import { BackupError, parseIdentity, readBackupKey, verifyBackup, type BackupHeader, type VerifiedBackup } from "../backup/seal.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerAuditKeys } from "../crypto/key-service.js";
import { runKeyringMigrations } from "../db/migrate.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import { APP_ROLE, INDEXER_ROLE, KEYRING_INDEXER_ROLE } from "../db/roles.js";
import { createKeyringOwner, FINISH_RESTORE } from "../keyring/store.js";
import { exitAfterFlush } from "../util/exit.js";
import { EXIT } from "./audit.js";
import { orgOfKeyring, reasonOf } from "./backup.js";
import { commandLine, EMPTY_IT, foreign, itemStoreState, NEEDS_ERASURE_LOG, NOTHING_LOST, NOTHING_TO_ADD, planErasures, replay, runRestoreCli, saysOfFiles, STARTED_ON_EMPTY, type ErasureArgs, type Replayed, type RestoreHooks } from "./restore.js";

const USAGE = "usage: witan load --items <file> ((--keyring <file> (--erasure-log <file>... | --erasure-log-lost) | --keep-keyring [--erasure-log <file>]... [--accept-history <action ID>]...) [--late-copy <number>] [--leave-history <action ID>]... | --keep-keyring --continue)   the backup's private key on standard input";

export interface LoadDeps {
  cfg: Config;
  clock: Clock;
  /** Standard input: the private key the backup was sealed to. */
  identity: () => Promise<string>;
  out: (m: string) => void;
  err: (m: string) => void;
  startTool?: StartTool;
  restoreHooks?: RestoreHooks;
}

interface LoadArgs extends ErasureArgs {
  items: string;
  keyring: string | null;
  /** A load that kept the keyring stopped before the item store was in: its deletes are in the keyring, and no erasure log is needed again. */
  resume: boolean;
}

function parseArgs(argv: readonly string[]): LoadArgs | null {
  let items: string | undefined;
  let keyring: string | null | undefined;
  const erasureLogs: string[] = [];
  let lossStated = false;
  const histories: string[] = [];
  const left: string[] = [];
  let late: number | null = null;
  let resume = false;
  for (let i = 0; i < argv.length; i++) {
    const value = argv[i + 1];
    if (argv[i] === "--items" && items === undefined && value) {
      items = value;
      i++;
    } else if (argv[i] === "--keyring" && keyring === undefined && value) {
      keyring = value;
      i++;
    } else if (argv[i] === "--erasure-log" && value) {
      erasureLogs.push(value);
      i++;
    } else if (argv[i] === "--accept-history" && value) {
      histories.push(value);
      i++;
    } else if (argv[i] === "--leave-history" && value) {
      left.push(value);
      i++;
    } else if (argv[i] === "--late-copy" && late === null && value && /^\d{1,9}$/.test(value)) {
      late = Number(value);
      i++;
    } else if (argv[i] === "--erasure-log-lost" && !lossStated) lossStated = true;
    else if (argv[i] === "--continue") resume = true;
    else if (argv[i] === "--keep-keyring" && keyring === undefined) keyring = null;
    else return null;
  }
  if (resume && (keyring !== null || erasureLogs.length + histories.length + left.length > 0 || lossStated || late !== null)) return null;
  return items === undefined || keyring === undefined ? null : { items, keyring, erasureLogs, lossStated, histories: keyring === null ? histories : "any", left, late, resume };
}

/** Checks a file to its end: made by this deployment, of the right kind, and under the name it was given. */
async function checked(path: string, keys: Parameters<typeof verifyBackup>[1], kind: BackupHeader["kind"], out: (m: string) => void): Promise<VerifiedBackup> {
  const b = await verifyBackup(path, keys);
  const what = kind === "items" ? "an item store" : "a keyring";
  if (b.header.kind !== kind) throw new BackupError(`the file given with --${kind} is not ${what} backup`);
  const [name, real] = [basename(path), nameOf(b.header)];
  if (name.startsWith("witan-") && name !== real) throw new BackupError(`the file given with --${kind} was renamed: it was made as ${real}. If that is the backup you want, give it that name again`);
  out(`${kind} backup: started at ${kind === "items" ? b.header.items_started_at : String(b.header.keyring_started_at)}`);
  return b;
}

async function withClient<T>(url: string, f: (c: pg.Client) => Promise<T>): Promise<T> {
  const c = new pg.Client({ connectionString: url, connectionTimeoutMillis: 10_000 });
  c.on("error", () => undefined);
  await c.connect();
  try {
    return await f(c);
  } finally {
    await c.end().catch(() => undefined);
  }
}

/** Whether a database holds no table, view, sequence or index of its own. */
const isEmpty = (url: string): Promise<boolean> =>
  withClient(url, async (c) => {
    const { rows } = await c.query<{ any: boolean }>(
      "select exists (select 1 from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname !~ '^pg_' and n.nspname <> 'information_schema') as any",
    );
    return rows[0]?.any === false;
  });

/**
 * The versions of the item store, and how many of them have no data key in the keyring. An erased version has none by design and is not counted, and neither is one
 * whose data key the erasure log names: the item store backup is from before that delete.
 */
async function versionsWithoutKey(itemsUrl: string, keyringUrl: string): Promise<{ versions: number; missing: number }> {
  return withClient(itemsUrl, (items) =>
    withClient(keyringUrl, async (ring) => {
      let [versions, missing, after] = [0, 0, ""];
      const erased = (await ring.query("select 1 from pg_class where oid = to_regclass('public.erasure_log')")).rowCount === 1 ? " union all select dek_id from erasure_log" : "";
      for (;;) {
        const deks = (await items.query<{ dek_id: string }>("select dek_id from item_versions where status <> 'erased' and dek_id > $1 order by dek_id limit 10000", [after])).rows.map((r) => r.dek_id);
        if (deks.length === 0) return { versions, missing };
        versions += deks.length;
        missing += deks.length - (await ring.query<{ n: number }>(`select count(distinct dek_id)::int as n from (select dek_id from item_data_keys${erased}) k where dek_id = any($1::text[])`, [deks])).rows[0]!.n;
        after = deks.at(-1) as string;
      }
    }),
  );
}

/** A load that stopped after it had begun to write. `left` says what is in the databases now, and what to do. */
class LoadStopped extends Error {
  constructor(
    reason: string,
    readonly left: string,
  ) {
    super(reason);
  }
}

/**
 * `witan load`: puts a sealed backup into an empty database and then runs `witan restore` with the start time of the item store dump. Everything that can be
 * refused is refused before anything is written. The keyring goes in first, under a temporary name it loses only when the item store is in too, so a load that
 * is stopped never leaves something that looks like a live keyring, and a failed load can simply be run again. Exit status: 1 refused or failed, or loaded
 * with notes that have no data key; 64 usage; else that of `witan restore`.
 */
export async function runLoadCli(argv: readonly string[], deps: LoadDeps): Promise<number> {
  const args = parseArgs(argv);
  if (!args) {
    deps.err(USAGE);
    return EXIT.usage;
  }
  if (args.keyring !== null && args.erasureLogs.length === 0 && !args.lossStated) {
    deps.err(`${NEEDS_ERASURE_LOG}\n${USAGE}`);
    return EXIT.usage;
  }
  if (args.keyring === null && args.erasureLogs.length === 0 && args.lossStated) {
    deps.err(`${NOTHING_LOST}\n${USAGE}`);
    return EXIT.usage;
  }
  let done: Loaded;
  try {
    done = await load(args, deps);
  } catch (e) {
    if (e instanceof LoadStopped) deps.err(`load failed: ${e.message}. ${e.left}`);
    else deps.err(`load refused or failed: ${reasonOf(e)}. Nothing was loaded`);
    return EXIT.failed;
  }
  const { versions, missing, lock, replayed } = done;
  if (missing > 0) {
    await lock.release();
    deps.err(
      `ATTENTION: ${String(missing)} of ${String(versions)} note versions have no data key in this keyring, and nobody can read them. Notes that the erasure log names are not counted. That is right when they were deleted after the backup and the erasure log lost those entries. It is wrong when the keyring is older than the item store: then start again${args.keyring === null ? ": make the item store database empty and load an item store backup from before this keyring" : " with a new, empty volume and the two files of one run"}.`,
    );
    deps.err(`The backup is loaded, but the restore is not done, and the server does not start before that. If the number is what you expect, finish with: ${FINISH_RESTORE}`);
    return EXIT.failed;
  }
  deps.out(`loaded, and the data key of every note version is there (${String(versions)} checked); now running: ${FINISH_RESTORE}`);
  // The restore goes on under the lock of the load, so no server can start between the two. It releases it.
  const hooks: RestoreHooks = { restoreLock: async () => lock, ...deps.restoreHooks };
  let code: number;
  try {
    code = await runRestoreCli(["--continue"], { cfg: deps.cfg, clock: deps.clock, out: deps.out, err: deps.err, hooks }, replayed);
  } catch (e) {
    deps.err(`restore failed: ${reasonOf(e)}`);
    code = EXIT.failed;
  } finally {
    await lock.release();
  }
  if (code === EXIT.failed) deps.err(`The backup is loaded, but the restore is not done, and the server does not start before that. Remove the cause and run: ${FINISH_RESTORE}`);
  return code;
}

interface Loaded {
  versions: number;
  missing: number;
  lock: RestoreLock;
  replayed: Replayed;
}

async function load(args: LoadArgs, deps: LoadDeps): Promise<Loaded> {
  const { cfg } = deps;
  const start = deps.startTool ?? startTool;
  const { macKey, kekId } = readBackupKey(cfg.kekFile);
  const keys = { macKey, identity: parseIdentity(await deps.identity()) };
  const items = await checked(args.items, keys, "items", deps.out);
  const keyring = args.keyring === null ? null : await checked(args.keyring, keys, "keyring", deps.out);
  if (keyring) {
    if (keyring.header.org_id !== items.header.org_id) throw new BackupError("the two files are from different deployments");
    const started = new Date(keyring.header.keyring_started_at as string);
    if (started < new Date(items.header.items_started_at)) {
      throw new BackupError("the keyring backup is older than the item store backup (REQ-CRYPT-062): use the keyring file of the same run, or a later one");
    }
    if (keyring.header.pair !== items.header.pair) {
      deps.out("the two files are from different runs; by the clock of the host that made them the keyring is the newer one, which is allowed");
    }
    if (destroyBy(started, keyring.header.erasure_bound_days) < deps.clock.now()) {
      deps.err(`ATTENTION: this keyring backup is past its erasure bound of ${String(keyring.header.erasure_bound_days)} days. It should have been destroyed, and it can bring back what was erased since`);
    }
  }

  await refuseOrdinaryOwner(ownerUrls(cfg));
  const lock = await takeRestoreLock(cfg.databaseUrl);
  if (!lock) throw new BackupError("a server, a backup, `witan maintain` or a restore is running on this database; stop it first, or wait for it");
  try {
    const store = await withClient(cfg.databaseUrl, itemStoreState);
    if (store === "started") throw new BackupError(`${STARTED_ON_EMPTY}. ${againAfterStart(keyring !== null, keyring === null && (await markOpen(cfg).catch(() => false)))}`);
    if (store !== "empty") {
      throw new BackupError(`the item store database is not empty; ${keyring ? "load a backup only into a new, empty volume" : "load only into an empty item store database, and never delete the volume: the live keyring is in it"}. This is also what a load that was stopped half way can leave`);
    }
    const live = await orgOfKeyring(cfg.keyringDatabaseUrl);
    if (keyring === null) {
      if (live === null) throw new BackupError("--keep-keyring was given, but there is no keyring with an org key to keep");
      if (live.orgId !== items.header.org_id) throw new BackupError("the keyring in this database belongs to another deployment than the item store backup");
      if (live.kekId !== kekId) throw new BackupError("the key file is not the one that opens the keyring in this database");
    } else if (live !== null) {
      throw new BackupError("this database already holds a keyring with an org key. If it is this deployment's own, keep it, because it knows every erasure since the backup: use --keep-keyring instead of --keyring");
    }
    if (keyring === null && (await (deps.restoreHooks?.servingSessions ?? (() => countServingSessions(cfg)))()) > 0) {
      throw new BackupError("a session of a serving role (witan_app or witan_indexer) is connected; stop the server first");
    }
    const open = { backupTime: items.header.items_started_at, loadCommand: keyring === null ? `${commandLine("witan", "load", "--items", args.items, "--keep-keyring", "--continue")} < witan-backup.key` : null };
    // The deletes go into the keyring before anything else: into one from the backup while it still has its temporary name, so no keyring that lacks them ever gets the real one.
    const settle = async (of: Config): Promise<Settled> => {
      const auditKeys = await ownerAuditKeys(of, deps.clock, { log: deps.err });
      if (!auditKeys) throw new BackupError("the keyring holds no org key");
      const owner = await createKeyringOwner(of);
      try {
        const begun = (await owner.restoreOpen()) !== null;
        if (args.resume) {
          if (!begun) throw new BackupError("there is no load to continue");
          for (const m of await saysOfFiles(of, auditKeys, owner)) deps.err(m);
          return { replayed: await replay(owner, NOTHING_TO_ADD, deps.clock.now(), open, deps.out), marked: false, deletes: 0 };
        }
        const plan = await planErasures(of, auditKeys, owner, args);
        // The backup files are still there, so a wrong choice here can be put right (REQ-CRYPT-132 item 7).
        if (keyring !== null) {
          for (const u of plan.unknown) {
            deps.err(
              `ATTENTION: ${foreign(u)} that the keyring of this backup never went through: action ID ${u.history}, the first of ${u.first}. They are used. That is right when this brain went back to an older backup before. If the file comes from another copy of this brain, such as a test load, start again with a new, empty volume and add --leave-history ${u.history}. People erased in that history are erased here too. Their notes that are shared in this backup stay`,
            );
          }
        }
        if ((await owner.erasureLogForm()) !== "current") await runKeyringMigrations(of);
        return { replayed: await replay(owner, plan, deps.clock.now(), open, deps.out), marked: !begun, deletes: plan.add.length };
      } finally {
        await owner.close();
      }
    };
    return { ...(await writeStores(cfg, start, items, keyring, deps.out, settle)), lock };
  } catch (e) {
    await lock.release();
    throw e;
  }
}

/** Whether a load or a restore of this keyring is not finished. */
async function markOpen(cfg: Config): Promise<boolean> {
  const owner = await createKeyringOwner(cfg);
  return owner.restoreOpen().then((o) => o !== null).finally(() => owner.close());
}

const ONLY_CONTINUE = "run the same load with --keep-keyring --continue and no other option";
const againAfterStart = (ownKeyring: boolean, mark: boolean): string => (ownKeyring ? "Start again with a new, empty volume and the same load" : `${EMPTY_IT}. Then ${mark ? ONLY_CONTINUE : "run the same load again"}`);

/** `marked`: this run set the mark that keeps the server off. */
interface Settled {
  replayed: Replayed;
  marked: boolean;
  /** How many entries of files went into the keyring. */
  deletes: number;
}

/** Everything of a load that writes, in a database the caller found empty and holds the lock of. */
async function writeStores(cfg: Config, start: StartTool, items: VerifiedBackup, keyring: VerifiedBackup | null, out: (m: string) => void, settle: (of: Config) => Promise<Settled>): Promise<Omit<Loaded, "lock">> {
  // The keyring may be on another server than the item store, so every statement about its database runs there.
  const keyringServer = ownerUrls(cfg)[1] as string;
  const keyringDb = new pg.Client({ connectionString: cfg.keyringDatabaseUrl }).database ?? "";
  const tempDb = `${keyringDb.slice(0, 50)}_loading`;
  const tempUrl = new URL(cfg.keyringDatabaseUrl);
  tempUrl.pathname = `/${tempDb}`;
  const dropTemp = (c: pg.Client): Promise<unknown> => c.query(`drop database if exists ${pg.escapeIdentifier(tempDb)} with (force)`);
  let settled: Settled | undefined;
  const exists = async (c: pg.Client, db: string): Promise<boolean> => ((await c.query("select 1 from pg_database where datname = $1", [db])).rowCount ?? 0) > 0;
  try {
    // Roles belong to the whole server and are in no dump. They get their login and password at the next server start, as after the migrations.
    for (const url of [cfg.databaseUrl, keyringServer]) {
      await withClient(url, async (c) => {
        for (const role of [APP_ROLE, INDEXER_ROLE, KEYRING_INDEXER_ROLE]) {
          if ((await c.query("select 1 from pg_roles where rolname = $1", [role])).rowCount === 0) await c.query(`create role ${role} nologin`);
        }
      });
    }
    await withClient(keyringServer, async (c) => {
      if (await exists(c, tempDb)) {
        await dropTemp(c);
        out("removed the part of a keyring that a stopped load had left");
      }
      if (keyring === null) return;
      if ((await exists(c, keyringDb)) && !(await isEmpty(cfg.keyringDatabaseUrl))) throw new BackupError("the keyring database is not empty; load a backup only into a new, empty volume");
      await c.query(`create database ${pg.escapeIdentifier(tempDb)}`);
    });
    if (keyring) {
      await restoreDatabase(start, tempUrl.toString(), keyring.dump());
      settled = await settle({ ...cfg, keyringDatabaseUrl: tempUrl.toString() });
    } else settled = await settle(cfg);
    await restoreDatabase(start, cfg.databaseUrl, items.dump());
    if (keyring) {
      await withClient(keyringServer, async (c) => {
        await c.query(`drop database if exists ${pg.escapeIdentifier(keyringDb)}`); // found empty above
        await c.query(`alter database ${pg.escapeIdentifier(tempDb)} rename to ${pg.escapeIdentifier(keyringDb)}`);
      });
    }
    return { ...(await versionsWithoutKey(cfg.databaseUrl, cfg.keyringDatabaseUrl)), replayed: settled.replayed };
  } catch (e) {
    let left = "Part of the backup may still be in the database, which did not answer afterwards. Do not start the server. Run the load again when the database is back";
    try {
      await withClient(keyringServer, dropTemp);
      const store = await withClient(cfg.databaseUrl, itemStoreState);
      // The live brain starts again: the deletes that went in are its own. But not while the audit log still has to say what was done to its keyring.
      const untold = settled !== undefined && (settled.replayed.lateEntries !== null || settled.replayed.copyLost);
      if (store === "empty" && !keyring && settled?.marked && !untold) {
        const owner = await createKeyringOwner(cfg);
        await owner.closeRestore().finally(() => owner.close());
      }
      const mark = !keyring && (await markOpen(cfg));
      if (store === "started") left = `Nothing was loaded: ${STARTED_ON_EMPTY}. ${againAfterStart(keyring !== null, mark)}`;
      else if (store === "empty" && mark) {
        left = `The item store is not loaded, but the deletes are in the keyring, and the audit log does not say so yet. The server does not start before that. Remove the cause and ${ONLY_CONTINUE}. If the item store was never lost, run ${FINISH_RESTORE} on it`;
      } else if (store === "empty") left = settled && !keyring && settled.deletes > 0 ? "Nothing was loaded. The deletes of the files you gave are in the keyring" : "Nothing was loaded";
      else if (keyring && (await orgOfKeyring(cfg.keyringDatabaseUrl)) === null) left = "The item store is loaded, but the keyring is not. Do not start the server. Start again with a new, empty volume";
      else left = `The backup is loaded, but the restore is not done, and the server does not start before that. Remove the cause and run: ${FINISH_RESTORE}`;
    } catch {
      // The first error is the one to show; what is left is said in `left`.
    }
    throw new LoadStopped(reasonOf(e), left);
  }
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runLoadCli(process.argv.slice(2), { cfg: loadConfig(process.env), clock: systemClock, identity: readStdin, out: (m) => console.log(m), err: (m) => console.error(m) })
    .then((code) => exitAfterFlush(code))
    .catch((e: unknown) => {
      console.error(`load failed: ${reasonOf(e)}`);
      exitAfterFlush(1);
    });
}
