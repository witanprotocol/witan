// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { basename } from "node:path";
import { pathToFileURL } from "node:url";
import pg from "pg";
import { takeRestoreLock, type RestoreLock } from "../audit/serving-lock.js";
import { restoreDatabase, startTool, type StartTool } from "../backup/pg-tools.js";
import { destroyBy, nameOf } from "../backup/retain.js";
import { BackupError, parseIdentity, readBackupKey, verifyBackup, type BackupHeader, type VerifiedBackup } from "../backup/seal.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { ownerUrls, refuseOrdinaryOwner } from "../db/owner-role.js";
import { APP_ROLE, INDEXER_ROLE, KEYRING_INDEXER_ROLE } from "../db/roles.js";
import { exitAfterFlush } from "../util/exit.js";
import { EXIT } from "./audit.js";
import { orgOfKeyring, reasonOf } from "./backup.js";
import { runRestoreCli, type RestoreHooks } from "./restore.js";

const USAGE = "usage: witan load --items <file> (--keyring <file> | --keep-keyring)   the backup's private key on standard input";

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

function parseArgs(argv: readonly string[]): { items: string; keyring: string | null } | null {
  let items: string | undefined;
  let keyring: string | null | undefined;
  for (let i = 0; i < argv.length; i++) {
    const value = argv[i + 1];
    if (argv[i] === "--items" && items === undefined && value) {
      items = value;
      i++;
    } else if (argv[i] === "--keyring" && keyring === undefined && value) {
      keyring = value;
      i++;
    } else if (argv[i] === "--keep-keyring" && keyring === undefined) keyring = null;
    else return null;
  }
  return items === undefined || keyring === undefined ? null : { items, keyring };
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

/** The versions of the item store, and how many of them have no data key in the keyring. An erased version has none by design and is not counted. */
async function versionsWithoutKey(itemsUrl: string, keyringUrl: string): Promise<{ versions: number; missing: number }> {
  return withClient(itemsUrl, (items) =>
    withClient(keyringUrl, async (ring) => {
      let [versions, missing, after] = [0, 0, ""];
      for (;;) {
        const deks = (await items.query<{ dek_id: string }>("select dek_id from item_versions where status <> 'erased' and dek_id > $1 order by dek_id limit 10000", [after])).rows.map((r) => r.dek_id);
        if (deks.length === 0) return { versions, missing };
        versions += deks.length;
        missing += deks.length - (await ring.query<{ n: number }>("select count(distinct dek_id)::int as n from item_data_keys where dek_id = any($1::text[])", [deks])).rows[0]!.n;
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
  let done: Awaited<ReturnType<typeof load>>;
  try {
    done = await load(args, deps);
  } catch (e) {
    if (e instanceof LoadStopped) deps.err(`load failed: ${e.message}. ${e.left}`);
    else deps.err(`load refused or failed: ${reasonOf(e)}. Nothing was loaded`);
    return EXIT.failed;
  }
  const { backupTime, versions, missing, lock } = done;
  const command = `witan restore --backup-time ${backupTime}`;
  if (missing > 0) {
    await lock.release();
    deps.err(
      `ATTENTION: ${String(missing)} of ${String(versions)} note versions have no data key in this keyring, and nobody can read them. That is right when they were erased after the backup. It is wrong when the keyring is older than the item store: then start again${args.keyring === null ? ": make the item store database empty and load an item store backup from before this keyring" : " with a new, empty volume and the two files of one run"}.`,
    );
    deps.err(`The backup is loaded, but the restore is not done. Do not start the server. If the number is what you expect, finish with: ${command}`);
    return EXIT.failed;
  }
  deps.out(`loaded, and the data key of every note version is there (${String(versions)} checked); now running: ${command}`);
  // The restore goes on under the lock of the load, so no server can start between the two. It releases it.
  const hooks: RestoreHooks = { restoreLock: async () => lock, ...deps.restoreHooks };
  let code: number;
  try {
    code = await runRestoreCli(["--backup-time", backupTime], { cfg: deps.cfg, clock: deps.clock, out: deps.out, err: deps.err, hooks });
  } catch (e) {
    deps.err(`restore failed: ${reasonOf(e)}`);
    code = EXIT.failed;
  } finally {
    await lock.release();
  }
  if (code === EXIT.failed) deps.err(`The backup is loaded, but the restore is not done. Do not start the server. Remove the cause above and run: ${command}`);
  return code;
}

async function load(args: { items: string; keyring: string | null }, deps: LoadDeps): Promise<{ backupTime: string; versions: number; missing: number; lock: RestoreLock }> {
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
    if (!(await isEmpty(cfg.databaseUrl))) {
      throw new BackupError("the item store database is not empty; load a backup only into a new, empty volume. This is also what a load that was stopped half way can leave");
    }
    const live = await orgOfKeyring(cfg.keyringDatabaseUrl);
    if (keyring === null) {
      if (live === null) throw new BackupError("--keep-keyring was given, but there is no keyring with an org key to keep");
      if (live.orgId !== items.header.org_id) throw new BackupError("the keyring in this database belongs to another deployment than the item store backup");
      if (live.kekId !== kekId) throw new BackupError("the key file is not the one that opens the keyring in this database");
    } else if (live !== null) {
      throw new BackupError("this database already holds a keyring with an org key. If it is this deployment's own, keep it, because it knows every erasure since the backup: use --keep-keyring instead of --keyring");
    }
    const counted = await writeStores(cfg, start, items, keyring, deps.out);
    return { backupTime: items.header.items_started_at, ...counted, lock };
  } catch (e) {
    await lock.release();
    throw e;
  }
}

/** Everything of a load that writes, in a database the caller found empty and holds the lock of. */
async function writeStores(cfg: Config, start: StartTool, items: VerifiedBackup, keyring: VerifiedBackup | null, out: (m: string) => void): Promise<{ versions: number; missing: number }> {
  // The keyring may be on another server than the item store, so every statement about its database runs there.
  const keyringServer = ownerUrls(cfg)[1] as string;
  const keyringDb = new pg.Client({ connectionString: cfg.keyringDatabaseUrl }).database ?? "";
  const tempDb = `${keyringDb.slice(0, 50)}_loading`;
  const tempUrl = new URL(cfg.keyringDatabaseUrl);
  tempUrl.pathname = `/${tempDb}`;
  const dropTemp = (c: pg.Client): Promise<unknown> => c.query(`drop database if exists ${pg.escapeIdentifier(tempDb)} with (force)`);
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
    if (keyring) await restoreDatabase(start, tempUrl.toString(), keyring.dump());
    await restoreDatabase(start, cfg.databaseUrl, items.dump());
    if (keyring) {
      await withClient(keyringServer, async (c) => {
        await c.query(`drop database if exists ${pg.escapeIdentifier(keyringDb)}`); // found empty above
        await c.query(`alter database ${pg.escapeIdentifier(tempDb)} rename to ${pg.escapeIdentifier(keyringDb)}`);
      });
    }
    return await versionsWithoutKey(cfg.databaseUrl, cfg.keyringDatabaseUrl);
  } catch (e) {
    let left = "Part of the backup may still be in the database, which did not answer afterwards. Do not start the server. Run the load again when the database is back";
    try {
      await withClient(keyringServer, dropTemp);
      left = (await isEmpty(cfg.databaseUrl))
        ? "Nothing was loaded"
        : `The item store is loaded, but the load did not finish. Do not start the server. ${keyring ? "Start again with a new, empty volume" : "Make the item store database empty again, leave the keyring database as it is, and run the load again"}`;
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
