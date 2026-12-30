// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import pg from "pg";
import { takeRestoreLock } from "../audit/serving-lock.js";
import { restoreDatabase, startTool, type StartTool } from "../backup/pg-tools.js";
import { destroyBy } from "../backup/retain.js";
import { BackupError, openSealed, parseIdentity, type BackupHeader } from "../backup/seal.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { StartupRefusal } from "../crypto/key-service.js";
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

/** Reads a sealed file to its end, so that a damaged or cut file is refused before anything is changed. */
async function checked(path: string, identity: string, kind: BackupHeader["kind"]): Promise<BackupHeader> {
  const { header, body } = await openSealed(path, identity);
  if (header.kind !== kind) {
    await body.return(undefined);
    throw new BackupError(`the file given with --${kind} is not ${kind === "items" ? "an item store" : "a keyring"} backup`);
  }
  let bytes = 0;
  for await (const c of body) bytes += c.length;
  if (bytes === 0) throw new BackupError("a backup file is damaged or cut short");
  return header;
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
 * `witan load`: puts a sealed backup into an empty database and then runs `witan restore` with the start time of the item store dump. Everything that can be
 * refused is refused before anything is written. The keyring goes in first and the item store last, each in one transaction, and a keyring that was loaded is
 * removed again when the item store fails, so a failed load can simply be run again. Exit status: 1 refused or failed, 64 usage, else that of `witan restore`.
 */
export async function runLoadCli(argv: readonly string[], deps: LoadDeps): Promise<number> {
  const args = parseArgs(argv);
  if (!args) {
    deps.err(USAGE);
    return EXIT.usage;
  }
  let backupTime: string;
  try {
    backupTime = await load(args, deps);
  } catch (e) {
    deps.err(`load refused or failed: ${e instanceof StartupRefusal ? e.message : reasonOf(e)}. Nothing was loaded`);
    return EXIT.failed;
  }
  deps.out(`loaded; now running: witan restore --backup-time ${backupTime}`);
  const code = await runRestoreCli(["--backup-time", backupTime], { cfg: deps.cfg, clock: deps.clock, out: deps.out, err: deps.err, ...(deps.restoreHooks ? { hooks: deps.restoreHooks } : {}) });
  if (code === EXIT.failed) deps.err(`The backup is loaded, but the restore is not done. Do not start the server. Remove the cause above and run: witan restore --backup-time ${backupTime}`);
  return code;
}

async function load(args: { items: string; keyring: string | null }, deps: LoadDeps): Promise<string> {
  const { cfg } = deps;
  const start = deps.startTool ?? startTool;
  const identity = parseIdentity(await deps.identity());
  const items = await checked(args.items, identity, "items");
  if (args.keyring !== null) {
    const keyring = await checked(args.keyring, identity, "keyring");
    if (keyring.org_id !== items.org_id) throw new BackupError("the two files are from different deployments");
    const started = new Date(keyring.keyring_started_at as string);
    if (started < new Date(items.items_started_at)) {
      throw new BackupError("the keyring backup is older than the item store backup (REQ-CRYPT-062): use the keyring file of the same run, or a later one");
    }
    if (keyring.pair !== items.pair) deps.out("the two files are from different runs; the keyring is the newer one, which is allowed");
    if (destroyBy(started, keyring.erasure_bound_days) < deps.clock.now()) {
      deps.err(`ATTENTION: this keyring backup is past its erasure bound of ${String(keyring.erasure_bound_days)} days. It should have been destroyed, and it can bring back what was erased since`);
    }
  }

  await refuseOrdinaryOwner(ownerUrls(cfg));
  const lock = await takeRestoreLock(cfg.databaseUrl);
  if (!lock) throw new BackupError("a server, a backup or a restore is running on this database; stop it first");
  try {
    if (!(await isEmpty(cfg.databaseUrl))) throw new BackupError("the item store database is not empty; load a backup only into a new, empty volume");
    const liveOrg = await orgOfKeyring(cfg.keyringDatabaseUrl);
    if (args.keyring === null) {
      if (liveOrg === null) throw new BackupError("--keep-keyring was given, but there is no keyring with an org key to keep");
      if (liveOrg !== items.org_id) throw new BackupError("the keyring in this database belongs to another deployment than the item store backup");
    } else if (liveOrg !== null) {
      throw new BackupError("this database already holds a keyring with an org key. If it is this deployment's own, keep it, because it knows every erasure since the backup: use --keep-keyring instead of --keyring");
    }

    const keyringDb = new pg.Client({ connectionString: cfg.keyringDatabaseUrl }).database ?? "";
    await withClient(cfg.databaseUrl, async (c) => {
      // Roles belong to the whole server and are in no dump. They get their login and password at the next server start, as after the migrations.
      for (const role of [APP_ROLE, INDEXER_ROLE, KEYRING_INDEXER_ROLE]) {
        if ((await c.query("select 1 from pg_roles where rolname = $1", [role])).rowCount === 0) await c.query(`create role ${role} nologin`);
      }
      if (args.keyring === null) return;
      if ((await c.query("select 1 from pg_database where datname = $1", [keyringDb])).rowCount === 0) await c.query(`create database ${pg.escapeIdentifier(keyringDb)}`);
    });
    if (args.keyring !== null) {
      if (!(await isEmpty(cfg.keyringDatabaseUrl))) throw new BackupError("the keyring database is not empty; load a backup only into a new, empty volume");
      await restoreDatabase(start, cfg.keyringDatabaseUrl, (await openSealed(args.keyring, identity)).body);
    }
    try {
      await restoreDatabase(start, cfg.databaseUrl, (await openSealed(args.items, identity)).body);
    } catch (e) {
      // Only a keyring this run has just put into a database it had found empty; a kept one is never touched.
      if (args.keyring !== null) await withClient(cfg.databaseUrl, (c) => c.query(`drop database ${pg.escapeIdentifier(keyringDb)} with (force)`));
      throw e;
    }
  } finally {
    await lock.release();
  }
  return items.items_started_at;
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
