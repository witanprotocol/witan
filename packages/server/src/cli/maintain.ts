// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import pg from "pg";
import { takeBackupLock } from "../backup/lock.js";
import { BackupError } from "../backup/seal.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { filesWithoutOwner, hasRoom, moveWalOn, relationSizes, type RelationSize, rewriteProven, rewriteRightsMissing, RewriteStopped, STATISTICS_CATALOGS, type ProvenRewriteOptions } from "../upgrade/physical.js";
import { exitAfterFlush } from "../util/exit.js";
import { EXIT } from "./audit.js";
import { reasonOf, validConfig } from "./backup.js";

/**
 * The tables of the item store whose deleted rows can still be read: the search index holds words, the read audit is sealed under a key that outlives a
 * row, and the two that say which note was built on which. A test holds the decision on every other table with sealed or word content.
 */
export const ITEM_TABLES = ["search.entries", "public.read_audit", "public.version_sources", "public.erased_sources"] as const;
/** The keyring tables without a `bytea` column that are cleaned too: a deleted record floor names a person. */
const KEYRING_ALSO = ["record_floors"];

export const ITEM_SCHEMAS = ["public", "search", "readlog"];

export interface MaintainDeps {
  /** Read after the arguments, and a wrong setting is named. */
  cfg: () => Config;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
  /** Tests pass short times. */
  rewrite?: Partial<ProvenRewriteOptions>;
  /** Tests pass a short one: the time between the two looks for files that no table owns. */
  looksApartMs?: number;
}

const MB = 1024 * 1024;
const inMb = (bytes: number): string => `${String(Math.ceil(bytes / MB))} MB`;
/** On top of what the check tries: sorting for the indexes, and what the server writes meanwhile. */
const RESERVE_BYTES = 192 * MB;

/** What a run writes before it frees anything: the copy of the largest table, and the write-ahead log, which gets a copy of every logged table, and of the old pages that PostgreSQL marks as read, and may be freed only at the end. */
export function spaceWritten(sizes: readonly Omit<RelationSize, "name">[]): number {
  const largest = Math.max(0, ...sizes.map((s) => s.bytes));
  return largest + Math.max(largest, sizes.reduce((n, s) => n + (s.logged ? s.bytes + s.unmarked : 0), 0));
}

/** The free space without which no table is written. With only the calculated space the disk of a real file system filled up, and the database stopped. */
export const spaceTried = (sizes: readonly Omit<RelationSize, "name">[]): number => Math.ceil(spaceWritten(sizes) * 1.05) + 64 * MB;

/** The free space to ask the operator for. */
export const spaceNeeded = (sizes: readonly Omit<RelationSize, "name">[]): number => spaceTried(sizes) + RESERVE_BYTES;

/** Every keyring table that holds a key, a MAC or another sealed value, from the catalog, and the few others that are cleaned too. */
export async function keyringTables(db: Pick<pg.Pool, "query">): Promise<string[]> {
  const { rows } = await db.query<{ t: string }>(
    `select format('%I.%I', 'public', c.relname) as t from pg_class c
      where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p')
        and (c.relname = any ($1) or exists (select 1 from pg_attribute a where a.attrelid = c.oid and a.atttypid = 'bytea'::regtype and a.attnum > 0 and not a.attisdropped))
      order by 1`,
    [KEYRING_ALSO],
  );
  return rows.map((r) => r.t);
}

/** The columns with sealed or word content of which ANALYZE would keep values. None in a database that this release has upgraded. */
export async function sampledColumns(db: Pick<pg.Pool, "query">, schemas: readonly string[]): Promise<Array<{ table: string; column: string; type: string }>> {
  const { rows } = await db.query<{ table: string; column: string; type: string }>(
    `select format('%I.%I', n.nspname, c.relname) as table, quote_ident(a.attname) as column, t.typname as type
       from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace join pg_type t on t.oid = a.atttypid
      where n.nspname = any ($1) and c.relkind in ('r', 'p') and a.attnum > 0 and not a.attisdropped and t.typname in ('bytea', 'tsvector', 'vector')
        and coalesce(a.attstattarget, -1) <> 0
      order by 1, 2`,
    [schemas],
  );
  return rows;
}

/**
 * `witan maintain` (REQ-CRYPT-056): writes the tables that hold keys and words again, then the planner statistics of both databases, and proves for each one that
 * no deleted row was copied. Exit status: 0 everything proven, 1 not (each reason is printed), 64 usage. The server keeps running; what uses a table waits.
 */
export async function runMaintainCli(argv: readonly string[], deps: MaintainDeps): Promise<number> {
  if (argv.length > 0) {
    deps.err("usage: witan maintain");
    return EXIT.usage;
  }
  const o: ProvenRewriteOptions = { lockTimeoutMs: 2_000, attempts: 5, pauseMs: 2_000, ...deps.rewrite };
  const cfg = validConfig(deps.cfg);
  const lock = await takeBackupLock(cfg.databaseUrl, "witan-maintain");
  // Taken after the locks and before the first table: a value that is deleted later can be in a table that was already written again.
  const started = deps.clock.now();
  /** The locks end with their connection, and then a backup or a restore can run beside this. */
  const stillLocked = async (): Promise<void> => {
    try {
      await lock.query("select 1");
    } catch {
      throw new BackupError("the connection that keeps a backup and a restore away ended. Look in the log of the database, then run this again");
    }
  };
  const pools: pg.Pool[] = [];
  const open = (connectionString: string): pg.Pool => {
    const p = new pg.Pool({ connectionString, max: 2, connectionTimeoutMillis: 10_000, application_name: "witan-maintain" });
    p.on("error", () => undefined);
    pools.push(p);
    return p;
  };
  try {
    const items = open(cfg.databaseUrl);
    const keyring = open(cfg.keyringDatabaseUrl);
    if ((await items.query<{ ok: boolean }>("select to_regclass('public.storage_maintenance') is not null as ok")).rows[0]?.ok !== true) {
      throw new BackupError("this database has not been upgraded to this release. Start the server of this release once, then run this again");
    }
    const stores = [
      { name: "keyring", db: keyring, schemas: ["public"], tables: await keyringTables(keyring) },
      { name: "item store", db: items, schemas: ITEM_SCHEMAS, tables: (await items.query<{ t: string }>("select t from unnest($1::text[]) t where to_regclass(t) is not null", [ITEM_TABLES])).rows.map((r) => r.t) },
    ];
    // Everything that can be known before is checked before: a run that cannot succeed blocks nobody.
    for (const s of stores) {
      const missing = await rewriteRightsMissing(s.db);
      if (missing !== null) throw new BackupError(`the owner role of the ${s.name} database lacks ${missing}. Grant it, then run this again`);
      const sampled = await sampledColumns(s.db, s.schemas);
      if (sampled.length > 0) {
        const fix = sampled.map((c) => `alter table ${c.table} alter column ${c.column} set statistics 0, alter column ${c.column} type ${c.type};`).join(" ");
        throw new BackupError(`PostgreSQL may keep values of ${sampled.map((c) => `${c.table}.${c.column}`).join(", ")} in its planner statistics. Start the server of this release once; if this stays, run in the ${s.name} database as its owner: ${fix}`);
      }
    }

    // One PostgreSQL server has one disk and one WAL for all its databases. Its start time tells it from another one; a URL can name the same server differently.
    const byServer = new Map<string, typeof stores>();
    for (const s of stores) {
      const id = (await s.db.query<{ t: string }>("select extract(epoch from pg_postmaster_start_time())::text as t")).rows[0]!.t;
      byServer.set(id, [...(byServer.get(id) ?? []), s]);
    }
    const servers = [...byServer.values()].map((on) => ({ ...on[0]!, on, disk: byServer.size === 1 ? "the disk of the database" : `the disk of the ${on[0]!.name} database` }));
    const rooms: Array<{ db: pg.Pool; disk: string; tried: number; needed: number }> = [];
    for (const { db, on, disk } of servers) {
      const sizes = (await Promise.all(on.map((t) => relationSizes(t.db, [...t.tables, ...STATISTICS_CATALOGS])))).flat();
      const largest = sizes.reduce((a, b) => (b.bytes > a.bytes ? b : a));
      deps.out(`the largest table is ${largest.name} with ${inMb(largest.bytes)}. This needs about ${inMb(spaceNeeded(sizes))} of free space on ${disk}`);
      rooms.push({ db, disk, tried: spaceTried(sizes), needed: spaceNeeded(sizes) });
    }
    // Without the reserve: this fills the disk for a moment when there is less, so it asks for little more than the run itself would write.
    for (const r of rooms) {
      if (!(await hasRoom(r.db, r.tried))) {
        throw new BackupError(`${r.disk} has less than ${inMb(r.tried)} free, so no table was written. Free about ${inMb(r.needed)} there, then run this again`);
      }
    }

    let clean = true;
    // Printed at once, so that an error later in the run hides nothing.
    const notClean = (why: string): void => {
      clean = false;
      deps.err(`not clean: ${why}`);
    };
    for (const s of stores) {
      const since = performance.now();
      let failed = false;
      const unproven = (why: string): void => {
        failed = true;
        notClean(`${s.name}: ${why}`);
      };
      // The statistics last: what ANALYZE wrote before a table was cleaned goes with them.
      try {
        await rewriteProven(s.db, [...s.tables, ...STATISTICS_CATALOGS], o, { before: stillLocked, unproven });
      } catch (e) {
        throw e instanceof RewriteStopped ? new BackupError(`${s.name}: ${e.message}`) : e;
      }
      if (!failed) deps.out(`${s.name}: ${s.tables.length === 1 ? "1 table" : `${String(s.tables.length)} tables`} and the planner statistics written again, in ${((performance.now() - since) / 1000).toFixed(1)} s`);
    }
    for (const s of servers) {
      if (!(await moveWalOn(s.db))) deps.err(`note: the owner role of the ${s.name} database may not switch the write-ahead log, so its current file can hold deleted rows for longer (docs/operators.md)`);
    }
    for (const s of stores) {
      const left = await filesWithoutOwner(s.db, deps.looksApartMs ?? 5_000);
      if (left === null) deps.err(`note: the owner role of the ${s.name} database may not list the database folder, so a file that a crash left behind is not noticed (docs/operators.md)`);
      for (const f of left ?? []) {
        notClean(`${s.name}: no table owns ${f.files.length === 1 ? "the file" : "the files"} ${f.files.join(", ")} in ${f.folder}. PostgreSQL leaves such a file when it is killed while it writes a table, and it can hold deleted keys. It stays until you remove it: see "A file that no table owns" in docs/operators.md`);
      }
    }
    if (!clean) {
      deps.err("maintain failed: deleted values can still be in the database files");
      return EXIT.failed;
    }
    await stillLocked();
    await items.query("insert into storage_maintenance (proven_at) values ($1) on conflict (singleton) do update set proven_at = excluded.proven_at", [started]);
    deps.out(`done: no key, note text or search word that was deleted before ${started.toISOString()} is left in the tables, indexes and planner statistics of the databases`);
    return EXIT.ok;
  } finally {
    await Promise.all(pools.map((p) => p.end().catch(() => undefined)));
    await lock.end().catch(() => undefined);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  Promise.resolve()
    .then(() => runMaintainCli(process.argv.slice(2), { cfg: () => loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) }))
    .then((code) => exitAfterFlush(code))
    .catch((e: unknown) => {
      console.error(`maintain failed: ${reasonOf(e)}`);
      exitAfterFlush(1);
    });
}
