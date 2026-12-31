// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { pathToFileURL } from "node:url";
import pg from "pg";
import { takeBackupLock } from "../backup/lock.js";
import { BackupError } from "../backup/seal.js";
import { systemClock, type Clock } from "../clock.js";
import { loadConfig, type Config } from "../config.js";
import { moveWalOn, rewriteProven, rewriteRightsMissing, STATISTICS_CATALOGS, type ProvenRewriteOptions } from "../upgrade/physical.js";
import { exitAfterFlush } from "../util/exit.js";
import { EXIT } from "./audit.js";
import { reasonOf } from "./backup.js";

/**
 * The tables of the item store whose deleted rows can still be read: the search index holds words, and the read audit is sealed under a key that outlives a
 * row. A table this release does not have yet is left out. A test holds the decision on every other table with sealed or word content.
 */
export const ITEM_TABLES = ["search.entries", "public.read_audit"] as const;
/** The keyring tables without a `bytea` column that are cleaned too: a deleted record floor names a person. */
const KEYRING_ALSO = ["record_floors"];

export const ITEM_SCHEMAS = ["public", "search", "readlog"];

export interface MaintainDeps {
  cfg: Pick<Config, "databaseUrl" | "keyringDatabaseUrl">;
  clock: Clock;
  out: (m: string) => void;
  err: (m: string) => void;
  /** Tests pass short times. */
  rewrite?: Partial<ProvenRewriteOptions>;
}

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
  const lock = await takeBackupLock(deps.cfg.databaseUrl, "witan-maintain");
  const pools: pg.Pool[] = [];
  const open = (connectionString: string): pg.Pool => {
    const p = new pg.Pool({ connectionString, max: 2, connectionTimeoutMillis: 10_000, application_name: "witan-maintain" });
    p.on("error", () => undefined);
    pools.push(p);
    return p;
  };
  try {
    const items = open(deps.cfg.databaseUrl);
    const keyring = open(deps.cfg.keyringDatabaseUrl);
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

    const unproven: string[] = [];
    for (const s of stores) {
      const started = performance.now();
      // The statistics last: what ANALYZE wrote before a table was cleaned goes with them.
      const failed = await rewriteProven(s.db, [...s.tables, ...STATISTICS_CATALOGS], o);
      unproven.push(...failed.map((f) => `${s.name}: ${f}`));
      if (failed.length === 0) deps.out(`${s.name}: ${s.tables.length === 1 ? "1 table" : `${String(s.tables.length)} tables`} and the planner statistics written again, in ${((performance.now() - started) / 1000).toFixed(1)} s`);
    }
    // One PostgreSQL server has one WAL for all its databases.
    const servers = new Map(stores.map((s, i) => [new URL([deps.cfg.keyringDatabaseUrl, deps.cfg.databaseUrl][i] as string).host, s]));
    for (const s of servers.values()) {
      if (!(await moveWalOn(s.db))) deps.err(`note: the owner role of the ${s.name} database may not switch the write-ahead log, so its current file can hold deleted rows for longer (docs/operators.md)`);
    }
    if (unproven.length > 0) {
      for (const u of unproven) deps.err(`not clean: ${u}`);
      deps.err("maintain failed: deleted values can still be in the database files");
      return EXIT.failed;
    }
    // The lock ends with its connection: without it a restore could have run beside this.
    await lock.query("select 1");
    await items.query("insert into storage_maintenance (proven_at) values ($1) on conflict (singleton) do update set proven_at = excluded.proven_at", [deps.clock.now()]);
    deps.out("done: no deleted key, note text or search word is left in the tables, indexes and planner statistics of the databases");
    return EXIT.ok;
  } finally {
    await Promise.all(pools.map((p) => p.end().catch(() => undefined)));
    await lock.end().catch(() => undefined);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  Promise.resolve()
    .then(() => runMaintainCli(process.argv.slice(2), { cfg: loadConfig(process.env), clock: systemClock, out: (m) => console.log(m), err: (m) => console.error(m) }))
    .then((code) => exitAfterFlush(code))
    .catch((e: unknown) => {
      console.error(`maintain failed: ${reasonOf(e)}`);
      exitAfterFlush(1);
    });
}
