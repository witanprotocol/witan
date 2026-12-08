// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The physical removal of the plaintext directory values (REQ-CRYPT-129 items 8 and 9, REQ-CRYPT-128 item 9, section 1.3 items 10 and 11; BP-33 Task 12).
// Dropping a column leaves its values in the table's pages and in the planner statistics until the table is rewritten. After the cutover the owner role
// rewrites `users`, `groups` and the statistics catalogs (`VACUUM FULL`) and forces a checkpoint, and the rewrite is verified, not trusted: the file
// node of every relation involved is recorded before and after and the marker is written only when every one changed.
import type { Pool, PoolClient } from "pg";
import { UpgradeRefusal } from "./plan.js";

type Db = Pick<Pool, "query">;
type Owner = Pick<Pool, "query" | "connect">;

/** The statistics catalogs. A dropped column's or a cleared column's statistics rows stay in their files as dead tuples until these are rewritten. */
export const STATISTICS_CATALOGS = ["pg_catalog.pg_statistic", "pg_catalog.pg_statistic_ext_data"] as const;
/** The directory upgrade (slice 2c): the two tables whose dropped columns held the names and hashes, and the statistics catalogs. */
const DIRECTORY_RELATIONS = ["public.users", "public.groups", ...STATISTICS_CATALOGS];

/**
 * What the rewrite needs of the owner role; null when it has it. Superuser, or the privileges (USAGE, not mere membership: a grant WITH INHERIT FALSE does
 * not let CHECKPOINT run, Rex X3) of `pg_checkpoint`, with those of the database owner or, from PostgreSQL 17, MAINTAIN on both statistics catalogs.
 * Shared by the directory upgrade (slice 2c) and the statistics rewrite of migration 0061 (BP-41).
 */
export async function rewriteRightsMissing(db: Db): Promise<string | null> {
  const { rows } = await db.query<{ version: number; super: boolean; checkpoint: boolean; dbowner: boolean }>(
    `select current_setting('server_version_num')::int as version,
            (select rolsuper from pg_roles where rolname = current_user) as super,
            pg_has_role(current_user, 'pg_checkpoint', 'USAGE') as checkpoint,
            pg_has_role(current_user, 'pg_database_owner', 'USAGE') as dbowner`,
  );
  const r = rows[0];
  if (!r || r.super) return null;
  if (!r.checkpoint) return "the privileges of the role pg_checkpoint, granted with INHERIT (the default) (the rewrite ends with a CHECKPOINT)";
  if (r.dbowner) return null;
  // The privilege MAINTAIN exists from PostgreSQL 17; on an earlier version its name is an error, so it is not asked there (Remy 1).
  if (r.version >= 170000) {
    const m = await db.query<{ ok: boolean }>(
      "select has_table_privilege('pg_catalog.pg_statistic', 'MAINTAIN') and has_table_privilege('pg_catalog.pg_statistic_ext_data', 'MAINTAIN') as ok",
    );
    if (m.rows[0]?.ok) return null;
  }
  return "ownership of the database, or (PostgreSQL 17 and later) the MAINTAIN privilege on pg_statistic and pg_statistic_ext_data (the rewrite must vacuum the statistics)";
}

/** The file node of each relation that exists, and of its TOAST table. */
async function filenodes(db: Db, relations: readonly string[]): Promise<Map<string, string>> {
  const { rows } = await db.query<{ name: string; fn: string }>(
    `with base as (
       select c.oid, c.relname from pg_class c where c.oid in (select to_regclass(r) from unnest($1::text[]) r)
     ), all_rels as (
       select oid, relname from base
       union all
       select t.oid, t.relname from base b join pg_class c on c.oid = b.oid join pg_class t on t.oid = c.reltoastrelid where c.reltoastrelid <> 0
     )
     select relname as name, pg_relation_filenode(oid)::text as fn from all_rels`,
    [relations],
  );
  return new Map(rows.map((r) => [r.name, r.fn]));
}

/**
 * What can still see a row version that transaction `xid` removed, so that a rewrite would copy it into the new file (Rex X2): sessions of this database
 * (and walsenders, which carry a standby's feedback) whose snapshot or own transaction is at or before it, replication slots whose `xmin` or `catalog_xmin` is,
 * and prepared transactions of this database that are. Names only (a pid and its application name, a slot name, a prepared transaction's GID), never a query.
 */
export async function rewriteHolders(db: Db, xid: string): Promise<string[]> {
  const { rows } = await db.query<{ holder: string }>(
    `with c as (select age(xid($1::xid8)) as a)
     select format('the session with pid %s%s', s.pid, coalesce(format(' (%s)', nullif(s.application_name, '')), '')) as holder
       from pg_stat_activity s, c
      where s.pid <> pg_backend_pid() and (s.datname = current_database() or s.backend_type = 'walsender')
        and (age(s.backend_xmin) >= c.a or age(s.backend_xid) >= c.a)
     union all
     select format('the replication slot %s', r.slot_name) from pg_replication_slots r, c where age(r.xmin) >= c.a or age(r.catalog_xmin) >= c.a
     union all
     select format('the prepared transaction %s', p.gid) from pg_prepared_xacts p, c where p.database = current_database() and age(p.transaction) >= c.a`,
    [xid],
  );
  return rows.map((r) => r.holder);
}

/** The count VACUUM (FULL, VERBOSE) reports of row versions it had to keep. Its detail text is translated: on a server that does not report in English there is no match. */
const KEPT = /^(\d+) dead row versions cannot be removed yet\./;

async function vacuumFull(client: PoolClient, relation: string): Promise<number | null> {
  const notes: { detail?: string | undefined }[] = [];
  const on = (n: { detail?: string | undefined }): void => void notes.push(n);
  client.on("notice", on);
  try {
    await client.query(`vacuum (full, verbose) ${relation}`);
  } finally {
    client.off("notice", on);
  }
  let kept: number | null = null;
  for (const n of notes) {
    const m = KEPT.exec(n.detail ?? "");
    if (m) kept = (kept ?? 0) + Number(m[1]);
  }
  return kept;
}

export interface RewriteDeps {
  owner: Owner;
  /** The relations to rewrite, schema-qualified. Default: the directory upgrade's (`users`, `groups` and the statistics catalogs). */
  relations?: readonly string[];
  /** The transaction that removed the rows (an `xid8` as text). Default: a transaction ID taken now, at the start of the rewrite, which is later than any removal before it. */
  clearedXid?: string;
  /** What the rewrite removes, for the refusals. Default: the directory upgrade's. */
  subject?: string;
  log?: (msg: string) => void;
  /** How long to wait for the holders of `clearedXid` to go, and how often to look. Default 60 s and 2 s; tests pass short ones. */
  waitMs?: number;
  pollMs?: number;
  /** Test hook: replaces the statement runner (a test that skips the rewrite). Absent in the release entry point. */
  run?: (sql: string) => Promise<void>;
}

const held = (subject: string, holders: string[]): UpgradeRefusal =>
  new UpgradeRefusal(
    "rewrite_held",
    `witan: cannot start. The storage rewrite that removes ${subject} cannot be proven yet: ${holders.join(", ")} can still see the removed rows, so a rewrite would copy them. ` +
      "End that transaction, advance or drop that replication slot, commit or roll back that prepared transaction, or turn off hot_standby_feedback on the standby until the server has started, then start again. The server will not serve until the rewrite is done (docs/operators.md).",
  );

/**
 * Rewrites the storage and proves it, or refuses (`UpgradeRefusal`, the server does not serve; ruling #264). Idempotent: run again after a stop, it rewrites again.
 * 1. Rights (`rewriteRightsMissing`). 2. Waits until nothing can still see a row version `clearedXid` removed. 3. `VACUUM (FULL, VERBOSE)` of each relation on
 * one connection. 4. Verifies, not trusts: every file node changed (a vacuum a role without the right skips only warns), and on the statistics catalogs no row
 * version was kept where the server reports that count in English (rows of `users` and `groups` are nulled in every copied version, so a kept one holds no
 * plain text). 5. Switches the WAL when the role may, so the checkpoint's redo point lies in a segment that holds neither the old rows nor the clear's page
 * images (Sol S2). 6. `CHECKPOINT`.
 */
export async function rewriteStorage(d: RewriteDeps): Promise<void> {
  const relations = d.relations ?? DIRECTORY_RELATIONS;
  const subject = d.subject ?? "the old account names";
  const log = d.log ?? (() => undefined);
  const missing = await rewriteRightsMissing(d.owner);
  if (missing !== null) {
    throw new UpgradeRefusal("rewrite_rights", `witan: cannot start. The storage rewrite that removes ${subject} needs ${missing}, which the owner role of the database lacks. The server will not serve until the rewrite is done. Grant it, or run the server with a database owner role that has it, then start again.`);
  }
  const xid = d.clearedXid ?? (await d.owner.query<{ x: string }>("select pg_current_xact_id()::text as x")).rows[0]!.x;
  const deadline = Date.now() + (d.waitMs ?? 60_000);
  let holders = await rewriteHolders(d.owner, xid);
  while (holders.length > 0 && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, d.pollMs ?? 2_000));
    holders = await rewriteHolders(d.owner, xid);
  }
  if (holders.length > 0) throw held(subject, holders);
  const existing = (await d.owner.query<{ r: string }>("select r from unnest($1::text[]) r where to_regclass(r) is not null", [relations])).rows.map((x) => x.r);
  const before = await filenodes(d.owner, existing);
  const keptOnCatalogs: number[] = [];
  const client = await d.owner.connect();
  try {
    for (const rel of existing) {
      if (d.run) {
        await d.run(`vacuum (full, verbose) ${rel}`);
        continue;
      }
      const kept = await vacuumFull(client, rel);
      if (kept !== null && (STATISTICS_CATALOGS as readonly string[]).includes(rel)) keptOnCatalogs.push(kept);
    }
  } finally {
    client.release();
  }
  const after = await filenodes(d.owner, existing);
  const same = [...before].filter(([name, fn]) => after.get(name) === fn).map(([name]) => name);
  if (same.length > 0) {
    throw new UpgradeRefusal(
      "rewrite_not_done",
      `witan: cannot start. The storage rewrite that removes ${subject} did not happen for: ${same.join(", ")}. The server will not serve until it has; check that the database owner role may vacuum these relations, then start again.`,
    );
  }
  // A kept row version the holder query could not see (a standby's feedback that arrived during the rewrite): the next start rewrites again.
  if (keptOnCatalogs.some((n) => n > 0)) throw held(subject, ["a transaction or standby the server could not name"]);
  const run = d.run ?? (async (sql: string) => void (await d.owner.query(sql)));
  const mayswitch = (await d.owner.query<{ ok: boolean }>("select (select rolsuper from pg_roles where rolname = current_user) or has_function_privilege('pg_catalog.pg_switch_wal()', 'execute') as ok")).rows[0]?.ok;
  if (mayswitch) await run("select pg_switch_wal()");
  else log("witan: the owner role may not switch the WAL; until the next WAL segment is complete, a backup taken on a standby can still hold the removed rows (docs/operators.md)");
  await run("checkpoint");
}
