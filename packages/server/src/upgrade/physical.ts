// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The physical removal of the plaintext directory values (REQ-CRYPT-129 items 8 and 9, REQ-CRYPT-128 item 9, section 1.3 items 10 and 11; BP-33 Task 12).
// Dropping a column leaves its values in the table's pages and in the planner statistics until the table is rewritten. After the cutover the owner role
// rewrites `users`, `groups` and the statistics catalogs (`VACUUM FULL`) and forces a checkpoint, and the rewrite is verified, not trusted: the file
// node of every relation involved is recorded before and after and the marker is written only when every one changed.
import type { Pool } from "pg";
import { UpgradeRefusal } from "./plan.js";

type Db = Pick<Pool, "query">;

/** What the rewrite needs of the owner role; null when it has it. Superuser, or the database owner (or MAINTAIN on both catalogs) with `pg_checkpoint`. */
export async function rewriteRightsMissing(db: Db): Promise<string | null> {
  const { rows } = await db.query<{ super: boolean; checkpoint: boolean; dbowner: boolean; maintain: boolean }>(
    `select (select rolsuper from pg_roles where rolname = current_user) as super,
            pg_has_role(current_user, 'pg_checkpoint', 'member') as checkpoint,
            pg_has_role(current_user, 'pg_database_owner', 'member') as dbowner,
            (has_table_privilege('pg_catalog.pg_statistic', 'MAINTAIN') and has_table_privilege('pg_catalog.pg_statistic_ext_data', 'MAINTAIN')) as maintain`,
  );
  const r = rows[0];
  if (!r || r.super) return null;
  if (!r.checkpoint) return "membership of the role pg_checkpoint (the rewrite ends with a CHECKPOINT)";
  if (!r.dbowner && !r.maintain) return "ownership of the database, or the MAINTAIN privilege on pg_statistic and pg_statistic_ext_data (the rewrite must vacuum the statistics)";
  return null;
}

/** The relations whose files held the values: the two tables, their TOAST tables, and the statistics catalogs with theirs. */
async function filenodes(db: Db): Promise<Map<string, string>> {
  const { rows } = await db.query<{ name: string; fn: string }>(
    `with base as (
       select c.oid, c.relname from pg_class c
        where c.oid in ('public.users'::regclass, 'public.groups'::regclass, 'pg_catalog.pg_statistic'::regclass)
           or c.oid = to_regclass('pg_catalog.pg_statistic_ext_data')
     ), all_rels as (
       select oid, relname from base
       union all
       select t.oid, t.relname from base b join pg_class c on c.oid = b.oid join pg_class t on t.oid = c.reltoastrelid where c.reltoastrelid <> 0
     )
     select relname as name, pg_relation_filenode(oid)::text as fn from all_rels`,
  );
  return new Map(rows.map((r) => [r.name, r.fn]));
}

export interface RewriteDeps {
  owner: Db;
  /** Test hook: replaces the statement runner (a test that skips the rewrite). Absent in the release entry point. */
  run?: (sql: string) => Promise<void>;
}

/**
 * Rewrites the storage and checks that it happened. Idempotent: run again after a stop, it rewrites again. Throws `UpgradeRefusal` and writes nothing else
 * when a relation kept its file (a vacuum that a role without the right skipped with a warning), so the marker is never written for a skipped rewrite.
 */
export async function rewriteStorage(d: RewriteDeps): Promise<void> {
  const missing = await rewriteRightsMissing(d.owner);
  if (missing !== null) {
    throw new UpgradeRefusal("rewrite_rights", `witan: cannot start. The owner role of the database lacks ${missing}. Nothing was changed. Grant it, or run the server with a database owner role that has it.`);
  }
  const run = d.run ?? (async (sql: string) => void (await d.owner.query(sql)));
  const before = await filenodes(d.owner);
  await run("vacuum full public.users");
  await run("vacuum full public.groups");
  await run("vacuum full pg_catalog.pg_statistic");
  if ((await d.owner.query("select to_regclass('pg_catalog.pg_statistic_ext_data') as t")).rows[0]?.t) await run("vacuum full pg_catalog.pg_statistic_ext_data");
  await run("checkpoint");
  const after = await filenodes(d.owner);
  const kept = [...before].filter(([name, fn]) => after.get(name) === fn).map(([name]) => name);
  if (kept.length > 0) {
    throw new UpgradeRefusal(
      "rewrite_not_done",
      `witan: cannot start. The storage rewrite that removes the old account names did not happen for: ${kept.join(", ")}. The server will not serve until it has; check that the database owner role may vacuum these relations, then start again.`,
    );
  }
}
