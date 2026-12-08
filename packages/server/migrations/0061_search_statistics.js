// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// BP-41 (REQ-CRYPT-012): no planner statistics of the search projection's content. `search.entries` is UNLOGGED, so its rows stay out of WAL and physical backups,
// but ANALYZE (autovacuum's included) writes sampled values of a table into `pg_statistic`, a logged catalog: the most common lexemes of `tsv` (words of item
// content) and histogram bounds of `embedding` (whole vectors). This migration sets the statistics target of both columns to 0, so ANALYZE never samples them
// again, removes the rows an earlier ANALYZE wrote, and rewrites the catalog and forces a checkpoint as the directory upgrade does (REQ-CRYPT-129 item 8,
// `src/upgrade/physical.ts`), so the removed rows leave the catalog's files too. Ranking is an exact scan (ruling #135): the planner loses nothing it uses.
// Copies made before this migration (base backups, WAL archives, dumps, volume snapshots) still hold the old rows; `docs/operators.md` says so.
// A JavaScript migration because VACUUM cannot run inside a transaction block, and the runner wraps every SQL migration in one.

const COLUMNS = ["tsv", "embedding"];

/** The rights the rewrite needs, as `rewriteRightsMissing` in src/upgrade/physical.ts reads them for `pg_statistic`; null when the role has them. */
async function rewriteRightsMissing(db) {
  const [r] = await db.select(
    `select (select rolsuper from pg_roles where rolname = current_user) as super,
            pg_has_role(current_user, 'pg_checkpoint', 'member') as checkpoint,
            pg_has_role(current_user, 'pg_database_owner', 'member') as dbowner,
            has_table_privilege('pg_catalog.pg_statistic', 'MAINTAIN') as maintain`,
  );
  if (!r || r.super) return null;
  if (!r.checkpoint) return "membership of the role pg_checkpoint (the rewrite ends with a CHECKPOINT)";
  if (!r.dbowner && !r.maintain) return "ownership of the database, or the MAINTAIN privilege on pg_statistic (the rewrite must vacuum the statistics catalog)";
  return null;
}

/** The file nodes of `pg_statistic` and its TOAST table: a rewrite gives both new files. */
async function filenodes(db) {
  const rows = await db.select(
    `select c.relname as name, pg_relation_filenode(c.oid)::text as fn from pg_class c where c.oid = 'pg_catalog.pg_statistic'::regclass
     union all
     select t.relname, pg_relation_filenode(t.oid)::text from pg_class c join pg_class t on t.oid = c.reltoastrelid where c.oid = 'pg_catalog.pg_statistic'::regclass`,
  );
  return new Map(rows.map((r) => [r.name, r.fn]));
}

export async function up(pgm) {
  pgm.noTransaction();
  const db = pgm.db;
  // Statistics an earlier ANALYZE wrote for the two columns. pg_statistic itself is readable by a superuser only, so this reads pg_stats, which hides the rows of a
  // table under active row security (the projection forces it) from a role that does not bypass it; `hidden` is then true and the rows count as present.
  const [{ n, hidden }] = await db.select(
    `select (select count(*)::int from pg_stats where schemaname = 'search' and tablename = 'entries' and attname in ('tsv', 'embedding')) as n,
            row_security_active('search.entries'::regclass) as hidden`,
  );
  const held = hidden || n > 0;
  const missing = await rewriteRightsMissing(db);
  // Rows to remove and no right to rewrite the catalog: refuse before any change, as the directory upgrade does, rather than leave the removed rows in its files.
  if (held && missing !== null) {
    throw new Error(
      `the planner statistics of the search index hold words of item content and cannot be removed: the owner role of the database lacks ${missing}. Nothing was changed. Grant it, or run the server with a database owner role that has it.`,
    );
  }
  await db.query("alter table search.entries alter column tsv set statistics 0, alter column embedding set statistics 0");
  // pg_clear_attribute_stats needs only the MAINTAIN privilege the table's owner has; deleting from pg_statistic would need a superuser.
  for (const col of COLUMNS) await db.query(`select pg_catalog.pg_clear_attribute_stats('search', 'entries', '${col}', false)`);
  // Run again after a stop between the removal and the rewrite, `held` is 0: the rewrite still runs whenever the role may run it, so it is never skipped then.
  if (missing === null) {
    const before = await filenodes(db);
    await db.query("vacuum full pg_catalog.pg_statistic");
    await db.query("checkpoint");
    const after = await filenodes(db);
    // Verified, not trusted: a VACUUM the role may not run is skipped with only a warning.
    const kept = [...before].filter(([name, fn]) => after.get(name) === fn).map(([name]) => name);
    if (kept.length > 0) throw new Error(`the rewrite of the statistics catalog that removes the search index's statistics did not happen for: ${kept.join(", ")}. Check that the database owner role may vacuum it, then start again.`);
  }
}

export async function down(pgm) {
  pgm.sql("alter table search.entries alter column tsv set statistics -1, alter column embedding set statistics -1");
}
