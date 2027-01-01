// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The physical removal of the plaintext directory values (REQ-CRYPT-129 items 8 and 9, REQ-CRYPT-128 item 9, section 1.3 items 10 and 11; BP-33 Task 12).
// Dropping a column leaves its values in the table's pages and in the planner statistics until the table is rewritten. After the cutover the owner role
// rewrites `users`, `groups` and the statistics catalogs (`VACUUM FULL`) and forces a checkpoint, and the rewrite is verified, not trusted: the file
// node of every relation involved is recorded before and after and the marker is written only when every one changed.
import { DatabaseError, type Pool, type PoolClient } from "pg";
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
 * What can still see a row version that transaction `xid` removed, so that a rewrite would copy it into the new file (Rex X2): sessions of this database, and
 * processes without a database (walsenders among them, which carry a standby's feedback; their type is hidden from a role without `pg_read_all_stats`, but
 * `datid` is not, Rex 1 a), whose snapshot is at or before it, and replication slots whose `xmin` or `catalog_xmin` is. Also every session and prepared
 * transaction that has written, in any database: the snapshot of the rewrite itself goes back to the oldest open write of the whole server. Names only
 * (a pid and its application name, a slot name, a prepared transaction's GID), never a query. A wait aid and a diagnostic only: the proof is the rewrite's own
 * count of kept rows (ruling #268).
 */
export async function rewriteHolders(db: Db, xid: string): Promise<string[]> {
  const { rows } = await db.query<{ holder: string }>(
    `with c as (select age(xid($1::xid8)) as a)
     select format('the session with pid %s%s', s.pid, coalesce(' (' || nullif(s.application_name, '') || ')', '')) as holder
       from pg_stat_activity s, c
      where s.pid <> pg_backend_pid()
        and (age(s.backend_xid) >= c.a or (age(s.backend_xmin) >= c.a and (s.datname = current_database() or s.datname is null)))
     union all
     select format('the replication slot %s', r.slot_name) from pg_replication_slots r, c where age(r.xmin) >= c.a or age(r.catalog_xmin) >= c.a
     union all
     select format('the prepared transaction %s', p.gid) from pg_prepared_xacts p, c where age(p.transaction) >= c.a`,
    [xid],
  );
  return rows.map((r) => r.holder);
}

/**
 * The count VACUUM (FULL, VERBOSE) reports of row versions it had to keep. Its detail text is translated, so the rewrite session asks for messages in C, and
 * where there is no match the rewrite is unverified, never accepted (ruling #268).
 */
const KEPT = /^(\d+) dead row versions cannot be removed yet\./;

/** A notice of the rewrite session, as the test hook `notice` sees it. */
export interface RewriteNotice {
  detail?: string | undefined;
}

async function vacuumFull(client: PoolClient, relation: string, notice: (n: RewriteNotice) => RewriteNotice): Promise<number | null> {
  const notes: RewriteNotice[] = [];
  const on = (n: RewriteNotice): void => void notes.push(notice(n));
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

async function messagesInEnglish(client: PoolClient): Promise<void> {
  try {
    await client.query("set lc_messages = 'C'");
  } catch (e) {
    // A role that may not set it keeps the server's language; the count then proves the rewrite only where that is English.
    if ((e as { code?: string }).code !== "42501") throw e;
  }
}

/** The sessions that hold a granted lock on `relation` (Sol T2). Names only, never a query. */
async function lockHolders(db: Db, relation: string): Promise<string[]> {
  const { rows } = await db.query<{ holder: string }>(
    `select distinct format('the session with pid %s%s', l.pid, coalesce(' (' || nullif(a.application_name, '') || ')', '')) as holder
       from pg_locks l left join pg_stat_activity a using (pid)
      where l.relation = to_regclass($1) and l.database in (0, (select oid from pg_database where datname = current_database())) and l.granted and l.pid <> pg_backend_pid()`,
    [relation],
  );
  return rows.map((r) => r.holder);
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
  /** How long the rewrite waits for a lock on a relation before it refuses (`rewrite_locked`). Default 10 s; tests pass a short one. */
  lockTimeoutMs?: number;
  /** Test hook: sees (and may replace) each notice of the rewrite before its count is read. */
  notice?: (n: RewriteNotice) => RewriteNotice;
  /** Test hook: sees the rewrite session once its settings are made, before the first vacuum. */
  session?: (client: Pick<PoolClient, "query">) => Promise<void>;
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
 * one dedicated connection, with a lock timeout (a transaction that read a relation and stays open refuses `rewrite_locked`, Sol T2) and messages in C where
 * the role may set them; the connection is closed afterwards, never returned to the pool. 4. Verifies, not trusts: every file node changed (a vacuum a role
 * without the right skips only warns), and each statistics catalog reported, in English, a count of 0 kept row versions; a count above 0 refuses
 * `rewrite_held`, no count refuses `rewrite_unverified` (ruling #268). Rows of `users` and `groups` are nulled in every copied version, so a kept one holds no
 * plain text and their count is not asked. 5. Switches the WAL when the role may, so the checkpoint's redo point lies in a segment that holds neither the old
 * rows nor the clear's page images (Sol S2). 6. `CHECKPOINT`.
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
  const kept = new Map<string, number | null>();
  const lockTimeoutMs = d.lockTimeoutMs ?? 10_000;
  const client = await d.owner.connect();
  try {
    // A short lock wait: a queued ACCESS EXCLUSIVE request on a statistics catalog also stalls the planners of other sessions.
    await client.query(`set lock_timeout = ${String(Math.max(1, Math.trunc(lockTimeoutMs)))}`);
    await messagesInEnglish(client);
    await d.session?.(client);
    for (const rel of existing) {
      if (d.run) {
        await d.run(`vacuum (full, verbose) ${rel}`);
        continue;
      }
      let n: number | null;
      try {
        n = await vacuumFull(client, rel, d.notice ?? ((x) => x));
      } catch (e) {
        if ((e as { code?: string }).code !== "55P03") throw e;
        const holders = await lockHolders(d.owner, rel);
        throw new UpgradeRefusal(
          "rewrite_locked",
          `witan: cannot start. The storage rewrite that removes ${subject} waited ${String(Math.round(lockTimeoutMs / 1000))} s for a lock on ${rel}, which ${holders.length > 0 ? holders.join(", ") : "another session"} holds in an open transaction. ` +
            "End that transaction, then start again. The server will not serve until the rewrite is done (docs/operators.md).",
        );
      }
      if ((STATISTICS_CATALOGS as readonly string[]).includes(rel)) kept.set(rel, n);
    }
  } finally {
    // The session's settings were changed: it is closed, never handed to another user of the pool.
    client.release(true);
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
  if ([...kept.values()].some((n) => n !== null && n > 0)) throw held(subject, ["a transaction or standby the server could not name"]);
  const unread = [...kept].filter(([, n]) => n === null).map(([rel]) => rel);
  if (unread.length > 0) {
    const role = (await d.owner.query<{ r: string }>("select quote_ident(current_user) as r")).rows[0]!.r;
    throw new UpgradeRefusal(
      "rewrite_unverified",
      `witan: cannot start. The server cannot verify that the storage rewrite removed ${subject} from ${unread.join(", ")}: PostgreSQL reports in another language, and the owner role may not switch its messages to English. ` +
        `Grant it (GRANT SET ON PARAMETER lc_messages TO ${role}, PostgreSQL 15 and later), or set ALTER ROLE ${role} SET lc_messages = 'C', or run this start with a superuser; then start again. The server will not serve until the rewrite is proven (docs/operators.md).`,
    );
  }
  const run = d.run ?? (async (sql: string) => void (await d.owner.query(sql)));
  const mayswitch = (await d.owner.query<{ ok: boolean }>("select (select rolsuper from pg_roles where rolname = current_user) or has_function_privilege('pg_catalog.pg_switch_wal()', 'execute') as ok")).rows[0]?.ok;
  if (mayswitch) await run("select pg_switch_wal()");
  else log("witan: the owner role may not switch the WAL; until the next WAL segment is complete, a backup taken on a standby can still hold the removed rows (docs/operators.md)");
  await run("checkpoint");
}

export interface ProvenRewriteOptions {
  /** How long one attempt waits for its lock. New readers queue behind the waiting rewrite, so it is short. */
  lockTimeoutMs: number;
  attempts: number;
  /** Between two attempts, so that what queued behind the last one goes on. */
  pauseMs: number;
  /** Test hook: sees (and may replace) each notice of the rewrite before its count is read. */
  notice?: (n: RewriteNotice) => RewriteNotice;
}

/** No further relation can or may be written. The message says what to do and holds no value. */
export class RewriteStopped extends Error {}

export interface ProvenRewriteHooks {
  /** Runs before each relation; a throw ends the run. */
  before?: () => Promise<void>;
  /** Gets, at once, a sentence for each relation that stays unproven: what to do, and no value. */
  unproven: (why: string) => void;
}

/**
 * Rewrites each relation while the server runs, and proves it (`witan maintain`, REQ-CRYPT-056): every file node changed, the TOAST table's too, and PostgreSQL
 * reports 0 kept row versions. Unlike `rewriteStorage` it asks that count of every relation, because the rows were deleted and a kept one is whole. A relation
 * whose lock is not given is tried again, and so is one that kept rows once nothing holds them any more; one that stays unproven, or that PostgreSQL stops with
 * an error, does not stop the others. A lost connection ends the run (`RewriteStopped`), and so does a full or failing disk: a write to the WAL that fails there
 * stops the whole database.
 */
export async function rewriteProven(owner: Owner, relations: readonly string[], o: ProvenRewriteOptions, hooks: ProvenRewriteHooks): Promise<void> {
  const client = await owner.connect();
  // A connection that ends between two statements would otherwise end the process; the next statement fails and says so.
  const ignore = (): void => undefined;
  client.on("error", ignore);
  try {
    await client.query("set statement_timeout = 0");
    await client.query(`set lock_timeout = ${String(Math.max(1, Math.trunc(o.lockTimeoutMs)))}`);
    await messagesInEnglish(client);
    for (const rel of relations) {
      await hooks.before?.();
      const why = await rewriteRelation(owner, client, rel, o);
      if (why !== null) hooks.unproven(why);
    }
  } finally {
    // The session's settings were changed: it is closed, never handed to another user of the pool.
    client.release(true);
  }
}

async function rewriteRelation(owner: Owner, client: PoolClient, rel: string, o: ProvenRewriteOptions): Promise<string | null> {
  let result: RewriteResult = { why: null };
  try {
    for (let attempt = 1; attempt <= o.attempts; attempt++) {
      if (attempt > 1) await new Promise((r) => setTimeout(r, o.pauseMs));
      // Written again only when nothing holds the kept rows any more: each rewrite blocks the table, and one beside a holder would keep them too.
      if (result.keptAt !== undefined && (await rewriteHolders(owner, result.keptAt)).length > 0) continue;
      result = await rewriteOnce(owner, client, rel, o.notice ?? ((x) => x));
      if (result.why === null || result.again !== true) break;
    }
    return result.why;
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "53100") {
      throw new RewriteStopped(`${rel}: no space is left on the disk of the database, so the tables after it were not written. Free at least two times the size of this table and some reserve there, then run this again`);
    }
    if (code === "58030") throw new RewriteStopped(`${rel}: the disk of the database reports an error, so the tables after it were not written. Check the disk before you run this again`);
    try {
      await client.query("select 1");
    } catch {
      throw new RewriteStopped(`${rel}: the connection to the database ended. Look in the log of the database, then run this again`);
    }
    if (!(e instanceof DatabaseError)) throw e;
    // Never the message of PostgreSQL: it can hold a value.
    return `${rel}: PostgreSQL stopped the rewrite (db_${code ?? "unknown"}). The log of the database says why. Remove the cause first, then run this again`;
  }
}

interface RewriteResult {
  /** Null: proven. */
  why: string | null;
  again?: boolean;
  /** Rows were kept: a transaction ID (`xid8`) later than whatever holds them. */
  keptAt?: string;
}

async function rewriteOnce(owner: Owner, client: PoolClient, rel: string, notice: (n: RewriteNotice) => RewriteNotice): Promise<RewriteResult> {
  const before = await filenodes(owner, [rel]);
  let kept: number | null;
  try {
    kept = await vacuumFull(client, rel, notice);
  } catch (e) {
    if ((e as { code?: string }).code !== "55P03") throw e;
    const by = await lockHolders(owner, rel);
    return { why: `${rel}: it stays in use by ${by.length > 0 ? by.join(", ") : "other sessions"}. End the transaction that is open there, or choose a quieter hour, then run this again`, again: true };
  }
  const after = await filenodes(owner, [rel]);
  if ([...before].some(([name, node]) => after.get(name) === node)) {
    return { why: `${rel}: it was not written again. Check that the database owner role may vacuum it, then run this again` };
  }
  if (kept === null) {
    const role = (await owner.query<{ r: string }>("select quote_ident(current_user) as r")).rows[0]!.r;
    return { why: `${rel}: the result cannot be checked, because PostgreSQL answers in another language. Run GRANT SET ON PARAMETER lc_messages TO ${role} (PostgreSQL 15 and later) or ALTER ROLE ${role} SET lc_messages = 'C', then run this again` };
  }
  if (kept > 0) {
    const keptAt = (await owner.query<{ x: string }>("select pg_current_xact_id()::text as x")).rows[0]!.x;
    const by = await rewriteHolders(owner, keptAt);
    return {
      why: `${rel}: deleted rows are still there, because ${by.length > 0 ? by.join(", ") : "a transaction or a standby that cannot be named"} can still see them. End that transaction, advance or drop that replication slot, finish that prepared transaction, or turn off hot_standby_feedback on that standby, then run this again`,
      again: true,
      keptAt,
    };
  }
  return { why: null };
}

/**
 * Whether the disk of the database has `bytes` free: a query writes that much to temporary files, which PostgreSQL removes at its end, and at the next start
 * after a crash. Unlike a table they need no WAL, so a full disk found here is no danger for the WAL of this session. True when the server limits temporary
 * files, because then it cannot be told.
 */
export async function hasRoom(owner: Owner, bytes: number): Promise<boolean> {
  const client = await owner.connect();
  const ignore = (): void => undefined;
  client.on("error", ignore);
  try {
    await client.query("set statement_timeout = 0");
    await client.query("set temp_tablespaces = ''");
    await client.query("set work_mem = '1MB'");
    await client.query("with t as materialized (select repeat('x', 8000) from generate_series(1, $1::bigint)) select count(*) from t", [Math.ceil(bytes / 8000)]);
    return true;
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "53100") return false;
    if (code === "53400") return true;
    throw e;
  } finally {
    // The session's settings were changed: it is closed, never handed to another user of the pool.
    client.release(true);
  }
}

export interface RelationSize {
  name: string;
  /** With the indexes and TOAST. */
  bytes: number;
  /** Whether PostgreSQL writes it to the WAL too. */
  logged: boolean;
  /**
   * The old pages that may go to the WAL as well: with data checksums, the first read of a row after its transaction marks the row, and the whole page is
   * logged. Counts every page that no VACUUM has found all visible since it was written, as after a load; after a rewrite that is more than will be logged.
   */
  unmarked: number;
}

/** The size of each relation that exists. */
export async function relationSizes(db: Db, relations: readonly string[]): Promise<RelationSize[]> {
  const { rows } = await db.query<{ name: string; bytes: string; logged: boolean; unmarked: string }>(
    `select r as name, pg_total_relation_size(c.oid)::text as bytes, c.relpersistence = 'p' as logged,
            case when current_setting('data_checksums') = 'on' or current_setting('wal_log_hints') = 'on' then
              (select coalesce(sum(greatest(0, pg_relation_size(h.oid) - h.relallvisible::bigint * current_setting('block_size')::bigint)), 0) from pg_class h where h.oid in (c.oid, c.reltoastrelid))
            else 0 end::text as unmarked
       from unnest($1::text[]) r join pg_class c on c.oid = to_regclass(r)`,
    [relations],
  );
  return rows.map((r) => ({ ...r, bytes: Number(r.bytes), unmarked: Number(r.unmarked) }));
}

/**
 * The files of this database that no relation owns, by folder: PostgreSQL leaves the half-written copy of a table behind when it is killed during a rewrite,
 * and nothing removes it later. Empty files hold nothing and do not count: a dropped table leaves one until the next checkpoint, or for good after a crash. A
 * table that another session is creating looks the same, so only what is there twice counts. Null when the role may not look.
 */
export async function filesWithoutOwner(db: Db, apartMs: number): Promise<Array<{ folder: string; files: string[] }> | null> {
  const may = await db.query<{ ok: boolean }>(
    "select has_function_privilege('pg_catalog.pg_ls_dir(text, boolean, boolean)', 'execute') and has_function_privilege('pg_catalog.pg_stat_file(text, boolean)', 'execute') as ok",
  );
  if (may.rows[0]?.ok !== true) return null;
  const look = async (): Promise<Array<{ folder: string; file: string }>> =>
    (
      await db.query<{ folder: string; file: string }>(
        `with folders as materialized (
           select distinct c.reltablespace as space, regexp_replace(pg_relation_filepath(c.oid), '/[^/]*$', '') as folder
             from pg_class c where c.reltablespace <> (select oid from pg_tablespace where spcname = 'pg_global') and c.relpersistence <> 't' and pg_relation_filepath(c.oid) is not null
         ), files as materialized (
           select distinct d.space, d.folder, substring(f from '^[0-9]+') as file from folders d, pg_ls_dir(d.folder, true, false) f where f ~ '^[0-9]+([._]|$)' and (pg_stat_file(d.folder || '/' || f, true)).size > 0
         )
         select folder, file from files where pg_filenode_relation(space, file::oid) is null order by folder, file::oid`,
      )
    ).rows;
  const first = await look();
  if (first.length === 0) return [];
  await new Promise((r) => setTimeout(r, apartMs));
  const seen = new Set(first.map((f) => `${f.folder}/${f.file}`));
  const byFolder = new Map<string, string[]>();
  for (const f of await look()) if (seen.has(`${f.folder}/${f.file}`)) byFolder.set(f.folder, [...(byFolder.get(f.folder) ?? []), f.file]);
  return [...byFolder].map(([folder, files]) => ({ folder, files }));
}

/**
 * Moves the WAL on, so that a crash recovery and a backup of the files start after the removed rows, and has PostgreSQL write over the next few old segments: a
 * checkpoint keeps those for later use with their content. Older ones can be left. False when the role may not switch the WAL.
 */
export async function moveWalOn(owner: Db): Promise<boolean> {
  const may = (await owner.query<{ ok: boolean }>("select has_function_privilege('pg_catalog.pg_switch_wal()', 'execute') as ok")).rows[0]?.ok === true;
  if (may) await owner.query("select pg_switch_wal()");
  await owner.query("checkpoint");
  // A switch right after a switch does nothing, so each one follows a record.
  for (let i = 0; may && i < 4; i++) {
    await owner.query("select pg_logical_emit_message(false, 'witan', 'maintain')");
    await owner.query("select pg_switch_wal()");
  }
  return may;
}
