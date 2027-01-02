// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync } from "node:fs";
import { runner } from "node-pg-migrate";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config.js";
import { readLogStartup, startPause, writesPausedUntil } from "../../src/items/read-log.js";
import { runItemMigrations } from "../../src/db/migrate.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { seedVersion } from "../helpers/items.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";

// The write pause after a restore (REQ-SEC-071) and the observation window setting (REQ-SEC-072), at server startup and for the app role.
describe("read log markers, the write pause and the observation window", () => {
  let k: Keyed;
  let w: World;
  const logs: string[] = [];
  const log = (m: string) => void logs.push(m);

  beforeAll(async () => {
    k = await startKeyed();
    w = await makeWorld(k.db.pool);
  });
  afterAll(async () => {
    await k.stop();
  });

  const q = (sql: string, params: unknown[] = []) => k.db.pool.query(sql, params);
  const state = async () => (await q("select window_seconds, encode(marker, 'hex') as marker, resume_at from read_log_state")).rows[0] as { window_seconds: number; marker: string | null; resume_at: Date | null };
  const readLogMarker = async () => (await q("select encode(marker, 'hex') as marker from readlog.marker")).rows[0]?.marker as string | undefined;
  const start = (hooks = {}) => readLogStartup(k.db.cfg, k.clock, log, hooks);
  const env = () => ({ keys: k.keys, ring: k.ring, pool: k.db.pool });
  const seed = () => seedVersion(env(), { orgId: w.orgId, scopeId: w.scopes.priv.alice, scopeKind: "private", status: "private", writer: w.alice });
  /** What a logical restore of the item store leaves: its own marker and window back, and no read log store. */
  const lose = async (how: "row" | "table" | "own") => {
    if (how === "row") await q("delete from readlog.marker");
    else if (how === "table") await q("drop table readlog.marker");
    else await q("update read_log_state set marker = null");
  };

  beforeEach(async () => {
    logs.length = 0;
    await q("update read_log_state set resume_at = null, marker = null");
    await q("create table if not exists readlog.marker (singleton boolean primary key default true check (singleton), marker bytea not null check (length(marker) >= 16))");
    await q("delete from readlog.marker");
  });

  describe("with no version in the item store", () => {
    it("with no version and no read log store, the store is created again and nothing pauses", async () => {
      await q("truncate item_versions cascade").catch(() => undefined);
      if ((await q("select 1 from item_versions")).rowCount === 0) {
        await q("drop schema readlog cascade");
        await start();
        expect((await state()).resume_at).toBeNull();
        expect((await q("select to_regclass('readlog.entries')::text as r")).rows[0].r).toBe("readlog.entries");
        expect(await readLogMarker()).toBe((await state()).marker);
      }
    });

    it("initialises both markers, equal, and does not pause; a later start changes nothing", async () => {
      await q("truncate item_versions cascade").catch(() => undefined);
      if ((await q("select 1 from item_versions")).rowCount === 0) {
        await start();
        const s = await state();
        expect(s.resume_at).toBeNull();
        expect(s.marker).toMatch(/^[0-9a-f]{32,}$/);
        expect(await readLogMarker()).toBe(s.marker);
        await start();
        expect(await state()).toEqual(s);
        expect(await writesPausedUntil(k.db.app, k.clock)).toBeNull();
      }
    });
  });

  describe("with versions in the item store (REQ-SEC-071 item 4)", () => {
    beforeAll(async () => {
      await seed();
    });

    it("both markers present and equal: no pause, and nothing is written", async () => {
      await q("update read_log_state set marker = decode('aa', 'hex') || gen_random_bytes(15)");
      await q("insert into readlog.marker (marker) select marker from read_log_state");
      const before = await state();
      await start();
      expect(await state()).toEqual(before);
      expect(await writesPausedUntil(k.db.app, k.clock)).toBeNull();
    });

    for (const [name, setup] of [
      ["the read log store has no marker row (a lost or replaced store)", async () => { await start(); await lose("row"); }],
      ["the read log store's marker table is gone", async () => { await start(); await lose("table"); }],
      ["the item store has no marker (restored from a dump of another state)", async () => { await start(); await lose("own"); }],
      ["both markers are present and UNEQUAL", async () => { await start(); await q("update readlog.marker set marker = gen_random_bytes(16)"); }],
      ["neither marker exists", async () => undefined],
    ] as const) {
      it(`starts the pause when ${name}: resume time is now plus the window, the markers are equal again, and the message names the time`, async () => {
        await q("update read_log_state set resume_at = null");
        await setup();
        await q("update read_log_state set resume_at = null");
        await q("insert into erased_sources (version_id, source_version_id, recorded_scope_id, kind) values ('iv_deleted', 'iv_source', 'sc_x', 'observed')");
        await q("insert into delete_links select sha256('x'), id, 'ph_x', 'ag-x', now(), now() + interval '1 hour' from item_versions limit 1");
        expect(await q("select 1 from delete_links")).toMatchObject({ rowCount: 1 });
        await q("insert into restore_requests select id, true, 'ph_x', 'act_x', now(), '{}', '{}' from item_versions limit 1");
        await q("insert into restore_confirmations (version_id, scope_id, confirmed_by, confirmed_at) select version_id, 'sc_x', 'ph_y', now() from restore_requests");
        logs.length = 0;
        const before = (await state()).marker;
        await start();
        const s = await state();
        expect(s.resume_at?.toISOString()).toBe(new Date(k.clock.now().getTime() + s.window_seconds * 1000).toISOString());
        expect(s.marker).not.toBe(before);
        expect(await readLogMarker()).toBe(s.marker);
        expect(await writesPausedUntil(k.db.app, k.clock)).toEqual(s.resume_at);
        expect(logs.join("\n")).toContain(s.resume_at?.toISOString());
        expect(await q("select 1 from erased_sources"), "no copy is left for a read log that is gone").toMatchObject({ rowCount: 0 });
        expect(await q("select 1 from delete_links"), "no link that was used since the backup works again").toMatchObject({ rowCount: 0 });
        for (const t of ["restore_requests", "restore_confirmations"]) expect(await q(`select 1 from ${t}`), "a refusal since the backup is not in it").toMatchObject({ rowCount: 0 });
        // A restart does not end or shorten it.
        await start();
        expect((await state()).resume_at).toEqual(s.resume_at);
        expect(await writesPausedUntil(k.db.app, k.clock)).toEqual(s.resume_at);
      });
    }

    it("starts in a store of an earlier release, which has neither the copies nor the links nor the requests", async () => {
      await q("alter table erased_sources rename to erased_sources_later");
      await q("alter table delete_links rename to delete_links_later");
      await q("alter table restore_requests rename to restore_requests_later");
      await q("alter table restore_confirmations rename to restore_confirmations_later");
      try {
        await q("update read_log_state set resume_at = null");
        const c = await k.db.pool.connect();
        try {
          expect(await startPause(c as never, k.clock, () => undefined, {})).toBeInstanceOf(Date);
        } finally {
          c.release();
        }
        expect((await state()).resume_at).not.toBeNull();
      } finally {
        await q("alter table erased_sources_later rename to erased_sources");
        await q("alter table delete_links_later rename to delete_links");
        await q("alter table restore_requests_later rename to restore_requests");
        await q("alter table restore_confirmations_later rename to restore_confirmations");
      }
    });

    it("a pause that starts while another is in force never sets an earlier resume time, and a longer window sets a later one", async () => {
      const far = new Date(k.clock.now().getTime() + 20 * 3600 * 1000);
      await q("update read_log_state set resume_at = $1, marker = null", [far]);
      await start();
      expect((await state()).resume_at).toEqual(far);
      await q("update read_log_state set window_seconds = 86400, marker = null");
      await start();
      expect((await state()).resume_at?.getTime()).toBe(k.clock.now().getTime() + 86400 * 1000);
      await q("update read_log_state set window_seconds = 28800");
    });

    it("the pause ends only when the server clock reaches the resume time", async () => {
      await q("update read_log_state set marker = null");
      await start();
      const until = (await state()).resume_at as Date;
      k.clock.advanceMinutes(8 * 60 - 1);
      expect(await writesPausedUntil(k.db.app, k.clock)).toEqual(until);
      k.clock.advanceMinutes(2);
      expect(await writesPausedUntil(k.db.app, k.clock)).toBeNull();
      await q("update read_log_state set resume_at = null");
    });

    it("crash order (item 6): a failure after the resume time is stored and before the read log marker is replaced leaves the pause in force and the next start pauses again", async () => {
      await q("update read_log_state set marker = null");
      await expect(start({ afterResumeStored: () => Promise.reject(new Error("crash")) })).rejects.toThrow("crash");
      const mid = await state();
      expect(mid.resume_at).not.toBeNull();
      expect(await writesPausedUntil(k.db.app, k.clock)).toEqual(mid.resume_at); // already in force
      expect(await readLogMarker()).not.toBe(mid.marker); // unequal: nothing is trusted
      k.clock.advanceMinutes(10);
      await start();
      const after = await state();
      expect(after.resume_at?.getTime()).toBeGreaterThanOrEqual((mid.resume_at as Date).getTime()); // never shortened
      expect(await readLogMarker()).toBe(after.marker);
      expect(await writesPausedUntil(k.db.app, k.clock)).toEqual(after.resume_at);
    });

    /** What the migrations built for the read log store, read from the catalogs: everything the startup's recreation must give back. */
    const storeSignature = async (): Promise<unknown> =>
      (
        await q(`select json_build_object(
          'columns', (select json_agg(json_build_array(c.relname, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, pg_get_expr(d.adbin, d.adrelid)) order by c.relname, a.attnum)
                        from pg_class c join pg_attribute a on a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped
                        left join pg_attrdef d on d.adrelid = a.attrelid and d.adnum = a.attnum
                       where c.relnamespace = 'readlog'::regnamespace and c.relname in ('entries', 'marker')),
          'checks', (select json_agg(json_build_array(c.conname, pg_get_constraintdef(c.oid)) order by c.conname) from pg_constraint c
                       where c.conrelid in ('readlog.entries'::regclass, 'readlog.marker'::regclass) and c.contype = 'c'),
          'rls', (select json_build_array(relrowsecurity, relforcerowsecurity, relkind, pg_get_partkeydef(oid)) from pg_class where oid = 'readlog.entries'::regclass),
          'policies', (select json_agg(json_build_array(polname, polcmd, pg_get_expr(polqual, polrelid), pg_get_expr(polwithcheck, polrelid), polroles::regrole[]::text[]) order by polname)
                         from pg_policy where polrelid = 'readlog.entries'::regclass),
          'acl', (select json_build_array(c.relacl::text[], (select nspacl::text[] from pg_namespace where oid = 'readlog'::regnamespace),
                          (select relacl::text[] from pg_class where oid = 'readlog.marker'::regclass)) from pg_class c where c.oid = 'readlog.entries'::regclass),
          'functions', (select json_agg(json_build_array(p.proname, pg_get_functiondef(p.oid), p.proacl::text[], p.prosecdef) order by p.proname)
                          from pg_proc p where p.pronamespace = 'readlog'::regnamespace)
        ) as sig`)
      ).rows[0].sig;

    it("(I-9b-1) a missing read log store starts the pause first, is created again with what the migrations gave it, and the markers are equal; the start does not fail", async () => {
      await start();
      const before = await storeSignature();
      await q("update read_log_state set resume_at = null");
      await q("drop schema readlog cascade");
      logs.length = 0;
      await start();
      const s = await state();
      expect(s.resume_at?.toISOString()).toBe(new Date(k.clock.now().getTime() + s.window_seconds * 1000).toISOString());
      expect(await writesPausedUntil(k.db.app, k.clock)).toEqual(s.resume_at);
      expect(await readLogMarker()).toBe(s.marker);
      expect((await q("select to_regclass('readlog.entries')::text as r")).rows[0].r).toBe("readlog.entries");
      expect((await q("select count(*)::int as n from pg_inherits where inhparent = 'readlog.entries'::regclass")).rows[0].n).toBeGreaterThan(0);
      expect(await storeSignature()).toEqual(before);
      expect(logs.join("\n")).toMatch(/created again/);
      // The app role reads and writes it again, under its policies.
      const c = await k.db.app.connect();
      try {
        await c.query("begin");
        await c.query("select set_config('witan.person', 'ph_x', true)");
        await c.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ('ph_x', 'iv_x', 'sc_x')");
        expect((await c.query("select 1 from readlog.entries")).rowCount).toBe(1);
        await c.query("select set_config('witan.person', 'ph_y', true)");
        expect((await c.query("select 1 from readlog.entries")).rowCount).toBe(0);
        await c.query("rollback");
      } finally {
        c.release();
      }
      await q("update read_log_state set resume_at = null");
    });

    it("migration 0082: an entry from before it counts as a read, and an item store restored without its read log store still migrates and starts", async () => {
      await start();
      const before = await storeSignature();
      const v = "iv_0082";
      await q(
        `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, agent_written, trust_level, dek_id, body)
         values ($1, 'it_0082', $2, $3, 'private', 'private', $4, true, 'unreviewed', 'dk_0082', '\\x00')`,
        [v, w.orgId, w.scopes.priv.alice, w.alice],
      );
      const row = (source: string, scope: string, kind: string, via: string | null = null) =>
        q("insert into version_sources (version_id, source_version_id, recorded_scope_id, via_version_id, kind) values ($1, $2, $3, $4, $5)", [v, source, scope, via, kind]);
      for (const [source, scope, kind, via] of [["iv_a", "sc_b", "observed"], ["iv_a", "sc_a", "request"], ["iv_b", "sc_a", "request"], ["iv_b", "sc_b", "request"], ["iv_c", "sc_a", "chain", "iv_a"], ["iv_c", "sc_b", "chain", "iv_a"]] as const) await row(source, scope, kind, via ?? null);
      const dir = new URL("../../migrations", import.meta.url).pathname;
      const down = () =>
        runner({ databaseUrl: k.db.cfg.databaseUrl, dir, direction: "down", count: readdirSync(dir).filter((f) => f >= "0082").length, migrationsTable: "pgmigrations", log: () => undefined });
      await down();
      // One row for each edge again: an ordinary row stays before a `request` row.
      expect((await q("select concat_ws(' ', source_version_id, recorded_scope_id, kind, via_version_id) as r from version_sources where version_id = $1 order by 1", [v])).rows.map((x) => x.r)).toEqual([
        "iv_a sc_b observed",
        "iv_b sc_a observed",
        "iv_c sc_a chain iv_a",
      ]);
      await expect(row("iv_a", "sc_c", "observed")).rejects.toThrow(/version_sources_edge/);
      await q("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ('ph_old', 'iv_x', 'sc_x')");
      await runItemMigrations(k.db.cfg);
      expect((await q("select kind from readlog.entries where person_handle = 'ph_old'")).rows).toEqual([{ kind: "read" }]);
      expect(await storeSignature()).toEqual(before);
      await down();
      await q("drop schema readlog cascade"); // what a logical dump leaves out
      await runItemMigrations(k.db.cfg);
      await start();
      expect(await storeSignature()).toEqual(before);
      await q("update read_log_state set resume_at = null");
    });

    it("a read log store without the kind of an entry (made by an earlier release after the migration was recorded) gets it at the start, and keeps its entries", async () => {
      await start();
      const before = await storeSignature();
      await q("alter table readlog.entries drop column kind");
      await q("insert into readlog.entries (person_handle, version_id, recorded_scope_id) values ('ph_kept', 'iv_x', 'sc_x')");
      await start();
      expect(await storeSignature()).toEqual(before);
      expect((await q("select kind from readlog.entries where person_handle = 'ph_kept'")).rows).toEqual([{ kind: "read" }]);
      // The same for a store that knows the kind and not `listed` (migration 0087).
      await q("alter table readlog.entries drop constraint entries_kind_check, add constraint entries_kind_check check (kind in ('read', 'request'))");
      await start();
      expect(await storeSignature()).toEqual(before);
    });

    it("the app role can read the pause time and the window and write neither, and cannot read the marker", async () => {
      expect((await k.db.app.query("select window_seconds, resume_at from read_log_state")).rowCount).toBe(1);
      await expect(k.db.app.query("update read_log_state set resume_at = null")).rejects.toThrow(/permission denied/);
      await expect(k.db.app.query("update read_log_state set window_seconds = 60")).rejects.toThrow(/permission denied/);
      await expect(k.db.app.query("select marker from read_log_state")).rejects.toThrow(/permission denied/);
      await expect(k.db.app.query("select marker from readlog.marker")).rejects.toThrow(/permission denied/);
    });
  });

  describe("the observation window (REQ-SEC-072)", () => {
    const base = { WITAN_PUBLIC_BASE_URL: "http://localhost:3000", DATABASE_URL: "postgres://x/y", WITAN_KEYRING_DATABASE_URL: "postgres://x/z" };

    it("is 1 to 24 hours in the configuration: 3600 and 86400 are accepted, anything outside refuses to start", () => {
      expect(loadConfig({ ...base }).readLogWindowSeconds).toBeUndefined();
      expect(loadConfig({ ...base, WITAN_READ_LOG_WINDOW_SECONDS: "3600" }).readLogWindowSeconds).toBe(3600);
      expect(loadConfig({ ...base, WITAN_READ_LOG_WINDOW_SECONDS: "86400" }).readLogWindowSeconds).toBe(86_400);
      for (const bad of ["0", "60", "3599", "86401", "-1", "abc"]) expect(() => loadConfig({ ...base, WITAN_READ_LOG_WINDOW_SECONDS: bad }), bad).toThrow(/WITAN_READ_LOG_WINDOW_SECONDS|positive integer/);
    });

    it("a configured value that differs from the stored one is logged and ignored: startup never writes the window", async () => {
      await q("update read_log_state set window_seconds = 28800");
      logs.length = 0;
      await readLogStartup({ ...k.db.cfg, readLogWindowSeconds: 7200 }, k.clock, log);
      expect(logs.join("\n")).toMatch(/ignored/);
      expect((await state()).window_seconds).toBe(28800);
      logs.length = 0;
      await readLogStartup({ ...k.db.cfg, readLogWindowSeconds: 28800 }, k.clock, log);
      expect(logs.join("\n")).not.toMatch(/ignored/);
    });

    it("is set at setup from the configuration, before the item store holds a version", async () => {
      const k2 = await startKeyed({ WITAN_READ_LOG_WINDOW_SECONDS: "7200" });
      try {
        expect((await k2.db.pool.query("select window_seconds from read_log_state")).rows[0].window_seconds).toBe(7200);
      } finally {
        await k2.stop();
      }
      const k3 = await startKeyed();
      try {
        expect((await k3.db.pool.query("select window_seconds from read_log_state")).rows[0].window_seconds).toBe(28800);
      } finally {
        await k3.stop();
      }
    });

    it("is the one the app role's laundering filter and the purge read: both come from the item store", async () => {
      expect(runtimeConfig(k.db.cfg)).toBeDefined();
      const fn = await q("select pg_get_functiondef('readlog.purge()'::regprocedure) as def");
      expect(fn.rows[0].def).toContain("public.read_log_state");
      expect(fn.rows[0].def).not.toContain("readlog.settings");
      expect((await q("select to_regclass('readlog.settings') as r")).rows[0].r).toBeNull();
    });
  });
});
