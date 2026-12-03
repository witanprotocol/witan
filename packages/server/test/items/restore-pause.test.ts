// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { loadConfig } from "../../src/config.js";
import { readLogStartup, writesPausedUntil } from "../../src/items/read-log.js";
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
        logs.length = 0;
        const before = (await state()).marker;
        await start();
        const s = await state();
        expect(s.resume_at?.toISOString()).toBe(new Date(k.clock.now().getTime() + s.window_seconds * 1000).toISOString());
        expect(s.marker).not.toBe(before);
        expect(await readLogMarker()).toBe(s.marker);
        expect(await writesPausedUntil(k.db.app, k.clock)).toEqual(s.resume_at);
        expect(logs.join("\n")).toContain(s.resume_at?.toISOString());
        // A restart does not end or shorten it.
        await start();
        expect((await state()).resume_at).toEqual(s.resume_at);
        expect(await writesPausedUntil(k.db.app, k.clock)).toEqual(s.resume_at);
      });
    }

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
