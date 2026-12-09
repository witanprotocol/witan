// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { pageActor } from "../../src/audit/actor.js";
import { changeObservationWindow, ObservationWindowRefused } from "../../src/audit/actions/setting.js";
import { freshAdminFor, FreshAdminRefused, FRESHNESS_WINDOW_MS, recheckFreshAdmin, type FreshAdmin } from "../../src/audit/fresh-admin.js";
import { adminViewerFor } from "../../src/audit/view.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import { verifyChain, verifyKeysFromService } from "../../src/audit/verify.js";
import { AuditInputRefused } from "../../src/audit/vocabulary.js";
import { BuiltinDirectory } from "../../src/directory/builtin.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { testSeamFreshAdmin } from "../../src/test-seam/fresh-admin.js";
import { allRows, sampleEntry, startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";
import { createTestAccount } from "../helpers/accounts.js";

const SRC = join(__dirname, "..", "..", "src");
const files = (dir: string): string[] =>
  readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? files(p) : p.endsWith(".ts") ? [p] : [];
  });
const FN = "public.witan_raise_observation_window";

describe("the observation window: raised at once, lowered with its delay, as an audited action (REQ-SEC-072 items 2, 3; REQ-AUD-070; TC-LEAK-081)", () => {
  let k: Keyed;
  let h: AuditHarness;
  let admin: FreshAdmin;
  let bossHandle: PersonHandle;
  const q = (sql: string, params: unknown[] = []) => k.db.pool.query(sql, params);
  const state = async () => (await q("select window_seconds, resume_at from read_log_state")).rows[0] as { window_seconds: number; resume_at: Date | null };
  const records = async () => (await allRows(k.db.pool)).filter((r) => r.action === "setting.observation_window");
  const deps = () => ({ audit: h.audit, pool: k.db.app, directory: new BuiltinDirectory(k.db.app), clock: k.clock });

  async function person(username: string, o: { admin?: boolean; status?: string } = {}): Promise<PersonHandle> {
    const handle = await createTestAccount({ pool: k.db.pool, ring: k.ring, keys: k.keys, clock: k.clock }, { name: username, isAdmin: o.admin ?? false, status: (o.status as "active" | "disabled" | undefined) ?? "active" });
    return handle;
  }

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
    bossHandle = await person("boss", { admin: true });
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });
  beforeEach(async () => {
    h.hooks.afterAppend = undefined;
    // A FreshAdmin is only as fresh as the clock says (item 11), and tests advance the clock: each test starts with one minted now.
    admin = await testSeamFreshAdmin({ pool: k.db.app, directory: new BuiltinDirectory(k.db.app), clock: k.clock }, bossHandle);
    await q("update read_log_state set window_seconds = 7200, resume_at = null, pending_seconds = null, pending_at = null");
  });

  describe("changeObservationWindow", () => {
    it("a raise writes one record with old and new in decimal seconds, and updates the setting in the same transaction", async () => {
      const before = (await records()).length;
      expect(await changeObservationWindow(deps(), admin, 14400)).toEqual({ old: 7200, new: 14400 });
      expect((await state()).window_seconds).toBe(14400);
      const added = (await records()).slice(before);
      expect(added).toHaveLength(1);
      expect(added[0]).toMatchObject({ actor_kind: "person", actor: admin.handle, attrs: { old: "7200", new: "14400" }, refs: [], counts: {} });
      expect((await verifyChain({ keys: verifyKeysFromService(k.keys), ring: h.appRing, pool: k.db.app })).result).toBe("intact");
    });

    it("a fault between the update and the commit rolls back both: the setting is unchanged and no record exists", async () => {
      const before = (await records()).length;
      h.hooks.afterAppend = () => {
        throw new Error("fault");
      };
      await expect(changeObservationWindow(deps(), admin, 14400)).rejects.toThrow();
      expect((await state()).window_seconds).toBe(7200);
      expect(await records()).toHaveLength(before);
    });

    it("a lowering waits: the window in force stays until it has passed since the change, a later change never brings that time forward, and a raise to the window in force cancels it (Task 12)", async () => {
      const pending = async () => (await q("select pending_seconds, pending_at, pending_at - now() as left from read_log_state")).rows[0] as { pending_seconds: number | null; pending_at: Date | null; left: { hours?: number; minutes?: number } | null };
      const before = (await records()).length;
      const r = await changeObservationWindow(deps(), admin, 3600);
      expect(r).toMatchObject({ old: 7200, new: 3600 });
      expect(r.appliesAt).toBeInstanceOf(Date);
      expect((await state()).window_seconds).toBe(7200);
      expect(await pending()).toMatchObject({ pending_seconds: 3600, left: { hours: 1, minutes: 59 } });
      expect((await records()).slice(before).map((x) => x.attrs)).toEqual([{ old: "7200", new: "3600" }]);
      // A later lowering keeps the later time.
      await q("update read_log_state set pending_at = now() + interval '5 hours'");
      const later = (await pending()).pending_at;
      await changeObservationWindow(deps(), admin, 5400);
      expect(await pending()).toMatchObject({ pending_seconds: 5400, pending_at: later });
      // A raise to the window in force ends the lowering.
      expect(await changeObservationWindow(deps(), admin, 7200)).toEqual({ old: 7200, new: 7200 });
      expect(await pending()).toMatchObject({ pending_seconds: null, pending_at: null });
      // Once its time has passed, the lowering is applied before the next change reads the window in force, and the record's old is the lowered value.
      await changeObservationWindow(deps(), admin, 3600);
      await q("update read_log_state set pending_at = now() - interval '1 second'");
      expect(await changeObservationWindow(deps(), admin, 10800)).toEqual({ old: 3600, new: 10800 });
      expect((await state()).window_seconds).toBe(10800);
      expect(await pending()).toMatchObject({ pending_seconds: null });
    });

    it("the lowering function called without its record commits nothing, and the apply function needs no record", async () => {
      const c = await k.db.app.connect();
      try {
        await c.query("begin");
        await c.query("select * from public.witan_lower_observation_window(3600)");
        await expect(c.query("commit")).rejects.toThrow(/needs its setting.observation_window record/);
      } finally {
        c.release();
      }
      expect((await q("select pending_seconds from read_log_state")).rows[0]).toEqual({ pending_seconds: null });
      await q("update read_log_state set pending_seconds = 3600, pending_at = now() - interval '1 second'");
      expect((await k.db.app.query("select public.witan_apply_observation_window() as applied")).rows[0]).toEqual({ applied: true });
      expect((await state()).window_seconds).toBe(3600);
      await expect(k.db.app.query("select * from public.witan_lower_observation_window(3600)")).rejects.toThrow(/below the window in force/);
    });

    it("the admin is checked again at use, in the action's own transaction: 11 minutes after the second factor, or after a demotion or a disabling, the action is refused and writes nothing (fix round 1 item 11)", async () => {
      const n = (await records()).length;
      k.clock.advanceMinutes(11);
      await expect(changeObservationWindow(deps(), admin, 14400)).rejects.toMatchObject({ reason: "expired" });
      const fresh = await testSeamFreshAdmin({ pool: k.db.app, directory: new BuiltinDirectory(k.db.app), clock: k.clock }, bossHandle);
      for (const [set, undo] of [
        ["is_admin = false", "is_admin = true"],
        ["status = 'disabled'", "status = 'active'"],
      ] as const) {
        await q(`update users set ${set} where person_id = (select id from persons where person_handle = $1)`, [bossHandle]);
        await expect(changeObservationWindow(deps(), fresh, 14400)).rejects.toMatchObject({ reason: "not_admin" });
        await q(`update users set ${undo} where person_id = (select id from persons where person_handle = $1)`, [bossHandle]);
      }
      expect((await state()).window_seconds).toBe(7200);
      expect((await records()).length).toBe(n);
      expect(await changeObservationWindow(deps(), fresh, 14400)).toEqual({ old: 7200, new: 14400 });
    });

    it("a value above 86400, a fraction, NaN or a non-number is refused and writes nothing", async () => {
      const before = (await records()).length;
      for (const bad of [86401, 100000, 7200.5, Number.NaN, Number.POSITIVE_INFINITY, "14400" as unknown as number]) {
        await expect(changeObservationWindow(deps(), admin, bad)).rejects.toBeInstanceOf(ObservationWindowRefused);
      }
      expect((await state()).window_seconds).toBe(7200);
      expect(await records()).toHaveLength(before);
    });

    it("a raise to the value already in force is accepted (at least the window in force) and the cap 86400 is allowed", async () => {
      expect(await changeObservationWindow(deps(), admin, 7200)).toEqual({ old: 7200, new: 7200 });
      expect(await changeObservationWindow(deps(), admin, 86400)).toEqual({ old: 7200, new: 86400 });
    });

    it("an actor that is not a FreshAdmin is refused before any SQL", async () => {
      const before = (await records()).length;
      const forged = { handle: admin.handle, session: admin.session } as unknown as FreshAdmin;
      await expect(changeObservationWindow(deps(), forged, 14400)).rejects.toBeInstanceOf(TypeError);
      expect((await state()).window_seconds).toBe(7200);
      expect(await records()).toHaveLength(before);
    });

    it("a record value outside the closed set is refused by the vocabulary: 90000 as new, and an old below one hour, and the whole action rolls back", async () => {
      const before = (await records()).length;
      await expect(
        withAuditedTx(h.audit, k.db.app, async (_c, tx) => void (await tx.append({ action: "setting.observation_window", actor: pageActor(admin.session), attrs: { old: "7200", new: "90000" } }))),
      ).rejects.toBeInstanceOf(AuditInputRefused);
      // A window of 60 seconds exists only through the test seam (REQ-SEC-068): it cannot be named in a record, so it cannot be raised through the action.
      await q("update read_log_state set window_seconds = 60");
      await expect(changeObservationWindow(deps(), admin, 7200)).rejects.toBeInstanceOf(AuditInputRefused);
      expect((await state()).window_seconds).toBe(60);
      expect(await records()).toHaveLength(before);
    });

    it("with a pause in force (resume at S + W), a raise to 2W moves resume_at to S + 2W in the same transaction as the record", async () => {
      const s = new Date("2026-12-03T10:00:00.000Z");
      await q("update read_log_state set resume_at = $1", [new Date(s.getTime() + 7200_000)]);
      await changeObservationWindow(deps(), admin, 14400);
      expect((await state()).resume_at?.toISOString()).toBe(new Date(s.getTime() + 14400_000).toISOString());
    });

    it("a fault between the update and the record rolls back the resume time too", async () => {
      const resume = new Date("2026-12-03T12:00:00.000Z");
      await q("update read_log_state set resume_at = $1", [resume]);
      h.hooks.afterAppend = () => {
        throw new Error("fault");
      };
      await expect(changeObservationWindow(deps(), admin, 14400)).rejects.toThrow();
      expect((await state()).resume_at?.toISOString()).toBe(resume.toISOString());
    });

    it("no call ever moves resume_at earlier, and without a pause it stays null", async () => {
      const resume = new Date("2026-12-03T12:00:00.000Z");
      await q("update read_log_state set resume_at = $1", [resume]);
      await changeObservationWindow(deps(), admin, 7200);
      // A lowering, stored and then applied, leaves the pause where it is (REQ-SEC-071 item 5: never shortened).
      await changeObservationWindow(deps(), admin, 3600);
      await q("update read_log_state set pending_at = now() - interval '1 second'");
      await k.db.app.query("select public.witan_apply_observation_window()");
      expect(await state()).toEqual({ window_seconds: 3600, resume_at: resume });
      await q("update read_log_state set resume_at = null");
      await changeObservationWindow(deps(), admin, 14400);
      expect((await state()).resume_at).toBeNull();
    });
  });

  describe("the definer function and the grants (a hostile caller)", () => {
    it("the function called without its record commits nothing: the raise is rolled back at commit (fix round 1 item 10)", async () => {
      const c = await k.db.app.connect();
      try {
        await c.query("begin");
        await c.query(`select ${FN}(14400)`);
        await expect(c.query("commit")).rejects.toThrow(/observation_window/);
      } finally {
        await c.query("rollback").catch(() => undefined);
        c.release();
      }
      expect((await state()).window_seconds).toBe(7200);
    });

    it("a record of another action, or one that names other values, does not satisfy the check; the record of this raise does", async () => {
      const raise = async (entry: ReturnType<typeof sampleEntry>) => {
        const c = await k.db.app.connect();
        try {
          await c.query("begin isolation level repeatable read");
          await c.query(`select ${FN}(14400)`);
          await h.audit.append(c, await h.audit.beginFloor(), entry);
          await c.query("commit");
          return "committed";
        } catch (e) {
          await c.query("rollback").catch(() => undefined);
          return (e as Error).message;
        } finally {
          c.release();
        }
      };
      const other = sampleEntry("another-action");
      expect(await raise(other)).toMatch(/observation_window/);
      expect(await raise({ action: "setting.observation_window", actor: pageActor(admin.session), attrs: { old: "7200", new: "21600" } })).toMatch(/observation_window/);
      expect((await state()).window_seconds).toBe(7200);
      expect(await raise({ action: "setting.observation_window", actor: pageActor(admin.session), attrs: { old: "7200", new: "14400" } })).toBe("committed");
      expect((await state()).window_seconds).toBe(14400);
    });

    it("the app role cannot update read_log_state directly, and can call the function", async () => {
      await expect(k.db.app.query("update read_log_state set window_seconds = 14400")).rejects.toMatchObject({ code: "42501" });
      await expect(k.db.app.query("update read_log_state set resume_at = null")).rejects.toMatchObject({ code: "42501" });
      const priv = await q("select has_column_privilege('witan_app', 'read_log_state', 'window_seconds', 'update') as w, has_table_privilege('witan_app', 'read_log_state', 'update') as t");
      expect(priv.rows[0]).toEqual({ w: false, t: false });
      // It can call the function; without its record the raise does not commit (item 10), so the call runs in a transaction that is rolled back.
      const c = await k.db.app.connect();
      try {
        await c.query("begin");
        expect((await c.query<{ old: number }>(`select ${FN}(14400) as old`)).rows[0]?.old).toBe(7200);
        expect((await c.query<{ w: number }>("select window_seconds as w from read_log_state")).rows[0]?.w).toBe(14400);
        await c.query("rollback");
      } finally {
        c.release();
      }
      expect((await state()).window_seconds).toBe(7200);
    });

    it("PUBLIC has no execute on the function", async () => {
      const r = await q(`select a.grantee::text from pg_proc p, aclexplode(p.proacl) a where p.oid = '${FN}(int)'::regprocedure`);
      expect(r.rows.some((x) => x.grantee === "0")).toBe(false);
    });

    it("the function refuses a lowering, an over-cap value, zero, a negative and null itself, and changes nothing", async () => {
      await q("update read_log_state set resume_at = '2026-12-03T12:00:00Z'");
      for (const arg of ["3600", "86401", "2147483647", "0", "-5", "null"]) {
        await expect(k.db.app.query(`select ${FN}(${arg})`), arg).rejects.toThrow();
      }
      expect(await state()).toEqual({ window_seconds: 7200, resume_at: new Date("2026-12-03T12:00:00Z") });
    });

    it("a temporary table named read_log_state in the caller's session is not used (the search path is pinned)", async () => {
      const c = await k.db.app.connect();
      try {
        await c.query("create temp table read_log_state (singleton boolean, window_seconds int, marker bytea, resume_at timestamptz)");
        await c.query("insert into pg_temp.read_log_state (singleton, window_seconds) values (true, 60)");
        await c.query("begin");
        const r = await c.query<{ old: number }>(`select ${FN}(14400) as old`);
        expect(r.rows[0]?.old).toBe(7200);
        expect((await c.query<{ w: number }>("select window_seconds as w from pg_temp.read_log_state")).rows[0]?.w).toBe(60);
        await c.query("rollback");
      } finally {
        await c.query("rollback").catch(() => undefined);
        await c.query("drop table if exists pg_temp.read_log_state").catch(() => undefined);
        c.release();
      }
      expect((await state()).window_seconds).toBe(7200);
    });
  });

  describe("FreshAdmin: a full page session of a live admin inside the freshness window (REQ-SEC-048, 027)", () => {
    const directory = () => new BuiltinDirectory(k.db.app);
    const session = (handle: PersonHandle, ageMs: number | null) => ({
      id: "s1",
      handle,
      createdAt: new Date(k.clock.now().getTime() - 3600_000),
      secondFactorAt: ageMs === null ? null : new Date(k.clock.now().getTime() - ageMs),
      kind: "full" as const,
      factorKind: ageMs === null ? null : ("totp" as const),
      passwordUnheld: false,
      binding: false,
    });
    const mint = (s: Parameters<typeof freshAdminFor>[1]) => freshAdminFor({ pool: k.db.app, directory: directory(), clock: k.clock }, s);

    it("an admin whose second factor was verified within 10 minutes is minted; 11 minutes, none, or a time in the future is not", async () => {
      const boss = await person("boss2", { admin: true });
      expect(await mint(session(boss, 5 * 60_000))).not.toBeNull();
      expect(await mint(session(boss, FRESHNESS_WINDOW_MS))).not.toBeNull();
      expect(await mint(session(boss, FRESHNESS_WINDOW_MS + 1000))).toBeNull();
      expect(await mint(session(boss, null))).toBeNull();
      expect(await mint(session(boss, -60_000))).toBeNull();
    });

    it("a person who is not an admin, a demoted admin, a disabled admin and a session without freshness information are not minted", async () => {
      const plain = await person("plain");
      const demoted = await person("demoted", { admin: true });
      const disabled = await person("disabled", { admin: true, status: "disabled" });
      await q("update users set is_admin = false where person_id = (select id from persons where person_handle = $1)", [demoted]);
      for (const who of [plain, demoted, disabled]) expect(await mint(session(who, 1000))).toBeNull();
      const boss = await person("boss3", { admin: true });
      expect(await freshAdminFor({ pool: k.db.app, directory: directory(), clock: k.clock }, { handle: boss, kind: "full" })).toBeNull();
    });

    it("a directory that cannot answer is not a fresh admin (fail closed)", async () => {
      const boss = await person("boss4", { admin: true });
      const broken = { facts: () => Promise.reject(new Error("down")) } as unknown as BuiltinDirectory;
      await expect(freshAdminFor({ pool: k.db.app, directory: broken, clock: k.clock }, session(boss, 1000))).rejects.toThrow();
    });

    it("a FreshAdmin is made only in fresh-admin.ts, and no unchecked way to make one exists (import scan)", () => {
      const all = files(SRC);
      const casts = all.filter((f) => /\bas FreshAdmin\b/.test(readFileSync(f, "utf8"))).map((f) => f.slice(SRC.length + 1));
      expect(casts).toEqual(["audit/fresh-admin.ts"]);
      expect(all.filter((f) => /unsafeMint/.test(readFileSync(f, "utf8")))).toEqual([]);
    });

    it("a recovery session is never a fresh admin or a viewer, at the mint and at the use (REQ-SEC-077)", async () => {
      const boss = await person("boss5", { admin: true });
      const recovery = { ...session(boss, 1000), kind: "recovery" as const };
      expect(await mint(recovery)).toBeNull();
      expect(await adminViewerFor({ pool: k.db.app, directory: directory() }, recovery)).toBeNull();
      const admin = (await mint(session(boss, 1000)))!;
      const client = await k.db.app.connect();
      try {
        // The recheck itself also refuses a session that is not a full one.
        await expect(recheckFreshAdmin({ directory: directory(), clock: k.clock }, { ...admin, session: recovery } as FreshAdmin, client)).rejects.toBeInstanceOf(FreshAdminRefused);
      } finally {
        client.release();
      }
    });

    it("the test build's helper still needs a live admin: a person who is not one is refused", async () => {
      const plain = await person("plain2");
      await expect(testSeamFreshAdmin({ pool: k.db.app, directory: directory(), clock: k.clock }, plain)).rejects.toThrow();
    });
  });
});
