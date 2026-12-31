// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The settings section (plan Task 12; REQ-ADM-070, REQ-SEC-072 item 3, REQ-ITEM-014, 015). The window's own rules are tested on the audited action in
// test/audit/setting.test.ts; this file covers the page: the read model, the freshness rule, the stale forms and the org name.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { AdminActor, FormToken } from "../../src/admin/api.js";
import { createScope, listScopes } from "../../src/admin/scopes.js";
import { setOrgName, settingsView, setWindow, type SettingsServiceDeps } from "../../src/admin/settings.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;

describe("the settings section", () => {
  let w: FactorWorld;
  let d: SettingsServiceDeps;
  let a: AdminActor;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    d = {
      pool: w.k.db.app,
      audit: w.audit.audit,
      accounts: w.store,
      ring: w.ring,
      keys: w.k.keys,
      clock: w.clock,
      records: w.store,
      totpDisabled: (h) => w.guard.totpDisabled(h),
      sessions: w.sessions,
      cfg: { ...w.k.db.cfg, erasureBoundDays: 45 },
    };
    a = await admin();
  });
  afterAll(async () => {
    await w?.stop();
  });
  beforeEach(async () => {
    await pool().query("update read_log_state set window_seconds = 28800, pending_seconds = null, pending_at = null");
  });

  const pool = () => w.k.db.pool;
  async function admin(o: { fresh?: boolean } = {}): Promise<AdminActor> {
    const handle = await w.mkUser(uniq("adm"), { admin: true });
    await w.bindTotp(handle);
    const s = await w.sessions.createPageSession(handle, o.fresh === false ? { factorKind: "totp" } : { factorKind: "totp", secondFactorAt: w.clock.now() });
    return { handle, pageSessionId: s.id } as AdminActor;
  }
  const form = async (kind: "setting.window" | "setting.org_name", actor = a): Promise<FormToken> => (await settingsView(d, actor)).forms[kind] as FormToken;
  const lastRecord = async () =>
    (await pool().query<{ action: string; attrs: Record<string, string>; refs: unknown[] }>("select action, attrs, refs from audit_records order by seq desc limit 1")).rows[0];

  it("shows the window in force and the read-only facts, and offers the two changeable settings", async () => {
    const v = await settingsView(d, a);
    expect(v.window).toEqual({ hours: 8 });
    expect(v.facts).toEqual({
      keyOwnership: "local",
      erasureBound: "45",
      outOfBandChannel: false,
      accessTokenMinutes: Math.round(w.k.db.cfg.accessTokenTtlSeconds / 60),
      sessionHours: 24,
      confirmationLinkMinutes: 60,
      dynamicRegistration: false,
      keyServiceServing: true,
    });
    expect(Object.keys(v.forms).sort()).toEqual(["setting.org_name", "setting.window"]);
  });

  it("refuses hours outside 1 to 24, or not a whole number, and changes nothing", async () => {
    for (const hours of ["0", "25", "", "1.5", "eight", "-1"]) {
      expect(await setWindow(d, a, await form("setting.window"), { hours }), hours).toEqual({ kind: "invalid", fields: { window_hours: "window_range" }, input: { window_hours: hours } });
    }
    expect((await settingsView(d, a)).window).toEqual({ hours: 8 });
  });

  it("raises at once and lowers with its delay; the page shows the lowered value and its time while it waits", async () => {
    expect(await setWindow(d, a, await form("setting.window"), { hours: "12" })).toEqual({ kind: "done", line: "window_raised" });
    expect(await lastRecord()).toMatchObject({ action: "setting.observation_window", attrs: { old: "28800", new: "43200" } });
    expect((await settingsView(d, a)).window).toEqual({ hours: 12 });
    expect(await setWindow(d, a, await form("setting.window"), { hours: "2" })).toEqual({ kind: "done", line: "window_lowered" });
    expect(await lastRecord()).toMatchObject({ action: "setting.observation_window", attrs: { old: "43200", new: "7200" } });
    const v = await settingsView(d, a);
    expect(v.window.hours).toBe(12);
    expect(v.window.pending?.hours).toBe(2);
    // The lowered value comes into force once the 12 hours in force have passed, by the database clock.
    const left = new Date(v.window.pending?.at as string).getTime() - Date.now();
    expect(left).toBeGreaterThan(11.9 * 3_600_000);
    expect(left).toBeLessThanOrEqual(12 * 3_600_000 + 5_000);
  });

  it("a window form from before another admin's change is stale; a slow admin is sent to step up", async () => {
    const old = await form("setting.window");
    expect(await setWindow(d, a, await form("setting.window"), { hours: "9" })).toMatchObject({ kind: "done" });
    expect(await setWindow(d, a, old, { hours: "10" })).toMatchObject({ kind: "stale" });
    expect((await settingsView(d, a)).window).toEqual({ hours: 9 });
    const slow = await admin({ fresh: false });
    expect(await setWindow(d, slow, await form("setting.window", slow), { hours: "10" })).toMatchObject({ kind: "stepup" });
    expect((await settingsView(d, a)).window).toEqual({ hours: 9 });
  });

  it("renames the org scope under the scope name rules, recorded as setting.org_name without the name", async () => {
    const name = uniq("Org ");
    expect(await setOrgName(d, a, await form("setting.org_name"), { name: `  ${name}\u200b ` })).toEqual({ kind: "done", line: "org_renamed" });
    expect((await settingsView(d, a)).orgName).toBe(name);
    const rec = await lastRecord();
    expect(rec).toMatchObject({ action: "setting.org_name", attrs: {}, refs: [] });
    expect(JSON.stringify(rec)).not.toContain(name);
    for (const [bad, key] of [
      ["", "name_empty"],
      ["Private", "name_reserved"],
    ] as const) {
      expect(await setOrgName(d, a, await form("setting.org_name"), { name: bad })).toMatchObject({ kind: "invalid", fields: { name: key } });
    }
    expect((await settingsView(d, a)).orgName).toBe(name);
  });

  it.each(["admin_after_form_consumed", "admin_before_commit"] as const)(
    "the seam's %s fault point (test build only, plan Task 23): the action throws, changes nothing, writes no record, and its form still works",
    async (point) => {
      const before = (await settingsView(d, a)).orgName;
      const seq = async () => (await pool().query<{ s: string }>("select max(seq) as s from audit_records")).rows[0]?.s;
      const lastSeq = await seq();
      const token = await form("setting.org_name");
      const faulty: SettingsServiceDeps = {
        ...d,
        step: async (name) => {
          if (name === point) throw new Error(`injected fault: ${point}`);
        },
      };
      await expect(setOrgName(faulty, a, token, { name: uniq("Org ") })).rejects.toThrow("injected fault");
      expect((await settingsView(d, a)).orgName).toBe(before);
      expect(await seq()).toBe(lastSeq);
      expect(await setOrgName(d, a, token, { name: uniq("Org ") })).toMatchObject({ kind: "done" });
    },
  );

  it("refuses the name of a group scope, and a form from before another rename is stale", async () => {
    const taken = uniq("Sales ");
    expect(await createScope(d, a, (await listScopes(d, a)).forms["scope.create"] as FormToken, { name: taken })).toMatchObject({ kind: "done" });
    expect(await setOrgName(d, a, await form("setting.org_name"), { name: taken.toUpperCase() })).toMatchObject({ kind: "invalid", fields: { name: "scope_name_taken" } });
    const old = await form("setting.org_name");
    expect(await setOrgName(d, a, await form("setting.org_name"), { name: uniq("Org ") })).toMatchObject({ kind: "done" });
    expect(await setOrgName(d, a, old, { name: uniq("Org ") })).toMatchObject({ kind: "stale" });
  });
});
