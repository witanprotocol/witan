// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The last-admin rule (REQ-PRIN-031 item 3; Cass I5, Kai M11; plan Task 8): the count is of enabled admins whose record opens, read under the org row lock
// on the action's transaction, so two admins removing each other in parallel leave one, and with the key service down the action is not done.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { accountDetail, disableAccount, saveRoles, type AccountServiceDeps } from "../../src/admin/accounts.js";
import type { AdminActor, AdminResult } from "../../src/admin/api.js";
import { issueForm } from "../../src/admin/forms.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;

describe("the last-admin rule", () => {
  let w: FactorWorld;
  let d: AccountServiceDeps;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    d = { pool: w.k.db.app, audit: w.audit.audit, accounts: w.store, ring: w.ring, keys: w.k.keys, clock: w.clock, records: w.store, totpDisabled: (h) => w.guard.totpDisabled(h), sessions: w.sessions };
  });
  afterAll(async () => {
    await w?.stop();
  });

  const pool = () => w.k.db.pool;
  const admin = async (): Promise<AdminActor> => {
    const handle = await w.mkUser(uniq("adm"), { admin: true });
    await w.bindTotp(handle);
    const s = await w.sessions.createPageSession(handle, { factorKind: "totp", secondFactorAt: w.clock.now() });
    return { handle, pageSessionId: s.id } as AdminActor;
  };
  /** Only these accounts keep the admin role (a database writer's change, outside the rule, to set up each round). */
  const onlyAdmins = async (...handles: string[]): Promise<void> => {
    await pool().query("update users set is_admin = false where is_admin and person_id not in (select id from persons where person_handle = any($1::text[]))", [handles]);
  };
  const isEnabledAdmin = async (h: string): Promise<boolean> =>
    (await pool().query("select 1 from users u join persons p on p.id = u.person_id where p.person_handle = $1 and u.is_admin and u.status = 'active'", [h])).rows.length > 0;
  const removeRole = async (actor: AdminActor, target: PersonHandle): Promise<AdminResult> =>
    saveRoles(d, actor, await issueForm(w.k.db.app, actor.pageSessionId, "account.roles", target, {}), target, { admin: false, stewardOf: [] });

  it("20 parallel rounds of two admins removing each other's role leave exactly one enabled admin", async () => {
    for (let round = 0; round < 20; round++) {
      const a = await admin();
      const b = await admin();
      await onlyAdmins(a.handle, b.handle);
      const results = await Promise.all([removeRole(a, b.handle), removeRole(b, a.handle)]);
      const left = ((await isEnabledAdmin(a.handle)) ? 1 : 0) + ((await isEnabledAdmin(b.handle)) ? 1 : 0);
      expect(left, JSON.stringify(results)).toBe(1);
      expect(results.filter((r) => r.kind === "done"), JSON.stringify(results)).toHaveLength(1);
    }
  });

  it("a grant of the admin role racing the only admin's own removal is serialised on the org row: an admin is always left", async () => {
    for (let round = 0; round < 10; round++) {
      const a = await admin();
      const c = await w.mkUser(uniq("cand"));
      await w.bindTotp(c);
      await onlyAdmins(a.handle);
      const grant = await issueForm(w.k.db.app, a.pageSessionId, "account.roles", c, {});
      await Promise.all([saveRoles(d, a, grant, c, { admin: true, stewardOf: [] }), removeRole(a, a.handle)]);
      expect((await isEnabledAdmin(a.handle)) || (await isEnabledAdmin(c))).toBe(true);
    }
  });

  it("an unreadable admin is not counted: its role can be removed, and the last readable admin's own removal is refused", async () => {
    const a = await admin();
    const u = await admin();
    await onlyAdmins(a.handle, u.handle);
    await pool().query("delete from account_records where person_handle = $1", [u.handle]);
    expect(await removeRole(a, a.handle)).toEqual({ kind: "refused", reason: "last_admin" });
    expect((await accountDetail(d, a, a.handle))?.lastAdmin).toBe(true);
    expect(await removeRole(a, u.handle)).toEqual({ kind: "done", line: "admin_role_changed" });
    expect(await isEnabledAdmin(u.handle)).toBe(false);
    expect(await isEnabledAdmin(a.handle)).toBe(true);
  });

  it("turning off the last readable enabled admin is refused, by an admin whose own record does not open", async () => {
    const a = await admin();
    const b = await admin();
    await onlyAdmins(a.handle, b.handle);
    await pool().query("delete from account_records where person_handle = $1", [b.handle]);
    const off = await issueForm(w.k.db.app, b.pageSessionId, "account.disable", a.handle, {});
    const r = await disableAccount(d, b, off, a.handle);
    expect(r.kind).not.toBe("done");
    expect(await isEnabledAdmin(a.handle)).toBe(true);
  });

  it("with the key service down, a role removal and a turn-off are not done", async () => {
    const a = await admin();
    const b = await admin();
    const off = await issueForm(w.k.db.app, a.pageSessionId, "account.disable", b.handle, {});
    vi.spyOn(w.k.keys, "serving").mockReturnValue(false);
    try {
      expect(await removeRole(a, b.handle)).toEqual({ kind: "unavailable" });
      expect(await disableAccount(d, a, off, b.handle)).toEqual({ kind: "unavailable" });
    } finally {
      vi.restoreAllMocks();
    }
    expect(await isEnabledAdmin(b.handle)).toBe(true);
  });
});
