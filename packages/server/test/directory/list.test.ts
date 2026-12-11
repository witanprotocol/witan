// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The list of built-in accounts for the admin page of slice 3 (REQ-SEC-069, REQ-PRIN-028 item 2; TC-AUTH-049 b): admins first, an unreadable record listed
// with its handle and its roles and no name, a person whose `users` row was deleted still listed, and an outage that is not "unreadable".
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { listAccounts, ListUnavailable } from "../../src/directory/list.js";
import { startFactorWorld, type FactorWorld } from "../helpers/factors.js";

describe("listAccounts", () => {
  let w: FactorWorld;
  beforeAll(async () => {
    w = await startFactorWorld();
  });
  afterAll(async () => {
    await w.stop();
  });
  const list = () => listAccounts({ pool: w.k.db.pool, accounts: w.store });
  const alerts = async (): Promise<number> => Number((await settleAllAlerts(), await w.k.db.pool.query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'person_record'")).rows[0]?.n);

  it("lists admins first with their names, and an account with no record as unreadable with its handle, admin flag and steward scopes, never a name", async () => {
    const member = await w.mkUser("lister-member");
    const admin = await w.mkUser("lister-admin", { admin: true });
    const broken = await w.mkUser("lister-broken", { admin: true });
    await w.k.db.pool.query("delete from account_records where person_handle = $1", [broken]);
    const before = await alerts();
    const rows = await list();
    const byHandle = new Map(rows.map((r) => [r.handle as string, r]));
    expect(byHandle.get(member)).toMatchObject({ name: "lister-member", admin: false, status: "active" });
    expect(byHandle.get(admin)).toMatchObject({ name: "lister-admin", admin: true });
    const bad = byHandle.get(broken);
    expect(bad).toMatchObject({ handle: broken, unreadable: true, admin: true });
    expect(bad).not.toHaveProperty("name");
    expect(JSON.stringify(bad)).not.toContain("lister-broken");
    // Admins come before members.
    const firstMember = rows.findIndex((r) => !r.admin);
    expect(rows.slice(firstMember).some((r) => r.admin)).toBe(false);
    expect((await alerts()) - before).toBe(1);
  });

  it("lists a person whose users row was deleted by a database writer", async () => {
    const h = await w.mkUser("lister-orphan");
    await w.k.db.pool.query("delete from users where person_id = (select id from persons where person_handle = $1)", [h]);
    const row = (await list()).find((r) => r.handle === h);
    expect(row).toMatchObject({ name: "lister-orphan", admin: false, status: "unknown" });
  });

  it("an outage is not an unreadable record", async () => {
    vi.spyOn(w.k.keys, "serving").mockReturnValue(false);
    try {
      await expect(list()).rejects.toBeInstanceOf(ListUnavailable);
    } finally {
      vi.restoreAllMocks();
    }
  });
});
