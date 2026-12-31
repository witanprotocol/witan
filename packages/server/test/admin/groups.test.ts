// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The groups section (plan Task 10; REQ-PRIN-033, REQ-ADM-020, 021, REQ-CRYPT-124; TC-CRYPT-038, TC-CRYPT-007 group runs display, TC-LEAK-023).
import { createHash, randomUUID } from "node:crypto";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { keyForm } from "../../src/accounts/name.js";
import type { AccountServiceDeps } from "../../src/admin/accounts.js";
import type { AdminActor, DraftKey, FormToken, GroupId } from "../../src/admin/api.js";
import { DraftStore } from "../../src/admin/drafts.js";
import { issueForm } from "../../src/admin/forms.js";
import { unseenAlerts } from "../../src/admin/alerts.js";
import { addMembers, createGroup, deleteGroup, groupDetail, listGroups, memberRef, NEW_GROUP_REF, removeMember, renameGroup } from "../../src/admin/groups.js";
import { alertsFor, type ShellServiceDeps } from "../../src/admin/overview.js";
import { buildAdminServices, type AdminServiceDeps } from "../../src/admin/services.js";
import { settleAlerts } from "../../src/alerts/raise.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;

/** Every row of every table of a database as lowercase JSON text, with bytea values as hex (as test/oauth/signer.test.ts). */
async function dumpAll(url: string): Promise<string> {
  const c = new pg.Client({ connectionString: url });
  await c.connect();
  try {
    const t = await c.query<{ s: string; t: string }>("select table_schema as s, table_name as t from information_schema.tables where table_schema not in ('pg_catalog','information_schema') and table_type = 'BASE TABLE'");
    let out = "";
    for (const r of t.rows) out += (await c.query<{ j: string }>(`select row_to_json(x)::text as j from "${r.s}"."${r.t}" x`)).rows.map((x) => x.j).join("\n").toLowerCase();
    return out;
  } finally {
    await c.end();
  }
}

describe("the groups section", () => {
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
  const admin = async (o: { fresh?: boolean } = {}): Promise<AdminActor> => {
    const handle = await w.mkUser(uniq("adm"), { admin: true });
    await w.bindTotp(handle);
    const s = await w.sessions.createPageSession(handle, o.fresh === false ? { factorKind: "totp" } : { factorKind: "totp", secondFactorAt: w.clock.now() });
    return { handle, pageSessionId: s.id } as AdminActor;
  };
  const createForm = (a: AdminActor): Promise<FormToken> => issueForm(w.k.db.app, a.pageSessionId, "group.create", NEW_GROUP_REF, {});
  const make = async (a: AdminActor, name: string): Promise<GroupId> => {
    const r = await createGroup(d, a, await createForm(a), { name });
    if (r.kind !== "done" || !r.value) throw new Error(JSON.stringify(r));
    return r.value.id;
  };
  const detailForm = async (a: AdminActor, id: GroupId, kind: "group.rename" | "group.delete" | "group.member_add"): Promise<FormToken> => {
    const t = (await groupDetail(d, a, id))?.forms[kind];
    if (!t) throw new Error(`${kind} is not offered`);
    return t;
  };

  it("two concurrent creates of `Sales` and `SALES` give one group", async () => {
    const a = await admin();
    const base = uniq("Sales");
    const results = await Promise.all([createGroup(d, a, await createForm(a), { name: base }), createGroup(d, a, await createForm(a), { name: base.toUpperCase() })]);
    expect(results.map((r) => r.kind).sort()).toEqual(["done", "invalid"]);
    expect(results.find((r) => r.kind === "invalid")).toMatchObject({ fields: { name: "group_name_taken" } });
    expect((await listGroups(d, a)).groups.filter((g) => g.name !== null && keyForm(g.name) === keyForm(base))).toHaveLength(1);
  });

  // Cass on Quinn Q10 (REQ-CRYPT-130 items 1, 4, 7): a group name that fails to open on any admin page is stored as an alert at once, so renaming the
  // group from its page clears the condition but never the record: the alert stays listed, as no longer holding, and every other admin still has it unseen.
  it("a tampered group name seen on the admin page stays a stored alert after the group is renamed (TC-CRYPT style)", async () => {
    const a = await admin();
    const other = await admin();
    const donor = await make(a, uniq("Donor"));
    const g = await make(a, uniq("Victim"));
    const sealed = (await pool().query<{ s: Buffer }>("select sealed_name as s from groups where id = $1", [donor])).rows[0]?.s;
    await pool().query("update groups set sealed_name = $2 where id = $1", [g, sealed]);
    const unseen = await unseenAlerts(w.k.db.app, other.handle);
    expect((await groupDetail(d, a, g))?.group.name).toBeNull();
    expect(await renameGroup(d, a, await detailForm(a, g, "group.rename"), g, { name: uniq("Renamed") })).toMatchObject({ kind: "done" });
    await settleAlerts(w.k.db.app);
    expect((await pool().query("select 1 from integrity_alerts where kind = 'group_name' and subject = $1", [g])).rows).toHaveLength(1);
    const listed = (await alertsFor(d as ShellServiceDeps, other)).filter((v) => v.kind === "group_name" && v.subject?.type === "group" && v.subject.group.id === g);
    expect(listed.map((v) => ({ live: v.live, seen: v.seen }))).toEqual([{ live: "cleared", seen: false }]);
    expect(await unseenAlerts(w.k.db.app, other.handle)).toBeGreaterThan(unseen);
  });

  it("a damaged group name does not block a new group with its old name; both are listed, the damaged one as unknown with its short reference", async () => {
    const a = await admin();
    const name = uniq("Ops");
    const old = await make(a, name);
    await pool().query("update groups set sealed_name = decode('00', 'hex') where id = $1", [old]);
    const again = await make(a, name);
    const list = (await listGroups(d, a)).groups;
    expect(list.find((g) => g.id === old)).toMatchObject({ name: null, sameName: false });
    expect(list.find((g) => g.id === old)?.shortRef.length).toBeGreaterThanOrEqual(4);
    expect(list.find((g) => g.id === again)).toMatchObject({ name });
    await vi.waitFor(async () => expect((await pool().query("select 1 from integrity_alerts where kind = 'group_name' and subject = $1", [old])).rows.length).toBeGreaterThan(0));
  });

  it("a dump of both stores after creating a canary group holds no form of its name", async () => {
    const a = await admin();
    const name = `Canary-G-${randomUUID().slice(0, 12)}`;
    await make(a, name);
    const forms = [name, keyForm(name), name.toUpperCase()];
    const needles = [...forms, ...forms.map((f) => createHash("sha256").update(f).digest("hex"))].map((s) => s.toLowerCase());
    for (const url of [w.k.db.cfg.databaseUrl, w.k.db.cfg.keyringDatabaseUrl]) {
      const all = await dumpAll(url);
      for (const n of needles) expect(all.includes(n), n).toBe(false);
    }
  });

  it("a group mapped to a scope is not deleted (`group_in_use`) and offers no delete; unmapped it is deleted with its memberships", async () => {
    const a = await admin();
    const id = await make(a, uniq("Mapped"));
    const deleteToken = await detailForm(a, id, "group.delete");
    const scope = `sc_${randomUUID().replace(/-/g, "").slice(0, 26)}`;
    await pool().query("insert into scopes (id, org_id, kind) values ($1, $2, 'group')", [scope, w.k.keys.currentOrgId]);
    await pool().query("insert into scope_groups (scope_id, group_id) values ($1, $2)", [scope, id]);
    expect((await groupDetail(d, a, id))?.forms["group.delete"]).toBeUndefined();
    const crafted = await issueForm(w.k.db.app, a.pageSessionId, "group.delete", id, {});
    expect(await deleteGroup(d, a, crafted, id)).toEqual({ kind: "refused", reason: "group_in_use" });
    await pool().query("delete from scope_groups where group_id = $1", [id]);
    const m = await w.mkUser(uniq("mem"));
    // The form issued before the member was added is stale: the membership raised the group's generation.
    await addMembers(d, a, await detailForm(a, id, "group.member_add"), id, { handles: [m] });
    expect((await deleteGroup(d, a, deleteToken, id)).kind).toBe("stale");
    expect(await deleteGroup(d, a, await detailForm(a, id, "group.delete"), id)).toEqual({ kind: "done", line: "group_deleted" });
    expect((await pool().query("select 1 from group_members where group_id = $1", [id])).rows).toEqual([]);
  });

  it("adds members and removes one; an account whose record does not open is refused and nothing is added", async () => {
    const a = await admin();
    const id = await make(a, uniq("Team"));
    const m1 = await w.mkUser(uniq("m1"));
    const gone = await w.mkUser(uniq("gone"));
    await pool().query("delete from account_records where person_handle = $1", [gone]);
    expect(await addMembers(d, a, await detailForm(a, id, "group.member_add"), id, { handles: [m1, gone] })).toEqual({ kind: "refused", reason: "not_readable" });
    expect((await groupDetail(d, a, id))?.members).toEqual([]);
    expect(await addMembers(d, a, await detailForm(a, id, "group.member_add"), id, { handles: [m1] })).toEqual({ kind: "done", line: "members_added" });
    const detail = await groupDetail(d, a, id);
    expect(detail?.group.members).toBe(1);
    expect(detail?.members.map((x) => x.handle)).toEqual([m1]);
    expect(await removeMember(d, a, detail?.removeForms[m1] as FormToken, id, m1)).toEqual({ kind: "done", line: "member_removed" });
    expect((await groupDetail(d, a, id))?.members).toEqual([]);
  });

  it("freshness per K2: adding a member and deleting a group need it, removing a member does not", async () => {
    const fresh = await admin();
    const id = await make(fresh, uniq("Fresh"));
    const m = await w.mkUser(uniq("m"));
    await addMembers(d, fresh, await detailForm(fresh, id, "group.member_add"), id, { handles: [m] });
    const notFresh = await admin({ fresh: false });
    // The step-up keeps the search term and the ticked people for the form that comes back (#96).
    const x = await w.mkUser(uniq("x"));
    const kept = { ...d, drafts: new DraftStore(w.clock) };
    const stepped = await addMembers(kept, notFresh, await detailForm(notFresh, id, "group.member_add"), id, { handles: [x], term: "ann" });
    expect(stepped.kind).toBe("stepup");
    expect(kept.drafts.get(notFresh.pageSessionId, stepped.kind === "stepup" ? stepped.draftKey : "", { kind: "group.member_add", objectRef: id })?.input).toEqual({ term: "ann", members: [x] });
    // #110: they come back while the group is as it was, and not once another admin added someone during the step-up.
    const refill = async () =>
      buildAdminServices(kept as unknown as AdminServiceDeps).draft(notFresh, stepped.kind === "stepup" ? stepped.draftKey : ("" as DraftKey), { kind: "group.member_add", objectRef: id, token: await detailForm(notFresh, id, "group.member_add") });
    expect(await refill()).toEqual({ term: "ann", members: [x] });
    await addMembers(d, fresh, await detailForm(fresh, id, "group.member_add"), id, { handles: [await w.mkUser(uniq("y"))] });
    expect(await refill()).toBe("changed");
    expect((await deleteGroup(d, notFresh, await detailForm(notFresh, id, "group.delete"), id)).kind).toBe("stepup");
    const remove = await issueForm(w.k.db.app, notFresh.pageSessionId, "group.member_remove", memberRef(id, m as PersonHandle), {});
    expect(await removeMember(d, notFresh, remove, id, m)).toEqual({ kind: "done", line: "member_removed" });
  });
});
