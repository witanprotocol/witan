// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
// The scopes section (plan Task 10; REQ-ADM-022, 030, 031, REQ-PRIN-032, REQ-WRT-050, REQ-AUTHZ-031 exception 1; #277 item 7; TC-LEAK-085 admin page
// clause, TC-LEAK-025 admin page).
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAccount, CREATE_FORM_REF } from "../../src/admin/accounts-create.js";
import type { AccountServiceDeps } from "../../src/admin/accounts.js";
import type { AdminActor, FormToken, GroupId, ScopeId } from "../../src/admin/api.js";
import { issueForm } from "../../src/admin/forms.js";
import { addMembers, createGroup, groupDetail, NEW_GROUP_REF, removeMember } from "../../src/admin/groups.js";
import { addSteward, createScope, describeScope, listScopes, mapGroup, NEW_SCOPE_REF, pairRef, removeSteward, renameScope, scopeDetail, unmapGroup } from "../../src/admin/scopes.js";
import { settleAlerts } from "../../src/alerts/raise.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { NO_WAIT, startFactorWorld, type FactorWorld } from "../helpers/factors.js";

const uniq = (p: string): string => `${p}${randomUUID().slice(0, 8)}`;

describe("the scopes section", () => {
  let w: FactorWorld;
  let d: AccountServiceDeps;
  let a: AdminActor;

  beforeAll(async () => {
    w = await startFactorWorld();
    await w.boot({ throttle: NO_WAIT });
    d = { pool: w.k.db.app, audit: w.audit.audit, accounts: w.store, ring: w.ring, keys: w.k.keys, clock: w.clock, records: w.store, totpDisabled: (h) => w.guard.totpDisabled(h), sessions: w.sessions };
    a = await admin();
  });
  afterAll(async () => {
    await w?.stop();
  });

  const pool = () => w.k.db.pool;
  async function admin(o: { fresh?: boolean } = {}): Promise<AdminActor> {
    const handle = await w.mkUser(uniq("adm"), { admin: true });
    await w.bindTotp(handle);
    const s = await w.sessions.createPageSession(handle, o.fresh === false ? { factorKind: "totp" } : { factorKind: "totp", secondFactorAt: w.clock.now() });
    return { handle, pageSessionId: s.id } as AdminActor;
  }
  const scope = async (name = uniq("Finance"), group?: { newName: string } | { existing: GroupId }): Promise<ScopeId> => {
    const r = await createScope(d, a, await issueForm(w.k.db.app, a.pageSessionId, "scope.create", NEW_SCOPE_REF, {}), { name, ...(group ? { group } : {}) });
    if (r.kind !== "done" || !r.value) throw new Error(JSON.stringify(r));
    return r.value.id;
  };
  const group = async (): Promise<GroupId> => {
    const r = await createGroup(d, a, await issueForm(w.k.db.app, a.pageSessionId, "group.create", NEW_GROUP_REF, {}), { name: uniq("G") });
    if (r.kind !== "done" || !r.value) throw new Error(JSON.stringify(r));
    return r.value.id;
  };
  const join = async (g: GroupId, h: PersonHandle): Promise<void> => {
    const t = (await groupDetail(d, a, g))?.forms["group.member_add"] as FormToken;
    expect(await addMembers(d, a, t, g, { handles: [h] })).toMatchObject({ kind: "done" });
  };
  const form = async (id: ScopeId, kind: "scope.rename" | "scope.describe" | "scope.map" | "steward.add", actor = a): Promise<FormToken> => {
    const t = (await scopeDetail(d, actor, id))?.forms[kind];
    if (!t) throw new Error(`${kind} is not offered`);
    return t;
  };
  const generation = async (id: string): Promise<number> => Number((await pool().query<{ g: string }>("select generation as g from scopes where id = $1", [id])).rows[0]?.g);

  it("as the app role without an admin action, mapping, steward and scope writes are refused; the private scope insert still works; no delete on scopes", async () => {
    const id = await scope();
    const g = await group();
    const person = (await pool().query<{ id: string }>("select id from persons limit 1")).rows[0]?.id;
    const tries: Array<[string, unknown[]]> = [
      ["insert into scope_groups (scope_id, group_id) values ($1, $2)", [id, g]],
      ["insert into scope_stewards (scope_id, person_id) values ($1, $2)", [id, person]],
      ["update scopes set sealed_name = decode('00', 'hex') where id = $1", [id]],
      ["insert into scopes (id, org_id, kind) values ($1, $2, 'group')", [`sc_${randomUUID().replace(/-/g, "").slice(0, 26)}`, w.k.keys.currentOrgId]],
    ];
    for (const [sql, params] of tries) await expect(w.k.db.app.query(sql, params), sql).rejects.toThrow();
    // A handle with no private scope yet (an account's own is made with it).
    const h = "a".repeat(26);
    const c = await w.k.db.app.connect();
    try {
      await c.query("begin");
      await c.query("select set_config('witan.person', $1, true)", [h]);
      await c.query("insert into scopes (id, org_id, kind, owner_handle) values ($1, $2, 'private', $3)", [`sc_${randomUUID().replace(/-/g, "").slice(0, 26)}`, w.k.keys.currentOrgId, h]);
      await c.query("rollback");
      // On this connection an earlier transaction set `witan.person`, so it now reads as empty: the private scope of an account that an admin action
      // creates is still allowed, and outside an admin action it is refused (account.create on a pooled connection, Task 7).
      const created = `sc_${randomUUID().replace(/-/g, "").slice(0, 26)}`;
      const insert = () => c.query("insert into scopes (id, org_id, kind, owner_handle) values ($1, $2, 'private', $3)", [created, w.k.keys.currentOrgId, "c".repeat(26)]);
      await c.query("begin");
      await expect(insert()).rejects.toThrow();
      await c.query("rollback");
      await c.query("begin");
      await c.query("select set_config('witan.admin_action', '1', true)");
      await insert();
      await c.query("rollback");
    } finally {
      c.release();
    }
    expect((await pool().query("select has_table_privilege('witan_app', 'scopes', 'delete') as d")).rows[0]).toEqual({ d: false });
  });

  it("creates a scope with a new group under one action, renames and describes it; a taken or reserved name is refused", async () => {
    const name = uniq("Legal");
    const id = await scope(name, { newName: uniq("Legal team") });
    const { rows } = await pool().query<{ action: string; action_id: string }>("select action, action_id from audit_records where refs::text like '%' || $1 || '%' order by seq", [id]);
    expect(rows.map((r) => r.action)).toEqual(["scope.create", "scope.map"]);
    const ids = new Set(rows.map((r) => r.action_id));
    expect(ids.size).toBe(1);
    expect((await pool().query("select action from audit_records where action_id = $1 order by seq", [[...ids][0]])).rows.map((r) => r.action)).toEqual(["group.create", "scope.create", "scope.map"]);
    const again = await createScope(d, a, await issueForm(w.k.db.app, a.pageSessionId, "scope.create", NEW_SCOPE_REF, {}), { name: name.toUpperCase() });
    expect(again).toMatchObject({ kind: "invalid", fields: { name: "scope_name_taken" } });
    expect(await renameScope(d, a, await form(id, "scope.rename"), id, { name: "private" })).toMatchObject({ kind: "invalid", fields: { name: "name_reserved" } });
    expect(await renameScope(d, a, await form(id, "scope.rename"), id, { name: `${name} 2` })).toEqual({ kind: "done", line: "scope_saved" });
    expect(await describeScope(d, a, await form(id, "scope.describe"), id, { description: "Contracts\nand advice" })).toEqual({ kind: "done", line: "scope_saved" });
    const detail = await scopeDetail(d, a, id);
    expect(detail).toMatchObject({ scope: { id, name: `${name} 2`, kind: "group" }, description: "Contracts\nand advice" });
  });

  it("steward roles: refused for a non-member, an account awaiting setup and an unreadable account; a member who leaves shows as inactive with the reason", async () => {
    const g = await group();
    const id = await scope(uniq("Ops"), { existing: g });
    const outsider = await w.mkUser(uniq("out"));
    expect(await addSteward(d, a, await form(id, "steward.add"), id, outsider)).toEqual({ kind: "refused", reason: "steward_not_member" });
    const made = await createAccount(d, a, await issueForm(w.k.db.app, a.pageSessionId, "account.create", CREATE_FORM_REF, {}), { name: uniq("Nina"), groups: [g] });
    const nina = made.kind === "done" && made.value ? made.value.handle : ("" as PersonHandle);
    expect(await addSteward(d, a, await form(id, "steward.add"), id, nina)).toEqual({ kind: "refused", reason: "role_before_setup" });
    const gone = await w.mkUser(uniq("gone"));
    await join(g, gone);
    await pool().query("delete from account_records where person_handle = $1", [gone]);
    expect(await addSteward(d, a, await form(id, "steward.add"), id, gone)).toEqual({ kind: "refused", reason: "not_readable" });
    const s = await w.mkUser(uniq("stew"));
    await join(g, s);
    const before = await generation(id);
    expect(await addSteward(d, a, await form(id, "steward.add"), id, s)).toEqual({ kind: "done", line: "steward_added" });
    expect(await generation(id)).toBeGreaterThan(before);
    expect((await scopeDetail(d, a, id))?.stewards).toEqual([{ account: expect.objectContaining({ handle: s }) }]);
    const removeForm = (await groupDetail(d, a, g))?.removeForms[s] as FormToken;
    await removeMember(d, a, removeForm, g, s);
    const after = await scopeDetail(d, a, id);
    expect(after?.stewards).toEqual([{ account: expect.objectContaining({ handle: s }), inactive: "not_member" }]);
    const removing = await generation(id);
    expect(await removeSteward(d, a, after?.stewardRemoveForms[s] as FormToken, id, s)).toEqual({ kind: "done", line: "steward_removed" });
    expect(await generation(id)).toBeGreaterThan(removing);
  });

  it("maps and unmaps a group, each raising the scope's generation; the read model holds no version, title, label or item ID", async () => {
    const id = await scope();
    const g = await group();
    const g0 = await generation(id);
    expect(await mapGroup(d, a, await form(id, "scope.map"), id, g)).toEqual({ kind: "done", line: "group_mapped" });
    const g1 = await generation(id);
    expect(g1).toBeGreaterThan(g0);
    const detail = await scopeDetail(d, a, id);
    expect(detail?.groups.map((x) => x.id)).toEqual([g]);
    const json = JSON.stringify(await listScopes(d, a));
    for (const word of ["iv_", "it_", "title", "label", "version"]) expect(json).not.toContain(word);
    expect(await unmapGroup(d, a, detail?.unmapForms[g] as FormToken, id, g)).toEqual({ kind: "done", line: "group_unmapped" });
    expect(await generation(id)).toBeGreaterThan(g1);
  });

  // Rex (REQ-SEC-049): the map form is bound to the membership of the groups it showed; a group whose members changed since, or that it did not show,
  // is refused as stale and nothing is mapped.
  it("a map form from before a member joined the chosen group, or that did not show the group, is stale and maps nothing", async () => {
    const id = await scope();
    const g = await group();
    const token = await form(id, "scope.map");
    await join(g, await w.mkUser(uniq("late")));
    expect(await mapGroup(d, a, token, id, g)).toMatchObject({ kind: "stale" });
    const unseen = await form(id, "scope.map");
    const newer = await group();
    expect(await mapGroup(d, a, unseen, id, newer)).toMatchObject({ kind: "stale" });
    expect((await scopeDetail(d, a, id))?.groups).toEqual([]);
    expect(await mapGroup(d, a, await form(id, "scope.map"), id, g)).toEqual({ kind: "done", line: "group_mapped" });
  });

  // Cass on Quinn Q10: a scope name that fails to open on the admin page is stored as an alert, so renaming the scope there leaves the record.
  it("a tampered scope name seen on the admin page is a stored alert that a rename does not remove", async () => {
    const donor = await scope();
    const id = await scope();
    const sealed = (await pool().query<{ s: Buffer }>("select sealed_name as s from scopes where id = $1", [donor])).rows[0]?.s;
    await pool().query("update scopes set sealed_name = $2 where id = $1", [id, sealed]);
    const before = Number((await pool().query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'scope_name'")).rows[0]?.n);
    expect((await scopeDetail(d, a, id))?.scope.name).toBeNull();
    expect(await renameScope(d, a, await form(id, "scope.rename"), id, { name: uniq("Renamed") })).toMatchObject({ kind: "done" });
    await settleAlerts(w.k.db.app);
    const after = Number((await pool().query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'scope_name'")).rows[0]?.n);
    expect(after).toBeGreaterThan(before);
  });

  // Rex round 2: the groups the map form offers, with their member counts, and the generations it binds come from one read. A member who joins
  // while the page is built either shows in the count and the form accepts it, or shows in neither and the form is stale.
  it("the map choices and the generations the map form binds come from one read", async () => {
    const id = await scope();
    const mapped = await group();
    expect(await mapGroup(d, a, await form(id, "scope.map"), id, mapped)).toMatchObject({ kind: "done" });
    const g = await group();
    const late = await w.mkUser(uniq("late"));
    let joined = false;
    const join1 = async (sql: string) => {
      if (joined || !/\bfrom groups\b/.test(sql)) return;
      joined = true;
      await pool().query("insert into group_members (group_id, person_id) select $1::uuid, id from persons where person_handle = $2", [g, late]);
    };
    type Q = (sql: string, ...rest: unknown[]) => Promise<unknown>;
    const spy = <T extends { query: Q }>(x: T): T =>
      new Proxy(x, {
        get: (t, p, r) =>
          p === "query"
            ? async (sql: string, ...rest: unknown[]) => {
                const out = await t.query(sql, ...rest);
                if (typeof sql === "string") await join1(sql);
                return out;
              }
            : p === "connect"
              ? async () => spy(await (t as unknown as { connect(): Promise<{ query: Q }> }).connect())
              : (Reflect.get(t, p, r) as unknown),
      });
    const detail = await scopeDetail({ ...d, pool: spy(d.pool as unknown as { query: Q }) as unknown as typeof d.pool }, a, id);
    expect(joined).toBe(true);
    expect(detail?.mapChoices.map((c) => c.id)).toContain(g);
    expect(detail?.mapChoices.map((c) => c.id)).not.toContain(mapped);
    const shown = detail?.mapChoices.find((c) => c.id === g)?.members;
    const answer = await mapGroup(d, a, detail?.forms["scope.map"] as FormToken, id, g);
    expect(answer).toMatchObject(shown === 1 ? { kind: "done" } : { kind: "stale" });
    // A fresh page shows the member and maps the group.
    if (shown !== 1) {
      const again = await scopeDetail(d, a, id);
      expect(again?.mapChoices.find((c) => c.id === g)?.members).toBe(1);
      expect(await mapGroup(d, a, again?.forms["scope.map"] as FormToken, id, g)).toMatchObject({ kind: "done" });
    }
  });

  // #290 (2), Kai M2 (REQ-SEC-049): unmap and steward remove are bound to the scope's generation; a form from before another change is stale.
  it("an unmap or steward remove form from before another change of the scope is stale and changes nothing", async () => {
    const g = await group();
    const id = await scope(uniq("Bound"), { existing: g });
    const s = await w.mkUser(uniq("stew"));
    await join(g, s);
    expect(await addSteward(d, a, await form(id, "steward.add"), id, s)).toMatchObject({ kind: "done" });
    const before = await scopeDetail(d, a, id);
    expect(await renameScope(d, a, await form(id, "scope.rename"), id, { name: uniq("Renamed") })).toMatchObject({ kind: "done" });
    expect(await unmapGroup(d, a, before?.unmapForms[g] as FormToken, id, g)).toMatchObject({ kind: "stale" });
    expect(await removeSteward(d, a, before?.stewardRemoveForms[s] as FormToken, id, s)).toMatchObject({ kind: "stale" });
    // Kai N3: a form whose bound holds no scope generation at all (issued by an earlier build) is stale too: fail closed.
    expect(await unmapGroup(d, a, await issueForm(w.k.db.app, a.pageSessionId, "scope.unmap", pairRef(id, g), {}), id, g)).toMatchObject({ kind: "stale" });
    expect(await removeSteward(d, a, await issueForm(w.k.db.app, a.pageSessionId, "steward.remove", pairRef(id, s), {}), id, s)).toMatchObject({ kind: "stale" });
    const after = await scopeDetail(d, a, id);
    expect(after?.groups.map((x) => x.id)).toEqual([g]);
    expect(after?.stewards.map((x) => x.account.handle)).toEqual([s]);
    expect(await removeSteward(d, a, after?.stewardRemoveForms[s] as FormToken, id, s)).toMatchObject({ kind: "done" });
  });

  it("a scope with no effective steward shows its pending count, without the versions that wait on a declassification", async () => {
    const id = await scope();
    const writer = await w.mkUser(uniq("writer"));
    const priv = (await pool().query<{ id: string }>("select id from scopes where owner_handle = $1", [writer])).rows[0]?.id as string;
    for (const v of ["iv_pend_a", "iv_pend_b"]) {
      await pool().query(
        `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, target_scope_id, target_scope_kind, writer_handle, agent_written, trust_level, version_number, dek_id, body)
         values ($1, $2, $3, $4, 'private', 'pending', $5, 'group', $6, false, 'unreviewed', null, $7, '\\x00')`,
        [v, `it_${v}`, w.k.keys.currentOrgId, priv, id, writer, `dk_${v}`],
      );
      await pool().query("insert into proposals (version_id, writer_handle, target_scope_id) values ($1, $2, $3)", [v, writer, id]);
    }
    await pool().query("insert into declassifications (proposal_version_id, recorded_scope_id, state) values ('iv_pend_b', $1, 'required')", [priv]);
    const summary = (await listScopes(d, a)).scopes.find((s) => s.scope.id === id);
    expect(summary).toMatchObject({ stewards: [], pendingWithoutSteward: 1 });
    expect((await listScopes(d, a)).scopes.find((s) => s.scope.kind === "org")).not.toHaveProperty("pendingWithoutSteward");
  });

  it("freshness per K2: unmapping does not need it; adding and removing a steward do, also for the actor's own account", async () => {
    const g = await group();
    const id = await scope(uniq("Fresh"), { existing: g });
    const notFresh = await admin({ fresh: false });
    await join(g, notFresh.handle);
    expect((await addSteward(d, notFresh, await form(id, "steward.add", notFresh), id, notFresh.handle)).kind).toBe("stepup");
    expect(await addSteward(d, a, await form(id, "steward.add"), id, notFresh.handle)).toMatchObject({ kind: "done" });
    const page = await scopeDetail(d, notFresh, id);
    expect((await removeSteward(d, notFresh, page?.stewardRemoveForms[notFresh.handle] as FormToken, id, notFresh.handle)).kind).toBe("stepup");
    expect(await unmapGroup(d, notFresh, page?.unmapForms[g] as FormToken, id, g)).toEqual({ kind: "done", line: "group_unmapped" });
  });
});
