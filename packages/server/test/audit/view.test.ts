// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { pageActor, systemActor } from "../../src/audit/actor.js";
import { MAX_REFS_PER_RECORD } from "../../src/audit/append.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import { actions, localOperatorActor } from "../../src/audit/index.js";
import { ensurePrivateScope } from "../../src/items/store.js";
import { adminViewerFor, AUDIT_GROUP_ACTIONS, auditEntriesFor, AuditViewUnavailable, type AdminViewer, type AuditViewDeps, type AuditViewFilters, type ViewEntry } from "../../src/audit/view.js";
import { ACTIONS, type AuditEntry } from "../../src/audit/vocabulary.js";
import type { Directory, PersonHandle } from "../../src/directory/types.js";
import { ID_PREFIXES, mintId } from "../../src/ids.js";
import { InvalidCursor } from "../../src/search/cursor.js";
import { startAuditForTest, type AuditHarness } from "../helpers/audit.js";
import { makeWorld, type World } from "../helpers/authz.js";
import { startKeyed, type Keyed } from "../helpers/keys.js";
import { createTestAccount } from "../helpers/accounts.js";

const SRC = join(__dirname, "..", "..", "src");

describe("the audit view data layer (REQ-AUD-051, REQ-AUTHZ-021, 030, 031 exception 3): no hidden ID, number or count", () => {
  let k: Keyed;
  let h: AuditHarness;
  let w: World;
  let deps: AuditViewDeps;
  let dave: AdminViewer; // an admin who is a member of no group: SA1's scope is hidden to him
  let finGroup: string;
  let alicePriv: string;
  let bobPriv: string;

  const actor = (handle: string) => pageActor({ handle: handle as PersonHandle, kind: "full" });
  const tick = async (minutes = 1) => {
    k.clock.advanceMinutes(minutes);
    await k.keys.tick();
  };

  async function makePerson(username: string, opts: { admin?: boolean; groups?: string[]; status?: string } = {}): Promise<string> {
    const handle = await createTestAccount({ pool: k.db.pool, ring: k.ring, keys: k.keys, clock: k.clock }, { name: username, isAdmin: opts.admin ?? false, status: (opts.status as "active" | "disabled" | undefined) ?? "active" });
    const id = (await k.db.pool.query<{ id: string }>("select id from persons where person_handle = $1", [handle])).rows[0]?.id;
    for (const g of opts.groups ?? []) await k.db.pool.query("insert into group_members (group_id, person_id) values ($1, $2)", [g, id]);
    return handle;
  }

  /** Inserts version rows with owner credentials; only the plaintext metadata matters to the view. */
  async function versions(n: number, o: { scopeId: string; scopeKind: "private" | "group" | "org"; status: "private" | "published" | "withheld" | "erased"; writer: string }): Promise<string[]> {
    const ids = Array.from({ length: n }, () => mintId(ID_PREFIXES.version));
    const shared = o.scopeKind !== "private";
    if (o.status === "erased") {
      await k.db.pool.query(
        `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, erased_at, erase_action_id)
         select v, 'item_' || v, $2, $3, $4, 'erased', $5, now(), 'act_seeded' from unnest($1::text[]) as t(v)`,
        [ids, w.orgId, o.scopeId, o.scopeKind, o.writer],
      );
      return ids;
    }
    await k.db.pool.query(
      `insert into item_versions (id, item_id, org_id, scope_id, scope_kind, status, writer_handle, agent_written, trust_level, version_number, dek_id, body)
       select v, 'item_' || v, $2, $3, $4, $5, $6, false, $7, $8, 'dek_' || v, '\\x00'::bytea from unnest($1::text[]) as t(v)`,
      [ids, w.orgId, o.scopeId, o.scopeKind, o.status, o.writer, shared ? "reviewed" : "unreviewed", o.status === "published" ? 1 : null],
    );
    return ids;
  }

  const refsOf = (type: "version" | "scope", ids: string[], role: string) => ids.map((id) => ({ type, id, role }));
  const append = async (entries: AuditEntry | readonly AuditEntry[]): Promise<void> => {
    await withAuditedTx(h.audit, k.db.app, async (_c, tx) => {
      await tx.append(entries);
    });
  };

  const SESSION = "ps-view-test";
  const pageOf = (viewer: AdminViewer, o: { limit?: number; cursor?: string; filters?: AuditViewFilters; sessionId?: string } = {}) =>
    auditEntriesFor(deps, viewer, { sessionId: o.sessionId ?? SESSION, ...(o.limit ? { limit: o.limit } : {}), ...(o.cursor ? { cursor: o.cursor } : {}), ...(o.filters ? { filters: o.filters } : {}) });
  /** Every entry the viewer is shown, page by page, newest first. */
  async function viewAll(viewer: AdminViewer, limit = 100, filters?: AuditViewFilters): Promise<ViewEntry[]> {
    const out: ViewEntry[] = [];
    let cursor: string | undefined;
    for (let i = 0; i < 500; i++) {
      const page = await pageOf(viewer, { limit, ...(cursor ? { cursor } : {}), ...(filters ? { filters } : {}) });
      out.push(...page.entries);
      if (!page.older) return out;
      cursor = page.older;
    }
    throw new Error("too many pages");
  }
  const byId = (entries: ViewEntry[], actionId: string): ViewEntry => {
    const e = entries.find((x) => x.actionId === actionId);
    if (!e) throw new Error(`entry ${actionId} not shown`);
    return e;
  };
  /** An entry with what differs between deployments replaced: time, action_id and the IDs of readable versions. */
  const normalRefs = (refs: ViewEntry["refs"]) => refs.map((r) => (r.type === "version" ? { ...r, id: "V" } : r));
  const normal = (e: ViewEntry) => ({ ...e, time: "T", actionId: "A", refs: normalRefs(e.refs), actions: e.actions.map((a) => ({ ...a, refs: normalRefs(a.refs) })) });

  beforeAll(async () => {
    k = await startKeyed();
    h = await startAuditForTest(k);
    w = await makeWorld(k.db.pool);
    finGroup = (await k.db.pool.query<{ id: string }>("select id from groups where id = md5('G-fin')::uuid")).rows[0]!.id;
    alicePriv = w.scopes.priv.alice;
    bobPriv = w.scopes.priv.bob;
    deps = { pool: k.db.app, directory: w.directory, keys: k.keys, clock: k.clock };
    const daveHandle = await makePerson("dave", { admin: true });
    dave = (await adminViewerFor(deps, { handle: daveHandle as PersonHandle, kind: "full" }))!;
  });
  afterAll(async () => {
    await h.stop();
    await k.stop();
  });

  /** One deployment of TC-AUD-006: the same story with different numbers of versions. Returns the action IDs and every ID dave must never be shown. */
  async function deployment(n: { delA: number; delB: number; rollback: number; erase: number }) {
    const hidden: string[] = [alicePriv, bobPriv, w.scopes.fin];
    const ids = { delA: h.audit.newActionId(), delB: h.audit.newActionId(), restore: h.audit.newActionId(), rollback: h.audit.newActionId(), erase: h.audit.newActionId() };

    // alice deletes private notes in two `brain_delete` sessions.
    for (const [key, count] of [["delA", n.delA], ["delB", n.delB]] as const) {
      const vs = await versions(count, { scopeId: alicePriv, scopeKind: "private", status: "erased", writer: w.alice });
      hidden.push(...vs);
      await tick();
      await append({ actionId: ids[key], action: "version.delete", actor: actor(w.alice), refs: [...refsOf("version", vs, "deleted"), ...refsOf("scope", [alicePriv], "")], counts: { withheld: count } });
    }
    // A steward of SA1's scope restores a withheld version there (dave is not a member).
    const [restored] = await versions(1, { scopeId: w.scopes.fin, scopeKind: "group", status: "withheld", writer: w.carol });
    hidden.push(restored!);
    await tick();
    await append({ actionId: ids.restore, action: "version.restore", actor: actor(w.carol), refs: [...refsOf("version", [restored!], "restored"), ...refsOf("scope", [w.scopes.fin], "")], attrs: { status: "published" } });
    // Another admin rolls back alice's agent across all scopes; the set names versions dave cannot read (the second deployment names more than one record holds).
    const rolled = await versions(n.rollback, { scopeId: w.scopes.fin, scopeKind: "group", status: "withheld", writer: w.alice });
    hidden.push(...rolled);
    await tick();
    await append({
      actionId: ids.rollback,
      action: "version.rollback",
      actor: actor(w.carol),
      refs: [{ type: "agent", id: "ag-alice", role: "selector" }, ...refsOf("scope", [w.scopes.fin, alicePriv, w.scopes.org], ""), ...refsOf("version", rolled, "withheld")],
      attrs: { mode: "withhold" },
      counts: { withheld: n.rollback },
    });
    // A user other than dave is erased with private versions.
    const erased = await versions(n.erase, { scopeId: bobPriv, scopeKind: "private", status: "erased", writer: w.bob });
    hidden.push(...erased);
    await tick();
    await append({
      actionId: ids.erase,
      action: "person.erase",
      actor: actor(w.carol),
      refs: [{ type: "person", id: w.bob, role: "subject" }, ...refsOf("version", erased, "deleted")],
      counts: { versions_to_delete: n.erase, withheld: 0 },
    });
    return { ids, hidden };
  }

  it("TC-AUD-006: two deployments with different numbers of versions render identically to dave, and show no hidden ID, number or count", async () => {
    expect(600).toBeGreaterThan(MAX_REFS_PER_RECORD); // the second deployment's rollback is split over several records
    const d1 = await deployment({ delA: 2, delB: 1, rollback: 3, erase: 3 });
    const d2 = await deployment({ delA: 1, delB: 5, rollback: 600, erase: 7 });
    const entries = await viewAll(dave);
    for (const key of ["delA", "delB", "restore", "rollback", "erase"] as const) {
      const a = byId(entries, d1.ids[key]);
      const b = byId(entries, d2.ids[key]);
      expect(normal(b), key).toEqual(normal(a));
      expect(a.hasHidden, key).toBe(true);
      expect(a.counts, `${key}: no counts on an entry that names a hidden item`).toBeUndefined();
    }
    const shown = JSON.stringify([d1, d2].flatMap((d) => Object.values(d.ids).map((id) => byId(entries, id))));
    for (const id of [...d1.hidden, ...d2.hidden]) expect(shown).not.toContain(id);
    expect(shown).not.toMatch(/"seq"|"withheld"|"erased"|"returned"|versions_to_delete/);
    // What dave does see: who, what, when, and the references he may read.
    expect(byId(entries, d1.ids.delA)).toMatchObject({ actions: [{ action: "version.delete", actorKind: "person", actor: w.alice }], refs: [], hasHidden: true });
    expect(byId(entries, d1.ids.restore).actions[0]?.attrs).toEqual({}); // the `status` of a restore is not shown
    expect(byId(entries, d1.ids.rollback).refs).toEqual([
      { type: "agent", id: "ag-alice", role: "selector" },
      { type: "scope", id: w.scopes.org, role: "" },
    ]);
    expect(byId(entries, d1.ids.erase).refs).toEqual([{ type: "person", id: w.bob, role: "subject" }]);
  });

  it("an entry is all the records with one action_id: its time is the first record's, whatever the number of records and whenever the later ones came", async () => {
    const id = h.audit.newActionId();
    const vs = await versions(2, { scopeId: w.scopes.org, scopeKind: "org", status: "published", writer: w.alice });
    await tick();
    const first = k.clock.now().toISOString();
    await append({ actionId: id, action: "version.delete", actor: actor(w.alice), refs: [...refsOf("version", [vs[0]!], "deleted"), ...refsOf("scope", [w.scopes.org], "")] });
    await tick(30);
    await append({ actionId: id, action: "version.delete", actor: actor(w.alice), refs: [...refsOf("version", [vs[1]!], "deleted"), ...refsOf("scope", [w.scopes.org], "")] });
    const e = byId(await viewAll(dave), id);
    expect(e.time).toBe(first);
    expect(e.actions).toHaveLength(1); // two records of one action are one action
    expect(e.refs.filter((r) => r.type === "version").map((r) => r.id)).toEqual(vs); // both readable, shown once each, in order of appearance
    expect(e.refs.filter((r) => r.type === "scope")).toHaveLength(1); // the scope named by both records is shown once
    expect(e.hasHidden).toBe(false);
  });

  it("a reject that causes one versus three version.system_reject records in scopes dave cannot read renders identically", async () => {
    const render = async (rejects: number) => {
      const id = h.audit.newActionId();
      const vs = await versions(rejects, { scopeId: w.scopes.fin, scopeKind: "group", status: "withheld", writer: w.alice });
      await tick();
      await append([
        { actionId: id, action: "version.rollback", actor: actor(w.carol), refs: [{ type: "agent", id: "ag-x", role: "selector" }, ...refsOf("scope", [w.scopes.fin], "")], attrs: { mode: "withhold" } },
        ...vs.map((v): AuditEntry => ({ actionId: id, action: "version.system_reject", actor: systemActor(), refs: [...refsOf("version", [v], "returned"), ...refsOf("scope", [w.scopes.fin], "target")], attrs: { cause: "rollback" } })),
      ]);
      return byId(await viewAll(dave), id);
    };
    const one = await render(1);
    const three = await render(3);
    expect(normal(three)).toEqual(normal(one));
    expect(one.actions.map((a) => a.action)).toEqual(["version.rollback", "version.system_reject"]); // each action once, in order of first appearance
    expect(one.hasHidden).toBe(true);
  });

  it.each([
    ["version.reject", "target"],
    ["version.declassify_reject", "source"],
    ["version.delete", ""],
  ] as const)("%s: the line that the server returned notes is there only for the writer of one, with no sign of the others (owner rulings #410, #418)", async (action, role) => {
    const wren = await makePerson(`wren-${role || "delete"}`, { admin: true });
    const viewer = (await adminViewerFor(deps, { handle: wren as PersonHandle, kind: "full" }))!;
    const wrenPriv = await ensurePrivateScope(k.db.pool, w.orgId, wren);
    const [rejected] = await versions(1, { scopeId: alicePriv, scopeKind: "private", status: "private", writer: w.alice });
    const reject = async (dependants: Array<{ scopeId: string; writer: string }>) => {
      const id = h.audit.newActionId();
      const returned: string[] = [];
      for (const d of dependants) returned.push(...(await versions(1, { ...d, scopeKind: "private", status: "private" })));
      await tick();
      await append([
        { actionId: id, action, actor: actor(w.carol), refs: [...refsOf("version", [rejected!], role === "" ? "deleted" : "returned"), ...refsOf("scope", [w.scopes.fin], role)] },
        ...returned.map((v): AuditEntry => ({ actionId: id, action: "version.system_reject", actor: systemActor(), refs: [...refsOf("version", [v], "returned"), ...refsOf("scope", [w.scopes.org], "target")], attrs: { cause: "source_removed" } })),
      ]);
      return { id, returned };
    };
    const alices = { scopeId: alicePriv, writer: w.alice };
    const none = await reject([]);
    const one = await reject([alices]);
    const mixed = await reject([alices, { scopeId: wrenPriv, writer: wren }]);
    const seen = await viewAll(dave);
    for (const other of [one, mixed]) expect(normal(byId(seen, other.id))).toEqual(normal(byId(seen, none.id)));
    // A returned note that was proposed again and published tells its readers nothing either: only its writer reads the line.
    const back = await reject([alices]);
    await k.db.pool.query("update item_versions set status = 'published', scope_id = $2, scope_kind = 'org', version_number = 1, trust_level = 'reviewed' where id = $1", [back.returned[0], w.scopes.org]);
    expect(normal(byId(await viewAll(dave), back.id))).toEqual(normal(byId(seen, none.id)));
    // The writer of a returned note reads of that one, and of no other: the entry is the same as one where theirs was the only one.
    const only = await reject([{ scopeId: wrenPriv, writer: wren }]);
    const own = await viewAll(viewer);
    expect(byId(own, mixed.id).actions.map((a) => a.action)).toEqual([action, "version.system_reject"]);
    expect(byId(own, mixed.id).actions[1]?.refs.map((r) => r.id)).toContain(mixed.returned[1]);
    expect(JSON.stringify(byId(own, mixed.id))).not.toContain(mixed.returned[0]);
    expect(normal(byId(own, mixed.id))).toEqual(normal(byId(own, only.id)));
  });

  it("the notes that a delete hid are told only to an admin who may read the place of one, with the marker, and never how many (owner rulings #410, #418)", async () => {
    const carol = (await adminViewerFor(deps, { handle: (await makePerson("fin-admin", { admin: true, groups: [finGroup] })) as PersonHandle, kind: "full" }))!;
    const erase = async (hid: Array<"fin" | "org">) => {
      const id = h.audit.newActionId();
      const [gone] = await versions(1, { scopeId: w.scopes.org, scopeKind: "org", status: "published", writer: w.alice });
      const hidden: string[] = [];
      for (const s of hid) hidden.push(...(await versions(1, { scopeId: w.scopes[s], scopeKind: s === "org" ? "org" : "group", status: "withheld", writer: w.alice })));
      await tick();
      await append([
        { actionId: id, action: "version.delete", actor: actor(w.alice), refs: [...refsOf("version", [gone!], "deleted"), ...refsOf("scope", [w.scopes.org], "")], counts: { withheld: hid.length } },
        // As the server splits many references: a later record, which may name only notes that the viewer cannot place.
        ...hidden.map((v): AuditEntry => ({ actionId: id, action: "version.withhold", actor: systemActor(), refs: refsOf("version", [v], "withheld") })),
      ]);
      return { id, hidden };
    };
    const [none, finance, mixed] = [await erase([]), await erase(["fin"]), await erase(["fin", "fin", "org"])];
    const [seen, hers] = [await viewAll(dave), await viewAll(carol)];
    expect(byId(seen, none.id)).toMatchObject({ actions: [{ action: "version.delete" }], hasHidden: false });
    expect(normal(byId(seen, finance.id))).toEqual(normal(byId(seen, none.id)));
    for (const e of [byId(seen, mixed.id), byId(hers, finance.id), byId(hers, mixed.id)]) {
      expect(e.actions.map((a) => a.action)).toEqual(["version.delete", "version.withhold"]);
      expect(e.hasHidden).toBe(true);
    }
    const shown = JSON.stringify([none, finance, mixed].flatMap((d) => [byId(seen, d.id), byId(hers, d.id)]));
    for (const id of [...finance.hidden, ...mixed.hidden]) expect(shown).not.toContain(id);
    expect(shown).not.toContain("counts");
  });

  it("an entry whose every reference is readable shows its counts summed per key (without versions_to_delete) and the status of a restore", async () => {
    const vs = await versions(3, { scopeId: w.scopes.org, scopeKind: "org", status: "published", writer: w.alice });
    const rollback = h.audit.newActionId();
    await tick();
    await append({ actionId: rollback, action: "version.rollback", actor: actor(w.alice), refs: [{ type: "agent", id: "ag-y", role: "selector" }, ...refsOf("scope", [w.scopes.org], ""), ...refsOf("version", [vs[0]!], "withheld")], attrs: { mode: "withhold" }, counts: { withheld: 2, returned: 1 } });
    await tick();
    await append({ actionId: rollback, action: "version.rollback", actor: actor(w.alice), refs: [{ type: "agent", id: "ag-y", role: "selector" }, ...refsOf("scope", [w.scopes.org], ""), ...refsOf("version", [vs[1]!], "withheld")], attrs: { mode: "withhold" }, counts: { withheld: 3 } });
    const erase = h.audit.newActionId();
    await append({ actionId: erase, action: "person.erase", actor: actor(w.carol), refs: [{ type: "person", id: w.bob, role: "subject" }, ...refsOf("version", [vs[2]!], "deleted")], counts: { versions_to_delete: 3, withheld: 1 } });
    const restore = h.audit.newActionId();
    await append({ actionId: restore, action: "version.restore", actor: actor(w.carol), refs: [...refsOf("version", [vs[2]!], "restored"), ...refsOf("scope", [w.scopes.org], "")], attrs: { status: "published" } });
    const entries = await viewAll(dave);
    expect(byId(entries, rollback)).toMatchObject({ hasHidden: false, counts: { withheld: 5, returned: 1 } });
    expect(byId(entries, erase)).toMatchObject({ hasHidden: false, counts: { withheld: 1 } });
    expect(byId(entries, erase).counts).not.toHaveProperty("versions_to_delete");
    expect(byId(entries, restore).actions[0]?.attrs).toEqual({ status: ["published"] });
  });

  it("access is evaluated when the page is rendered: a member removed from the group no longer sees the references, a member added later does", async () => {
    const frank = await makePerson("frank", { admin: true, groups: [finGroup] });
    const viewer = (await adminViewerFor(deps, { handle: frank as PersonHandle, kind: "full" }))!;
    const [v] = await versions(1, { scopeId: w.scopes.fin, scopeKind: "group", status: "published", writer: w.alice });
    const id = h.audit.newActionId();
    await tick();
    await append({ actionId: id, action: "version.delete", actor: actor(w.alice), refs: [...refsOf("version", [v!], "deleted"), ...refsOf("scope", [w.scopes.fin], "")] });
    const ids = (e: ViewEntry) => e.refs.map((r) => r.id).sort();
    const before = byId(await viewAll(viewer), id);
    expect(before).toMatchObject({ hasHidden: false });
    expect(ids(before)).toEqual([v, w.scopes.fin].sort());
    await k.db.pool.query("delete from group_members where person_id = (select id from persons where person_handle = $1)", [frank]);
    const after = byId(await viewAll(viewer), id);
    expect(after).toMatchObject({ hasHidden: true, refs: [] });
    const erin = await makePerson("erin", { admin: true, groups: [finGroup] });
    const later = (await adminViewerFor(deps, { handle: erin as PersonHandle, kind: "full" }))!;
    const seen = byId(await viewAll(later), id);
    expect(seen.hasHidden).toBe(false);
    expect(ids(seen)).toEqual([v, w.scopes.fin].sort());
  });

  it("only admins: a non-admin and a disabled admin get no viewer; an admin demoted or disabled between two pages gets nothing on the second", async () => {
    expect(await adminViewerFor(deps, { handle: w.alice as PersonHandle, kind: "full" })).toBeNull();
    const disabled = await makePerson("gina", { admin: true, status: "disabled" });
    expect(await adminViewerFor(deps, { handle: disabled as PersonHandle, kind: "full" })).toBeNull();
    // The session type of a recovery session is not accepted by the constructor at all (a type error), so it can never reach the check.
    // @ts-expect-error a recovery session is not a full page session
    void adminViewerFor(deps, { handle: w.alice as PersonHandle, kind: "recovery" }).catch(() => undefined);

    const hal = await makePerson("hal", { admin: true });
    const viewer = (await adminViewerFor(deps, { handle: hal as PersonHandle, kind: "full" }))!;
    const first = await pageOf(viewer, { limit: 1 });
    expect(first.entries).toHaveLength(1);
    expect(first.older).toBeDefined();
    await k.db.pool.query("update users set is_admin = false where person_id = (select id from persons where person_handle = $1)", [hal]);
    expect(await pageOf(viewer, { limit: 1, cursor: first.older! })).toEqual({ entries: [] });
    await k.db.pool.query("update users set is_admin = true, status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [hal]);
    expect(await pageOf(viewer, { limit: 1 })).toEqual({ entries: [] });
  });

  it("paging is by entry, newest first by the time of the first record then action_id; a boundary does not depend on how many records an entry has", async () => {
    const mk = async (records: number) => {
      const id = h.audit.newActionId();
      for (let i = 0; i < records; i++) {
        const [v] = await versions(1, { scopeId: w.scopes.org, scopeKind: "org", status: "published", writer: w.alice });
        await append({ actionId: id, action: "version.delete", actor: actor(w.alice), refs: [...refsOf("version", [v!], "deleted"), ...refsOf("scope", [w.scopes.org], "")] });
      }
      return id;
    };
    await tick();
    const ids = [await mk(1), await mk(3), await mk(2)]; // the same clock instant: the tie is broken by action_id
    const all = await viewAll(dave, 100);
    const sorted = [...all].sort((a, b) => (a.time < b.time ? 1 : a.time > b.time ? -1 : a.actionId < b.actionId ? 1 : -1));
    expect(all.map((e) => e.actionId)).toEqual(sorted.map((e) => e.actionId));
    expect(new Set(all.map((e) => e.actionId)).size).toBe(all.length); // no entry twice
    const single = (await viewAll(dave, 1)).map((e) => e.actionId);
    expect(single).toEqual(all.map((e) => e.actionId)); // one entry per page gives the same entries in the same order
    for (const id of ids) expect(single.filter((x) => x === id)).toHaveLength(1);
    expect((await pageOf(dave, { limit: 2 })).entries).toHaveLength(2);
    // Walking back from the second page gives the first page again, in the same order.
    const p1 = await pageOf(dave, { limit: 2 });
    const p2 = await pageOf(dave, { limit: 2, cursor: p1.older! });
    expect(p1.newer).toBeUndefined();
    expect(p2.newer).toBeDefined();
    expect((await pageOf(dave, { limit: 2, cursor: p2.newer! })).entries.map((e) => e.actionId)).toEqual(p1.entries.map((e) => e.actionId));
  });

  it("the cursor is the sealed page cursor, bound to the viewer, the page session and the filters, holds no seq, and expires (REQ-AUD-051 item 1)", async () => {
    const filters: AuditViewFilters = { group: "versions" };
    const page = await pageOf(dave, { limit: 1, filters });
    const token = page.older!;
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    const plain = Buffer.from(token, "base64url").toString("latin1");
    expect(plain).not.toContain(page.entries[0]!.actionId);
    expect(plain).not.toContain(page.entries[0]!.time);
    expect((await pageOf(dave, { limit: 1, filters, cursor: token })).entries).toHaveLength(1);
    const other = (await adminViewerFor(deps, { handle: (await makePerson("ivy", { admin: true })) as PersonHandle, kind: "full" }))!;
    const flipped = Buffer.from(token, "base64url");
    flipped[flipped.length - 1] = (flipped[flipped.length - 1] ?? 0) ^ 1;
    // Another viewer, another page session, other filters, no filters, a flipped byte and nonsense are all the same refusal.
    for (const attempt of [
      () => pageOf(other, { limit: 1, filters, cursor: token }),
      () => pageOf(dave, { limit: 1, filters, cursor: token, sessionId: "ps-other" }),
      () => pageOf(dave, { limit: 1, filters: { group: "accounts" }, cursor: token }),
      () => pageOf(dave, { limit: 1, filters: { group: "versions", handle: w.alice }, cursor: token }),
      () => pageOf(dave, { limit: 1, cursor: token }),
      () => pageOf(dave, { limit: 1, filters, cursor: flipped.toString("base64url") }),
      () => pageOf(dave, { limit: 1, filters, cursor: "not a cursor" }),
    ]) {
      await expect(attempt()).rejects.toThrow(InvalidCursor);
    }
    await tick(15);
    await expect(pageOf(dave, { limit: 1, filters, cursor: token })).rejects.toThrow(InvalidCursor);
  });

  it("TC-LEAK-086: a rollback in a hidden scope that writes many records and one that writes one give pages with the same entries, and boundaries fall between entries", async () => {
    const story = async (rolled: number) => {
      const before = h.audit.newActionId();
      const rollback = h.audit.newActionId();
      const after = h.audit.newActionId();
      await tick();
      await append({ actionId: before, action: "group.create", actor: actor(w.carol), refs: [{ type: "group", id: finGroup, role: "subject" }] });
      const vs = await versions(rolled, { scopeId: w.scopes.fin, scopeKind: "group", status: "withheld", writer: w.alice });
      await tick();
      await append({ actionId: rollback, action: "version.rollback", actor: actor(w.carol), refs: [{ type: "agent", id: "ag-r", role: "selector" }, ...refsOf("scope", [w.scopes.fin], ""), ...refsOf("version", vs, "withheld")], attrs: { mode: "withhold" }, counts: { withheld: rolled } });
      await tick();
      await append({ actionId: after, action: "group.create", actor: actor(w.carol), refs: [{ type: "group", id: finGroup, role: "subject" }] });
      const p1 = await pageOf(dave, { limit: 2 });
      const p2 = await pageOf(dave, { limit: 2, cursor: p1.older! });
      return { ids: [after, rollback, before], p1: p1.entries.map((e) => e.actionId), p2: p2.entries.map((e) => e.actionId), entry: byId([...p1.entries, ...p2.entries], rollback) };
    };
    expect(1200).toBeGreaterThan(2 * MAX_REFS_PER_RECORD); // the second rollback is split over three records or more
    const one = await story(1);
    const many = await story(1200);
    expect(Number((await k.db.pool.query("select count(*) as n from audit_records where action_id = $1", [many.ids[1]])).rows[0]?.n)).toBeGreaterThan(2);
    for (const s of [one, many]) {
      expect(s.p1).toEqual([s.ids[0], s.ids[1]]);
      expect(s.p2[0]).toBe(s.ids[2]);
    }
    expect(normal(many.entry)).toEqual(normal(one.entry));
    expect(many.entry).toMatchObject({ hasHidden: true });
  });

  it("access configuration entries name the scope to an admin who is not a member, while a rollback entry in that scope shows the marker (REQ-AUD-051 item 4)", async () => {
    const map = h.audit.newActionId();
    const steward = h.audit.newActionId();
    const rollback = h.audit.newActionId();
    await tick();
    await append({ actionId: map, action: "scope.map", actor: actor(w.carol), refs: [{ type: "scope", id: w.scopes.fin, role: "subject" }, { type: "group", id: finGroup, role: "mapped" }] });
    await append({ actionId: steward, action: "steward.add", actor: actor(w.carol), refs: [{ type: "person", id: w.alice, role: "subject" }, { type: "scope", id: w.scopes.fin, role: "" }] });
    const vs = await versions(1, { scopeId: w.scopes.fin, scopeKind: "group", status: "withheld", writer: w.alice });
    await append({ actionId: rollback, action: "version.rollback", actor: actor(w.carol), refs: [{ type: "agent", id: "ag-z", role: "selector" }, ...refsOf("scope", [w.scopes.fin], ""), ...refsOf("version", vs, "withheld")], attrs: { mode: "withhold" } });
    const entries = await viewAll(dave);
    expect(byId(entries, map)).toMatchObject({ hasHidden: false, refs: [{ type: "scope", id: w.scopes.fin }, { type: "group", id: finGroup }] });
    expect(byId(entries, steward)).toMatchObject({ hasHidden: false, refs: [{ type: "person", id: w.alice }, { type: "scope", id: w.scopes.fin }] });
    expect(byId(entries, rollback)).toMatchObject({ hasHidden: true, refs: [{ type: "agent", id: "ag-z" }] });
  });

  it("the grants of one approval stay apart by place, effect and change, each with its own scope, so none is lost (Quinn Q2)", async () => {
    const approve = h.audit.newActionId();
    await tick();
    const grant = (selector: string, effect: string, actions: string, scope?: string) =>
      append({ actionId: approve, action: "agent.grant", actor: actor(w.carol), refs: [{ type: "agent", id: "ag-q2", role: "subject" }, ...(scope ? [{ type: "scope" as const, id: scope, role: "selector" }] : [])], attrs: { effect, change: "added", selector, actions } });
    await append({ actionId: approve, action: "agent.status", actor: actor(w.carol), refs: [{ type: "agent", id: "ag-q2", role: "subject" }], attrs: { change: "approve", status: "approved" } });
    await grant("private", "allow", "read+write_private");
    await grant("scope", "allow", "read", w.scopes.fin);
    await grant("scope", "allow", "propose", w.scopes.fin);
    await grant("org", "deny", "read");
    const e = byId(await viewAll(dave), approve);
    const grants = e?.actions.filter((a) => a.action === "agent.grant") ?? [];
    expect(grants.map((a) => ({ ...a.attrs, scope: a.scope }))).toEqual([
      { effect: ["allow"], change: ["added"], selector: ["private"], actions: ["read+write_private"], scope: undefined },
      { effect: ["allow"], change: ["added"], selector: ["scope"], actions: ["read", "propose"], scope: w.scopes.fin },
      { effect: ["deny"], change: ["added"], selector: ["org"], actions: ["read"], scope: undefined },
    ]);
  });

  // Kai T1 and N2: an entry that mixes grants with a record naming a version dave cannot read is not access configuration, so it keeps the marker, shows
  // no scope on a grant, and splits grant lines only by place, effect and change, never by a hidden scope (the marker does not show how many).
  it("grants next to a record naming a hidden version keep the marker, show no scope, and are not split by hidden scope (REQ-AUD-051)", async () => {
    const mixed = h.audit.newActionId();
    await tick();
    const [hidden] = await versions(1, { scopeId: w.scopes.fin, scopeKind: "group", status: "withheld", writer: w.alice });
    for (const scope of [w.scopes.fin, w.scopes.other]) {
      await append({ actionId: mixed, action: "agent.grant", actor: actor(w.carol), refs: [{ type: "agent", id: "ag-t1", role: "subject" }, { type: "scope", id: scope, role: "selector" }], attrs: { effect: "allow", change: "added", selector: "scope", actions: "read" } });
    }
    await append({ actionId: mixed, action: "version.restore", actor: actor(w.carol), refs: [...refsOf("version", [hidden!], "restored"), ...refsOf("scope", [w.scopes.fin], "")], attrs: { status: "published" } });
    const e = byId(await viewAll(dave), mixed);
    expect(e?.hasHidden).toBe(true);
    const grants = e?.actions.filter((a) => a.action === "agent.grant") ?? [];
    expect(grants).toHaveLength(1);
    expect(grants[0]).not.toHaveProperty("scope");
    expect(JSON.stringify(e)).not.toContain(w.scopes.fin);
    expect(JSON.stringify(e)).not.toContain(hidden!);
  });

  // AUDIT-VIEW: the page writes a sentence per action, so an action holds the references of its own records, and only pairs that belong together.
  it("each action of an entry holds the references of its own records, apart by the person or the scope they are about; a split record stays one action", async () => {
    const [swap, pairs, split] = [h.audit.newActionId(), h.audit.newActionId(), h.audit.newActionId()];
    const otherGroup = randomUUID();
    const steward = (action: string, person: string, scope: string): AuditEntry => ({ actionId: swap, action, actor: actor(w.carol), refs: [{ type: "person", id: person, role: "subject" }, ...refsOf("scope", [scope], "")] });
    const map = (scope: string, group: string): AuditEntry => ({ actionId: pairs, action: "scope.map", actor: actor(w.carol), refs: [...refsOf("scope", [scope], "subject"), { type: "group", id: group, role: "mapped" }] });
    const people = Array.from({ length: MAX_REFS_PER_RECORD + 1 }, (_, i) => `p${i}`);
    await tick();
    await append([steward("steward.add", w.alice, w.scopes.fin), steward("steward.add", w.alice, w.scopes.other), steward("steward.add", w.bob, w.scopes.fin), steward("steward.remove", w.alice, w.scopes.org)]);
    await append([map(w.scopes.fin, finGroup), map(w.scopes.fin, otherGroup), map(w.scopes.other, finGroup)]);
    await append({ actionId: split, action: "group.member_add", actor: actor(w.carol), refs: [{ type: "group", id: finGroup, role: "subject" }, ...people.map((id) => ({ type: "person" as const, id, role: "member" }))] });
    const entries = await viewAll(dave);
    const own = (id: string) => byId(entries, id).actions.map((a) => [a.action, ...a.refs.map((r) => r.id)]);
    expect(own(swap)).toEqual([
      ["steward.add", w.alice, w.scopes.fin, w.scopes.other],
      ["steward.add", w.bob, w.scopes.fin],
      ["steward.remove", w.alice, w.scopes.org],
    ]);
    expect(own(pairs)).toEqual([
      ["scope.map", w.scopes.fin, finGroup, otherGroup],
      ["scope.map", w.scopes.other, finGroup],
    ]);
    expect(own(split)).toEqual([["group.member_add", finGroup, ...people]]);
  });

  it("next to a record naming a hidden version, an admin who may read one of the scopes sees that one, and the entry is the same however many are hidden", async () => {
    const [hidden] = await versions(1, { scopeId: w.scopes.fin, scopeKind: "group", status: "withheld", writer: w.alice });
    const mixed = async (hiddenScopes: string[]): Promise<ViewEntry> => {
      const id = h.audit.newActionId();
      await tick();
      const steward = (scope: string): AuditEntry => ({ actionId: id, action: "steward.add", actor: actor(w.carol), refs: [{ type: "person", id: w.bob, role: "subject" }, ...refsOf("scope", [scope], "")] });
      const map = (scope: string): AuditEntry => ({ actionId: id, action: "scope.map", actor: actor(w.carol), refs: [...refsOf("scope", [scope], "subject"), { type: "group", id: finGroup, role: "mapped" }] });
      await append([...hiddenScopes, w.scopes.org].flatMap((s) => [steward(s), map(s)]));
      await append({ actionId: id, action: "version.restore", actor: actor(w.carol), refs: [...refsOf("version", [hidden!], "restored"), ...refsOf("scope", [w.scopes.fin], "")], attrs: { status: "published" } });
      return byId(await viewAll(dave), id);
    };
    const one = await mixed([w.scopes.fin]);
    expect(one.hasHidden).toBe(true);
    expect(one.actions.map((a) => [a.action, ...a.refs.map((r) => r.id)])).toEqual([
      ["steward.add", w.bob, w.scopes.org],
      ["scope.map", finGroup, w.scopes.org],
      ["version.restore"],
    ]);
    expect(normal(await mixed([w.scopes.fin, w.scopes.other]))).toEqual(normal(one));
    expect(JSON.stringify(one)).not.toMatch(new RegExp([w.scopes.fin, w.scopes.other, hidden].join("|")));
  });

  it("a `client.register` record is an entry in the agents group for any admin, with the client ID as the only text of the client (decision #320)", async () => {
    const id = h.audit.newActionId();
    await tick();
    await append(actions.clientRegister({ actionId: id, actor: localOperatorActor(), clientId: "k9-view", level: "A3", redirectUris: 2, fields: ["name"] }));
    const entry = byId(await viewAll(dave, 100, { group: "agents" }), id);
    expect(entry).toMatchObject({ hasHidden: false, refs: [{ type: "agent", id: "k9-view" }] });
    expect(entry.actions.map((a) => a.action)).toEqual(["client.register"]);
  });

  it("filters narrow only: a group of actions, an exact handle as actor or subject (a partial handle finds nothing), and a range of days", async () => {
    const own = h.audit.newActionId();
    const subject = h.audit.newActionId();
    await tick(24 * 60);
    const day = k.clock.now().toISOString().slice(0, 10);
    await append({ actionId: own, action: "factor.bind", actor: actor(w.bob), refs: [{ type: "person", id: w.bob, role: "subject" }, { type: "factor", id: "fac_AAAAAAAAAAAAAAAAAAAAAA", role: "" }], attrs: { kind: "totp" } });
    await tick();
    await append({ actionId: subject, action: "account.role", actor: actor(w.carol), refs: [{ type: "person", id: w.bob, role: "subject" }], attrs: { change: "granted" } });
    const all = await viewAll(dave);
    const ids = async (filters: AuditViewFilters) => (await viewAll(dave, 100, filters)).map((e) => e.actionId);
    const subset = (xs: string[]) => expect(all.map((e) => e.actionId)).toEqual(expect.arrayContaining(xs));
    const byBob = await ids({ handle: w.bob });
    expect(byBob).toEqual(expect.arrayContaining([own, subject]));
    subset(byBob);
    expect(await ids({ handle: w.bob.slice(0, -2) })).toEqual([]);
    expect(await ids({ group: "factors", handle: w.bob })).toEqual([own]);
    expect(await ids({ group: "accounts", from: day, to: day })).toEqual([subject]);
    expect(await ids({ from: day, to: day })).toEqual([subject, own]);
    expect((await ids({ to: day })).length).toBe(all.length);
    for (const bad of [{ group: "everything" }, { from: "2026-02-30" }, { to: "yesterday" }]) expect(await ids(bad), JSON.stringify(bad)).toEqual([]);
  });

  it("every action of the vocabulary is in exactly one group of the filter", () => {
    const grouped = Object.values(AUDIT_GROUP_ACTIONS).flat();
    expect([...grouped].sort()).toEqual(Object.keys(ACTIONS).sort());
    expect(new Set(grouped).size).toBe(grouped.length);
  });

  it("a decision point that cannot decide gives no entries at all, never an unfiltered one", async () => {
    let calls = 0;
    const flaky: Directory = {
      authenticate: (u, p) => w.directory.authenticate(u, p),
      lookupAccount: (u) => w.directory.lookupAccount(u),
      verifyPassword: (h, p) => w.directory.verifyPassword(h, p),
      facts: async (handle, within) => {
        calls += 1;
        if (calls > 1) throw new Error("directory down"); // the admin check passes, the decision point's own lookup fails
        return w.directory.facts(handle, within);
      },
    };
    await expect(auditEntriesFor({ ...deps, directory: flaky }, dave, { sessionId: SESSION, limit: 100 })).rejects.toBeInstanceOf(AuditViewUnavailable);
  });

  it("types: a ViewEntry has no seq, no record count and no per-record field; an AdminViewer is built only by adminViewerFor", () => {
    const e = {} as ViewEntry;
    // @ts-expect-error no seq
    void e.seq;
    // @ts-expect-error no number of records
    void e.recordCount;
    // @ts-expect-error no records
    void e.records;
    // @ts-expect-error no per-record time
    void e.times;
    const walk = (dir: string): string[] => readdirSync(dir).flatMap((f) => (statSync(join(dir, f)).isDirectory() ? walk(join(dir, f)) : f.endsWith(".ts") ? [join(dir, f)] : []));
    for (const f of walk(SRC)) {
      if (f.endsWith(join("audit", "view.ts"))) continue;
      expect(readFileSync(f, "utf8"), f).not.toMatch(/as AdminViewer\b|<AdminViewer>/);
    }
  });
});
