// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { pageActor, systemActor } from "../../src/audit/actor.js";
import { MAX_REFS_PER_RECORD } from "../../src/audit/append.js";
import { withAuditedTx } from "../../src/audit/tx.js";
import { adminViewerFor, auditEntriesFor, AuditViewUnavailable, openAuditCursor, sealAuditCursor, type AdminViewer, type AuditViewDeps, type ViewEntry } from "../../src/audit/view.js";
import type { AuditEntry } from "../../src/audit/vocabulary.js";
import { newPersonHandle } from "../../src/directory/builtin.js";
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
  async function versions(n: number, o: { scopeId: string; scopeKind: "private" | "group" | "org"; status: "published" | "withheld" | "erased"; writer: string }): Promise<string[]> {
    const ids = Array.from({ length: n }, () => mintId(ID_PREFIXES.version));
    const shared = o.scopeKind !== "private";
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

  /** Every entry the viewer is shown, page by page. */
  async function viewAll(viewer: AdminViewer, limit = 100): Promise<ViewEntry[]> {
    const out: ViewEntry[] = [];
    let cursor: string | undefined;
    for (let i = 0; i < 500; i++) {
      const page = await auditEntriesFor(deps, viewer, { limit, ...(cursor ? { cursor } : {}) });
      out.push(...page.entries);
      if (!page.next) return out;
      cursor = page.next;
    }
    throw new Error("too many pages");
  }
  const byId = (entries: ViewEntry[], actionId: string): ViewEntry => {
    const e = entries.find((x) => x.actionId === actionId);
    if (!e) throw new Error(`entry ${actionId} not shown`);
    return e;
  };
  /** An entry with what differs between deployments replaced: time, action_id and the IDs of readable versions. */
  const normal = (e: ViewEntry) => ({ ...e, time: "T", actionId: "A", refs: e.refs.map((r) => (r.type === "version" ? { ...r, id: "V" } : r)) });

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

  it("a delete whose version.withhold records name a version dave cannot read shows the marker and no withheld count", async () => {
    const id = h.audit.newActionId();
    const [shownV] = await versions(1, { scopeId: w.scopes.org, scopeKind: "org", status: "published", writer: w.alice });
    const [dep] = await versions(1, { scopeId: w.scopes.fin, scopeKind: "group", status: "published", writer: w.alice });
    await tick();
    await append([
      { actionId: id, action: "version.delete", actor: actor(w.alice), refs: [...refsOf("version", [shownV!], "deleted"), ...refsOf("scope", [w.scopes.org], "")], counts: { withheld: 1 } },
      { actionId: id, action: "version.withhold", actor: systemActor(), refs: refsOf("version", [dep!], "withheld") },
    ]);
    const e = byId(await viewAll(dave), id);
    expect(e.hasHidden).toBe(true);
    expect(e.counts).toBeUndefined();
    expect(JSON.stringify(e)).not.toContain(dep!);
    expect(e.refs.map((r) => r.id).sort()).toEqual([shownV, w.scopes.org].sort());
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
    await append({ actionId: id, action: "version.delete", actor: actor(w.alice), refs: [...refsOf("version", [v!], "deleted"), ...refsOf("scope", [w.scopes.fin], "")], counts: { withheld: 0 } });
    const ids = (e: ViewEntry) => e.refs.map((r) => r.id).sort();
    const before = byId(await viewAll(viewer), id);
    expect(before).toMatchObject({ hasHidden: false, counts: { withheld: 0 } });
    expect(ids(before)).toEqual([v, w.scopes.fin].sort());
    await k.db.pool.query("delete from group_members where person_id = (select id from persons where person_handle = $1)", [frank]);
    const after = byId(await viewAll(viewer), id);
    expect(after).toMatchObject({ hasHidden: true, refs: [] });
    expect(after.counts).toBeUndefined();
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
    const first = await auditEntriesFor(deps, viewer, { limit: 1 });
    expect(first.entries).toHaveLength(1);
    expect(first.next).toBeDefined();
    await k.db.pool.query("update users set is_admin = false where person_id = (select id from persons where person_handle = $1)", [hal]);
    expect(await auditEntriesFor(deps, viewer, { limit: 1, cursor: first.next! })).toEqual({ entries: [] });
    await k.db.pool.query("update users set is_admin = true, status = 'disabled' where person_id = (select id from persons where person_handle = $1)", [hal]);
    expect(await auditEntriesFor(deps, viewer, { limit: 1 })).toEqual({ entries: [] });
  });

  it("paging is by entry, in order of the time of the first record then action_id; a boundary does not depend on how many records an entry has", async () => {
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
    const sorted = [...all].sort((a, b) => (a.time < b.time ? -1 : a.time > b.time ? 1 : a.actionId < b.actionId ? -1 : 1));
    expect(all.map((e) => e.actionId)).toEqual(sorted.map((e) => e.actionId));
    expect(new Set(all.map((e) => e.actionId)).size).toBe(all.length); // no entry twice
    const single = (await viewAll(dave, 1)).map((e) => e.actionId);
    expect(single).toEqual(all.map((e) => e.actionId)); // one entry per page gives the same entries in the same order
    for (const id of ids) expect(single.filter((x) => x === id)).toHaveLength(1);
    expect((await auditEntriesFor(deps, dave, { limit: 2 })).entries).toHaveLength(2);
  });

  it("the cursor is sealed and bound to the viewer, holds a time and an action_id and no seq, and expires", async () => {
    const page = await auditEntriesFor(deps, dave, { limit: 1 });
    const token = page.next!;
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    const plain = Buffer.from(token, "base64url").toString("latin1");
    expect(plain).not.toContain(page.entries[0]!.actionId);
    expect(plain).not.toContain(page.entries[0]!.time);
    const opened = openAuditCursor(k.keys, k.clock, dave.handle, token);
    expect(Object.keys(opened).sort()).toEqual(["actionId", "time"]);
    expect(opened).toEqual({ time: page.entries[0]!.time, actionId: page.entries[0]!.actionId });
    // Another viewer, a flipped byte, nonsense and an old cursor are all the same refusal.
    const other = (await adminViewerFor(deps, { handle: (await makePerson("ivy", { admin: true })) as PersonHandle, kind: "full" }))!;
    expect(() => openAuditCursor(k.keys, k.clock, other.handle, token)).toThrow(InvalidCursor);
    const flipped = Buffer.from(token, "base64url");
    flipped[flipped.length - 1] = (flipped[flipped.length - 1] ?? 0) ^ 1;
    expect(() => openAuditCursor(k.keys, k.clock, dave.handle, flipped.toString("base64url"))).toThrow(InvalidCursor);
    await expect(auditEntriesFor(deps, dave, { cursor: "not a cursor" })).rejects.toThrow(InvalidCursor);
    const stale = sealAuditCursor(k.keys, k.clock, dave.handle, opened, 1000);
    await tick(1);
    expect(() => openAuditCursor(k.keys, k.clock, dave.handle, stale)).toThrow(InvalidCursor);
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
    await expect(auditEntriesFor({ ...deps, directory: flaky }, dave, { limit: 100 })).rejects.toBeInstanceOf(AuditViewUnavailable);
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
