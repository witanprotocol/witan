// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { retimeReadLog } from "../../src/test-seam/clock-jump.js";
import { INVALID_STATE, NOT_FOUND, REPLACED_SINCE, UNAVAILABLE, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import type { WireItem } from "../../src/tools/wire.js";
import { addAgent, addGrant } from "../helpers/authz.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

const ID_RE = /^[a-z]{2,4}_[0-9a-z]+$/;

// brain_propose and the declassification requirement (BP-26 Task 8; REQ-TOOL-111, 112, REQ-WRT-001, 035, 037, REQ-SEC-024, 036, 037, TC-POIS-048,
// TC-LEAK-003, 016, 030, 033 to 035, 037).
describe("brain_propose", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
    e.transitionStep.current = undefined;
  });

  const propose = (args: unknown, person = e.w.alice, agent = "ag-all") => e.call("brain_propose", args, { person, agent });
  const remember = (args: unknown, person = e.w.alice, agent = "ag-all") => e.call("brain_remember", args, { person, agent });
  const get = (id: string, person = e.w.alice) => e.call("brain_get", { item_id: id }, { person });
  const itemOf = (o: ToolOutcome): WireItem => {
    expect(o.isError, JSON.stringify(o.structured)).toBe(false);
    expect(validOutput("brain_propose", o.structured)).toBe(true);
    return (o.structured as { item: WireItem }).item;
  };
  const priv = (writer = e.w.alice, title = "A private note") =>
    e.put({ scope: e.w.scopes.priv[writer === e.w.alice ? "alice" : writer === e.w.bob ? "bob" : "carol"], kind: "private", status: "private", writer, title, content: `${title} body` });
  const pendingOf = (writer: string, scope: string, target = e.w.scopes.fin) =>
    e.put({ scope, kind: "private", status: "pending", writer, title: "Pending note", content: "Pending body", target: { id: target, kind: "group" } });
  const row = async (id: string) =>
    (await e.k.db.pool.query("select status, target_scope_id, target_scope_kind, scope_id, dek_id, body from item_versions where id = $1", [id])).rows[0];
  const events = async (id: string) => (await e.k.db.pool.query<{ event: string }>("select event from version_events where version_id = $1 order by id", [id])).rows.map((r) => r.event);
  const wraps = async (dek: string) => (await e.kr.query<{ status_class: string | null; wrap_kind: string }>("select status_class, wrap_kind from item_data_keys where dek_id = $1", [dek])).rows;
  const requirements = async (id: string) =>
    (await e.k.db.pool.query<{ recorded_scope_id: string; state: string }>("select recorded_scope_id, state from declassifications where proposal_version_id = $1 order by recorded_scope_id", [id])).rows;

  describe("the control (REQ-TOOL-112, REQ-WRT-035)", () => {
    it("the same version becomes pending with its target: the ID, content and sources are kept, a propose event is recorded", async () => {
      const id = await priv();
      const before = await row(id);
      const item = itemOf(await propose({ item_id: id, target_scope_id: e.w.scopes.fin }));
      expect(item).toMatchObject({ id, status: "pending", title: "A private note", content: "A private note body", target_scope: { id: e.w.scopes.fin, name: "Finance" } });
      const after = await row(id);
      expect(after).toMatchObject({ status: "pending", target_scope_id: e.w.scopes.fin, target_scope_kind: "group", scope_id: e.w.scopes.priv.alice, dek_id: before.dek_id });
      expect(Buffer.compare(after.body, before.body)).toBe(0); // the sealed content is untouched
      expect(await events(id)).toEqual(["propose"]);
      const prop = (await e.k.db.pool.query("select state, requirements_computed_at, target_scope_id from proposals where version_id = $1", [id])).rows[0];
      expect(prop.state).toBe("open");
      expect(prop.requirements_computed_at).not.toBeNull();
      expect(prop.target_scope_id).toBe(e.w.scopes.fin);
      expect(await requirements(id)).toEqual([]);
    });

    it("the data key moves to a person wrap for the pending state and the old wrap is removed; the writer reads it before and after", async () => {
      const id = await priv();
      const dek = (await row(id)).dek_id as string;
      const beforeGet = await get(id);
      expect(beforeGet.isError).toBe(false);
      expect(await wraps(dek)).toEqual([expect.objectContaining({ status_class: "private", wrap_kind: "person" })]);
      itemOf(await propose({ item_id: id, target_scope_id: e.w.scopes.fin }));
      expect(await wraps(dek)).toEqual([expect.objectContaining({ status_class: "pending", wrap_kind: "person" })]);
      const afterGet = await get(id);
      expect((afterGet.structured as { item: WireItem }).item).toMatchObject({ id, status: "pending", content: "A private note body" });
      expect(e.alarms).toEqual([]);
      expect(Number((await settleAllAlerts(), await e.k.db.pool.query("select count(*) as n from integrity_alerts")).rows[0].n)).toBe(0);
    });

    it("it is recorded in the read log for the writer, and listed in search for the writer only", async () => {
      const id = await priv(e.w.alice, "Zebrafish census");
      itemOf(await propose({ item_id: id, target_scope_id: e.w.scopes.fin }));
      const log = await e.k.db.pool.query("select recorded_scope_id from readlog.entries where person_handle = $1 and version_id = $2", [e.w.alice, id]);
      expect(log.rows.map((r) => r.recorded_scope_id)).toContain(e.w.scopes.priv.alice);
      const own = await e.call("brain_search", { query: "zebrafish" }, { person: e.w.alice });
      expect((own.structured as { results: WireItem[] }).results.map((r) => r.id)).toContain(id);
      const other = await e.call("brain_search", { query: "zebrafish" }, { person: e.w.carol });
      expect((other.structured as { results: WireItem[] }).results.map((r) => r.id)).not.toContain(id);
      expect((await get(id, e.w.carol)).structured).toEqual(NOT_FOUND.structured); // a steward does not see it in 2b: hidden until Task 9 gives them the page
    });

    it("an org target works for any member, a group the caller is in works, and the proposal is open for either", async () => {
      const a = await priv();
      const b = await priv(e.w.alice, "Another");
      expect(itemOf(await propose({ item_id: a, target_scope_id: e.w.scopes.org })).target_scope).toMatchObject({ id: e.w.scopes.org });
      expect(itemOf(await propose({ item_id: b, target_scope_id: e.w.scopes.fin })).target_scope).toMatchObject({ id: e.w.scopes.fin });
      expect((await row(a)).target_scope_kind).toBe("org");
    });

    it("proposing needs no new version and no unique content: two copies of one text can both be proposed", async () => {
      const a = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "Same", content: "Same text" });
      const b = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "Same", content: "Same text" });
      itemOf(await propose({ item_id: a, target_scope_id: e.w.scopes.fin }));
      itemOf(await propose({ item_id: b, target_scope_id: e.w.scopes.fin }));
      expect(Number((await e.k.db.pool.query("select count(*) as n from item_versions")).rows[0].n)).toBe(2);
    });
  });

  describe("the check order (TC-POIS-048, REQ-TOOL-007, 111, TC-LEAK-003, 016)", () => {
    it("(a) to (g) of TC-POIS-048: the target is checked before the state, and the three refusals are byte for byte the same", async () => {
      const pa = await priv();
      const pf = await pendingOf(e.w.alice, e.w.scopes.priv.alice);
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.alice, title: "Own published", content: "x" });
      const pb = await priv(e.w.bob, "Bob note");
      const random = `scp_${randomBytes(13).toString("hex").slice(0, 26)}`;
      expect(random).toMatch(ID_RE);
      const before = { pf: await row(pf), f1: await row(f1), pa: await row(pa) };

      const a = await propose({ item_id: pf, target_scope_id: e.w.scopes.fin });
      const b = await propose({ item_id: f1, target_scope_id: e.w.scopes.org });
      expect(a.structured).toEqual(INVALID_STATE.structured);
      expect(b.structured).toEqual(INVALID_STATE.structured);
      expect(await row(pf)).toEqual(before.pf);
      expect(await row(f1)).toEqual(before.f1);

      const c = await propose({ item_id: pa, target_scope_id: random });
      const d = await propose({ item_id: pf, target_scope_id: random });
      const eRes = await propose({ item_id: pa, target_scope_id: e.w.scopes.other }); // a scope alice is not a member of
      // The target is checked before the state also when the scope exists: a pending and a published version proposed to it are NOT_FOUND, not invalid_state.
      expect((await propose({ item_id: pf, target_scope_id: e.w.scopes.other })).structured).toEqual(NOT_FOUND.structured);
      expect((await propose({ item_id: f1, target_scope_id: e.w.scopes.other })).structured).toEqual(NOT_FOUND.structured);
      for (const r of [c, d, eRes]) expect(r.structured).toEqual(NOT_FOUND.structured);
      expect(JSON.stringify(c.structured)).toBe(JSON.stringify(d.structured));
      expect(JSON.stringify(d.structured)).toBe(JSON.stringify(eRes.structured));

      const f = await propose({ item_id: pb, target_scope_id: e.w.scopes.fin });
      const nx = await propose({ item_id: `iv_${randomBytes(13).toString("hex").slice(0, 26)}`, target_scope_id: e.w.scopes.fin });
      expect(f.structured).toEqual(NOT_FOUND.structured);
      expect(JSON.stringify(f.structured)).toBe(JSON.stringify(nx.structured));
      expect((await row(pb)).status).toBe("private");

      const g = itemOf(await propose({ item_id: pa, target_scope_id: e.w.scopes.fin }));
      expect(g.id).toBe(pa);
      expect((await row(pa)).status).toBe("pending");
      expect(await row(f1)).toEqual(before.f1);
    });

    it("another person's private, pending and published versions are NX-EQ for the caller (TC-LEAK-003), and nothing moves", async () => {
      const pa = await priv();
      const pf = await pendingOf(e.w.alice, e.w.scopes.priv.alice);
      const pub = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.carol, title: "Carol published", content: "x" });
      const mine = await e.put({ scope: e.w.scopes.priv.carol, kind: "private", status: "private", writer: e.w.carol, title: "Carol private", content: "x" });
      const snapshots = new Map<string, unknown>();
      for (const id of [pa, pf, pub, mine]) snapshots.set(id, await row(id));
      for (const id of [pa, pf, pub]) {
        const r = await propose({ item_id: id, target_scope_id: e.w.scopes.fin }, e.w.bob);
        expect(r.structured, id).toEqual(NOT_FOUND.structured);
      }
      // Alice proposing carol's published version, and carol's private version: also NOT_FOUND, never invalid_state.
      for (const id of [pub, mine]) expect((await propose({ item_id: id, target_scope_id: e.w.scopes.fin })).structured, id).toEqual(NOT_FOUND.structured);
      for (const [id, was] of snapshots) expect(await row(id)).toEqual(was);
    });

    it("a non-member's proposal into a group, and into a random scope, are identical and move nothing (TC-LEAK-016)", async () => {
      const pb = await priv(e.w.bob, "Bob note");
      const a = await propose({ item_id: pb, target_scope_id: e.w.scopes.fin }, e.w.bob);
      const b = await propose({ item_id: pb, target_scope_id: `scp_${randomBytes(13).toString("hex").slice(0, 26)}` }, e.w.bob);
      expect(JSON.stringify(a.structured)).toBe(JSON.stringify(b.structured));
      expect(a.structured).toEqual(NOT_FOUND.structured);
      expect((await row(pb)).status).toBe("private");
      const via = await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.fin }, e.w.bob);
      expect(JSON.stringify(via.structured)).toBe(JSON.stringify(a.structured));
      expect(Number((await e.k.db.pool.query("select count(*) as n from item_versions")).rows[0].n)).toBe(1);
    });

    it("an agent without the propose grant, without write_private, or without read on private sees the same NOT_FOUND (Kai PI9)", async () => {
      const a = await priv();
      const b = await priv(e.w.alice, "Second");
      const c = await priv(e.w.alice, "Third");
      const d = await priv(e.w.alice, "Fourth");
      const refusals = [
        await propose({ item_id: a, target_scope_id: e.w.scopes.fin }, e.w.alice, "ag-nopropose"),
        await propose({ item_id: b, target_scope_id: e.w.scopes.org }, e.w.alice, "ag-nowrite"),
        await propose({ item_id: c, target_scope_id: e.w.scopes.fin }, e.w.alice, "ag-nopriv"),
        await propose({ item_id: d, target_scope_id: e.w.scopes.fin }, e.w.alice, "ag-wonly"),
      ];
      for (const r of refusals) expect(r.structured).toEqual(NOT_FOUND.structured);
      for (const id of [a, c, d]) expect((await row(id)).status).toBe("private");
      expect((await row(b)).status).toBe("private");
      // The same agent may propose where it holds the grant: ag-nopropose to the org scope.
      itemOf(await propose({ item_id: a, target_scope_id: e.w.scopes.org }, e.w.alice, "ag-nopropose"));
    });

    it("the arguments are checked first: a missing or extra argument is invalid_input and touches nothing", async () => {
      const a = await priv();
      for (const bad of [{ item_id: a }, { target_scope_id: e.w.scopes.fin }, { item_id: a, target_scope_id: e.w.scopes.fin, extra: 1 }, { item_id: "", target_scope_id: e.w.scopes.fin }, null]) {
        expect((await propose(bad)).structured, JSON.stringify(bad)).toMatchObject({ error: { code: "invalid_input" } });
      }
      expect((await row(a)).status).toBe("private");
    });

    it("a rejected correction of a published version may be proposed only to its predecessor's scope (REQ-WRT-030)", async () => {
      const pred = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.carol, title: "Predecessor", content: "old" });
      const fix = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "private", writer: e.w.alice, title: "Correction", content: "new", supersedes: pred });
      const wrong = await propose({ item_id: fix, target_scope_id: e.w.scopes.org });
      expect(wrong.structured).toMatchObject({ error: { code: "invalid_input" } });
      expect((await row(fix)).status).toBe("private");
      // A scope the caller cannot propose to is still NOT_FOUND first, never invalid_input.
      expect((await propose({ item_id: fix, target_scope_id: e.w.scopes.other })).structured).toEqual(NOT_FOUND.structured);
      itemOf(await propose({ item_id: fix, target_scope_id: e.w.scopes.fin }));
      expect((await row(fix)).status).toBe("pending");
      // A correction that was published is in no state to be proposed, wherever it is sent.
      const done = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.alice, title: "Published correction", content: "new", supersedes: pred });
      for (const target of [e.w.scopes.fin, e.w.scopes.org]) expect((await propose({ item_id: done, target_scope_id: target })).structured).toEqual(INVALID_STATE.structured);
    });

    it("a returned correction whose predecessor was replaced, hidden or deleted since is refused, and an agent without read on its scope gets no sign", async () => {
      const returned = async (over: Partial<Parameters<typeof e.put>[0]>) => {
        const pred = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "superseded", writer: e.w.carol, title: "Predecessor", content: "old", ...over });
        return e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "Correction", content: "new", supersedes: pred });
      };
      const fix = await returned({});
      expect(await propose({ item_id: fix, target_scope_id: e.w.scopes.fin })).toEqual(REPLACED_SINCE);
      expect((await row(fix)).status).toBe("private");
      // Another target is the same mistake as before the replacement.
      expect((await propose({ item_id: fix, target_scope_id: e.w.scopes.org })).structured).toMatchObject({ error: { code: "invalid_input" } });
      const hidden = await returned({ status: "withheld" });
      expect(await propose({ item_id: hidden, target_scope_id: e.w.scopes.fin })).toEqual(REPLACED_SINCE);
      const deleted = await returned({});
      await e.k.db.pool.query(
        `update item_versions set status = 'erased', body = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, version_number = null,
                approver_handle = null, erased_at = now(), erase_action_id = 'act_x' where id = (select supersedes from item_versions where id = $1)`,
        [deleted],
      );
      expect(await propose({ item_id: deleted, target_scope_id: e.w.scopes.fin })).toEqual(REPLACED_SINCE);
      // An agent that may not read the scope: proposed as always, so the answer tells nothing.
      await addAgent(e.k.db.pool, e.w.orgId, "ag-unread", "approved");
      await addGrant(e.k.db.pool, "ag-unread", { selector: "groups", actions: ["propose"], effect: "allow" });
      await addGrant(e.k.db.pool, "ag-unread", { selector: "private", actions: ["read", "write_private"], effect: "allow" });
      for (const id of [fix, hidden, deleted]) itemOf(await e.call("brain_propose", { item_id: id, target_scope_id: e.w.scopes.fin }, { person: e.w.alice, agent: "ag-unread" }));
      // The correction of an own draft replaced it at once, and is proposed.
      itemOf(await propose({ item_id: await returned({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice }), target_scope_id: e.w.scopes.fin }));
    });

    it("a correction whose predecessor cannot be found goes nowhere (REQ-WRT-030)", async () => {
      const gone = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Gone", content: "old" });
      const fix = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "Correction", content: "new", supersedes: gone });
      const c = await e.k.db.pool.connect();
      try {
        // The foreign key keeps the row today; an erased version must keep its scope for this rule.
        await c.query("begin");
        await c.query("set local session_replication_role = replica");
        await c.query("delete from item_versions where id = $1", [gone]);
        await c.query("commit");
      } finally {
        c.release();
      }
      for (const target of [e.w.scopes.fin, e.w.scopes.org]) expect((await propose({ item_id: fix, target_scope_id: target })).structured).toMatchObject({ error: { code: "invalid_input" } });
      expect((await row(fix)).status).toBe("private");
    });
  });

  describe("a pause of writes after a restore (Kai R2-B1)", () => {
    it("brain_propose succeeds and brain_remember with a target is unavailable", async () => {
      const id = await priv();
      await e.k.db.pool.query("update read_log_state set resume_at = $1", [new Date(e.k.clock.now().getTime() + 3_600_000)]);
      try {
        itemOf(await propose({ item_id: id, target_scope_id: e.w.scopes.fin }));
        expect((await remember({ title: "t", content: "c", target_scope_id: e.w.scopes.fin })).structured).toEqual(UNAVAILABLE.structured);
        expect((await remember({ title: "t", content: "c" })).structured).toEqual(UNAVAILABLE.structured);
      } finally {
        await e.k.db.pool.query("update read_log_state set resume_at = null");
      }
    });
  });

  describe("failures leave nothing half done", () => {
    it("a failure before the commit leaves the version private, readable, and the extra wrap for the sweep", async () => {
      const id = await priv();
      e.transitionStep.current = (n) => {
        if (n === "after_new_wrap") throw new Error("injected");
      };
      expect((await propose({ item_id: id, target_scope_id: e.w.scopes.fin })).structured).toEqual(UNAVAILABLE.structured);
      e.transitionStep.current = undefined;
      expect((await row(id)).status).toBe("private");
      expect(await events(id)).toEqual([]);
      expect(Number((await e.k.db.pool.query("select count(*) as n from proposals where version_id = $1", [id])).rows[0].n)).toBe(0);
      expect((await get(id)).isError).toBe(false);
    });

    it("two proposals of one version at once: exactly one moves it; the other finds it moved (invalid_state) or, if it read the old wrap just as it went, gone (not_found)", async () => {
      const id = await priv();
      const res = await Promise.all([propose({ item_id: id, target_scope_id: e.w.scopes.fin }), propose({ item_id: id, target_scope_id: e.w.scopes.org })]);
      expect(res.filter((r) => !r.isError)).toHaveLength(1);
      expect([INVALID_STATE.structured, NOT_FOUND.structured]).toContainEqual(res.find((r) => r.isError)?.structured);
      expect((await row(id)).status).toBe("pending");
      expect(await events(id)).toEqual(["propose"]);
    });

    it("proposing the same version twice in a row: the second is invalid_state", async () => {
      const id = await priv();
      itemOf(await propose({ item_id: id, target_scope_id: e.w.scopes.fin }));
      expect((await propose({ item_id: id, target_scope_id: e.w.scopes.fin })).structured).toEqual(INVALID_STATE.structured);
    });
  });

  describe("the declassification requirement (REQ-SEC-035 to 037, REQ-WRT-037; TC-LEAK-030, 033 to 035, 037)", () => {
    const observed = (note: string, source: string, scope: string) => e.source(note, source, "observed", scope);

    it("TC-LEAK-030: a note derived from a Finance item, proposed to the org, needs a declassification by a steward of Finance", async () => {
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.carol, title: "Finance forecast", content: "secret numbers" });
      expect((await get(f1)).isError).toBe(false); // alice reads F1 through ag-all
      const z1 = itemOf(await remember({ title: "Summary", content: "a summary", target_scope_id: e.w.scopes.org }));
      expect(await requirements(z1.id)).toEqual([{ recorded_scope_id: e.w.scopes.fin, state: "required" }]);
      const prop = (await e.k.db.pool.query("select requirements_computed_at from proposals where version_id = $1", [z1.id])).rows[0];
      expect(prop.requirements_computed_at).not.toBeNull();
    });

    it("TC-LEAK-033: the observation spans agents: read through one agent, written through another", async () => {
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.carol, title: "Finance forecast", content: "secret numbers" });
      expect((await e.call("brain_get", { item_id: f1 }, { person: e.w.alice, agent: "ag-all" })).isError).toBe(false);
      const z2 = itemOf(await remember({ title: "Other agent summary", content: "x", target_scope_id: e.w.scopes.org }, e.w.alice, "ag-wonly"));
      expect(await requirements(z2.id)).toEqual([{ recorded_scope_id: e.w.scopes.fin, state: "required" }]);
    });

    it("TC-LEAK-034: sources in the org scope, in the target or in the writer's own private scope need no declassification; one in Finance proposed to Finance neither", async () => {
      const org1 = await e.put({ scope: e.w.scopes.org, kind: "org", status: "published", writer: e.w.carol, title: "Org item", content: "x" });
      const own = await priv(e.w.alice, "Own note");
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.carol, title: "Fin item", content: "x" });
      for (const id of [org1, own]) expect((await get(id)).isError).toBe(false);
      const z3 = itemOf(await remember({ title: "Z3", content: "x", target_scope_id: e.w.scopes.org, sources: [{ type: "item", item_id: org1 }, { type: "item", item_id: own }] }));
      expect(await requirements(z3.id)).toEqual([]);
      expect((await get(f1)).isError).toBe(false);
      const z4 = itemOf(await remember({ title: "Z4", content: "x", target_scope_id: e.w.scopes.fin }));
      expect(await requirements(z4.id)).toEqual([]);
    });

    it("TC-LEAK-035: a read longer ago than the observation window is not a source; within it, it is", async () => {
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.carol, title: "Fin item", content: "x" });
      expect((await get(f1)).isError).toBe(false);
      await retimeReadLog(e.k.db.pool, 9 * 3_600_000); // every entry looks nine hours older: longer than the window of eight
      const z5 = itemOf(await remember({ title: "Z5", content: "x", target_scope_id: e.w.scopes.org }));
      expect(await requirements(z5.id)).toEqual([]);
      expect((await get(f1)).isError).toBe(false);
      const z5b = itemOf(await remember({ title: "Z5b", content: "x", target_scope_id: e.w.scopes.org }));
      expect(await requirements(z5b.id)).toEqual([{ recorded_scope_id: e.w.scopes.fin, state: "required" }]);
    });

    it("TC-LEAK-037: a private note that picked up a Finance read carries it to the org through a proposal, and through a later note that cites it", async () => {
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.carol, title: "Fin item", content: "x" });
      expect((await get(f1)).isError).toBe(false);
      const n = itemOf(await remember({ title: "Note N", content: "my notes" }));
      const n2 = itemOf(await remember({ title: "Note N2", content: "more" }));
      await retimeReadLog(e.k.db.pool, 9 * 3_600_000); // longer than the window: the reads of F1 are gone from the log
      // (a) propose N: its stored snapshot holds F1.
      itemOf(await propose({ item_id: n.id, target_scope_id: e.w.scopes.org }));
      expect(await requirements(n.id)).toEqual([{ recorded_scope_id: e.w.scopes.fin, state: "required" }]);
      // (b) a new proposal that declares N2: the snapshot of N2 brings F1 along.
      const z6 = itemOf(await remember({ title: "Z6", content: "x", target_scope_id: e.w.scopes.org, sources: [{ type: "item", item_id: n2.id }] }));
      expect(await requirements(z6.id)).toEqual([{ recorded_scope_id: e.w.scopes.fin, state: "required" }]);
    });

    it("TC-LEAK-092, 093: titles seen in Finance ask a steward of Finance, when the note is written with a target, when it is proposed later and through a note of one's own; not when Finance is the target", async () => {
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.carol, title: "Fin item", content: "x" });
      const listed = (id: string, scope: string) => e.k.db.pool.query("insert into readlog.entries (person_handle, version_id, recorded_scope_id, kind) values ($1, $2, $3, 'listed')", [e.w.alice, id, scope]);
      const kept = async (id: string) => (await e.k.db.pool.query<{ scope_id: string }>("select scope_id from version_listed_scopes where version_id = $1", [id])).rows.map((r) => r.scope_id);
      await listed(f1, e.w.scopes.fin);
      const direct = itemOf(await remember({ title: "Z1", content: "x", target_scope_id: e.w.scopes.org }));
      const n = itemOf(await remember({ title: "N", content: "x" }));
      const home = itemOf(await remember({ title: "Z2", content: "x", target_scope_id: e.w.scopes.fin }));
      // No tool result names the title, its note or the scope (REQ-SEC-084 item 6).
      expect(JSON.stringify([direct, n])).not.toMatch(new RegExp(`${f1}|${e.w.scopes.fin}`));
      expect((await e.k.db.pool.query("select 1 from version_sources where source_version_id = $1", [f1])).rowCount).toBe(0);
      expect(await requirements(direct.id)).toEqual([{ recorded_scope_id: e.w.scopes.fin, state: "required" }]);
      expect(await requirements(home.id)).toEqual([]);
      await retimeReadLog(e.k.db.pool, 9 * 3_600_000);
      expect(await kept(n.id)).toEqual([e.w.scopes.fin]);
      itemOf(await propose({ item_id: n.id, target_scope_id: e.w.scopes.org }));
      expect(await requirements(n.id)).toEqual([{ recorded_scope_id: e.w.scopes.fin, state: "required" }]);
      expect((await get(n.id)).isError).toBe(false);
      const later = itemOf(await remember({ title: "Z3", content: "x", target_scope_id: e.w.scopes.org }));
      expect(await requirements(later.id)).toEqual([{ recorded_scope_id: e.w.scopes.fin, state: "required" }]);
      // Opened as well: one requirement, from the source (item 2).
      expect((await get(f1)).isError).toBe(false);
      const both = itemOf(await remember({ title: "Z4", content: "x", target_scope_id: e.w.scopes.org }));
      expect(await kept(both.id)).toEqual([]);
      expect(await requirements(both.id)).toEqual([{ recorded_scope_id: e.w.scopes.fin, state: "required" }]);
    });

    it("a proposal with sources in two incompatible scopes has one requirement per scope", async () => {
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.carol, title: "Fin item", content: "x" });
      const id = await priv();
      await observed(id, f1, e.w.scopes.fin);
      await observed(id, `iv_${randomBytes(13).toString("hex").slice(0, 26)}`, e.w.scopes.other);
      itemOf(await propose({ item_id: id, target_scope_id: e.w.scopes.org }));
      expect(await requirements(id)).toEqual([e.w.scopes.fin, e.w.scopes.other].sort().map((s) => ({ recorded_scope_id: s, state: "required" })));
    });

    it("a removed source is still checked against the scope recorded for it, and what lies behind a removed one is walked", async () => {
      const id = await priv();
      const gone = `iv_${randomBytes(13).toString("hex").slice(0, 26)}`; // not in the item store: removed
      const behind = `iv_${randomBytes(13).toString("hex").slice(0, 26)}`;
      await observed(id, gone, e.w.scopes.org); // compatible with the org target
      await e.source(id, behind, "chain", e.w.scopes.other, gone); // recorded as reached through the removed version
      itemOf(await propose({ item_id: id, target_scope_id: e.w.scopes.org }));
      expect(await requirements(id)).toEqual([{ recorded_scope_id: e.w.scopes.other, state: "required" }]);
    });

    it("a proposal that needs a declassification stays pending, is not ready, and appears in no steward's view in this slice", async () => {
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "published", writer: e.w.carol, title: "Fin item", content: "x" });
      const id = await priv();
      await observed(id, f1, e.w.scopes.fin);
      itemOf(await propose({ item_id: id, target_scope_id: e.w.scopes.org }));
      expect((await row(id)).status).toBe("pending");
      expect((await get(id, e.w.carol)).structured).toEqual(NOT_FOUND.structured);
      expect((await get(id, e.w.bob)).structured).toEqual(NOT_FOUND.structured);
    });
  });
});
