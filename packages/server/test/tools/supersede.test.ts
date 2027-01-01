// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { INVALID_INPUT, NOT_CORRECTABLE, NOT_FOUND, UNAVAILABLE, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import type { WireItem } from "../../src/tools/wire.js";
import type { Pdp } from "../../src/authz/pdp.js";
import { addAgent, addGrant } from "../helpers/authz.js";
import { startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

// `brain_supersede` (REQ-TOOL-801, 802, REQ-WRT-030, 031, 033, REQ-AUTHZ-042, REQ-SEC-034, 071; T1, T2, T6). Publishing a correction is `test/items/approve.test.ts`.
describe("brain_supersede", () => {
  let a: ApprovalEnv;
  beforeAll(async () => {
    a = await startApprovalEnv();
    const pool = a.e.k.db.pool;
    const org = a.e.w.orgId;
    await addAgent(pool, org, "ag-brand-new", "new");
    // Exactly what a correction of a shared version asks for: no `propose` and no `write_private`.
    await addAgent(pool, org, "ag-correct", "approved");
    for (const selector of ["groups", "org"] as const) await addGrant(pool, "ag-correct", { selector, actions: ["read", "supersede"], effect: "allow" });
    await addGrant(pool, "ag-correct", { selector: "private", actions: ["read", "write_private"], effect: "deny" });
    await addAgent(pool, org, "ag-blind", "approved");
    for (const selector of ["groups", "org"] as const) await addGrant(pool, "ag-blind", { selector, actions: ["supersede"], effect: "allow" });
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    await a.e.reset();
  });

  const pool = () => a.e.k.db.pool;
  const fin = () => a.e.w.scopes.fin;
  const mine = () => a.e.w.scopes.priv.alice;
  const text = { title: "Corrected", content: "The right number" };
  const supersede = (id: string, over: Record<string, unknown> = {}, person = a.e.w.alice, agent = "ag-correct") => a.e.call("brain_supersede", { item_id: id, ...text, ...over }, { person, agent });
  const shared = (over: Partial<Parameters<typeof a.e.put>[0]> = {}) => a.e.put({ scope: fin(), kind: "group", writer: a.e.w.carol, title: "Forecast", content: "The wrong number", ...over });
  const draft = (over: Partial<Parameters<typeof a.e.put>[0]> = {}) => a.e.put({ scope: mine(), kind: "private", writer: a.e.w.alice, title: "Draft", content: "First try", ...over });
  const unknown = () => `iv_${randomBytes(13).toString("hex").slice(0, 26)}`;
  const itemOf = (o: ToolOutcome): WireItem => {
    expect(o.isError, JSON.stringify(o.structured)).toBe(false);
    expect(validOutput("brain_supersede", o.structured)).toBe(true);
    return (o.structured as { item: WireItem }).item;
  };
  const row = async (id: string) => (await pool().query("select item_id, status, scope_id, target_scope_id, supersedes, superseded_at, version_number from item_versions where id = $1", [id])).rows[0];
  const events = async (id: string) => (await pool().query("select event, actor_handle, agent_client_id, channel from version_events where version_id = $1 order by id", [id])).rows;
  /** Everything a write leaves behind, in both databases. */
  const stored = async () => ({
    versions: (await pool().query("select id, status, superseded_at from item_versions order by id")).rows,
    log: (await pool().query("select person_handle, version_id from readlog.entries order by 1, 2")).rows,
    events: Number((await pool().query("select count(*) as n from version_events")).rows[0].n),
    keys: Number((await a.e.kr.query("select count(*) as n from item_data_keys")).rows[0].n),
  });

  it("a correction of a published version is pending to the same scope, and the predecessor stays as it is (T2, TC-LEAK-024)", async () => {
    const old = await shared();
    const before = JSON.stringify((await a.e.call("brain_get", { item_id: old }, { person: a.e.w.alice })).structured);
    const r = await supersede(old);
    const item = itemOf(r);
    expect(item).toMatchObject({ status: "pending", supersedes: old, ...text, scope: { type: "private" }, target_scope: { id: fin(), type: "group", name: "Finance" }, provenance: { writer: { id: a.e.w.alice }, agent: { client_id: "ag-correct" }, sources: [] } });
    expect(item.version).toBeUndefined();
    expect((r.structured as { predecessor_id: string }).predecessor_id).toBe(old);
    // The same note: one item ID for the chain. A proposal of its own, with nothing to declassify: the predecessor is in the target scope.
    const was = await row(old);
    expect(await row(item.id)).toMatchObject({ item_id: was.item_id, status: "pending", scope_id: mine(), target_scope_id: fin(), supersedes: old, version_number: null });
    expect(was).toMatchObject({ status: "published", superseded_at: null });
    expect((await pool().query("select state from proposals where version_id = $1", [item.id])).rows).toEqual([{ state: "open" }]);
    expect((await pool().query("select 1 from declassifications where proposal_version_id = $1", [item.id])).rows).toEqual([]);
    expect((await events(item.id)).map((x) => x.event)).toEqual(["write", "propose"]);
    expect(await events(old)).toEqual([]);
    for (const person of [a.e.w.alice, a.e.w.carol]) {
      const now = await a.e.call("brain_get", { item_id: old }, { person });
      expect(JSON.stringify(now.structured), person).toBe(before);
    }
  });

  it("a correction of a private version is private, and replaces it at once (T1 and T6)", async () => {
    const old = await draft();
    const item = itemOf(await supersede(old, {}, a.e.w.alice, "ag-brand-new")); // a new agent may, by its defaults
    expect(item).toMatchObject({ status: "private", supersedes: old, scope: { type: "private" } });
    expect(item).not.toHaveProperty("target_scope");
    const was = await row(old);
    expect(was).toMatchObject({ status: "superseded", superseded_at: a.e.k.clock.now() });
    expect((await row(item.id)).item_id).toBe(was.item_id);
    expect(await events(old)).toEqual([{ event: "supersede", actor_handle: a.e.w.alice, agent_client_id: "ag-brand-new", channel: "mcp" }]);
    const get = async (id: string) => ((await a.e.call("brain_get", { item_id: id }, { person: a.e.w.alice })).structured as { item: WireItem }).item;
    expect(await get(old)).toMatchObject({ status: "superseded", superseded_by: item.id });
    // It is out of the search index, and the link stays while the correction waits for a steward.
    expect((await pool().query("select 1 from search.entries where version_id = $1", [old])).rows).toEqual([]);
    expect((await a.e.call("brain_propose", { item_id: item.id, target_scope_id: fin() }, { person: a.e.w.alice })).isError).toBe(false);
    expect(await get(old)).toMatchObject({ superseded_by: item.id });
  });

  it("two corrections of one private version at once: one replaces it, the other stores nothing, no data key either", async () => {
    const old = await draft();
    const before = await stored();
    const res = await Promise.all([supersede(old, { title: "A" }, a.e.w.alice, "ag-all"), supersede(old, { title: "B" }, a.e.w.alice, "ag-all")]);
    expect(res.filter((r) => !r.isError)).toHaveLength(1);
    expect(res.find((r) => r.isError)).toEqual(NOT_CORRECTABLE);
    const after = await stored();
    expect(after.versions).toHaveLength(before.versions.length + 1);
    expect(after.keys).toBe(before.keys + 1);
    expect((await events(old)).map((x) => x.event)).toEqual(["supersede"]);
  });

  it.each([
    ["once, is tried again on what is there now", 1],
    ["each time, is unavailable and stores nothing, and never says that the draft cannot be corrected", Infinity],
  ])("a correction of a draft whose search row is changed while it runs, %s", async (_name, times) => {
    const old = await draft();
    const before = await stored();
    let left = times;
    const wrapPdp = (p: Pdp): Pdp => ({
      ...p,
      evaluations: async (r) => {
        const out = await p.evaluations(r);
        if (left-- > 0) await pool().query("update search.entries set version_id = version_id");
        return out;
      },
    });
    const r = await a.e.call("brain_supersede", { item_id: old, ...text }, { person: a.e.w.alice, agent: "ag-all", wrapPdp });
    if (times === 1) {
      itemOf(r);
      expect((await row(old)).status).toBe("superseded");
      expect((await stored()).versions).toHaveLength(before.versions.length + 1);
    } else {
      expect(r).toEqual(UNAVAILABLE);
      expect(await stored()).toEqual(before);
    }
  });

  describe("a version that cannot be corrected (REQ-WRT-033)", () => {
    it.each([
      ["a replaced shared version", () => shared({ status: "superseded" })],
      ["the caller's own replaced draft", () => draft({ status: "superseded" })],
      ["the caller's own pending version", () => a.proposal()],
      ["a correction that was returned", async () => draft({ supersedes: await shared() })],
      ["a correction that was returned, of a version replaced since", async () => draft({ supersedes: await shared({ status: "superseded" }) })],
      ["a correction that was returned, of a version withheld since", async () => draft({ supersedes: await shared({ status: "withheld" }) })],
    ])("%s is invalid_state, with nothing stored", async (_name, make) => {
      const id = await make();
      const before = await stored();
      expect(await supersede(id, {}, a.e.w.alice, "ag-all")).toEqual(NOT_CORRECTABLE);
      expect(await stored()).toEqual(before);
    });

    it("what the caller may not correct is the answer for an unknown ID, with nothing stored", async () => {
      const cases: Array<[string, string, string]> = [
        ["withheld", await shared({ status: "withheld" }), a.e.w.alice],
        ["another writer's pending version, for its steward", await a.proposal(), a.e.w.carol],
        ["another person's draft", await draft(), a.e.w.carol],
        ["another person's replaced draft", await draft({ status: "superseded" }), a.e.w.carol],
        ["a published version of a scope the person is not in", await shared(), a.e.w.bob],
        ["a replaced version of a scope the person is not in", await shared({ status: "superseded" }), a.e.w.bob],
      ];
      const before = await stored();
      const none = JSON.stringify(await supersede(unknown()));
      expect(none).toBe(JSON.stringify(NOT_FOUND));
      for (const [name, id, person] of cases) expect(JSON.stringify(await supersede(id, {}, person, "ag-all")), name).toBe(none);
      expect(await stored()).toEqual(before);
    });
  });

  it("both principals count: a shared version needs read and supersede on its scope, an own draft read and write_private on private", async () => {
    const pub = await shared();
    const own = await draft();
    const old = await shared({ status: "superseded" });
    for (const [id, agents] of [[pub, ["ag-brand-new", "ag-nowrite", "ag-blind"]], [own, ["ag-correct", "ag-nowrite", "ag-nopriv", "ag-wonly"]], [old, ["ag-brand-new", "ag-nowrite", "ag-blind"]]] as const) {
      for (const agent of agents) expect(await supersede(id, {}, a.e.w.alice, agent), agent).toEqual(NOT_FOUND);
    }
    // No propose and no write_private is asked for a shared version (REQ-WRT-033).
    itemOf(await supersede(pub));
  });

  it("the predecessor counts as a declared source and is not added to the citations; the sources of a draft go with it (REQ-SEC-034, TC-LEAK-037 (c))", async () => {
    const people = a.e.w.scopes.other;
    const secret = await a.e.put({ scope: people, kind: "group", writer: a.hana, title: "People note", content: "s" });
    const old = await draft();
    await a.e.source(old, secret, "observed", people);
    const pub = await shared();
    const first = itemOf(await supersede(old, { sources: [{ type: "external", uri: "https://example.com/doc" }, { type: "item", item_id: pub }] }, a.e.w.alice, "ag-all"));
    expect(first.provenance.sources).toEqual([{ type: "external", uri: "https://example.com/doc" }, { type: "item", item_id: pub }]);
    const direct = async (id: string) => (await pool().query("select source_version_id as id, kind from version_sources where version_id = $1 and via_version_id is null", [id])).rows;
    expect(await direct(first.id)).toEqual(expect.arrayContaining([{ id: old, kind: "declared" }, { id: pub, kind: "declared" }, { id: secret, kind: "observed" }]));
    // So a proposal of the correction needs what a proposal of the draft would have needed.
    expect((await a.e.call("brain_propose", { item_id: first.id, target_scope_id: fin() }, { person: a.e.w.alice })).isError).toBe(false);
    expect((await pool().query("select recorded_scope_id from declassifications where proposal_version_id = $1", [first.id])).rows).toEqual([{ recorded_scope_id: people }]);
    const second = itemOf(await supersede(pub));
    expect(second.provenance.sources).toEqual([]);
    expect(await direct(second.id)).toContainEqual({ id: pub, kind: "declared" });
  });

  it("the titles its writer had seen count for a correction as for any other write (REQ-SEC-084)", async () => {
    const people = a.e.w.scopes.other;
    const [pub, title] = [await shared(), await a.e.put({ scope: people, kind: "group", writer: a.hana, title: "People note", content: "s" })];
    const old = await draft();
    const asked = async (id: string) => (await pool().query("select recorded_scope_id as s from declassifications where proposal_version_id = $1", [id])).rows.map((r) => r.s);
    const kept = async (id: string) => (await pool().query("select scope_id as s from version_listed_scopes where version_id = $1", [id])).rows.map((r) => r.s);
    await pool().query("insert into readlog.entries (person_handle, version_id, recorded_scope_id, kind) values ($1, $2, $3, 'listed')", [a.e.w.alice, title, people]);
    const fix = itemOf(await supersede(pub));
    expect([await kept(fix.id), await asked(fix.id)]).toEqual([[people], [people]]);
    // A correction of a draft keeps them, also for the correction of that one after the window, and they are asked for when it is proposed.
    const second = itemOf(await supersede(old, {}, a.e.w.alice, "ag-all"));
    await pool().query("delete from readlog.entries");
    const third = itemOf(await supersede(second.id, {}, a.e.w.alice, "ag-all"));
    expect([await kept(second.id), await kept(third.id)]).toEqual([[people], [people]]);
    expect((await a.e.call("brain_propose", { item_id: third.id, target_scope_id: fin() }, { person: a.e.w.alice })).isError).toBe(false);
    expect(await asked(third.id)).toEqual([people]);
  });

  it("carries the label the call gives, or none (REQ-TOOL-802)", async () => {
    const old = await shared({ label: "Confidential" });
    expect(itemOf(await supersede(old))).not.toHaveProperty("label");
    expect(itemOf(await supersede(old, { label: "Public" })).label).toEqual({ name: "Public", rank: 0 });
  });

  it("the arguments come first, then what the caller may not see, then the state (REQ-TOOL-007)", async () => {
    const old = await shared({ status: "superseded" });
    const before = await stored();
    for (const bad of [{ target_scope_id: fin() }, { title: " " }, { title: "\u200b" }, { content: "" }, { label: "Unknown" }, { item_id: "" }]) expect(await supersede(old, bad), JSON.stringify(bad)).toEqual(INVALID_INPUT);
    expect(await supersede(old, { sources: [{ type: "item", item_id: unknown() }] })).toEqual(NOT_FOUND);
    expect(await stored()).toEqual(before);
  });

  it("is unavailable while writes are paused, the same for any ID (REQ-SEC-071)", async () => {
    const old = await shared();
    await pool().query("update read_log_state set resume_at = $1", [new Date(a.e.k.clock.now().getTime() + 3_600_000)]);
    try {
      for (const id of [old, unknown()]) expect(await supersede(id)).toEqual(UNAVAILABLE);
    } finally {
      await pool().query("update read_log_state set resume_at = null");
    }
  });
});
