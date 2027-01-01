// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import Fastify from "fastify";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { AccountRecordStore } from "../../src/accounts/store.js";
import { settleAlerts } from "../../src/alerts/raise.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { makeIntegrityReporter } from "../../src/items/integrity.js";
import { readLogStartup } from "../../src/items/read-log.js";
import { registerTamper } from "../../src/test-seam/tamper.js";
import { ContextRejected } from "../../src/authz/context.js";
import type { Pdp } from "../../src/authz/pdp.js";
import { INVALID_INPUT, NOT_FOUND, UNAVAILABLE, toCallToolResult, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import type { WireItem } from "../../src/tools/wire.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

describe("brain_get (REQ-TOOL-301, 007, 008, 009; REQ-ITEM-013, 021; REQ-RET-007)", () => {
  let e: ToolEnv;
  beforeAll(async () => {
    e = await startToolEnv();
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    expect(e.alarms).toEqual([]);
  });

  const RANDOM = "iv_00000000000000000000000000";
  const get = (id: unknown, person = e.w.bob, agent = "ag-all", wrapPdp?: (p: Pdp) => Pdp) => e.call("brain_get", { item_id: id }, { person, agent, ...(wrapPdp ? { wrapPdp } : {}) });
  const item = (o: ToolOutcome): WireItem => {
    expect(o.isError, JSON.stringify(o.structured)).toBe(false);
    expect(validOutput("brain_get", o.structured)).toBe(true);
    return (o.structured as { item: WireItem }).item;
  };
  const org = (title = "Policy", content = "p") => e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title, content });

  it("returns a published version of the caller's scope with its approver, version number and the agent as it was at write time", async () => {
    const id = await org("Expense policy", "Receipts above 50 euro.");
    const w = item(await get(id));
    expect(w).toMatchObject({
      id,
      org_id: e.w.orgId,
      version: 1,
      status: "published",
      scope: { id: e.w.scopes.org, type: "org", name: "Acme" },
      title: "Expense policy",
      content: "Receipts above 50 euro.",
      trust_level: "reviewed",
      agent_written: true,
      provenance: { writer: { id: e.w.carol, type: "user" }, agent: { client_id: "ag-all", name: "Test agent", assurance: "A3" }, approver: { id: "ph_approver", type: "user" }, sources: [] },
    });
    expect(JSON.stringify(w)).not.toContain("display_name");
    expect(toCallToolResult(await get(id)).content[0]).toMatchObject({ type: "text" });
  });

  // REQ-PRIN-026 item 4, REQ-PROV-009, REQ-AUTHZ-043 (display names), TC-CRYPT-028.
  describe("the display name of the writer and the approver", () => {
    let store: AccountRecordStore;
    let mine: string;
    beforeEach(async () => {
      store = new AccountRecordStore({ pool: e.k.db.app, keys: e.k.keys, ring: e.ring, clock: e.k.clock, report: makeIntegrityReporter({ pool: e.k.db.app, ring: e.ring, clock: e.k.clock }) });
      e.accounts.current = store;
      mine = await e.put({ scope: e.w.scopes.priv.carol, kind: "private", writer: e.w.carol, title: "Mine", content: "blue ink" });
    });
    afterEach(() => void (e.accounts.current = undefined));
    const show = (h: string, name?: string) => store.changeRecord(h as PersonHandle, (r) => (name === undefined ? void delete r.displayName : void (r.displayName = name)));
    const writers = async () => {
      const at = { person: e.w.carol };
      const list = (o: ToolOutcome) => (o.structured as { results: WireItem[] }).results.map((i) => i.provenance.writer);
      const made = await e.call("brain_remember", { title: "New", content: "green" }, at);
      return [item(await get(mine, e.w.carol)).provenance.writer, ...list(await e.call("brain_search", { query: "blue ink" }, at)).slice(0, 1), (made.structured as { item: WireItem }).item.provenance.writer];
    };

    it("get, search, remember and propose carry it once it is set, and drop it once it is removed", async () => {
      const bare = { id: e.w.carol, type: "user" };
      expect(await writers()).toEqual([bare, bare, bare]);
      await show(e.w.carol, "Carol Jones");
      const named = { ...bare, display_name: "Carol Jones" };
      expect(await writers()).toEqual([named, named, named]);
      const proposed = await e.call("brain_propose", { item_id: mine, target_scope_id: e.w.scopes.org }, { person: e.w.carol });
      expect((proposed.structured as { item: WireItem }).item.provenance.writer).toEqual(named);
      await show(e.w.carol);
      expect((await writers())[0]).toEqual(bare);
    });

    it("a record that does not open leaves the bare reference and one alert; no connection of the request is held while records are read", async () => {
      const id = await org();
      await show(e.w.carol, "Carol Jones");
      const open = vi.spyOn(store, "openRecords").mockImplementation(async (hs) => {
        expect(e.k.db.app.totalCount - e.k.db.app.idleCount, "no connection of the pool is out").toBe(0);
        return AccountRecordStore.prototype.openRecords.call(store, hs);
      });
      // The approver of the seeded version has no record at all.
      expect(item(await get(id)).provenance).toMatchObject({ writer: { display_name: "Carol Jones" }, approver: { id: "ph_approver", type: "user" } });
      expect(item(await get(id)).provenance.approver).toEqual({ id: "ph_approver", type: "user" });
      expect(open).toHaveBeenCalledTimes(2);
      // A search page reads its people in one call, and not before its own connection is back (Remy N3, N4).
      await org("Second");
      expect((((await e.call("brain_search", { query: "blue ink" }, { person: e.w.carol })).structured) as { results: WireItem[] }).results.length).toBeGreaterThan(1);
      expect(open.mock.calls.slice(2).map(([hs]) => new Set(hs))).toEqual([new Set([e.w.carol, "ph_approver"])]);
      await settleAlerts(e.k.db.pool);
      expect((await e.k.db.pool.query("select 1 from integrity_alerts")).rowCount).toBe(1);
      await show(e.w.carol);
    });

    it("the key service away: get, search and propose are unavailable and change nothing; a note already stored is returned without the name", async () => {
      e.accounts.current = { openRecords: async (hs) => new Map(hs.map((h) => [h, { kind: "unavailable" }])) };
      expect(await get(mine, e.w.carol)).toBe(UNAVAILABLE);
      expect(await e.call("brain_search", { query: "blue ink" }, { person: e.w.carol })).toBe(UNAVAILABLE);
      expect(await e.call("brain_propose", { item_id: mine, target_scope_id: e.w.scopes.org }, { person: e.w.carol })).toBe(UNAVAILABLE);
      expect(await e.call("brain_list_pending", {}, { person: e.w.carol })).toEqual(expect.objectContaining({ isError: false })); // nobody to name
      expect((await e.k.db.pool.query("select status from item_versions where id = $1", [mine])).rows).toEqual([{ status: "private" }]);
      const made = await e.call("brain_remember", { title: "New", content: "green" }, { person: e.w.carol });
      expect((made.structured as { item: WireItem }).item.provenance.writer).toEqual({ id: e.w.carol, type: "user" });
      // A record that cannot be read at all: every reading tool is unavailable, with a line for the operator (REQ-AUTHZ-043, Display names).
      await e.put({ scope: e.w.scopes.priv.carol, kind: "private", status: "pending", writer: e.w.carol, title: "Waiting", content: "w", target: { id: e.w.scopes.org, kind: "org" } });
      e.accounts.current = { openRecords: async () => Promise.reject(new Error("timeout exceeded when trying to connect")) };
      for (const [tool, args] of [["brain_get", { item_id: mine }], ["brain_search", { query: "blue ink" }], ["brain_list_pending", {}]] as const) {
        expect(await e.call(tool, args, { person: e.w.carol }), tool).toBe(UNAVAILABLE);
        expect(e.logs.at(-1)).toMatch(new RegExp(`^${tool} unavailable: names: `));
      }
    });
  });

  describe("REQ-TOOL-008: absent, hidden, denied and not shown are one answer", () => {
    it("a random id, a hidden group item, another person's private note and pending proposal, and a withheld item are the same constant, byte for byte", async () => {
      const hidden = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "Finance only", content: "f" });
      const theirNote = await e.put({ scope: e.w.scopes.priv.carol, kind: "private", writer: e.w.carol, title: "Carol's note", content: "n" });
      const theirPending = await e.put({ scope: e.w.scopes.priv.carol, kind: "private", status: "pending", writer: e.w.carol, title: "Proposal", content: "x", target: { id: e.w.scopes.org, kind: "org" } });
      const withheld = await e.put({ scope: e.w.scopes.org, kind: "org", status: "withheld", writer: e.w.carol, title: "Withheld", content: "w" });
      const answers = await Promise.all([RANDOM, hidden, theirNote, theirPending, withheld].map((id) => get(id)));
      for (const a of answers) expect(a).toBe(NOT_FOUND);
      expect(new Set(answers.map((a) => JSON.stringify(toCallToolResult(a)))).size).toBe(1);
    });

    it("the person's own private note is NOT_FOUND through an agent that may not read private, and readable through one that may", async () => {
      const note = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title: "Mine", content: "m" });
      expect(await get(note, e.w.alice, "ag-nopriv")).toBe(NOT_FOUND);
      expect(item(await get(note, e.w.alice, "ag-all")).scope).toEqual({ id: e.w.scopes.priv.alice, type: "private", name: "Private" });
    });

    it("a person's own pending version names its target scope; nobody else can read it", async () => {
      const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "pending", writer: e.w.alice, title: "Proposal", content: "x", target: { id: e.w.scopes.fin, kind: "group" } });
      const w = item(await get(id, e.w.alice));
      expect(w).toMatchObject({ status: "pending", scope: { type: "private", name: "Private" }, target_scope: { id: e.w.scopes.fin, type: "group", name: "Finance" } });
      expect(await get(id, e.w.carol)).toBe(NOT_FOUND); // a fellow group member
    });
  });

  describe("REQ-TOOL-007, 009: order of checks", () => {
    it("validation comes first: an invalid argument is invalid_input even when the context cannot be established", async () => {
      const down = (pdp: Pdp): Pdp => ({ ...pdp, health: async () => false });
      expect(await get(5, e.w.bob, "ag-all", down)).toBe(INVALID_INPUT);
      expect(await e.call("brain_get", { item_id: "iv_1", extra: 1 }, { person: e.w.bob, wrapPdp: down })).toBe(INVALID_INPUT);
      expect(await get(RANDOM, e.w.bob, "ag-all", down)).toBe(UNAVAILABLE);
    });

    it("an unavailable decision point is the same unavailable for an existing and for a random id", async () => {
      const id = await org();
      const down = (pdp: Pdp): Pdp => ({ ...pdp, health: async () => false });
      expect(await get(id, e.w.bob, "ag-all", down)).toBe(UNAVAILABLE);
      expect(await get(RANDOM, e.w.bob, "ag-all", down)).toBe(UNAVAILABLE);
    });

    it("a decision about the named item that fails after the context is established is a deny: NOT_FOUND, the same as for a random id", async () => {
      const id = await org();
      const flaky = (pdp: Pdp): Pdp => ({ ...pdp, evaluations: async () => { throw new Error("pdp failed"); } });
      expect(await get(id, e.w.bob, "ag-all", flaky)).toBe(NOT_FOUND);
      expect(await get(RANDOM, e.w.bob, "ag-all", flaky)).toBe(NOT_FOUND);
    });

    it("a blocked agent is a rejected context, which the endpoint answers with HTTP 401", async () => {
      await expect(get(RANDOM, e.w.bob, "ag-blocked")).rejects.toBeInstanceOf(ContextRejected);
    });
  });

  describe("REQ-ITEM-021: successors and predecessors", () => {
    const replacedAt = (id: string) => e.k.db.pool.query("update item_versions set superseded_at = '2026-12-02T08:00:00Z' where id = $1", [id]);

    it("a member reads a superseded version with its links and the time it was replaced; a non-member gets the answer for a random id", async () => {
      const old = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "superseded", writer: e.w.carol, title: "v1", content: "old" });
      const cur = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "v2", content: "new", supersedes: old });
      await replacedAt(old);
      const was = item(await get(old, e.w.alice));
      expect(was).toMatchObject({ status: "superseded", superseded_by: cur, provenance: { superseded_at: "2026-12-02T08:00:00.000Z" } });
      expect(item(await get(cur, e.w.alice))).toMatchObject({ status: "published", supersedes: old });
      expect(await get(old, e.w.bob)).toBe(NOT_FOUND);
      expect(await get(old, e.w.alice, "ag-nopriv")).not.toBe(NOT_FOUND); // the grant on the group is enough
    });

    it("the owner reads their own superseded draft, through an agent that may read private; nobody else does", async () => {
      const old = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "superseded", writer: e.w.alice, title: "draft 1", content: "old" });
      const cur = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "pending", writer: e.w.alice, title: "draft 2", content: "new", supersedes: old, target: { id: e.w.scopes.fin, kind: "group" } });
      // T6 replaced the draft when its successor was written, so the link stays while the successor waits.
      expect(item(await get(old, e.w.alice))).toMatchObject({ status: "superseded", scope: { type: "private" }, superseded_by: cur });
      expect(await get(old, e.w.alice, "ag-nopriv")).toBe(NOT_FOUND);
      for (const other of [e.w.bob, e.w.carol]) expect(await get(old, other)).toBe(NOT_FOUND);
    });

    it.each(["pending", "private"] as const)("a %s correction of a shared version gives no superseded_by, to its writer either (TC-LEAK-024, 112)", async (status) => {
      const cur = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "v1", content: "current" });
      const before = JSON.stringify(item(await get(cur, e.w.alice)));
      const c = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status, writer: e.w.alice, title: "v2", content: "better", supersedes: cur, ...(status === "pending" ? { target: { id: e.w.scopes.fin, kind: "group" as const } } : {}) });
      expect(JSON.stringify(item(await get(cur, e.w.alice)))).toBe(before);
      expect(item(await get(c, e.w.alice))).toMatchObject({ supersedes: cur });
      // Nor once another correction has replaced it: the link names that one alone.
      await e.k.db.pool.query("update item_versions set status = 'superseded' where id = $1", [cur]);
      const won = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "v2 of carol", content: "published", supersedes: cur });
      expect(item(await get(cur, e.w.alice)).superseded_by).toBe(won);
    });

    it("a successor the caller may not see is omitted without a marker", async () => {
      const cur = await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title: "v1", content: "current" });
      await e.put({ scope: e.w.scopes.org, kind: "org", status: "withheld", writer: e.w.carol, title: "v2", content: "held back", supersedes: cur });
      const w = item(await get(cur));
      expect("superseded_by" in w).toBe(false);
    });
  });

  describe("REQ-AUTHZ-033, REQ-RET-007: ORG2, a shared version that cites a hidden one", () => {
    it("bob sees no F1 id, no placeholder and no count; alice, who may read F1, sees it; the result is what it would be had F1 never been cited", async () => {
      const f1 = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "F1", content: "finance only" });
      const f2 = await e.put({ scope: e.w.scopes.fin, kind: "group", writer: e.w.carol, title: "F2", content: "finance only, deeper" });
      const v = await org("Visible source", "v");
      const org2 = await org("ORG2", "cites F1 and V");
      await e.cite(org2, [f1, v]);
      await e.source(org2, f1, "declared", e.w.scopes.fin);
      await e.source(org2, v, "declared", e.w.scopes.org);
      await e.source(org2, f2, "observed", e.w.scopes.fin);
      await e.source(org2, f2, "chain", e.w.scopes.fin, f1); // never on the wire, for anyone
      const control = await org("ORG3", "cites V only");
      await e.cite(control, [v]);
      await e.source(control, v, "declared", e.w.scopes.org);

      const bob = item(await get(org2, e.w.bob));
      const text = JSON.stringify(bob);
      expect(text).not.toContain(f1);
      expect(text).not.toContain(f2);
      expect(bob.provenance.sources).toEqual([{ type: "item", item_id: v }]);
      expect("observed_sources" in bob.provenance).toBe(false);
      const same = (w: WireItem) => JSON.stringify({ ...w.provenance, created_at: "" }).replaceAll(w.id, "");
      expect(same(bob)).toBe(same(item(await get(control, e.w.bob))));

      const alice = item(await get(org2, e.w.alice));
      expect(alice.provenance.sources).toEqual([{ type: "item", item_id: f1 }, { type: "item", item_id: v }]);
      expect(alice.provenance.observed_sources).toEqual([{ type: "item", item_id: f2 }]); // the observed row, not the chain row naming F1
      expect(alice.provenance.sources).not.toContainEqual({ type: "item", item_id: f2 });
    });
  });

  describe("REQ-AUTHZ-043: a permitted version that cannot be opened", () => {
    it("tampered sealed data is NOT_FOUND, the same bytes as a random id, and leaves a content-free alert", async () => {
      const id = await org();
      await e.k.db.pool.query("update item_versions set body = set_byte(body, 20, get_byte(body, 20) # 255) where id = $1", [id]);
      const a = await get(id);
      expect(a).toBe(NOT_FOUND);
      expect(JSON.stringify(toCallToolResult(a))).toBe(JSON.stringify(toCallToolResult(await get(RANDOM))));
      await settleAlerts(e.k.db.app);
      const alerts = await e.k.db.pool.query<{ kind: string; operator_ref: string }>("select kind, operator_ref from integrity_alerts");
      expect(alerts.rows.length).toBeGreaterThan(0);
      expect(JSON.stringify(alerts.rows)).not.toContain(e.w.bob);
    });

    it("a version whose scope name fails to open is NOT_FOUND and leaves one content-free scope name alert (REQ-CRYPT-002, REQ-AUTHZ-043; TC-CRYPT-007 group runs)", async () => {
      const id = await org();
      const own = (await e.k.db.pool.query<{ sealed_name: Buffer }>("select sealed_name from scopes where id = $1", [e.w.scopes.org])).rows[0]?.sealed_name;
      await e.k.db.pool.query("update scopes set sealed_name = (select sealed_name from scopes where id = $1) where id = $2", [e.w.scopes.fin, e.w.scopes.org]);
      try {
        expect(await get(id)).toBe(NOT_FOUND);
        await settleAlerts(e.k.db.app);
        const alerts = await e.k.db.pool.query<{ kind: string; subject_type: string; subject: string | null; operator_ref: string | null }>("select kind, subject_type, subject, operator_ref from integrity_alerts");
        expect(alerts.rows).toEqual([{ kind: "scope_name", subject_type: "none", subject: null, operator_ref: null }]);
      } finally {
        await e.k.db.pool.query("update scopes set sealed_name = $2 where id = $1", [e.w.scopes.org, own]);
      }
    });

    // Cass's ruling on TC-CRYPT-006 (f): the tampered state must reach the server. Over brain_get the access decision comes first, so only the base action
    // (PA to S-fin, published) gets as far as the integrity check; (f) and (g) are an access denial there, and `test-seam-tamper.test.ts` shows their
    // `bad_state` at the sealing layer. Every one of them answers with the NX-EQ bytes.
    it("after the seam's tamper route, brain_get answers NX-EQ for (f), (g) and the base action, and the base action is recorded as a missing data key", async () => {
      const app = Fastify();
      registerTamper(app, { pool: e.k.db.pool, keyring: e.kr });
      const tamper = async (id: string, set: object) => (await app.inject({ method: "POST", url: "/__test/tamper", payload: { store: "item", versionId: id, set } })).statusCode;
      /** The integrity alert kinds recorded for the data key of a version (the reason of each failure; aggregated per key and hour). */
      const kindsFor = async (id: string) =>
        (await settleAlerts(e.k.db.app), await e.k.db.pool.query<{ kind: string }>("select a.kind from integrity_alerts a join item_versions v on v.dek_id = a.operator_ref where v.id = $1 order by a.kind", [id])).rows.map((r) => r.kind);
      const note = (title: string) => e.put({ scope: e.w.scopes.priv.alice, kind: "private", writer: e.w.alice, title, content: "n" });
      const nxEq = JSON.stringify(toCallToolResult(await get(RANDOM, e.w.alice)));
      try {
        // (f) a private version made published in its own scope: an access denial (a private scope has no members), so no integrity alert.
        const pa = await note("PA");
        expect(await tamper(pa, { status: "published" })).toBe(204);
        expect(JSON.stringify(toCallToolResult(await get(pa, e.w.alice)))).toBe(nxEq);
        expect(await kindsFor(pa)).toEqual([]);
        // #154 option B (REQ-CRYPT-130 item 9): neither (f) nor (g) reaches the decision point, because row-level security already hides a version in a
        // state that is not allowed, so neither raises the decision point's `status_scope` alert; `pdp.test.ts` shows the alert for a state that does.
        const stateAlerts = async (id: string) =>
          (await settleAlerts(e.k.db.app), await e.k.db.pool.query<{ kind: string; subject: string | null; occurrences: number }>("select kind, subject, occurrences from integrity_alerts where operator_ref = $1", [id])).rows;
        expect(await stateAlerts(pa)).toEqual([]);
        // (g) a pending proposal moved to the finance scope while it is still pending: pending is readable in a private scope only.
        const pf = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "pending", writer: e.w.alice, title: "PF", content: "x", target: { id: e.w.scopes.fin, kind: "group" } });
        expect(await tamper(pf, { scopeId: e.w.scopes.fin })).toBe(204);
        expect(JSON.stringify(toCallToolResult(await get(pf, e.w.alice)))).toBe(nxEq);
        expect(await kindsFor(pf)).toEqual([]);
        expect(await stateAlerts(pf)).toEqual([]);
        // The base action: PA to S-fin and published. Alice is a member of Finance, the access decision passes, and no shared wrap with that scope exists.
        const base = await note("base");
        expect(await tamper(base, { scopeId: e.w.scopes.fin, status: "published" })).toBe(204);
        expect(JSON.stringify(toCallToolResult(await get(base, e.w.alice)))).toBe(nxEq);
        expect(await kindsFor(base)).toEqual(["item_missing_data_key"]);
        expect(await stateAlerts(base)).toEqual([]);
      } finally {
        await app.close();
      }
    });

    it("a missing data key is NOT_FOUND; a keyring that cannot be read is unavailable", async () => {
      const id = await org();
      const ok = await org("second", "s");
      await e.kr.query("delete from item_data_keys where dek_id = (select dek_id from (select $1::text as id) x join item_versions v on v.id = x.id limit 1)", [id]).catch(() => undefined);
      const dek = (await e.k.db.pool.query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [id])).rows[0]?.dek_id;
      await e.kr.query("delete from item_data_keys where dek_id = $1", [dek]);
      expect(await get(id)).toBe(NOT_FOUND);
      vi.spyOn(e.ring, "getDataKey").mockRejectedValue(new Error("keyring unavailable"));
      expect(await get(ok)).toBe(UNAVAILABLE);
    });
  });

  // Remy-3, REQ-AUTHZ-043: after the permit, a failure of the item store (here the link tables) is not told apart from an absent item; only the key
  // service, the keyring, the read log and the commit make brain_get unavailable.
  describe("a failure after the permit that is not one of the four unavailable causes is NOT_FOUND (REQ-AUTHZ-043)", () => {
    it("the links of the version cannot be loaded: NOT_FOUND, the same answer as an absent id, and nothing is recorded", async () => {
      const id = await org();
      await e.k.db.pool.query("revoke select on version_citations from witan_app");
      try {
        expect(await get(id)).toBe(NOT_FOUND);
        expect(await get(RANDOM)).toBe(NOT_FOUND);
      } finally {
        await e.k.db.pool.query("grant select on version_citations to witan_app");
      }
      expect((await e.k.db.pool.query("select 1 from readlog.entries")).rowCount).toBe(0);
    });

    // Run 14, TC-LEAK-080 (b): a brain_get answered unavailable and the operator's log said nothing about why. Every unavailable return now logs its stage
    // and the class of the failure: never a name, an ID or content.
    it("every unavailable answer logs its stage and failure class, and nothing else", async () => {
      const id = await org();
      e.logs.length = 0;
      await e.k.db.pool.query("revoke insert on readlog.entries from witan_app");
      try {
        expect(await get(id)).toBe(UNAVAILABLE);
      } finally {
        await e.k.db.pool.query("grant insert on readlog.entries to witan_app");
      }
      expect(e.logs.filter((l) => l.startsWith("brain_get unavailable"))).toEqual(["brain_get unavailable: read_log: db_42501"]);

      e.logs.length = 0;
      vi.spyOn(e.ring, "getDataKey").mockRejectedValue(new Error("keyring unavailable"));
      expect(await get(id)).toBe(UNAVAILABLE);
      vi.restoreAllMocks();
      expect(e.logs.filter((l) => l.startsWith("brain_get unavailable"))).toEqual(["brain_get unavailable: keyring: error"]);

      e.logs.length = 0;
      vi.spyOn(e.k.keys, "serving").mockReturnValue(false);
      expect((await get(id)) === UNAVAILABLE).toBe(true);
      vi.restoreAllMocks();
      // The key service being out is decided before the item tools look anything up, so it is a context failure, with its own line.
      expect(e.logs.join("\n")).toMatch(/unavailable: key_service/);
      expect(e.logs.join("\n")).not.toContain(id);
    });

    it("the keyring failing while the linked versions are checked is still unavailable", async () => {
      const cited = await org("Cited", "c");
      const id = await org("Citing", "x");
      await e.cite(id, [cited]);
      vi.spyOn(e.ring, "getDataKeys").mockRejectedValue(new Error("keyring unavailable"));
      expect(await get(id)).toBe(UNAVAILABLE);
    });
  });

  // TC-LEAK-080 (b), run 14: the read log store is removed while the server is stopped and startup recreates it, which starts the write pause. A read must
  // still be served and recorded in the new store: the pause covers calls that create a version, not reads (REQ-SEC-071). The pool's connections are the
  // ones that were open before the store went away, as they are when only the process restarts around a database that kept running.
  describe("a read during the write pause after the read log store was recreated (TC-LEAK-080 b)", () => {
    it("is served and recorded in the recreated store", async () => {
      const id = await org();
      expect(item(await get(id)).id).toBe(id);
      await e.k.db.pool.query("drop schema readlog cascade");
      try {
        await readLogStartup(e.k.db.cfg, e.k.clock, () => undefined);
        expect((await e.k.db.pool.query("select resume_at from read_log_state")).rows[0]?.resume_at).not.toBeNull();
        e.logs.length = 0;
        expect(item(await get(id)).id).toBe(id);
        expect((await e.k.db.pool.query("select person_handle from readlog.entries where version_id = $1", [id])).rows).toEqual([{ person_handle: e.w.bob }]);
        expect(e.logs.filter((l) => /unavailable/.test(l))).toEqual([]);
      } finally {
        await e.k.db.pool.query("update read_log_state set resume_at = null");
      }
    });
  });

  describe("REQ-SEC-070: the read log", () => {
    it("records the version against the scope it is read from, in the person's own entries", async () => {
      const id = await org();
      item(await get(id, e.w.bob));
      const rows = await e.k.db.pool.query<{ person_handle: string; recorded_scope_id: string }>("select person_handle, recorded_scope_id from readlog.entries where version_id = $1", [id]);
      expect(rows.rows).toEqual([{ person_handle: e.w.bob, recorded_scope_id: e.w.scopes.org }]);
    });

    it("a refused read is not recorded", async () => {
      await get(RANDOM);
      expect((await e.k.db.pool.query("select 1 from readlog.entries")).rowCount).toBe(0);
    });

    it("a read log that cannot be written gives unavailable and no item data (the global table)", async () => {
      const id = await org();
      await e.k.db.pool.query("revoke insert on readlog.entries from witan_app");
      try {
        const r = await get(id);
        expect(r).toBe(UNAVAILABLE);
        expect(JSON.stringify(r)).not.toContain(id);
      } finally {
        await e.k.db.pool.query("grant insert on readlog.entries to witan_app");
      }
    });
  });
});
