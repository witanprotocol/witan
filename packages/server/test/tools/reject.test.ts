// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { INVALID_INPUT, INVALID_STATE, NOT_FOUND, UNAVAILABLE, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import type { WireItem } from "../../src/tools/wire.js";
import { addAgent, addGrant } from "../helpers/authz.js";
import { formFields, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

// brain_reject (REQ-TOOL-701, 702, 007, 008, 012; REQ-SEC-032, REQ-WRT-040, REQ-AUTHZ-022, 042; TC-POIS-025, TC-POIS-028 for reject, TC-POIS-038 run 2). What a
// rejection does to the version, its wraps and its dependants is in test/items/reject.test.ts: the tool runs the same code as the page.
describe("brain_reject", () => {
  let a: ApprovalEnv;
  let floor = 0;
  const pool = () => a.e.k.db.pool;
  const w = () => a.e.w;
  beforeAll(async () => {
    a = await startApprovalEnv();
    const all = async (id: string, groupActions: string[]) => {
      await addAgent(pool(), w().orgId, id, "approved");
      for (const selector of ["groups", "org"] as const) await addGrant(pool(), id, { selector, actions: groupActions, effect: "allow" });
    };
    await all("ag-rej", ["read", "propose", "reject"]);
    await all("ag-rej-noread", ["reject"]);
    await all("ag-rej-denied", ["read", "reject"]);
    await addGrant(pool(), "ag-rej-denied", { selector: "scope", scopeId: w().scopes.fin, actions: ["reject"], effect: "deny" });
    await addAgent(pool(), w().orgId, "ag-new", "new");
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    await a.e.reset();
    a.e.audit.current = a.audit.audit;
    floor = (await pool().query<{ n: number }>("select coalesce(max(seq), 0)::int as n from audit_records")).rows[0]?.n ?? 0;
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const reject = (id: string, person = w().carol, agent = "ag-rej") => a.e.call("brain_reject", { item_id: id }, { person, agent });
  const get = (id: string, person: string) => a.e.call("brain_get", { item_id: id }, { person, agent: "ag-rej" });
  const itemOf = (o: ToolOutcome): WireItem => {
    expect(o.isError, JSON.stringify(o.structured)).toBe(false);
    expect(validOutput("brain_reject", o.structured)).toBe(true);
    return (o.structured as { item: WireItem }).item;
  };
  const audited = async () => (await pool().query<{ action: string; actor: string; agent: string }>("select action, actor, agent from audit_records where seq > $1 order by seq", [floor])).rows;
  const status = async (id: string) => (await a.stateOf(id)).status;

  it("returns the proposal to its writer, gives the steward the version as they saw it, and records who did it through which agent", async () => {
    const hidden = await a.e.put({ scope: w().scopes.priv.alice, kind: "private", status: "private", writer: w().alice, title: "Source", content: "Hers only" });
    const id = await a.proposal({ title: "Forecast", content: "Numbers" });
    await a.e.cite(id, [hidden]);
    const seen = itemOf(await get(id, w().carol));
    const { target_scope, ...rest } = seen;
    expect(target_scope).toMatchObject({ name: "Finance" });
    const r = await reject(id);
    expect(itemOf(r)).toEqual({ ...rest, status: "private" });
    expect(JSON.stringify(r.structured), "a source she may not see is not named").not.toContain(hidden);
    expect(await a.stateOf(id)).toMatchObject({ status: "private", scope_id: w().scopes.priv.alice, target_scope_id: null });
    expect((await pool().query("select event, actor_handle from version_events where version_id = $1 and event = 'reject'", [id])).rows).toEqual([{ event: "reject", actor_handle: w().carol }]);
    expect(await audited()).toEqual([{ action: "version.reject", actor: w().carol, agent: "ag-rej" }]);
    const reads = await pool().query("select recorded_scope_id from readlog.entries where person_handle = $1 and version_id = $2", [w().carol, id]);
    expect(reads.rows, "brain_get and brain_reject each recorded the read").toEqual([{ recorded_scope_id: w().scopes.fin }, { recorded_scope_id: w().scopes.fin }]);

    // REQ-TOOL-702: gone for the steward, kept by the writer, who may propose it again (T14).
    expect(await get(id, w().carol)).toBe(NOT_FOUND);
    expect(await reject(id)).toBe(NOT_FOUND);
    expect(itemOf(await get(id, w().alice))).toMatchObject({ id, status: "private", content: "Numbers" });
    expect(itemOf(await a.e.call("brain_propose", { item_id: id, target_scope_id: w().scopes.fin }, { person: w().alice, agent: "ag-rej" })).status).toBe("pending");
  });

  it("the org scope works the same for its steward, an admin; the writer's display name is shown, and with the key service away nothing is changed", async () => {
    const id = await a.proposal({ target: w().scopes.org, kind: "org" });
    try {
      for (const name of ["brain_reject", "brain_withdraw"] as const) {
        a.e.accounts.current = { openRecords: async (hs) => new Map(hs.map((h) => [h, { kind: "unavailable" }])) };
        expect(await a.e.call(name, { item_id: id }, { person: name === "brain_reject" ? a.admin : w().alice, agent: "ag-rej" })).toBe(UNAVAILABLE);
        expect(await status(id)).toBe("pending");
      }
      a.e.accounts.current = { openRecords: async (hs) => new Map(hs.map((h) => [h, { kind: "ok", record: { displayName: "Alice Smith" } } as never])) };
      const other = await a.proposal({ target: w().scopes.org, kind: "org" });
      for (const o of [await reject(other, a.admin), await a.e.call("brain_withdraw", { item_id: await a.proposal({ target: w().scopes.org, kind: "org" }) }, { person: w().alice, agent: "ag-rej" })]) {
        expect((o.structured as { item: WireItem }).item.provenance.writer).toEqual({ id: w().alice, type: "user", display_name: "Alice Smith" });
      }
    } finally {
      a.e.accounts.current = undefined;
    }
    expect(await reject(id)).toBe(NOT_FOUND); // carol is a member of the org, not its steward
    expect(itemOf(await reject(id, a.admin)).status).toBe("private");
  });

  it("both halves are needed, and every refusal is the one of an unknown ID, with nothing opened and nothing written", async () => {
    const id = await a.proposal();
    const spy = vi.spyOn(a.e.ring, "getDataKey");
    for (const [why, person, agent] of [
      ["the writer, no steward", w().alice, "ag-rej"],
      ["a member, no steward", a.erin, "ag-rej"],
      ["no member", w().bob, "ag-rej"],
      ["a steward of another scope", a.hana, "ag-rej"],
      ["the admin, no steward of it", a.admin, "ag-rej"],
      ["an agent with no reject", w().carol, "ag-all"],
      ["an agent with reject and no read", w().carol, "ag-rej-noread"],
      ["an agent denied reject on this scope", w().carol, "ag-rej-denied"],
      ["a new agent", w().carol, "ag-new"],
    ] as const) expect(await reject(id, person, agent), why).toBe(NOT_FOUND);
    expect(await reject("iv_00000000000000000000000000")).toBe(NOT_FOUND);
    expect(spy).not.toHaveBeenCalled();
    expect(await status(id)).toBe("pending");
    expect(await audited()).toEqual([]);
    expect((await pool().query("select 1 from readlog.entries")).rowCount).toBe(0);
  });

  it("a proposal that waits for a declassification does not exist for the steward of the target, also when they wrote it (REQ-AUTHZ-022)", async () => {
    for (const writer of [w().alice, w().carol]) {
      const id = await a.proposal({ writer, requires: [w().scopes.other] });
      expect(await reject(id)).toBe(NOT_FOUND);
      expect(await status(id)).toBe("pending");
    }
  });

  it("a steward may reject their own proposal, and only through an agent with `reject` on the target", async () => {
    const id = await a.proposal({ writer: w().carol });
    for (const agent of ["ag-all", "ag-rej-denied", "ag-rej-noread"]) expect(await reject(id, w().carol, agent), agent).toBe(NOT_FOUND);
    expect(itemOf(await reject(id)).status).toBe("private");
  });

  it("invalid_state is said of a published version to its steward with the grant, and to nobody else", async () => {
    const id = await a.e.put({ scope: w().scopes.fin, kind: "group", writer: w().alice, title: "Published", content: "x" });
    const own = await a.e.put({ scope: w().scopes.priv.carol, kind: "private", status: "private", writer: w().carol, title: "Her note", content: "x" });
    expect(await reject(id)).toBe(INVALID_STATE);
    expect(await reject(id, w().carol, "ag-all")).toBe(NOT_FOUND);
    expect(await reject(id, w().alice)).toBe(NOT_FOUND);
    expect(await reject(id, w().bob)).toBe(NOT_FOUND);
    expect(await reject(own)).toBe(NOT_FOUND); // a private version has no steward
    expect(await status(id)).toBe("published");
  });

  it("takes no reason: the call is refused before anything is looked up (REQ-WRT-040)", async () => {
    const id = await a.proposal();
    for (const item_id of [id, "iv_00000000000000000000000000"]) expect(await a.e.call("brain_reject", { item_id, reason: "CANARY-REASON" }, { person: w().carol, agent: "ag-rej" })).toBe(INVALID_INPUT);
    expect(await status(id)).toBe("pending");
  });

  describe("what changes between the check and the rejection", () => {
    /** Runs `change` after the tool's access check and before the rejection takes its lock. */
    const during = (change: () => Promise<unknown>): void => {
      a.e.audit.current = {
        ...a.audit.audit,
        append: (...args) => a.audit.audit.append(...args),
        afterCommit: (h) => a.audit.audit.afterCommit(h),
        newActionId: () => a.audit.audit.newActionId(),
        beginFloor: async () => (await change(), a.audit.audit.beginFloor()),
      };
    };
    it("a proposal made again or a role taken away leaves it pending, with the same answer", async () => {
      const again = await a.proposal();
      during(() => pool().query("update proposals set ref = gen_random_uuid() where version_id = $1", [again]));
      expect(await reject(again)).toBe(NOT_FOUND);
      expect(await status(again)).toBe("pending");

      const role = await a.proposal();
      during(() => pool().query("delete from scope_stewards where scope_id = $1", [w().scopes.fin]));
      try {
        expect(await reject(role)).toBe(NOT_FOUND);
        expect(await status(role)).toBe("pending");
      } finally {
        await pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2", [w().scopes.fin, w().carol]);
      }
      expect(await audited()).toEqual([]);
      expect((await pool().query("select 1 from readlog.entries")).rowCount).toBe(0);
    });

    it("an approval on the page that comes first stands: the version stays published, and the tool reads and records nothing", async () => {
      const id = await a.proposal();
      const carol = await a.browserFor(w().carol);
      const form = formFields((await carol.req("GET", `/approvals/${id}`)).body, `/approvals/${id}/confirm`);
      await pool().query("delete from readlog.entries");
      during(async () => expect((await carol.req("POST", `/approvals/${id}/confirm`, form)).statusCode).toBe(303));
      expect(await reject(id)).toBe(NOT_FOUND);
      expect(await status(id)).toBe("published");
      expect((await audited()).map((r) => r.action)).toEqual(["version.approve"]);
      expect((await pool().query("select 1 from readlog.entries")).rowCount).toBe(0);
    });

    it("an agent that is blocked or loses a grant is refused under the lock too, and the proposal stays", async () => {
      for (const [why, change] of [
        ["blocked", "update agents set status = 'blocked', return_status = 'approved' where client_id = 'ag-late'"],
        ["no reject", "update agent_grants set actions = array_remove(actions, 'reject') where client_id = 'ag-late'"],
        ["no read", "update agent_grants set actions = array_remove(actions, 'read') where client_id = 'ag-late'"],
      ] as const) {
        await addAgent(pool(), w().orgId, "ag-late", "approved");
        await addGrant(pool(), "ag-late", { selector: "groups", actions: ["read", "reject"], effect: "allow" });
        try {
          const id = await a.proposal();
          during(() => pool().query(change));
          expect(await reject(id, w().carol, "ag-late"), why).toBe(NOT_FOUND);
          expect(await status(id), why).toBe("pending");
        } finally {
          await pool().query("delete from agent_grants where client_id = 'ag-late'");
          await pool().query("delete from agents where client_id = 'ag-late'");
        }
      }
      expect(await audited()).toEqual([]);
    });

    it("an item store that fails after the checks is unavailable and logged, never not_found: the proposal stays", async () => {
      const id = await a.proposal();
      await pool().query("revoke select on version_citations from witan_app");
      const from = a.e.logs.length;
      try {
        expect(await reject(id)).toBe(UNAVAILABLE);
      } finally {
        await pool().query("grant select on version_citations to witan_app");
      }
      expect(a.e.logs.slice(from)).toContain("brain_reject unavailable before the transition: db_42501");
      expect(await status(id)).toBe("pending");
    });

    it("an audit log that cannot take the record: unavailable, no version returned, nothing changed", async () => {
      const id = await a.proposal();
      during(() => Promise.reject(new Error("audit down")));
      expect(await reject(id)).toBe(UNAVAILABLE);
      a.e.audit.current = undefined;
      expect(await reject(id)).toBe(UNAVAILABLE);
      expect(await status(id)).toBe("pending");
    });
  });

  it("two rejections at once: one returns the version, the other finds nothing", async () => {
    const id = await a.proposal();
    const both = await Promise.all([reject(id), reject(id)]);
    expect(both.filter((r) => !r.isError)).toHaveLength(1);
    expect(both.filter((r) => r === NOT_FOUND)).toHaveLength(1);
    expect((await audited()).map((r) => r.action)).toEqual(["version.reject"]);
  });
});
