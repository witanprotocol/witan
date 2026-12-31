// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import type { PoolClient } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { rlsSettingsOf } from "../../src/authz/context.js";
import { createTransitionPool } from "../../src/db/pool.js";
import { runtimeConfig } from "../../src/db/roles.js";
import { withdrawVersion, type WithdrawDeps } from "../../src/items/withdraw.js";
import { INVALID_STATE, NOT_FOUND, UNAVAILABLE, type ToolOutcome } from "../../src/tools/result.js";
import { formFields, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

// T15 (REQ-WRT-036, REQ-SEC-024, 029, 051, 052, REQ-WRT-041, REQ-PROV-003; TC-POIS-013 (a), 032, TC-LEAK-071 run 2): the change itself, what goes back with it,
// and its races with a confirm and a reject. What the tool answers to whom is in `test/tools/withdraw.test.ts`.
describe("withdraw (T15)", () => {
  let a: ApprovalEnv;
  let floor = 0;
  beforeAll(async () => {
    a = await startApprovalEnv();
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    a.e.audit.current = a.audit.audit;
    a.e.transitionStep.current = undefined;
    await a.e.reset();
    floor = (await pool().query<{ n: number }>("select coalesce(max(seq), 0)::int as n from audit_records")).rows[0]?.n ?? 0;
  });

  const pool = () => a.e.k.db.pool;
  const fin = () => a.e.w.scopes.fin;
  const org = () => a.e.w.scopes.org;
  const people = () => a.e.w.scopes.other;
  const withdraw = (id: string, person = a.e.w.alice) => a.e.call("brain_withdraw", { item_id: id }, { person });
  const get = (id: string, person: string) => a.e.call("brain_get", { item_id: id }, { person });
  const ok = (o: ToolOutcome) => expect(o.isError, JSON.stringify(o.structured)).toBe(false);
  const events = async (id: string) => (await pool().query("select event, actor_handle, agent_client_id as agent, channel from version_events where version_id = $1 order by id", [id])).rows;
  const proposalOf = async (id: string) => (await pool().query("select state, decided_by from proposals where version_id = $1", [id])).rows[0];
  const requirements = async (id: string) => (await pool().query("select recorded_scope_id, state, confirmed_by from declassifications where proposal_version_id = $1", [id])).rows;
  const audited = async () => (await pool().query<{ action: string; actor_kind: string; refs: unknown; attrs: unknown }>("select action, actor_kind, refs, attrs from audit_records where seq > $1 order by seq", [floor])).rows;
  const wraps = async (id: string) => {
    const dek = (await pool().query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [id])).rows[0]?.dek_id;
    return (await a.e.kr.query("select status_class, wrap_kind from item_data_keys where dek_id = $1", [dek])).rows;
  };
  const deps = (audit: WithdrawDeps["audit"] = a.audit.audit): WithdrawDeps => {
    const d = a.e.depsFor();
    return { keys: d.keys, ring: d.ring, transition: d.transition as NonNullable<typeof d.transition>, clock: d.clock, audit };
  };
  /** bob's P2 (pending for Finance) and carol's Z7 (pending for the org), which observed it. */
  async function chain() {
    const p2 = await a.proposal({ writer: a.e.w.bob, title: "P2 from bob" });
    const z7 = await a.proposal({ writer: a.e.w.carol, target: org(), kind: "org", title: "Z7 from carol" });
    await a.e.source(z7, p2, "observed", fin());
    return { p2, z7 };
  }

  it("returns the same version to private with its content and sources unchanged, voids the declassifications and records one withdraw event", async () => {
    const id = await a.proposal({ requires: [people()] });
    await a.e.source(id, "iv_somesource", "observed", people());
    await pool().query("update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = now() where proposal_version_id = $1", [id, a.hana]);
    const stored = () => pool().query("select body, dek_id, writer_handle, created_at from item_versions where id = $1", [id]).then((r) => r.rows[0]);
    const sources = () => pool().query("select * from version_sources where version_id = $1", [id]).then((r) => r.rows);
    const before = [await stored(), await sources()];
    ok(await withdraw(id));
    expect(await a.stateOf(id)).toMatchObject({ status: "private", scope_id: a.e.w.scopes.priv.alice, target_scope_id: null, version_number: null });
    expect([await stored(), await sources()]).toEqual(before);
    expect(await proposalOf(id)).toEqual({ state: "withdrawn", decided_by: a.e.w.alice });
    expect(await requirements(id)).toEqual([{ recorded_scope_id: people(), state: "void", confirmed_by: null }]);
    expect(await events(id)).toEqual([{ event: "withdraw", actor_handle: a.e.w.alice, agent: "ag-all", channel: "mcp" }]);
    expect(await wraps(id)).toEqual([{ status_class: "private", wrap_kind: "person" }]);
    expect(await audited()).toEqual([]); // the withdraw itself is history, not an audited action
    ok(await get(id, a.e.w.alice));
    expect(await get(id, a.e.w.carol)).toEqual(NOT_FOUND); // the steward who could read it as pending
  });

  it("a confirm and a reject form loaded before it do nothing, also after the same version was proposed again (TC-POIS-013 (a), TC-POIS-032)", async () => {
    const id = await a.proposal();
    const carol = await a.browserFor(a.e.w.carol);
    const page = await carol.req("GET", `/approvals/${id}`);
    expect(page.statusCode).toBe(200);
    const press = async () => {
      for (const action of ["confirm", "reject"]) await carol.req("POST", `/approvals/${id}/${action}`, formFields(page.body, `/approvals/${id}/${action}`));
      return (await a.stateOf(id)).status;
    };
    ok(await withdraw(id));
    expect(await press()).toBe("private");
    ok(await a.e.call("brain_propose", { item_id: id, target_scope_id: fin() }, { person: a.e.w.alice }));
    expect(await press()).toBe("pending");
    const again = await carol.req("GET", `/approvals/${id}`);
    await carol.req("POST", `/approvals/${id}/confirm`, formFields(again.body, `/approvals/${id}/confirm`));
    expect((await a.stateOf(id)).status).toBe("published"); // control: the current form works
  });

  it("returns another writer's dependants too, one audit record each and nothing in their history (TC-LEAK-071 run 2)", async () => {
    const { p2, z7 } = await chain();
    const y = await a.proposal({ target: org(), kind: "org", title: "Y from alice" }); // reached through Z7
    await a.e.source(y, z7, "observed", org());
    const own = await a.proposal({ writer: a.e.w.bob, title: "bob's own dependant" });
    await a.e.source(own, p2, "observed", fin());
    const out = await withdraw(p2, a.e.w.bob);
    ok(out);
    for (const id of [z7, y]) {
      expect((await a.stateOf(id)).status).toBe("private");
      expect(await proposalOf(id)).toEqual({ state: "rejected", decided_by: null });
      expect(await events(id)).toEqual([]);
      expect(JSON.stringify(out.structured)).not.toContain(id);
    }
    expect((await a.stateOf(own)).status).toBe("pending");
    const records = await audited();
    expect(records.map((r) => [r.action, r.actor_kind])).toEqual([["version.system_reject", "system"], ["version.system_reject", "system"]]);
    for (const id of [z7, y]) expect(JSON.stringify(records)).toContain(id);
    // The log says it was a withdraw that sent them back, and names no note (REQ-AUD-070).
    expect(records.map((r) => r.attrs)).toEqual([{ cause: "source_withdrawn" }, { cause: "source_withdrawn" }]);
    ok(await get(z7, a.e.w.carol));
  });

  it("an audit log that is down changes nothing, with or without a dependant, and gives the same answer", async () => {
    const { p2, z7 } = await chain();
    const alone = await a.proposal();
    a.e.audit.current = { ...a.audit.audit, beginFloor: () => Promise.reject(new Error("audit store down")) };
    expect(await withdraw(p2, a.e.w.bob)).toEqual(UNAVAILABLE);
    expect(await withdraw(alone)).toEqual(UNAVAILABLE);
    a.e.audit.current = { ...a.audit.audit, append: () => Promise.reject(new Error("fault before the append")) };
    expect(await withdraw(p2, a.e.w.bob)).toEqual(UNAVAILABLE);
    for (const id of [p2, z7, alone]) {
      expect((await a.stateOf(id)).status).toBe("pending");
      expect(await proposalOf(id)).toMatchObject({ state: "open" });
      expect(await events(id)).toEqual([]);
    }
    ok(await get(p2, a.e.w.bob));
  });

  it("an audit log the server knows is damaged refuses every withdraw alike, so the answer names no dependant (REQ-AUTHZ-033)", async () => {
    const { p2, z7 } = await chain();
    const alone = await a.proposal({ writer: a.e.w.bob, title: "nobody used this one" });
    const refused = async (label: string): Promise<void> => {
      for (const id of [p2, alone]) expect(await withdraw(id, a.e.w.bob), label).toEqual(UNAVAILABLE);
      for (const id of [p2, z7, alone]) expect((await a.stateOf(id)).status, label).toBe("pending");
    };
    a.audit.audit.markBroken("test_damage");
    try {
      await refused("the hourly check found it damaged");
    } finally {
      a.audit.audit.markWhole();
    }
    const read = await a.audit.audit.beginFloor();
    for (const [label, floor] of [["the floor is gone", { ...read, floor: null }], ["its tag does not verify", { ...read, tagOk: false }]] as const) {
      a.e.audit.current = { ...a.audit.audit, beginFloor: () => Promise.resolve(floor) };
      await refused(label);
    }
    a.e.audit.current = a.audit.audit;
    for (const id of [p2, alone]) ok(await withdraw(id, a.e.w.bob));
  });

  it.each([["23505", "audit_records_pkey"], ["40P01", undefined]])("tries again after a collision at the audit append (%s): one event, one record, one read", async (code, constraint) => {
    const { p2, z7 } = await chain();
    let failed = 0;
    a.e.audit.current = {
      ...a.audit.audit,
      append: (...args) => (failed++ === 0 ? Promise.reject(Object.assign(new Error("collision"), { code, constraint })) : a.audit.audit.append(...args)),
    };
    ok(await withdraw(p2, a.e.w.bob));
    expect(failed).toBe(2);
    expect((await a.stateOf(z7)).status).toBe("private");
    expect(await events(p2)).toHaveLength(1);
    expect(await audited()).toHaveLength(1);
    expect((await pool().query("select 1 from readlog.entries where person_handle = $1 and version_id = $2", [a.e.w.bob, p2])).rows).toHaveLength(1);
  });

  describe("from a page session (the action of the Brain page)", () => {
    const session = (person: string) => a.sessions.createPageSession(person as never, { factorKind: "totp", secondFactorAt: a.e.k.clock.now() });
    const input = async (id: string, person = a.e.w.alice, scope = a.e.w.scopes.priv.alice, readScopes = [fin()]) => ({ versionId: id, session: await session(person), privateScopeId: scope, readScopes, proposalRef: await a.refOf(id) });

    it("withdraws under the proposal shown, records the channel, and returns nothing to record as read", async () => {
      const id = await a.proposal();
      expect(await withdrawVersion(deps(), await input(id))).toEqual({ kind: "withdrawn" });
      expect(await events(id)).toEqual([{ event: "withdraw", actor_handle: a.e.w.alice, agent: null, channel: "brain_page" }]);
      expect((await pool().query("select 1 from readlog.entries where version_id = $1", [id])).rows).toEqual([]);
    });

    it("a form of an earlier proposal, of another person, or sent twice changes nothing", async () => {
      const id = await a.proposal();
      const old = await input(id);
      expect(await withdrawVersion(deps(), await input(id, a.e.w.carol, a.e.w.scopes.priv.carol))).toEqual({ kind: "refused", why: "hidden" });
      expect(await withdrawVersion(deps(), await input(id, a.e.w.carol))).toEqual({ kind: "refused", why: "hidden" });
      expect((await a.stateOf(id)).status).toBe("pending");
      expect(await withdrawVersion(deps(), old)).toEqual({ kind: "withdrawn" });
      expect(await withdrawVersion(deps(), old)).toEqual({ kind: "refused", why: "not_pending" });
      ok(await a.e.call("brain_propose", { item_id: id, target_scope_id: fin() }, { person: a.e.w.alice }));
      expect(await withdrawVersion(deps(), old)).toEqual({ kind: "refused", why: "changed" });
      expect((await a.stateOf(id)).status).toBe("pending");
    });
  });

  it("from a page session: a note that was approved meanwhile is not_pending to a writer who may read it there, hidden to one who left the scope", async () => {
    const id = await a.proposal();
    const session = await a.sessions.createPageSession(a.e.w.alice as never, { factorKind: "totp", secondFactorAt: a.e.k.clock.now() });
    const shown = { versionId: id, session, privateScopeId: a.e.w.scopes.priv.alice, proposalRef: await a.refOf(id) };
    const carol = await a.browserFor(a.e.w.carol);
    await carol.req("POST", `/approvals/${id}/confirm`, formFields((await carol.req("GET", `/approvals/${id}`)).body, `/approvals/${id}/confirm`));
    expect((await a.stateOf(id)).status).toBe("published");
    expect(await withdrawVersion(deps(), { ...shown, readScopes: [fin()] })).toEqual({ kind: "refused", why: "not_pending" });
    expect(await withdrawVersion(deps(), { ...shown, readScopes: [] })).toEqual({ kind: "refused", why: "hidden" });
  });

  describe("races: exactly one of withdraw, confirm and reject applies (REQ-CRYPT-032, REQ-SEC-029)", () => {
    /** Holds the first transition that reaches it after it took the row and made its new wrap, runs `second`, then lets the first go on. */
    async function overlap<A, B>(first: () => Promise<A>, second: () => Promise<B>): Promise<[A, B]> {
      let reached!: () => void;
      let release!: () => void;
      const at = new Promise<void>((r) => (reached = r));
      const gate = new Promise<void>((r) => (release = r));
      let taken = false;
      a.e.transitionStep.current = async (step) => {
        if (step !== "after_new_wrap" || taken) return;
        taken = true;
        reached();
        await gate;
      };
      const one = first();
      await at;
      const two = second();
      // The second is waiting for the row now: PostgreSQL shows a lock it was not given.
      for (let i = 0; i < 200 && (await pool().query("select 1 from pg_locks where not granted")).rows.length === 0; i++) await new Promise((r) => setTimeout(r, 25));
      expect((await pool().query("select 1 from pg_locks where not granted")).rows.length).toBeGreaterThan(0);
      release();
      return Promise.all([one, two]);
    }
    const press = async (id: string, action: "confirm" | "reject") => {
      const carol = await a.browserFor(a.e.w.carol);
      const fields = formFields((await carol.req("GET", `/approvals/${id}`)).body, `/approvals/${id}/${action}`);
      return () => carol.req("POST", `/approvals/${id}/${action}`, fields);
    };
    const settled = async (id: string, status: string, event: string) => {
      expect((await a.stateOf(id)).status).toBe(status);
      expect((await events(id)).map((e) => e.event)).toEqual([event]);
      expect(await wraps(id)).toHaveLength(1);
      ok(await get(id, a.e.w.alice));
    };

    it.each(["confirm", "reject"] as const)("a withdraw that has the row wins over a %s", async (action) => {
      const id = await a.proposal();
      const [out] = await overlap(() => withdraw(id), await press(id, action));
      ok(out);
      await settled(id, "private", "withdraw");
      expect(await audited()).toEqual([]);
    });

    it("a confirm that has the row wins: the withdraw says invalid_state to a writer who may read the published version", async () => {
      const id = await a.proposal();
      const [, out] = await overlap(await press(id, "confirm"), () => withdraw(id));
      expect(out).toEqual(INVALID_STATE);
      await settled(id, "published", "approve");
    });

    it("a reject that has the row wins, and the withdraw says invalid_state", async () => {
      const id = await a.proposal();
      const [, out] = await overlap(await press(id, "reject"), () => withdraw(id));
      expect(out).toEqual(INVALID_STATE);
      await settled(id, "private", "reject");
    });

    it("a proposal that rests on the version waits for the withdraw, and then still needs the scope it was read in (REQ-SEC-051, 037)", async () => {
      const { p2, z7 } = await chain();
      ok(await withdraw(z7, a.e.w.carol));
      const [out, again] = await overlap(() => withdraw(p2, a.e.w.bob), () => a.e.call("brain_propose", { item_id: z7, target_scope_id: org() }, { person: a.e.w.carol }));
      ok(out);
      ok(again);
      expect([(await a.stateOf(p2)).status, (await a.stateOf(z7)).status]).toEqual(["private", "pending"]);
      expect(await requirements(z7)).toEqual([{ recorded_scope_id: fin(), state: "required", confirmed_by: null }]);
      expect(await audited()).toEqual([]);
    });

    it("two withdraws at once: one applies", async () => {
      const id = await a.proposal();
      const [first, second] = await overlap(() => withdraw(id), () => withdraw(id));
      ok(first);
      expect(second).toEqual(INVALID_STATE);
      await settled(id, "private", "withdraw");
    });
  });

  it("the database functions act for the writer only, and only with the private scope readable (both principals)", async () => {
    const id = await a.proposal();
    const p = createTransitionPool(runtimeConfig(a.e.k.db.cfg));
    const as = async (person: string, ownScope: string, privateReadable = true): Promise<[boolean, boolean]> => {
      const c: PoolClient = await p.connect();
      try {
        await c.query("begin");
        for (const [k, v] of Object.entries(rlsSettingsOf({ person, ownScope, readScopes: [fin()], privateReadable, stewardScopes: [fin()] }))) await c.query("select set_config($1, $2, true)", [k, v]);
        const lock = (await c.query<{ ok: boolean }>("select witan_withdraw_lock($1) as ok", [id])).rows[0]?.ok as boolean;
        return [lock, (await c.query<{ ok: boolean }>("select witan_withdraw_version($1, now(), 'mcp', 'ag-all') as ok", [id])).rows[0]?.ok as boolean];
      } finally {
        await c.query("rollback");
        c.release();
      }
    };
    try {
      expect(await as(a.e.w.carol, a.e.w.scopes.priv.carol)).toEqual([false, false]);
      expect(await as(a.e.w.carol, a.e.w.scopes.priv.alice)).toEqual([false, false]);
      expect(await as(a.e.w.alice, a.e.w.scopes.priv.alice, false)).toEqual([true, false]);
      expect(await as(a.e.w.alice, a.e.w.scopes.priv.alice)).toEqual([true, true]);
    } finally {
      await p.end();
    }
  });

  // Set-aside titles are not built. Whoever builds them voids the open ones of the proposal in `witan_withdraw_version` and turns this test on.
  it.skip("voids the titles set aside for the proposal (REQ-WRT-036, REQ-SEC-085)", () => undefined);
});
