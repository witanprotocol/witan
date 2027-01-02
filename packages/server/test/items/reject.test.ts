// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import type { PoolClient } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { rlsSettingsOf } from "../../src/authz/context.js";
import { openProposal } from "../../src/items/declass.js";
import { makeIntegrityReporter } from "../../src/items/integrity.js";
import { rejectDeclassification, rejectVersion, retryOnDeadlock, type RejectDeps } from "../../src/items/reject.js";
import type { Browser } from "../helpers/factors.js";
import { startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

// Reject, the system reject and the rejection of a declassification (BP-26 Task 15; REQ-WRT-022, 040, 041, REQ-SEC-051, 037, 048, REQ-PROV-010, REQ-AUTHZ-033,
// REQ-CRYPT-032 item 2, REQ-PRIN-016; TC-LEAK-032, 071 run 3, 084 run 2, TC-POIS-047 (e), TC-CRYPT-006 reject run, TC-CRYPT-032 (d) to (f)).
describe("reject, system reject and declassification reject", () => {
  let a: ApprovalEnv;
  let carol: Browser;
  let floor = 0;
  beforeAll(async () => {
    a = await startApprovalEnv();
  });
  afterAll(async () => {
    await a.stop();
  });
  const pool = () => a.e.k.db.pool;
  const org = () => a.e.w.scopes.org;
  const fin = () => a.e.w.scopes.fin;
  const people = () => a.e.w.scopes.other;
  const bob = () => a.e.w.bob;
  const member = (person: string, group: string) =>
    pool().query("insert into group_members (group_id, person_id) select g.id, p.id from groups g, persons p where g.id = md5($2)::uuid and p.person_handle = $1 on conflict do nothing", [person, group]);
  const unmember = (person: string, group: string) =>
    pool().query("delete from group_members where group_id = (select id from groups where id = md5($2)::uuid) and person_id = (select id from persons where person_handle = $1)", [person, group]);
  const steward = (person: string, scope: string) => pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2 on conflict do nothing", [scope, person]);

  beforeEach(async () => {
    await a.e.reset();
    await pool().query("delete from proposals");
    await pool().query("update read_log_state set resume_at = null");
    await pool().query("delete from scope_stewards");
    await steward(a.e.w.carol, fin());
    await steward(a.hana, people());
    for (const [p, g] of [[a.e.w.alice, "G-fin"], [a.e.w.carol, "G-fin"], [a.erin, "G-fin"], [a.hana, "G-hr"]] as const) await member(p, g);
    for (const [p, g] of [[a.e.w.carol, "G-hr"], [a.hana, "G-fin"]] as const) await unmember(p, g);
    await pool().query("update agents set status = 'approved' where client_id in ('ag-all')");
    floor = (await pool().query<{ n: number }>("select coalesce(max(seq), 0)::int as n from audit_records")).rows[0]?.n ?? 0;
    carol = await a.browserFor(a.e.w.carol);
  });

  // ---- Helpers --------------------------------------------------------------------------------------------------------------------------------

  const fields = (body: string) => ({ version: /name="version" value="([^"]+)"/.exec(body)?.[1] ?? "", proposal: /name="proposal" value="([^"]+)"/.exec(body)?.[1] ?? "" });
  const dfields = (body: string) => ({ requirement: /name="requirement" value="([^"]+)"/.exec(body)?.[1] ?? "", proposal: /name="proposal" value="([^"]+)"/.exec(body)?.[1] ?? "" });
  /** Loads the page and posts its reject form, as a person clicking once. */
  async function reject(b: Browser, id: string) {
    const page = await b.req("GET", `/approvals/${id}`);
    expect(page.statusCode).toBe(200);
    return b.req("POST", `/approvals/${id}/reject`, fields(page.body));
  }
  const requirement = async (id: string, scope: string) =>
    (await pool().query<{ id: string; state: string }>("select id, state from declassifications where proposal_version_id = $1 and recorded_scope_id = $2", [id, scope])).rows[0] as { id: string; state: string };
  async function rejectRequirement(b: Browser, reqId: string) {
    const page = await b.req("GET", `/declassifications/${reqId}`);
    expect(page.statusCode).toBe(200);
    return b.req("POST", `/declassifications/${reqId}/reject`, dfields(page.body));
  }
  const events = async (id: string) => (await pool().query<{ event: string; actor_handle: string | null }>("select event, actor_handle from version_events where version_id = $1 order by id", [id])).rows;
  const audited = async (action: string, id?: string) =>
    (await pool().query<{ actor: string; actor_kind: string; refs: unknown; attrs: unknown; action_id: string }>(
      "select actor, actor_kind, refs, attrs, action_id from audit_records where seq > $3 and action = $1 and ($2::text is null or refs::text like '%' || $2 || '%') order by seq",
      [action, id ?? null, floor],
    )).rows;
  const proposalOf = async (id: string) => (await pool().query<{ state: string; decided_by: string | null; decided_at: Date | null }>("select state, decided_by, decided_at from proposals where version_id = $1", [id])).rows[0];
  const wraps = async (id: string) => {
    const dek = (await pool().query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [id])).rows[0]?.dek_id as string;
    return (await a.e.kr.query<{ status_class: string | null; wrap_kind: string }>("select status_class, wrap_kind from item_data_keys where dek_id = $1", [dek])).rows;
  };
  /** A pending version of `writer` in their own private scope, proposed to `target`, with its proposal open. */
  async function pendingOf(writer: string, priv: string, target: string, kind: "group" | "org", title: string, requires: string[] = []): Promise<string> {
    const id = await a.e.put({ scope: priv, kind: "private", status: "pending", writer, title, content: `${title} content`, target: { id: target, kind } });
    await openProposal(pool(), { versionId: id, writerHandle: writer, targetScopeId: target, scopeIds: requires, at: a.e.k.clock.now() });
    return id;
  }
  const get = (id: string, person: string) => a.e.call("brain_get", { item_id: id }, { person });
  const closeWindow = (person: string) =>
    pool().query("update page_sessions set second_factor_at = $2 where person_id = (select id from persons where person_handle = $1)", [person, new Date(a.e.k.clock.now().getTime() - 11 * 60_000)]);
  const pause = () => pool().query("update read_log_state set resume_at = $1", [new Date(a.e.k.clock.now().getTime() + 3600_000)]);
  const deps = (audit: RejectDeps["audit"] = a.audit.audit): RejectDeps => {
    const d = a.e.depsFor();
    return { keys: d.keys, ring: d.ring, transition: d.transition as NonNullable<typeof d.transition>, directory: a.e.w.directory, clock: d.clock, audit };
  };
  const brokenAudit = (): RejectDeps["audit"] => ({
    beginFloor: () => a.audit.audit.beginFloor(),
    append: () => Promise.reject(new Error("fault before the append")),
    afterCommit: (h) => a.audit.audit.afterCommit(h),
    newActionId: () => a.audit.audit.newActionId(),
  });
  const sessionOf = (person: string) => a.sessions.createPageSession(person as never, { factorKind: "totp", secondFactorAt: a.e.k.clock.now() });
  const privOf = (person: string): string => ({ [a.e.w.alice]: a.e.w.scopes.priv.alice, [a.e.w.bob]: a.e.w.scopes.priv.bob, [a.e.w.carol]: a.e.w.scopes.priv.carol })[person] as string;
  const priv = { alice: () => a.e.w.scopes.priv.alice, carol: () => a.e.w.scopes.priv.carol };

  // ---- T4 by a steward ------------------------------------------------------------------------------------------------------------------------

  describe("a steward's reject (T4)", () => {
    it("returns the version to the writer's private scope: status private, no target, a reject event by the steward, the proposal rejected, every requirement void, one audit record", async () => {
      const id = await a.proposal({ requires: [people()] });
      await pool().query("update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = now() where proposal_version_id = $1", [id, a.hana]); // ready: the steward sees it
      const page = await carol.req("GET", `/approvals/${id}`);
      expect(page.statusCode).toBe(200);
      expect(page.body).toContain(`action="/approvals/${id}/reject"`);
      expect(page.body).not.toMatch(/name="(reason|comment|note)"/);
      expect((await reject(carol, id)).statusCode).toBe(303);
      expect(await a.stateOf(id)).toMatchObject({ status: "private", scope_id: priv.alice(), target_scope_id: null, version_number: null, approver_handle: null });
      expect(await proposalOf(id)).toMatchObject({ state: "rejected", decided_by: a.e.w.carol });
      expect((await requirement(id, people())).state).toBe("void");
      expect(await events(id)).toEqual([{ event: "reject", actor_handle: a.e.w.carol }]);
      const recs = await audited("version.reject", id);
      expect(recs).toHaveLength(1);
      expect(recs[0]?.actor).toBe(a.e.w.carol);
      expect(JSON.stringify(recs[0]?.refs)).toContain(fin());
      expect(await audited("version.system_reject")).toHaveLength(0);
    });

    it("rewraps the data key for the writer's private scope: the writer reads it afterwards, nobody else does (TC-CRYPT-006 reject run, TC-CRYPT-032 d)", async () => {
      const id = await a.proposal({ title: "Forecast note", content: "Numbers for the quarter" });
      expect(await wraps(id)).toEqual([expect.objectContaining({ status_class: "pending", wrap_kind: "person" })]);
      expect((await get(id, a.erin)).isError).toBe(true);
      expect((await reject(carol, id)).statusCode).toBe(303);
      expect(await wraps(id)).toEqual([expect.objectContaining({ status_class: "private", wrap_kind: "person" })]);
      const own = await get(id, a.e.w.alice);
      expect(own.isError).toBe(false);
      expect(JSON.stringify(own.structured)).toContain("Numbers for the quarter");
      for (const other of [a.erin, a.hana, a.e.w.carol]) expect((await get(id, other)).isError, other).toBe(true);
      expect(a.e.alarms).toEqual([]);
    });

    it("needs no fresh window (REQ-SEC-048), and goes on while writes are paused and while the agent is blocked", async () => {
      const id = await a.proposal({ agent: "ag-blocked" });
      await closeWindow(a.e.w.carol);
      await pause();
      const page = await carol.req("GET", `/approvals/${id}`);
      expect(page.body).toContain("blocked"); // the confirm is withheld by REQ-SEC-030 ...
      expect(page.body).toContain(`/approvals/${id}/reject`); // ... and the reject stays
      expect((await reject(carol, id)).statusCode).toBe(303);
      expect((await a.stateOf(id)).status).toBe("private");
    });

    it("answers a person who may not reject, and a wrong proposal reference, with the response of a random reference", async () => {
      const id = await a.proposal();
      const ref = await a.refOf(id);
      const random = await carol.req("POST", `/approvals/ver_${"A".repeat(26)}/reject`, { version: `ver_${"A".repeat(26)}`, proposal: ref });
      const hana = await a.browserFor(a.hana);
      const alice = await a.browserFor(a.e.w.alice);
      for (const [who, proposal] of [[hana, ref], [alice, ref], [carol, "00000000-0000-4000-8000-000000000000"]] as const) {
        const res = await who.req("POST", `/approvals/${id}/reject`, { version: id, proposal });
        expect(res.statusCode).toBe(random.statusCode);
        expect((await a.stateOf(id)).status).toBe("pending");
      }
      expect((await proposalOf(id))?.state).toBe("open");
      expect(await audited("version.reject")).toHaveLength(0);
    });

    it("the writer proposes it again at once, and a form loaded before the reject no longer applies", async () => {
      const id = await a.proposal();
      const oldPage = await carol.req("GET", `/approvals/${id}`);
      expect((await reject(carol, id)).statusCode).toBe(303);
      const again = await a.e.call("brain_propose", { item_id: id, target_scope_id: fin() }, { person: a.e.w.alice, agent: "ag-all" });
      expect(again.isError).toBe(false);
      expect((await a.stateOf(id)).status).toBe("pending");
      expect((await proposalOf(id))?.state).toBe("open");
      const stale = await carol.req("POST", `/approvals/${id}/reject`, fields(oldPage.body));
      expect(stale.statusCode).toBe(404);
      expect((await a.stateOf(id)).status).toBe("pending");
    });

    it("a fault between the state change and the audit append rolls both back, and the error reaches the caller (TC-CRYPT-032 e)", async () => {
      const id = await a.proposal();
      const session = await sessionOf(a.e.w.carol);
      await expect(
        rejectVersion(deps(brokenAudit()), { versionId: id, proposalRef: await a.refOf(id), session, orgId: a.e.w.orgId, privateScopeId: privOf(a.e.w.carol) }),
      ).rejects.toThrow("fault before the append");
      expect((await a.stateOf(id)).status).toBe("pending");
      expect((await proposalOf(id))?.state).toBe("open");
      expect(await events(id)).toEqual([]);
      expect(await audited("version.reject")).toHaveLength(0);
      expect((await get(id, a.e.w.alice)).isError).toBe(false); // the writer still reads it, whatever wraps the failed attempt left for the sweep
    });
  });

  // ---- The rejection of a declassification -----------------------------------------------------------------------------------------------------

  describe("a source steward's rejection of a declassification (REQ-SEC-037; TC-LEAK-032)", () => {
    async function laundering(also = false) {
      const src = await a.e.put({ scope: fin(), kind: "group", status: "published", writer: a.e.w.carol, title: "Finance source", content: "Salary bands" });
      const id = await a.proposal({ target: org(), kind: "org", requires: also ? [fin(), people()] : [fin()], title: "Company note", content: "Derived from the salary bands" });
      await a.e.source(id, src, "declared", fin());
      return { id, src };
    }

    it("returns the proposal to private, voids the other requirements, writes nothing to the history, and names the source steward and the source scope only in the audit log", async () => {
      const { id } = await laundering(true);
      await member(a.hana, "G-fin");
      await member(a.e.w.carol, "G-hr"); // a qualifying steward is a member of every other scope with a requirement
      await pool().query("update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = now() where proposal_version_id = $1 and recorded_scope_id = $3", [id, a.hana, people()]);
      const req = await requirement(id, fin());
      expect((await rejectRequirement(carol, req.id)).statusCode).toBe(303);
      expect(await a.stateOf(id)).toMatchObject({ status: "private", scope_id: priv.alice(), target_scope_id: null });
      expect(await proposalOf(id)).toMatchObject({ state: "rejected", decided_by: null });
      expect((await requirement(id, fin())).state).toBe("rejected");
      expect((await requirement(id, people())).state).toBe("void");
      expect(await events(id)).toEqual([]); // no history entry of any kind (REQ-WRT-040)
      const recs = await audited("version.declassify_reject", id);
      expect(recs).toHaveLength(1);
      expect(recs[0]).toMatchObject({ actor: a.e.w.carol, actor_kind: "person" });
      expect(JSON.stringify(recs[0]?.refs)).toContain(fin());
      expect(await audited("version.reject")).toHaveLength(0);
      const all = (await pool().query<{ refs: unknown }>("select refs from audit_records where action = 'version.declassify_reject'")).rows;
      expect(JSON.stringify(all)).not.toContain(org()); // never the target scope
      expect((await get(id, a.e.w.alice)).isError).toBe(false); // the writer keeps it
      const admin = await a.browserFor(a.admin);
      expect((await admin.req("GET", "/approvals")).body).not.toContain("Company note"); // it never reached the org steward
    });

    it("the writer proposes again, the source steward confirms, the org steward approves: the history never shows a reject (TC-LEAK-032)", async () => {
      const { id } = await laundering();
      expect((await rejectRequirement(carol, (await requirement(id, fin())).id)).statusCode).toBe(303);
      const again = await a.e.call("brain_propose", { item_id: id, target_scope_id: org() }, { person: a.e.w.alice, agent: "ag-all" });
      expect(again.isError).toBe(false);
      const req = await requirement(id, fin());
      expect(req.state).toBe("required");
      const page = await carol.req("GET", `/declassifications/${req.id}`);
      expect((await carol.req("POST", `/declassifications/${req.id}/confirm`, dfields(page.body))).statusCode).toBe(303);
      const admin = await a.browserFor(a.admin);
      const ap = await admin.req("GET", `/approvals/${id}`);
      expect((await admin.req("POST", `/approvals/${id}/confirm`, fields(ap.body))).statusCode).toBe(303);
      expect((await a.stateOf(id)).status).toBe("published");
      const history = (await events(id)).map((e) => e.event);
      expect(history).not.toContain("reject");
      expect(JSON.stringify(await events(id))).not.toContain(a.e.w.carol);
    });

    it("refuses a person to whom it is not offered with the response of a random reference, and a rejected requirement can no longer be confirmed", async () => {
      const { id } = await laundering();
      const req = await requirement(id, fin());
      const hana = await a.browserFor(a.hana);
      const page = await carol.req("GET", `/declassifications/${req.id}`);
      const none = "00000000-0000-4000-8000-000000000000";
      const random = await hana.req("POST", `/declassifications/${none}/reject`, { requirement: none, proposal: dfields(page.body).proposal });
      const res = await hana.req("POST", `/declassifications/${req.id}/reject`, dfields(page.body));
      expect(res.statusCode).toBe(random.statusCode);
      expect((await a.stateOf(id)).status).toBe("pending");
      expect((await rejectRequirement(carol, req.id)).statusCode).toBe(303);
      expect((await carol.req("POST", `/declassifications/${req.id}/confirm`, dfields(page.body))).statusCode).toBe(404);
      expect((await requirement(id, fin())).state).toBe("rejected");
    });

    it("works while writes are paused and without a fresh window", async () => {
      const { id } = await laundering();
      await closeWindow(a.e.w.carol);
      await pause();
      expect((await rejectRequirement(carol, (await requirement(id, fin())).id)).statusCode).toBe(303);
      expect((await a.stateOf(id)).status).toBe("private");
    });

    it("a fault between the state change and the audit append rolls back the requirement, the version and the proposal", async () => {
      const { id } = await laundering();
      const req = await requirement(id, fin());
      const session = await sessionOf(a.e.w.carol);
      await expect(
        rejectDeclassification(deps(brokenAudit()), { requirementId: req.id, proposalRef: await a.refOf(id), session, privateScopeId: privOf(a.e.w.carol) }),
      ).rejects.toThrow("fault before the append");
      expect((await requirement(id, fin())).state).toBe("required");
      expect((await a.stateOf(id)).status).toBe("pending");
      expect((await proposalOf(id))?.state).toBe("open");
    });
  });

  // ---- The system reject (REQ-SEC-051) ----------------------------------------------------------------------------------------------------------

  describe("the system reject", () => {
    /** bob's P2 (pending for Finance), carol's Z7 (pending for the org) that observed it. */
    async function chain() {
      const p2 = await a.proposal({ writer: bob(), title: "P2 from bob" });
      const z7 = await pendingOf(a.e.w.carol, priv.carol(), org(), "org", "Z7 from carol");
      await a.e.source(z7, p2, "observed", fin());
      return { p2, z7 };
    }

    it("returns the dependant of a rejected pending version to private: audit log only, nothing in the history, the writer reads it, nobody else (TC-LEAK-071 run 3, TC-CRYPT-032 f)", async () => {
      const { p2, z7 } = await chain();
      expect((await reject(carol, p2)).statusCode).toBe(303);
      expect((await a.stateOf(p2)).status).toBe("private");
      expect(await a.stateOf(z7)).toMatchObject({ status: "private", scope_id: priv.carol(), target_scope_id: null });
      expect(await proposalOf(z7)).toMatchObject({ state: "rejected", decided_by: null });
      expect(await events(z7)).toEqual([]);
      expect(await events(p2)).toEqual([{ event: "reject", actor_handle: a.e.w.carol }]);
      const sys = await audited("version.system_reject", z7);
      expect(sys).toHaveLength(1);
      expect(sys[0]).toMatchObject({ actor_kind: "system" });
      expect(JSON.stringify(sys[0]?.attrs)).toContain("source_removed");
      const cause = await audited("version.reject", p2);
      expect(sys[0]?.action_id).toBe(cause[0]?.action_id); // the causing action's own ID
      expect(await wraps(z7)).toEqual([expect.objectContaining({ status_class: "private", wrap_kind: "person" })]);
      expect((await get(z7, a.e.w.carol)).isError).toBe(false);
      for (const other of [a.erin, a.e.w.alice, a.hana]) expect((await get(z7, other)).isError, other).toBe(true);
      const admin = await a.browserFor(a.admin);
      expect((await admin.req("GET", "/approvals")).body).not.toContain("Z7 from carol");
    });

    it("returns a chain to a fixpoint, whether the lower version lists every source or only its direct one (Kai PB1)", async () => {
      const { p2, z7 } = await chain();
      const yFull = await pendingOf(a.e.w.alice, priv.alice(), org(), "org", "Y full chain");
      await a.e.source(yFull, z7, "observed", fin());
      await a.e.source(yFull, p2, "chain", fin(), z7);
      const yDirect = await pendingOf(a.e.w.alice, priv.alice(), org(), "org", "Y direct only");
      await a.e.source(yDirect, z7, "observed", fin());
      expect((await reject(carol, p2)).statusCode).toBe(303);
      for (const id of [z7, yFull, yDirect]) expect((await a.stateOf(id)).status, id).toBe("private");
      expect(await audited("version.system_reject")).toHaveLength(3);
    });

    it("leaves alone the same writer's own dependant, a published dependant, and a pending version with other sources", async () => {
      const { p2 } = await chain();
      const own = await pendingOf(bob(), a.e.w.scopes.priv.bob, fin(), "group", "bob's own");
      await a.e.source(own, p2, "observed", fin());
      const elsewhere = await pendingOf(a.e.w.alice, priv.alice(), fin(), "group", "unrelated");
      const publishedSrc = await a.e.put({ scope: fin(), kind: "group", status: "published", writer: a.e.w.carol, title: "Published source", content: "x" });
      await a.e.source(elsewhere, publishedSrc, "observed", fin());
      const done = await a.e.put({ scope: fin(), kind: "group", status: "published", writer: a.e.w.carol, title: "Published dependant", content: "y" });
      await a.e.source(done, p2, "observed", fin());
      expect((await reject(carol, p2)).statusCode).toBe(303);
      expect((await a.stateOf(own)).status).toBe("pending");
      expect((await a.stateOf(elsewhere)).status).toBe("pending");
      expect((await a.stateOf(done)).status).toBe("published");
    });

    it("voids the declassifications of a dependant, and a confirm that read `required` before the void writes nothing", async () => {
      const p2 = await a.proposal({ writer: bob(), title: "P2 from bob" });
      const y = await pendingOf(a.e.w.alice, priv.alice(), org(), "org", "Y with a requirement", [people()]);
      await a.e.source(y, p2, "observed", fin());
      const req = await requirement(y, people());
      const hana = await a.browserFor(a.hana);
      expect((await hana.req("GET", "/account/factors")).body).toContain("csrf"); // a page with a form gives the browser its CSRF pair
      expect((await reject(carol, p2)).statusCode).toBe(303);
      expect((await requirement(y, people())).state).toBe("void");
      const stale = await hana.req("POST", `/declassifications/${req.id}/confirm`, { requirement: req.id, proposal: await a.refOf(y) });
      expect(stale.statusCode).toBe(404);
      expect((await requirement(y, people())).state).toBe("void");
      expect(await audited("version.declassify")).toHaveLength(0);
    });

    it("a re-proposal of the returned dependant starts afresh", async () => {
      const { p2, z7 } = await chain();
      expect((await reject(carol, p2)).statusCode).toBe(303);
      const again = await a.e.call("brain_propose", { item_id: z7, target_scope_id: org() }, { person: a.e.w.carol, agent: "ag-all" });
      expect(again.isError).toBe(false);
      expect((await a.stateOf(z7)).status).toBe("pending");
      expect((await proposalOf(z7))?.state).toBe("open");
    });

    it("a cascade of 200 dependants finishes inside the commit bound, with one audit record each and every wrap moved (Cass PN9)", async () => {
      const p2 = await a.proposal({ writer: bob(), title: "P2 from bob" });
      const ids: string[] = [];
      for (let i = 0; i < 200; i += 10) {
        const batch = await Promise.all(
          Array.from({ length: 10 }, async (_, k) => {
            const id = await pendingOf(a.e.w.carol, priv.carol(), org(), "org", `dependant ${i + k}`);
            await a.e.source(id, p2, "observed", fin());
            return id;
          }),
        );
        ids.push(...batch);
      }
      const started = Date.now();
      expect((await reject(carol, p2)).statusCode).toBe(303);
      expect(Date.now() - started).toBeLessThan(a.e.k.db.cfg.transition.elapsedSeconds * 1000);
      const states = (await pool().query<{ status: string; n: number }>("select status, count(*)::int as n from item_versions where id = any($1) group by status", [ids])).rows;
      expect(states).toEqual([{ status: "private", n: 200 }]);
      expect(await audited("version.system_reject")).toHaveLength(200);
      expect(await events(ids[0] as string)).toEqual([]);
      expect(await wraps(ids[199] as string)).toEqual([expect.objectContaining({ status_class: "private", wrap_kind: "person" })]);
    }, 120_000);

    it("runs during a write pause", async () => {
      const { p2, z7 } = await chain();
      await pause();
      expect((await reject(carol, p2)).statusCode).toBe(303);
      expect((await a.stateOf(z7)).status).toBe("private");
    });

    it("a fault before the audit append rolls back the reject and the whole cascade together", async () => {
      const { p2, z7 } = await chain();
      const session = await sessionOf(a.e.w.carol);
      await expect(
        rejectVersion(deps(brokenAudit()), { versionId: p2, proposalRef: await a.refOf(p2), session, orgId: a.e.w.orgId, privateScopeId: privOf(a.e.w.carol) }),
      ).rejects.toThrow("fault");
      for (const id of [p2, z7]) expect((await a.stateOf(id)).status, id).toBe("pending");
      expect((await proposalOf(z7))?.state).toBe("open");
      expect(await audited("version.system_reject")).toHaveLength(0);
    });
  });

  // ---- Races (Cass PI6): 20 repetitions each ------------------------------------------------------------------------------------------------------

  describe("a wrap that is missing or does not open, found in a transition (final review, Cass N3)", () => {
    const alerts = async () => Number((await settleAllAlerts(), await pool().query<{ n: string }>("select coalesce(sum(occurrences), 0) as n from integrity_alerts where kind = 'item_missing_data_key'")).rows[0]?.n);
    it("raises the integrity alert with the data key ID and does not hold the return to private up; while the keyring cannot be reached nothing changes (REQ-CRYPT-032 item 2)", async () => {
      const p2 = await a.proposal({ writer: bob(), title: "P2 from bob" });
      const z7 = await pendingOf(a.e.w.carol, priv.carol(), org(), "org", "Z7 from carol");
      await a.e.source(z7, p2, "observed", fin());
      const d = deps();
      const reporting: RejectDeps = { ...d, transition: { ...d.transition, report: makeIntegrityReporter({ pool: pool(), ring: a.e.kr as never, clock: a.e.k.clock }) } };
      const session = await sessionOf(a.e.w.carol);
      const before = await alerts();
      const input = { versionId: p2, proposalRef: await a.refOf(p2), session, orgId: a.e.w.orgId, privateScopeId: privOf(a.e.w.carol) };
      const down = new Proxy(d.ring, { get: (t, k, r) => (k === "getDataKey" ? () => Promise.reject(new Error("keyring down")) : (Reflect.get(t, k, r) as unknown)) });
      await expect(rejectVersion({ ...reporting, ring: down }, input)).rejects.toThrow("keyring down");
      expect([(await a.stateOf(p2)).status, (await a.stateOf(z7)).status, await alerts()]).toEqual(["pending", "pending", before]);
      // The dependant's wrap is gone: it goes back without one, and the loss is reported.
      const dek = (await pool().query<{ dek_id: string }>("select dek_id from item_versions where id = $1", [z7])).rows[0]?.dek_id as string;
      await a.e.kr.query("delete from item_data_keys where dek_id = $1", [dek]);
      expect(await rejectVersion(reporting, input)).toEqual({ kind: "rejected" });
      expect(await alerts()).toBe(before + 1);
      expect([(await a.stateOf(p2)).status, (await a.stateOf(z7)).status]).toEqual(["private", "private"]);
    });
  });

  describe("a deadlock between cascades (final review, Kai N3)", () => {
    const deadlock = () => Object.assign(new Error("deadlock detected"), { code: "40P01" });
    it("is run again once, and a second one is the error it is", async () => {
      let calls = 0;
      expect(await retryOnDeadlock(async () => (++calls === 1 ? Promise.reject(deadlock()) : "done"))).toBe("done");
      expect(calls).toBe(2);
      calls = 0;
      await expect(retryOnDeadlock(async () => Promise.reject(deadlock()).finally(() => calls++))).rejects.toMatchObject({ code: "40P01" });
      expect(calls).toBe(2);
      // Any other error is not retried.
      calls = 0;
      await expect(retryOnDeadlock(async () => Promise.reject(new Error("other")).finally(() => calls++))).rejects.toThrow("other");
      expect(calls).toBe(1);
    });
  });

  describe("races", () => {
    /** The proposal of `z7` as `brain_propose` makes it, up to its commit: the version pending, its proposal open, the sources locked (migration 0056). */
    async function proposeUncommitted(z7: string) {
      const x = await pool().connect();
      await x.query("begin");
      await x.query("update item_versions set status = 'pending', target_scope_id = $2, target_scope_kind = 'org' where id = $1", [z7, org()]);
      await openProposal(x, { versionId: z7, writerHandle: a.e.w.carol, targetScopeId: org(), scopeIds: [], at: a.e.k.clock.now() });
      await x.query("select set_config('witan.person', $1, true)", [a.e.w.carol]);
      await x.query("select witan_lock_proposal_sources($1)", [z7]);
      return { x };
    }
    const settleWithin = async (p: Promise<unknown>, ms: number): Promise<boolean> => Promise.race([p.then(() => true), new Promise<boolean>((r) => setTimeout(() => r(false), ms))]);

    it("a proposal of a dependant that is still uncommitted when its source is rejected is found by the cascade: the reject waits for it, then returns it to private (final review S5)", async () => {
      const p2 = await a.proposal({ writer: bob(), title: "P2 from bob" });
      // Z7 as the transition leaves it before its state commit: the item row still private, the data key already wrapped for `pending` (REQ-CRYPT-032).
      const z7 = await a.e.put({ scope: priv.carol(), kind: "private", status: "pending", writer: a.e.w.carol, title: "Z7 from carol", content: "z7 content", target: { id: org(), kind: "org" } });
      await pool().query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [z7]);
      await a.e.source(z7, p2, "observed", fin());
      const { x } = await proposeUncommitted(z7);
      try {
        const rejecting = reject(carol, p2);
        // The reject cannot take its row while the proposal holds its source: it does not finish before the proposal commits.
        expect(await settleWithin(rejecting, 700)).toBe(false);
        await x.query("commit");
        expect((await rejecting).statusCode).toBe(303);
      } finally {
        x.release();
      }
      expect((await a.stateOf(z7)).status).toBe("private");
      expect(await proposalOf(z7)).toMatchObject({ state: "rejected", decided_by: null });
      expect(await audited("version.system_reject", z7)).toHaveLength(1);
    }, 60_000);

    it("the function answers only for a version of the caller: a source or another person's version is refused, and nothing is locked", async () => {
      const p2 = await a.proposal({ writer: bob(), title: "P2 from bob" });
      const x = await pool().connect();
      try {
        await x.query("begin");
        await x.query("select set_config('witan.person', $1, true)", [a.e.w.carol]);
        await expect(x.query("select witan_lock_proposal_sources($1)", [p2])).rejects.toThrow(/not a version of the caller/);
      } finally {
        await x.query("rollback");
        x.release();
      }
    });

    it("a declassification confirm racing the system reject of its proposal never confirms, and the proposal never reaches the org steward's queue (20 repetitions)", async () => {
      const hana = await a.browserFor(a.hana);
      expect((await hana.req("GET", "/account/factors")).body).toContain("csrf");
      const admin = await a.browserFor(a.admin);
      for (let i = 0; i < 20; i++) {
        const p2 = await a.proposal({ writer: bob(), title: `P2 ${i}` });
        const y = await pendingOf(a.e.w.alice, priv.alice(), org(), "org", `Y ${i}`, [people()]);
        await a.e.source(y, p2, "observed", fin());
        const req = await requirement(y, people());
        const ref = await a.refOf(y);
        const [, confirmed] = await Promise.all([reject(carol, p2), hana.req("POST", `/declassifications/${req.id}/confirm`, { requirement: req.id, proposal: ref })]);
        expect([303, 404, 409], `run ${i}: the confirm was refused as a stale one, not as a forged one (${confirmed.statusCode})`).toContain(confirmed.statusCode);
        expect((await requirement(y, people())).state, `run ${i}`).toBe("void");
        expect((await a.stateOf(y)).status, `run ${i}`).toBe("private");
        expect((await admin.req("GET", "/approvals")).body, `run ${i}`).not.toContain(`Y ${i}`);
      }
      expect(await audited("version.declassify")).toHaveLength(0);
    }, 240_000);

    it("an approval of the dependant racing the reject of its source ends private, or published with a commit that precedes the reject (20 repetitions)", async () => {
      const admin = await a.browserFor(a.admin);
      for (let i = 0; i < 20; i++) {
        const p2 = await a.proposal({ writer: bob(), title: `P2 ${i}` });
        const z7 = await pendingOf(a.e.w.carol, priv.carol(), org(), "org", `Z7 ${i}`);
        await a.e.source(z7, p2, "observed", fin());
        const ref = await a.refOf(z7);
        await Promise.all([reject(carol, p2), admin.req("POST", `/approvals/${z7}/confirm`, { version: z7, proposal: ref })]);
        const status = (await a.stateOf(z7)).status;
        expect(["private", "published"], `run ${i}`).toContain(status);
        if (status === "published") {
          const approvedAt = (await a.stateOf(z7)).approved_at;
          const decidedAt = (await proposalOf(p2))?.decided_at;
          expect(approvedAt && decidedAt ? approvedAt.getTime() <= decidedAt.getTime() : false, `run ${i}`).toBe(true);
        }
        expect((await a.stateOf(p2)).status, `run ${i}`).toBe("private");
      }
    }, 240_000);
  });

  // ---- The policies (Kai's rule) -----------------------------------------------------------------------------------------------------------------

  describe("the row-level security of the app role", () => {
    const statementsAs = async (settings: Record<string, string>, run: (c: PoolClient) => Promise<void>) => {
      const c = await a.e.k.db.app.connect();
      try {
        await c.query("begin");
        for (const [k, v] of Object.entries(settings)) await c.query("select set_config($1, $2, true)", [k, v]);
        await run(c);
      } finally {
        await c.query("rollback").catch(() => undefined);
        c.release();
      }
    };
    const settingsOf = (person: string, scopes: string[]) => rlsSettingsOf({ person, ownScope: privOf(person) ?? a.e.w.scopes.priv.carol, readScopes: scopes, privateReadable: false, stewardScopes: scopes });
    const publish = "update item_versions set status = 'published', scope_id = target_scope_id, scope_kind = target_scope_kind, target_scope_id = null, target_scope_kind = null, trust_level = 'reviewed', version_number = 1, approver_handle = $2, approved_at = now() where id = $1";

    it("every policy of the app role that writes a row states its condition in WITH CHECK (Kai's rule)", async () => {
      const rows = (await pool().query<{ tablename: string; policyname: string; with_check: string | null }>(
        "select tablename, policyname, with_check from pg_policies where 'witan_app' = any (roles) and cmd in ('UPDATE', 'INSERT')",
      )).rows;
      expect(rows.length).toBeGreaterThan(10);
      for (const r of rows) expect(r.with_check, `${r.tablename}.${r.policyname}`).not.toBeNull();
    });

    it("a steward cannot publish a proposal that is not ready by combining policies, and the app role has no way to move a pending version to private by an UPDATE", async () => {
      const id = await a.proposal({ requires: [people()] }); // a requirement is still required: not ready
      await statementsAs(settingsOf(a.e.w.carol, [fin()]), async (c) => {
        expect(await c.query(publish, [id, a.e.w.carol]).then((r) => r.rowCount, () => 0)).toBe(0); // not ready: the row is not even visible
      });
      const back = "update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1";
      for (const [who, scopes] of [[a.e.w.carol, [fin()]], [a.hana, [people()]], [a.e.w.alice, [] as string[]]] as [string, string[]][]) {
        await statementsAs(settingsOf(who, scopes), async (c) => {
          const res = await c.query(back, [id]).catch(() => null);
          expect(res === null || res.rowCount === 0, who).toBe(true);
        });
      }
      expect((await a.stateOf(id)).status).toBe("pending");
    });

    it("the reject functions answer only for a steward of the target and for a qualifying source steward: for anyone else they change nothing", async () => {
      const id = await a.proposal();
      for (const [who, scopes] of [[a.hana, [people()]], [a.e.w.alice, [] as string[]], [a.erin, [] as string[]]] as [string, string[]][]) {
        await statementsAs(settingsOf(who, scopes), async (c) => {
          expect((await c.query("select witan_reject_version($1, now()) as ok", [id])).rows[0].ok, who).toBe(false);
        });
      }
      const none = "00000000-0000-4000-8000-000000000000";
      await statementsAs(settingsOf(a.e.w.carol, [fin()]), async (c) => {
        expect((await c.query("select witan_reject_declassification($1, now()) as id", [none])).rows[0].id).toBeNull();
      });
      expect((await a.stateOf(id)).status).toBe("pending");
      expect((await proposalOf(id))?.state).toBe("open");
      expect(await events(id)).toEqual([]);
    });

    it("a writer who is also the steward of the target may reject, and still cannot publish what is not ready", async () => {
      await steward(a.e.w.alice, fin());
      const id = await a.proposal({ requires: [people()] });
      await statementsAs(settingsOf(a.e.w.alice, [fin()]), async (c) => {
        expect(await c.query(publish, [id, a.e.w.alice]).then((r) => r.rowCount, () => 0)).toBe(0);
      });
      expect((await a.stateOf(id)).status).toBe("pending");
      await pool().query("update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = now() where proposal_version_id = $1", [id, a.hana]);
      const alice = await a.browserFor(a.e.w.alice);
      expect((await reject(alice, id)).statusCode).toBe(303);
      expect((await a.stateOf(id)).status).toBe("private");
    });

    it("the system reject functions answer only for a root this transaction moved: for any other version the plan raises and an apply is refused, and neither changes a thing (Cass N1, Kai N2)", async () => {
      const p2 = await a.proposal({ writer: bob(), title: "P2" });
      const z7 = await pendingOf(a.e.w.carol, priv.carol(), org(), "org", "Z7");
      await a.e.source(z7, p2, "observed", fin());
      // Not an empty plan: a caller that got the order wrong fails, so the dependants cannot be left pending by a silent no-op.
      await statementsAs(settingsOf(a.e.w.alice, []), async (c) => {
        await expect(c.query("select * from witan_system_reject_plan($1)", [p2])).rejects.toThrow(/did not change in this transaction/);
      });
      await statementsAs(settingsOf(a.e.w.alice, []), async (c) => {
        await expect(c.query("select witan_system_reject_apply($1, $2, now())", [p2, [z7]])).rejects.toThrow();
      });
      await pool().query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [p2]);
      await statementsAs(settingsOf(a.e.w.alice, []), async (c) => {
        await expect(c.query("select * from witan_system_reject_plan($1)", [p2])).rejects.toThrow(/did not change in this transaction/);
      });
      expect((await a.stateOf(z7)).status).toBe("pending");
    });

    it("an apply that is given part of the closure is refused, so a dependant cannot be left pending (Kai N2)", async () => {
      const p2 = await a.proposal({ writer: bob(), title: "P2" });
      const z7 = await pendingOf(a.e.w.carol, priv.carol(), org(), "org", "Z7");
      const y8 = await pendingOf(a.e.w.alice, priv.alice(), org(), "org", "Y8");
      await a.e.source(z7, p2, "observed", fin());
      await a.e.source(y8, p2, "observed", fin());
      const x = await pool().connect();
      try {
        await x.query("begin");
        await x.query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [p2]);
        await expect(x.query("select witan_system_reject_apply($1, $2, now())", [p2, [z7]])).rejects.toThrow(/does not hold every dependant/);
      } finally {
        await x.query("rollback");
        x.release();
      }
      expect((await a.stateOf(z7)).status).toBe("pending");
      expect((await a.stateOf(y8)).status).toBe("pending");
    });
  });
});
