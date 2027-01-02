// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { ContextRejected, applyRlsSettings } from "../../src/authz/context.js";
import { checkVersionForPage, commitPageReads, establishPageContext } from "../../src/authz/page.js";
import { createPdp } from "../../src/authz/pdp.js";
import type { PersonHandle } from "../../src/directory/types.js";
import { openProposal } from "../../src/items/declass.js";
import { openVersions } from "../../src/items/sealing.js";
import { loadSealedRows } from "../../src/items/store.js";
import { NOT_FOUND, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import type { WireItem } from "../../src/tools/wire.js";
import { addAgent, addGrant, contextFor } from "../helpers/authz.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";
import { createTestAccount } from "../helpers/accounts.js";

const handle = (h: string): PersonHandle => h as PersonHandle;

// Steward reads of pending versions and page reads in the read log (BP-26 Task 9; REQ-AUTHZ-002, 022, REQ-WRT-004, REQ-SEC-037, 052, 070 item 5;
// TC-LEAK-010, 011, 074 steward part, 082 (a), (b), 084).
describe("a steward reads a ready pending version", () => {
  let e: ToolEnv;
  let erin: string; // member of G-fin, not a steward
  let hana: string; // member of G-hr, steward of the People scope
  let admin: string; // the org admin: steward of the org scope
  beforeAll(async () => {
    e = await startToolEnv();
    const pool = e.k.db.pool;
    const mk = async (name: string, group: string): Promise<string> => {
      const h = await createTestAccount({ pool, ring: e.ring, keys: e.k.keys, clock: e.k.clock }, { name });
      const id = (await pool.query<{ id: string }>("select id from persons where person_handle = $1", [h])).rows[0]?.id;
      await pool.query("insert into group_members (group_id, person_id) select g.id, $1 from groups g where g.id = md5($2)::uuid", [id, group]);
      return h;
    };
    erin = await mk("erin", "G-fin");
    hana = await mk("hana", "G-hr");
    admin = (await pool.query<{ person_handle: string }>("select p.person_handle from persons p join users u on u.person_id = p.id where u.is_admin")).rows[0]?.person_handle ?? "";
    // An agent that reads and writes `private` only.
    await addAgent(pool, e.w.orgId, "ag-privonly", "approved");
    await addGrant(pool, "ag-privonly", { selector: "private", actions: ["read", "write_private"], effect: "allow" });
  });
  afterAll(async () => {
    await e.stop();
  });
  const pid = async (h: string) => (await e.k.db.pool.query<{ id: string }>("select id from persons where person_handle = $1", [h])).rows[0]?.id as string;
  beforeEach(async () => {
    await e.reset();
    await e.k.db.pool.query("delete from scope_stewards");
    await e.k.db.pool.query("delete from declassifications");
    await e.k.db.pool.query("insert into scope_stewards (scope_id, person_id) values ($1, $2), ($3, $4)", [e.w.scopes.fin, await pid(e.w.carol), e.w.scopes.other, await pid(hana)]);
    // Back to a known state: carol is a member of Finance (one test removes her).
    await e.k.db.pool.query("insert into group_members (group_id, person_id) select g.id, $1 from groups g where g.id = md5('G-fin')::uuid on conflict do nothing", [await pid(e.w.carol)]);
  });

  const pool = () => e.k.db.pool;
  const get = (id: string, person: string, agent = "ag-all") => e.call("brain_get", { item_id: id }, { person, agent });
  const item = (o: ToolOutcome): WireItem => {
    expect(o.isError, JSON.stringify(o.structured)).toBe(false);
    // The tool refuses to send what its output schema does not accept, so a steward's view must validate (TC-LEAK-071, 074: the answer was `unavailable`).
    expect(validOutput("brain_get", o.structured), JSON.stringify(o.structured)).toBe(true);
    expect((o.structured as { item: WireItem }).item).toHaveProperty("target_scope");
    return (o.structured as { item: WireItem }).item;
  };
  /** A pending version of `writer` for `target`, with its proposal opened and requirements computed for `scopeIds`. */
  const proposal = async (target = e.w.scopes.fin, kind: "group" | "org" = "group", scopeIds: string[] = [], writer = e.w.alice) => {
    const priv = writer === e.w.alice ? e.w.scopes.priv.alice : e.w.scopes.priv.bob;
    const id = await e.put({ scope: priv, kind: "private", status: "pending", writer, title: "Forecast note", content: "Numbers for the quarter", target: { id: target, kind } });
    await openProposal(pool(), { versionId: id, writerHandle: writer, targetScopeId: target, scopeIds, at: e.k.clock.now() });
    return id;
  };
  const setState = (id: string, state: string, scope: string) =>
    pool().query(
      "update declassifications set state = $3, confirmed_by = case when $3 = 'confirmed' then 'ph_x' end, confirmed_at = case when $3 = 'confirmed' then now() end where proposal_version_id = $1 and recorded_scope_id = $2",
      [id, scope, state],
    );
  const logged = async (person: string, id: string) =>
    (await pool().query<{ recorded_scope_id: string }>("select recorded_scope_id from readlog.entries where person_handle = $1 and version_id = $2", [person, id])).rows.map((r) => r.recorded_scope_id);

  describe("brain_get (REQ-WRT-004, TC-LEAK-010, 011, 082 (a))", () => {
    it("a steward of the target reads a ready proposal, recorded under the target scope; its writer still reads it under their own", async () => {
      const id = await proposal();
      const got = item(await get(id, e.w.carol));
      expect(got).toMatchObject({ id, status: "pending", title: "Forecast note", content: "Numbers for the quarter" });
      expect(await logged(e.w.carol, id)).toEqual([e.w.scopes.fin]);
      item(await get(id, e.w.alice));
      expect(await logged(e.w.alice, id)).toEqual([e.w.scopes.priv.alice]);
    });

    it("the real flow: a note written with brain_remember and proposed with brain_propose is read by the steward with brain_get (TC-LEAK-074, 071)", async () => {
      const made = await e.call("brain_remember", { title: "Real flow note", content: "Body of the real flow note" }, { person: e.w.alice, agent: "ag-all" });
      const itemId = (made.structured as { item: { id: string } }).item.id;
      const proposed = await e.call("brain_propose", { item_id: itemId, target_scope_id: e.w.scopes.fin }, { person: e.w.alice, agent: "ag-all" });
      expect(proposed.isError, JSON.stringify(proposed.structured)).toBe(false);
      const got = await get(itemId, e.w.carol);
      expect(got.isError, JSON.stringify(got.structured)).toBe(false);
      expect(item(got)).toMatchObject({ status: "pending", title: "Real flow note" });
    });

    it("the conformance flow: brain_remember with a target scope writes a pending version the steward reads with brain_get (TC-LEAK-071, 074)", async () => {
      const made = await e.call("brain_remember", { title: "Direct proposal", content: "Body of the direct proposal", target_scope_id: e.w.scopes.fin }, { person: e.w.alice, agent: "ag-all" });
      expect(made.isError, JSON.stringify(made.structured)).toBe(false);
      const itemId = (made.structured as { item: { id: string } }).item.id;
      const got = await get(itemId, e.w.carol);
      expect(got.isError, JSON.stringify(got.structured)).toBe(false);
      expect(validOutput("brain_get", got.structured), JSON.stringify(got.structured)).toBe(true);
      expect(item(got)).toMatchObject({ status: "pending", title: "Direct proposal" });
    });

    it("everyone else gets NOT_FOUND, byte for byte the answer for a random ID: a member who is not a steward, an outsider, a steward of another scope", async () => {
      const id = await proposal();
      const random = await get(`iv_${randomBytes(13).toString("hex").slice(0, 26)}`, e.w.carol);
      for (const who of [erin, e.w.bob, hana]) {
        const r = await get(id, who);
        expect(r.structured, who).toEqual(NOT_FOUND.structured);
        expect(JSON.stringify(r.structured)).toBe(JSON.stringify(random.structured));
        expect(await logged(who, id)).toEqual([]);
      }
    });

    it("the steward role is read live: removed from the role, or from the group, the next read is NOT_FOUND", async () => {
      const id = await proposal();
      item(await get(id, e.w.carol));
      await pool().query("delete from scope_stewards where scope_id = $1", [e.w.scopes.fin]);
      expect((await get(id, e.w.carol)).structured).toEqual(NOT_FOUND.structured);
      await pool().query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [e.w.scopes.fin, await pid(e.w.carol)]);
      item(await get(id, e.w.carol));
      await pool().query("delete from group_members where person_id = $1", [await pid(e.w.carol)]);
      expect((await get(id, e.w.carol)).structured).toEqual(NOT_FOUND.structured);
    });

    it("the org scope is stewarded by the admin: the admin reads an org proposal, a Finance steward does not", async () => {
      const id = await proposal(e.w.scopes.org, "org");
      expect(item(await get(id, admin)).id).toBe(id);
      expect((await get(id, e.w.carol)).structured).toEqual(NOT_FOUND.structured);
    });

    it("an agent that may not read the target scope reads nothing of it: carol through an agent with read on private only is NOT_FOUND (Kai PI9)", async () => {
      const id = await proposal();
      expect((await get(id, e.w.carol, "ag-privonly")).structured).toEqual(NOT_FOUND.structured);
      item(await get(id, e.w.carol, "ag-all"));
    });

    it("brain_search never returns a pending version to anyone but its writer (TC-LEAK-074, steward part)", async () => {
      const id = await proposal();
      const search = async (who: string) => ((await e.call("brain_search", { query: "forecast quarter numbers" }, { person: who })).structured as { results: WireItem[] }).results.map((r) => r.id);
      expect(await search(e.w.carol)).not.toContain(id);
      expect(await search(e.w.alice)).toContain(id);
    });
  });

  describe("readiness is live (Kai PB1, PI10; REQ-SEC-052)", () => {
    it("a proposal whose requirements were never computed is hidden from every steward (Kai PI10)", async () => {
      const id = await e.put({ scope: e.w.scopes.priv.alice, kind: "private", status: "pending", writer: e.w.alice, title: "T", content: "c", target: { id: e.w.scopes.fin, kind: "group" } });
      await pool().query("insert into proposals (version_id, writer_handle, target_scope_id, state) values ($1, $2, $3, 'open')", [id, e.w.alice, e.w.scopes.fin]);
      expect((await get(id, e.w.carol)).structured).toEqual(NOT_FOUND.structured);
      await openProposal(pool(), { versionId: id, writerHandle: e.w.alice, targetScopeId: e.w.scopes.fin, scopeIds: [], at: e.k.clock.now() });
      item(await get(id, e.w.carol));
    });

    it("an open or rejected declassification hides it; once confirmed it appears, and a requirement that returns hides it again", async () => {
      const id = await proposal(e.w.scopes.fin, "group", [e.w.scopes.other]);
      expect((await get(id, e.w.carol)).structured).toEqual(NOT_FOUND.structured);
      await setState(id, "rejected", e.w.scopes.other);
      expect((await get(id, e.w.carol)).structured).toEqual(NOT_FOUND.structured);
      await setState(id, "confirmed", e.w.scopes.other);
      item(await get(id, e.w.carol));
      await setState(id, "required", e.w.scopes.other);
      expect((await get(id, e.w.carol)).structured).toEqual(NOT_FOUND.structured);
    });

    it("a proposal with a pending source of another writer is hidden until that source is no longer pending, published or returned (TC-LEAK-084)", async () => {
      const y = await proposal(e.w.scopes.fin, "group", [], e.w.bob); // bob's own pending version for Finance
      const z = await proposal();
      await e.source(z, y, "observed", e.w.scopes.fin);
      expect((await get(z, e.w.carol)).structured).toEqual(NOT_FOUND.structured);
      await pool().query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [y]);
      item(await get(z, e.w.carol));
    });

    it("a pending source by the same writer does not hold the proposal back", async () => {
      const mine = await proposal(e.w.scopes.fin, "group", []);
      const z = await proposal();
      await e.source(z, mine, "declared", e.w.scopes.priv.alice);
      item(await get(z, e.w.carol));
    });
  });

  describe("the settings of a request (Kai PI11): RLS", () => {
    const rows = async (settings: { stewardScopes?: string[]; declassScope?: string }, id: string): Promise<number> => {
      const c = await e.k.db.app.connect();
      try {
        await c.query("begin");
        await applyRlsSettings(c, { person: e.w.carol, ownScope: e.w.scopes.priv.carol, readScopes: [e.w.scopes.fin, e.w.scopes.org], privateReadable: true, ...settings });
        const n = (await c.query("select 1 from item_versions where id = $1", [id])).rowCount ?? 0;
        await c.query("rollback");
        return n;
      } finally {
        c.release();
      }
    };
    it("no steward setting sees nothing, another scope nothing, the right scope and a ready proposal the row; an unready one never", async () => {
      const ready = await proposal();
      const unready = await proposal(e.w.scopes.fin, "group", [e.w.scopes.other]);
      expect(await rows({}, ready)).toBe(0);
      expect(await rows({ stewardScopes: [e.w.scopes.other] }, ready)).toBe(0);
      expect(await rows({ stewardScopes: [e.w.scopes.fin] }, ready)).toBe(1);
      expect(await rows({ stewardScopes: [e.w.scopes.fin] }, unready)).toBe(0);
    });
    it("the declassification setting shows only proposals with an open requirement for that recorded scope", async () => {
      const id = await proposal(e.w.scopes.org, "org", [e.w.scopes.fin]);
      expect(await rows({ declassScope: e.w.scopes.fin }, id)).toBe(1);
      expect(await rows({ declassScope: e.w.scopes.other }, id)).toBe(0);
      expect(await rows({}, id)).toBe(0);
      await setState(id, "confirmed", e.w.scopes.fin);
      expect(await rows({ declassScope: e.w.scopes.fin }, id)).toBe(0);
    });
    it("a tool request never sets the declassification setting: a source steward's tool read of an unready proposal is NOT_FOUND", async () => {
      const id = await proposal(e.w.scopes.org, "org", [e.w.scopes.fin]);
      expect((await get(id, e.w.carol)).structured).toEqual(NOT_FOUND.structured);
    });
  });

  describe("the decision table of the PDP", () => {
    const pdp = () => createPdp({ db: pool(), directory: e.w.directory, orgId: e.w.orgId });
    type Subject = { type: "user" | "agent"; id: string };
    const ask = async (subject: Subject, action: string, vid: string, target: string, recorded?: string, hidden?: { scope: string; status: string }): Promise<boolean> => {
      const r = (await pdp().evaluations({
        evaluations: [
          {
            subject,
            action: { name: action },
            resource: { type: "item", id: vid, properties: { ...(hidden ?? { scope: e.w.scopes.priv.alice, status: "pending", target_scope: target }), writer: e.w.alice, ...(recorded ? { recorded_scope: recorded } : {}) } },
            context: contextFor(e.w, e.w.scopes.priv.carol),
          },
        ],
        options: { evaluations_semantic: "deny_on_first_deny" },
      })) as { evaluations: Array<{ decision: boolean }> };
      return r.evaluations[0]?.decision === true;
    };
    const askUser = (who: string, action: string, vid: string, target: string, recorded?: string) => ask({ type: "user", id: who }, action, vid, target, recorded);

    it("read of pending: the writer yes; a ready steward yes; an unready steward, a member, a steward of another scope, an outsider, a disabled person no", async () => {
      const ready = await proposal();
      const unready = await proposal(e.w.scopes.fin, "group", [e.w.scopes.other]);
      expect(await askUser(e.w.alice, "read", ready, e.w.scopes.fin)).toBe(true);
      expect(await askUser(e.w.carol, "read", ready, e.w.scopes.fin)).toBe(true);
      expect(await askUser(e.w.carol, "read", unready, e.w.scopes.fin)).toBe(false);
      for (const who of [erin, hana, e.w.bob, e.w.dan]) expect(await askUser(who, "read", ready, e.w.scopes.fin), who).toBe(false);
    });
    it("the target property is not trusted: a steward of Finance cannot read a proposal for another target by naming Finance", async () => {
      const forOrg = await proposal(e.w.scopes.org, "org");
      expect(await askUser(e.w.carol, "read", forOrg, e.w.scopes.fin)).toBe(false);
    });
    it("page actions: approve_read like a steward read; declassify_read only for a qualifying steward of the recorded scope while the requirement is open", async () => {
      const id = await proposal(e.w.scopes.org, "org", [e.w.scopes.fin]);
      expect(await askUser(admin, "approve_read", id, e.w.scopes.org)).toBe(false); // not ready: a requirement is open
      expect(await askUser(e.w.carol, "declassify_read", id, e.w.scopes.org, e.w.scopes.fin)).toBe(true);
      expect(await askUser(erin, "declassify_read", id, e.w.scopes.org, e.w.scopes.fin)).toBe(false); // a member, not a steward
      expect(await askUser(e.w.carol, "declassify_read", id, e.w.scopes.org, e.w.scopes.other)).toBe(false); // no requirement for that scope
      await setState(id, "confirmed", e.w.scopes.fin);
      expect(await askUser(e.w.carol, "declassify_read", id, e.w.scopes.org, e.w.scopes.fin)).toBe(false); // closed
      expect(await askUser(admin, "approve_read", id, e.w.scopes.org)).toBe(true);
    });
    /** The same question about a version in a shared scope, hidden unless said otherwise. */
    const askHidden = (who: string, action: string, vid: string, scope: string, recorded?: string, status = "withheld") => ask({ type: "user", id: who }, action, vid, "", recorded, { scope, status });
    it("withheld_manage: a steward and member of the scope of a hidden version only, and `read`, `delete` and `reject` of it stay as they were", async () => {
      const id = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "withheld", writer: e.w.alice, title: "Hidden", content: "c" });
      for (const [who, may] of [[e.w.carol, true], [e.w.alice, false], [erin, false], [hana, false], [admin, false]] as const) expect(await askHidden(who, "withheld_manage", id, e.w.scopes.fin), who).toBe(may);
      for (const action of ["read", "delete", "approve_read"]) expect(await askHidden(e.w.carol, action, id, e.w.scopes.fin), action).toBe(false);
      await pool().query("delete from group_members where person_id = $1", [await pid(e.w.carol)]);
      expect(await askHidden(e.w.carol, "withheld_manage", id, e.w.scopes.fin)).toBe(false); // a steward who is no member
      const shown = await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.alice, title: "Shown", content: "c" });
      expect(await askHidden(admin, "withheld_manage", shown, e.w.scopes.org, undefined, "published")).toBe(false);
    });
    it("restore_answer: only for who may answer for that place now, while the request is open and who asked still has the role", async () => {
      const id = await e.put({ scope: e.w.scopes.org, kind: "org", status: "withheld", writer: e.w.alice, title: "Hidden", content: "c" });
      await pool().query("insert into restore_requests values ($1, true, $2, 'act_x', now(), '{}', $3)", [id, admin, [e.w.scopes.fin]]);
      await pool().query("insert into restore_confirmations (version_id, scope_id) values ($1, $2)", [id, e.w.scopes.fin]);
      const may = (who: string, place = e.w.scopes.fin) => askHidden(who, "restore_answer", id, e.w.scopes.org, place);
      expect([await may(e.w.carol), await may(erin), await may(hana), await may(admin)]).toEqual([true, false, false, false]);
      expect(await may(hana, e.w.scopes.other)).toBe(false); // not a place of the request
      const change = async (sql: string, back: string, params: unknown[] = []) => {
        await pool().query(sql, params);
        expect(await may(e.w.carol), sql).toBe(false);
        await pool().query(back, params);
        expect(await may(e.w.carol), back).toBe(true);
      };
      await change("update restore_requests set open = false where version_id = $1", "update restore_requests set open = true where version_id = $1", [id]);
      await change("update restore_requests set counted = counted || $2::text where version_id = $1", "update restore_requests set counted = array_remove(counted, $2::text) where version_id = $1", [id, e.w.scopes.other]);
      await change("update restore_requests set counted = counted || 'sc_gone'::text where version_id = $1", "update restore_requests set counted = array_remove(counted, 'sc_gone') where version_id = $1", [id]);
      await change("update restore_confirmations set confirmed_by = 'ph_x', confirmed_at = now() where version_id = $1", "update restore_confirmations set confirmed_by = null, confirmed_at = null where version_id = $1", [id]);
      await pool().query("update restore_requests set asked_by = $2 where version_id = $1", [id, hana]); // who asked is no steward of the Company
      expect(await may(e.w.carol)).toBe(false);
    });
    it("an agent can never be given a page action", async () => {
      const id = await proposal();
      for (const action of ["approve_read", "declassify_read", "withheld_manage", "restore_answer"]) expect(await ask({ type: "agent", id: "ag-all" }, action, id, e.w.scopes.fin, e.w.scopes.fin), action).toBe(false);
      const hidden = await e.put({ scope: e.w.scopes.fin, kind: "group", status: "withheld", writer: e.w.alice, title: "Hidden", content: "c" });
      expect(await ask({ type: "agent", id: "ag-all" }, "withheld_manage", hidden, "", undefined, { scope: e.w.scopes.fin, status: "withheld" })).toBe(false);
    });
  });

  describe("the page path (REQ-SEC-070 item 5, Kai PI12)", () => {
    const pageDeps = () => e.depsFor().context;
    it("a steward gets a page permit for a ready proposal, opens it, and the read is in the log under the target scope once committed", async () => {
      const id = await proposal();
      const ctx = await establishPageContext(pageDeps(), handle(e.w.carol), "page-session");
      try {
        const ref = (await ctx.versionRefs([id]))[0];
        expect(ref).toBeDefined();
        const permit = await checkVersionForPage(ctx, ref!, "approve");
        expect(permit).not.toBeNull();
        const opened = await openVersions([permit!], { keys: e.k.keys, ring: e.ring, audit: ctx.audit, loadRows: (ids) => loadSealedRows(ctx.client, ids), report: async () => undefined });
        expect(opened.opened.get(id)?.title).toBe("Forecast note");
        await commitPageReads(ctx, [ref!], "content");
      } finally {
        await ctx.abort();
      }
      expect(await logged(e.w.carol, id)).toEqual([e.w.scopes.fin]);
    });

    it("an unready proposal is not even visible to the page, and a non-steward is refused for a ready one", async () => {
      const unready = await proposal(e.w.scopes.fin, "group", [e.w.scopes.other]);
      const ready = await proposal();
      const carol = await establishPageContext(pageDeps(), handle(e.w.carol), "page-session");
      const nobody = await establishPageContext(pageDeps(), handle(erin), "page-session");
      try {
        expect(await carol.versionRefs([unready])).toEqual([]);
        expect(await nobody.versionRefs([ready])).toEqual([]);
        const r = (await pool().query("select id, scope_id, status, writer_handle, target_scope_id from item_versions where id = $1", [ready])).rows[0];
        const v = { id: r.id as string, scopeId: r.scope_id as string, status: r.status as string, writerHandle: r.writer_handle as string, targetScopeId: r.target_scope_id as string };
        expect(await checkVersionForPage(nobody, v, "approve")).toBeNull();
        expect(await checkVersionForPage(carol, v, "declassify", e.w.scopes.fin)).toBeNull(); // no open requirement
      } finally {
        await carol.abort();
        await nobody.abort();
      }
    });

    it("the declassification page reads a proposal only through the setting its own path sets, for a qualifying steward, while the requirement is open", async () => {
      const id = await proposal(e.w.scopes.org, "org", [e.w.scopes.fin]);
      await e.source(id, "iv_source", "observed", e.w.scopes.fin);
      const plain = await establishPageContext(pageDeps(), handle(e.w.carol), "page-session");
      const scoped = await establishPageContext(pageDeps(), handle(e.w.carol), "page-session", { declassScope: e.w.scopes.fin });
      try {
        expect(await plain.versionRefs([id])).toEqual([]);
        const ref = (await scoped.versionRefs([id]))[0];
        expect(ref).toBeDefined();
        expect(await checkVersionForPage(scoped, ref!, "declassify", e.w.scopes.fin)).not.toBeNull();
        expect(await checkVersionForPage(scoped, ref!, "approve")).toBeNull(); // not ready: the requirement is open
        scoped.audit.decrypted(ref!.id); // the page opens it here
        await commitPageReads(scoped, [ref!], "content");
      } finally {
        await plain.abort();
        await scoped.abort();
      }
      expect(await logged(e.w.carol, id)).toEqual([e.w.scopes.org]);
    });

    it("a read log failure stops the page: the commit never happens and nothing is recorded", async () => {
      const id = await proposal();
      const ctx = await establishPageContext(pageDeps(), handle(e.w.carol), "page-session");
      try {
        const ref = (await ctx.versionRefs([id]))[0]!;
        const real = ctx.client.query.bind(ctx.client) as (...a: unknown[]) => Promise<unknown>;
        (ctx.client as unknown as { query: unknown }).query = async (text: unknown, ...rest: unknown[]) => {
          if (typeof text === "string" && text.includes("readlog.entries")) throw new Error("read log down");
          return real(text, ...rest);
        };
        await expect(commitPageReads(ctx, [ref], "content")).rejects.toThrow("read log down");
      } finally {
        await ctx.abort();
      }
      expect(await logged(e.w.carol, id)).toEqual([]);
    });

    it("a disabled person has no page context", async () => {
      await expect(establishPageContext(pageDeps(), handle(e.w.dan), "page-session")).rejects.toBeInstanceOf(ContextRejected);
    });
  });
});
