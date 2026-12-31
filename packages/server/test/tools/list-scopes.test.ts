// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { settleAllAlerts } from "../../src/alerts/raise.js";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Pdp } from "../../src/authz/pdp.js";
import { KeyServiceUnavailable } from "../../src/crypto/key-service.js";
import { ID_PREFIXES, mintId } from "../../src/ids.js";
import { sealScopeName } from "../../src/items/sealing.js";
import { INVALID_INPUT, UNAVAILABLE, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import type { WireItem, WireScope } from "../../src/tools/wire.js";
import { addAgent, addGrant } from "../helpers/authz.js";
import { startToolEnv, type ToolEnv } from "../helpers/tools.js";

interface Entry {
  scope: WireScope;
  relations: string[];
  can_propose: boolean;
}

// brain_list_scopes (REQ-TOOL-401, 011, 012; REQ-AUTHZ-035, 031, 038, 043; REQ-RET-008; TC-LEAK-017).
describe("brain_list_scopes", () => {
  let e: ToolEnv;
  const pool = () => e.k.db.pool;
  beforeAll(async () => {
    e = await startToolEnv();
    await addAgent(pool(), e.w.orgId, "ag-new", "new");
    // Everything but Finance; and, for a steward, an agent that may read Finance only.
    await addAgent(pool(), e.w.orgId, "ag-nofin", "approved");
    for (const selector of ["groups", "org", "private"] as const) await addGrant(pool(), "ag-nofin", { selector, actions: ["read", "write_private", "propose"], effect: "allow" });
    await addGrant(pool(), "ag-nofin", { selector: "scope", scopeId: e.w.scopes.fin, actions: ["read"], effect: "deny" });
  });
  afterAll(async () => {
    await e.stop();
  });
  beforeEach(async () => {
    await e.reset();
    await pool().query("delete from scope_stewards");
    await pool().query("delete from group_members");
    await join(e.w.alice, "G-fin");
    await join(e.w.carol, "G-fin");
  });

  const join = (person: string, group: string) =>
    pool().query("insert into group_members (group_id, person_id) select g.id, p.id from groups g, persons p where g.id = md5($2)::uuid and p.person_handle = $1", [person, group]);
  const steward = (person: string, scope: string) => pool().query("insert into scope_stewards (scope_id, person_id) select $1, id from persons where person_handle = $2", [scope, person]);
  const list = (person: string, agent = "ag-all", args: Record<string, unknown> = {}, wrapPdp?: (p: Pdp) => Pdp) => e.call("brain_list_scopes", args, { person, agent, ...(wrapPdp ? { wrapPdp } : {}) });
  const read = (o: ToolOutcome): { scopes: Entry[]; next_cursor?: string } => {
    expect(o.isError, JSON.stringify(o.structured)).toBe(false);
    expect(validOutput("brain_list_scopes", o.structured)).toBe(true);
    return o.structured as unknown as { scopes: Entry[]; next_cursor?: string };
  };
  const mine = (who: "alice" | "bob" | "carol"): Entry => ({ scope: { id: e.w.scopes.priv[who], type: "private", name: "Private" }, relations: ["member"], can_propose: false });
  const fin = (over: Partial<Entry> = {}): Entry => ({ scope: { id: e.w.scopes.fin, type: "group", name: "Finance" }, relations: ["member"], can_propose: true, ...over });
  const org = (over: Partial<Entry> = {}): Entry => ({ scope: { id: e.w.scopes.org, type: "org", name: "Acme" }, relations: ["member"], can_propose: true, ...over });

  it("lists the private scope, the person's groups and the org scope, with names, relations and can_propose", async () => {
    expect(read(await list(e.w.alice))).toEqual({ scopes: [mine("alice"), fin(), org()] });
  });

  it("the person's half: a scope they are no member of appears nowhere, not even for its steward (TC-LEAK-017)", async () => {
    await steward(e.w.bob, e.w.scopes.fin); // a steward row without the membership gives nothing
    const r = await list(e.w.bob);
    expect(read(r)).toEqual({ scopes: [mine("bob"), org()] });
    for (const hidden of [e.w.scopes.fin, e.w.scopes.other, e.w.scopes.priv.alice, "Finance", "People"]) expect(JSON.stringify(r.structured), hidden).not.toContain(hidden);
  });

  it("the agent's half: only what the agent may read is listed", async () => {
    expect(read(await list(e.w.alice, "ag-new"))).toEqual({ scopes: [mine("alice")] });
    const nofin = await list(e.w.alice, "ag-nofin");
    expect(read(nofin)).toEqual({ scopes: [mine("alice"), org()] });
    expect(JSON.stringify(nofin.structured)).not.toContain("Finance");
    // An agent that may not read `private` does not get the private scope, and one that may not write there can propose nothing.
    expect(read(await list(e.w.alice, "ag-nopriv")).scopes.map((s) => s.scope.id)).toEqual([e.w.scopes.fin, e.w.scopes.org]);
  });

  it("relations say `steward` where the person stewards the scope, and name nobody", async () => {
    await steward(e.w.carol, e.w.scopes.fin);
    expect(read(await list(e.w.carol))).toEqual({ scopes: [mine("carol"), fin({ relations: ["member", "steward"] }), org()] });
    expect(read(await list(e.w.alice)).scopes[1]).toEqual(fin()); // alice is not told that carol stewards it
    expect(JSON.stringify((await list(e.w.alice)).structured)).not.toContain(e.w.carol);
  });

  it("can_propose says what brain_remember with that target will do for this person and agent", async () => {
    for (const [agent, inFin, inOrg] of [["ag-all", true, true], ["ag-nopropose", false, true], ["ag-nowrite", false, false], ["ag-wonly", true, true]] as const) {
      const got = Object.fromEntries(read(await list(e.w.alice, agent)).scopes.map((s) => [s.scope.id, s.can_propose]));
      expect([got[e.w.scopes.fin], got[e.w.scopes.org]], agent).toEqual([inFin, inOrg]);
      for (const [target, allowed] of [[e.w.scopes.fin, inFin], [e.w.scopes.org, inOrg]] as const) {
        const w = await e.call("brain_remember", { title: "t", content: "c", target_scope_id: target }, { person: e.w.alice, agent });
        expect(!w.isError, `${agent}: the write agrees`).toBe(allowed);
      }
    }
  });

  it("#154: an agent can propose a note to the scope the person names, with nothing but the list", async () => {
    const made = await e.call("brain_remember", { title: "Quarter", content: "Numbers" }, { person: e.w.alice });
    const target = read(await list(e.w.alice)).scopes.find((s) => s.scope.name === "Finance" && s.can_propose)?.scope.id;
    const r = await e.call("brain_propose", { item_id: (made.structured as { item: WireItem }).item.id, target_scope_id: target }, { person: e.w.alice });
    expect((r.structured as { item: WireItem }).item).toMatchObject({ status: "pending", target_scope: { name: "Finance" } });
  });

  describe("paging (REQ-TOOL-011, REQ-RET-008, REQ-AUTHZ-031, 038)", () => {
    it("walks every scope once, and the last page has no cursor", async () => {
      const seen: Entry[] = [];
      let cursor: string | undefined;
      let pages = 0;
      do {
        const p = read(await list(e.w.alice, "ag-all", { limit: 1, ...(cursor ? { cursor } : {}) }));
        expect(p.scopes).toHaveLength(1);
        seen.push(...p.scopes);
        cursor = p.next_cursor;
      } while (cursor !== undefined && ++pages < 10);
      expect(seen).toEqual([mine("alice"), fin(), org()]);
    });

    it("gives 10 by default, and says there is more only for scopes the caller may see", async () => {
      const made: string[] = [];
      try {
        for (let i = 0; i < 12; i++) {
          const id = mintId(ID_PREFIXES.scope);
          made.push(id);
          await pool().query("insert into scopes (id, org_id, kind, sealed_name) values ($1, $2, 'group', $3)", [id, e.w.orgId, sealScopeName(e.k.keys, id, `Extra ${i}`)]);
          await pool().query("insert into scope_groups (scope_id, group_id) values ($1, md5('G-fin')::uuid)", [id]);
        }
        const first = read(await list(e.w.alice));
        expect(first.scopes).toHaveLength(10);
        const second = read(await list(e.w.alice, "ag-all", { cursor: first.next_cursor }));
        expect(second.scopes).toHaveLength(5);
        expect(second.next_cursor).toBeUndefined();
        expect(new Set([...first.scopes, ...second.scopes].map((s) => s.scope.id)).size).toBe(15);
        // Twelve more scopes bob may not see: a page that is exactly full tells him nothing about them, and costs the same decisions.
        let decisions = 0;
        const counting = (p: Pdp): Pdp => ({ ...p, evaluations: (r) => (decisions++, p.evaluations(r)) });
        expect(read(await list(e.w.bob, "ag-all", { limit: 2 }, counting))).toEqual({ scopes: [mine("bob"), org()] });
        const withHidden = decisions;
        await pool().query("delete from scopes where id = any($1::text[])", [made.splice(0)]);
        decisions = 0;
        await list(e.w.bob, "ag-all", { limit: 2 }, counting);
        expect(withHidden).toBe(decisions);
      } finally {
        await pool().query("delete from scopes where id = any($1::text[])", [made]);
      }
    });

    it("a cursor is opaque, works only for the same person, agent and tool, and every refusal is the same", async () => {
      const cursor = read(await list(e.w.alice, "ag-all", { limit: 1 })).next_cursor as string;
      for (const s of [cursor, Buffer.from(cursor, "base64url").toString("latin1")]) for (const secret of [e.w.scopes.priv.alice, e.w.scopes.fin, e.w.alice, "Finance"]) expect(s).not.toContain(secret);
      const found = await e.call("brain_search", { query: "brain_list_scopes", cursor }, { person: e.w.alice });
      for (const r of [await list(e.w.bob, "ag-all", { cursor }), await list(e.w.alice, "ag-new", { cursor }), await list(e.w.alice, "ag-all", { cursor: "bm90LWEtY3Vyc29y" }), found]) expect(r).toBe(INVALID_INPUT);
      // And a search cursor is not a list cursor.
      for (const title of ["alpha one", "alpha two"]) await e.put({ scope: e.w.scopes.org, kind: "org", writer: e.w.carol, title, content: "alpha" });
      const search = (await e.call("brain_search", { query: "alpha", limit: 1 }, { person: e.w.alice })).structured as { next_cursor?: string };
      expect(search.next_cursor).toBeTypeOf("string");
      expect(await list(e.w.alice, "ag-all", { cursor: search.next_cursor })).toBe(INVALID_INPUT);
    });

    it("access is decided again on every page: a scope lost in between is not on the next one", async () => {
      const cursor = read(await list(e.w.alice, "ag-all", { limit: 1 })).next_cursor;
      await pool().query("delete from group_members");
      expect(read(await list(e.w.alice, "ag-all", { cursor }))).toEqual({ scopes: [org()] });
    });
  });

  it("a name that does not open leaves the scope out, with one alert that names nothing, and the page is still full", async () => {
    const good = (await pool().query<{ sealed_name: Buffer }>("select sealed_name from scopes where id = $1", [e.w.scopes.fin])).rows[0]?.sealed_name;
    await pool().query("update scopes set sealed_name = set_byte(sealed_name, 30, get_byte(sealed_name, 30) # 255) where id = $1", [e.w.scopes.fin]);
    try {
      expect(read(await list(e.w.alice, "ag-all", { limit: 2 }))).toEqual({ scopes: [mine("alice"), org()] });
      await settleAllAlerts();
      const alerts = (await pool().query("select * from integrity_alerts")).rows;
      expect(alerts).toHaveLength(1);
      expect(JSON.stringify(alerts)).not.toContain(e.w.scopes.fin);
    } finally {
      await pool().query("update scopes set sealed_name = $2 where id = $1", [e.w.scopes.fin, good]);
    }
  });

  it("a key service that stops while the names are opened: unavailable, not a shorter list, and no integrity alert", async () => {
    const stop = vi.spyOn(e.k.keys, "scopeMetadataKey").mockImplementation(() => {
      vi.spyOn(e.k.keys, "serving").mockReturnValue(false);
      throw new KeyServiceUnavailable();
    });
    try {
      expect(await list(e.w.alice)).toBe(UNAVAILABLE);
      expect(stop).toHaveBeenCalled();
      await settleAllAlerts();
      expect((await pool().query("select 1 from integrity_alerts")).rowCount).toBe(0);
    } finally {
      vi.restoreAllMocks();
    }
  });

  it("refuses unknown arguments, and is `unavailable` with no scope when the decision point cannot answer", async () => {
    for (const args of [{ limit: 0 }, { limit: 51 }, { cursor: "" }, { name: "Finance" }, null]) expect(await e.call("brain_list_scopes", args, { person: e.w.alice })).toBe(INVALID_INPUT);
    const down = (p: Pdp): Pdp => ({ ...p, searchResources: () => Promise.reject(new Error("down")) });
    expect(await list(e.w.alice, "ag-all", {}, down)).toBe(UNAVAILABLE);
  });
});
