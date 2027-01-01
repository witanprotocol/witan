// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Pdp } from "../../src/authz/pdp.js";
import { KeyServiceUnavailable } from "../../src/crypto/key-service.js";
import { INVALID_INPUT, UNAVAILABLE, type ToolOutcome } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import type { WireItem } from "../../src/tools/wire.js";
import { addAgent, addGrant } from "../helpers/authz.js";
import { startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

interface Page {
  items: Array<{ item: WireItem; relation: string }>;
  next_cursor?: string;
}

// brain_list_pending (REQ-TOOL-501, 502, 011; REQ-AUTHZ-022, 031, 038, 042, 043; REQ-RET-008; REQ-SEC-070; TC-LEAK-010, TC-LEAK-011, TC-POIS-028).
describe("brain_list_pending", () => {
  let a: ApprovalEnv;
  const pool = () => a.e.k.db.pool;
  const w = () => a.e.w;
  beforeAll(async () => {
    a = await startApprovalEnv();
    await addAgent(pool(), w().orgId, "ag-new", "new");
    // Reads the shared scopes and not the person's own notes; and the other way round.
    await addAgent(pool(), w().orgId, "ag-shared", "approved");
    for (const selector of ["groups", "org"] as const) await addGrant(pool(), "ag-shared", { selector, actions: ["read"], effect: "allow" });
    await addGrant(pool(), "ag-shared", { selector: "private", actions: ["read"], effect: "deny" });
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    await a.e.reset();
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const list = (person: string, args: Record<string, unknown> | undefined = {}, agent = "ag-all", wrapPdp?: (p: Pdp) => Pdp) => a.e.call("brain_list_pending", args, { person, agent, ...(wrapPdp ? { wrapPdp } : {}) });
  const read = (o: ToolOutcome): Page => {
    expect(o.isError, JSON.stringify(o.structured)).toBe(false);
    expect(validOutput("brain_list_pending", o.structured)).toBe(true);
    return o.structured as unknown as Page;
  };
  const ids = (o: ToolOutcome): Array<[string, string]> => read(o).items.map((i) => [i.item.id, i.relation]);
  const at = (id: string, minute: number) => pool().query("update item_versions set created_at = timestamptz '2026-12-01T10:00:00Z' + make_interval(mins => $2) where id = $1", [id, minute]);
  const readsOf = async (person: string) => (await pool().query<{ version_id: string; recorded_scope_id: string }>("select version_id, recorded_scope_id from readlog.entries where person_handle = $1", [person])).rows;

  it("lists what the person wrote and what they steward, oldest first, each as brain_get shows it, and records each read", async () => {
    const hers = await a.proposal({ writer: w().carol, target: w().scopes.org, kind: "org", title: "Hers" });
    const toFin = await a.proposal({ title: "For Finance" });
    await at(hers, 2);
    await at(toFin, 1);
    const r = await list(w().carol);
    expect(ids(r)).toEqual([[toFin, "steward"], [hers, "writer"]]);
    expect(read(r)).not.toHaveProperty("next_cursor");
    expect((await readsOf(w().carol)).sort((x, y) => (x.version_id < y.version_id ? -1 : 1))).toEqual(
      [{ version_id: toFin, recorded_scope_id: w().scopes.fin }, { version_id: hers, recorded_scope_id: w().scopes.priv.carol }].sort((x, y) => (x.version_id < y.version_id ? -1 : 1)),
    );
    for (const { item } of read(r).items) expect(item).toEqual((await a.e.call("brain_get", { item_id: item.id }, { person: w().carol })).structured["item"]);
    expect(ids(await list(w().carol, { relation: "steward" }))).toEqual([[toFin, "steward"]]);
    expect(ids(await list(w().carol, { relation: "writer" }))).toEqual([[hers, "writer"]]);
    // The writer's display name, as brain_get gives it, read with no connection of the request held (REQ-PROV-009).
    const db = a.e.k.db.app;
    a.e.accounts.current = {
      openRecords: async (hs) => {
        expect(db.totalCount - db.idleCount, "no connection of the pool is out").toBe(0);
        return new Map(hs.map((h) => [h, (h === w().alice ? { kind: "ok", record: { displayName: "Alice Smith" } } : { kind: "unreadable" }) as never]));
      },
    };
    try {
      const writers = read(await list(w().carol)).items.map((i) => i.item.provenance.writer);
      expect(writers).toEqual([{ id: w().alice, type: "user", display_name: "Alice Smith" }, { id: w().carol, type: "user" }]);
    } finally {
      a.e.accounts.current = undefined;
    }
    expect(ids(await list(w().alice, undefined))).toEqual([[toFin, "writer"]]);
  });

  it("REQ-ITEM-013: a writer who left the target scope is not told its place in any answer, and is told again after joining again", async () => {
    const id = await a.proposal({ title: "For Finance" });
    const person = "(select id from persons where person_handle = $1)";
    const answers = async () => [
      read(await list(w().alice)).items[0]?.item,
      (await a.e.call("brain_get", { item_id: id }, { person: w().alice })).structured["item"] as WireItem,
    ];
    await pool().query(`delete from group_members where group_id = md5('G-fin')::uuid and person_id = ${person}`, [w().alice]);
    try {
      for (const item of await answers()) {
        expect(item).toMatchObject({ id, status: "pending", title: "For Finance" });
        expect(item).not.toHaveProperty("target_scope");
        expect(JSON.stringify(item)).not.toContain(w().scopes.fin);
      }
    } finally {
      await pool().query(`insert into group_members (group_id, person_id) values (md5('G-fin')::uuid, ${person})`, [w().alice]);
    }
    for (const item of await answers()) expect(item?.target_scope).toMatchObject({ id: w().scopes.fin, type: "group" });
  });

  it("REQ-TOOL-502: a version the person wrote and stewards is listed once, as the writer's", async () => {
    const own = await a.proposal({ writer: w().carol });
    expect(ids(await list(w().carol))).toEqual([[own, "writer"]]);
    expect(ids(await list(w().carol, { relation: "steward" }))).toEqual([]);
  });

  it("REQ-TOOL-501: everyone else gets the empty result of an empty brain, with nothing opened and nothing recorded", async () => {
    const empty = await list(a.erin);
    expect(empty.structured).toEqual({ items: [] });
    await a.proposal({ title: "Secret plan" });
    const waiting = await a.proposal({ requires: [w().scopes.other], title: "Not ready" });
    const spy = vi.spyOn(a.e.ring, "getDataKey");
    for (const [why, person, agent] of [
      ["a member, no steward", a.erin, "ag-all"],
      ["a steward of another scope", a.hana, "ag-all"],
      ["the admin", a.admin, "ag-all"],
      ["no member", w().bob, "ag-all"],
      ["the steward through a new agent", w().carol, "ag-new"],
      ["the writer through an agent that may not read private", w().alice, "ag-shared"],
    ] as const) expect(await list(person, {}, agent), why).toEqual(empty);
    expect(spy).not.toHaveBeenCalled();
    expect((await pool().query("select 1 from readlog.entries")).rowCount).toBe(0);
    // A proposal that waits for a declassification is its writer's to see and not its steward's (REQ-AUTHZ-022).
    expect(ids(await list(w().carol)).map(([id]) => id)).not.toContain(waiting);
    expect(ids(await list(w().alice)).map(([id]) => id)).toContain(waiting);
  });

  it("an agent that may not read private does not show a steward their own proposal under the other relation", async () => {
    await a.proposal({ writer: w().carol });
    const other = await a.proposal();
    expect(ids(await list(w().carol, {}, "ag-shared"))).toEqual([[other, "steward"]]);
  });

  it("scope_id narrows to one target, and a scope the caller cannot see answers like an empty or unknown one", async () => {
    const fin = await a.proposal();
    const org = await a.proposal({ target: w().scopes.org, kind: "org" });
    expect(ids(await list(w().alice, { scope_id: w().scopes.fin }))).toEqual([[fin, "writer"]]);
    expect(ids(await list(w().alice, { scope_id: w().scopes.org }))).toEqual([[org, "writer"]]);
    await a.proposal({ writer: w().bob, target: w().scopes.org, kind: "org" });
    const unknown = await list(w().bob, { scope_id: "sc_00000000000000000000000000" });
    expect(unknown.structured).toEqual({ items: [] });
    for (const scope of [w().scopes.fin, w().scopes.other, w().scopes.priv.alice, w().scopes.priv.bob]) expect(await list(w().bob, { scope_id: scope })).toEqual(unknown);
  });

  describe("paging (REQ-TOOL-011, REQ-RET-008, REQ-AUTHZ-031, 038)", () => {
    it("walks every version once in order, ties included, and says there is more only for versions the caller may see", async () => {
      const made: string[] = [];
      for (let i = 0; i < 5; i++) made.push(await a.proposal({ writer: i % 2 ? w().carol : w().alice }));
      for (const [i, id] of made.entries()) await at(id, i < 3 ? 0 : i); // three written in the same microsecond
      const all = ids(await list(w().carol)).map(([id]) => id);
      expect(all).toEqual([...made.slice(0, 3).sort(), ...made.slice(3)]);
      const seen: string[] = [];
      let cursor: string | undefined;
      for (let pages = 0; pages < 10; pages++) {
        const p = read(await list(w().carol, { limit: 2, ...(cursor ? { cursor } : {}) }));
        seen.push(...p.items.map((i) => i.item.id));
        cursor = p.next_cursor;
        if (cursor === undefined) break;
      }
      expect(seen).toEqual(all);
      // Alice wrote three; carol's two and one that waits for another steward change nothing on a page that is exactly full.
      await a.proposal({ writer: w().carol, requires: [w().scopes.other] });
      const full = read(await list(w().alice, { limit: 3 }));
      expect(full.items).toHaveLength(3);
      expect(full).not.toHaveProperty("next_cursor");
    });

    it("only what is returned is recorded, not the version that shows there is more", async () => {
      const [first, second] = [await a.proposal(), await a.proposal()];
      await at(first, 1);
      await at(second, 2);
      expect(ids(await list(w().carol, { limit: 1 }))).toEqual([[first, "steward"]]);
      expect((await readsOf(w().carol)).map((r) => r.version_id)).toEqual([first]);
    });

    it("a cursor works only for the same person, agent, relation and scope_id, and every refusal is the same", async () => {
      for (let i = 0; i < 2; i++) await a.proposal({ writer: w().carol });
      const cursor = read(await list(w().carol, { limit: 1 })).next_cursor as string;
      expect(cursor).toBeTypeOf("string");
      for (const r of [
        await list(w().alice, { cursor }),
        await list(w().carol, { cursor }, "ag-shared"),
        await list(w().carol, { cursor, relation: "writer" }),
        await list(w().carol, { cursor, scope_id: w().scopes.fin }),
        await list(w().carol, { cursor: "bm90LWEtY3Vyc29y" }),
        await a.e.call("brain_list_scopes", { cursor }, { person: w().carol }),
      ]) expect(r).toBe(INVALID_INPUT);
      const scopes = (await a.e.call("brain_list_scopes", { limit: 1 }, { person: w().carol })).structured as { next_cursor?: string };
      expect(await list(w().carol, { cursor: scopes.next_cursor })).toBe(INVALID_INPUT);
    });

    it("access is decided again on every page: a steward who lost the scope gets nothing more", async () => {
      for (let i = 0; i < 2; i++) await a.proposal();
      const cursor = read(await list(w().carol, { limit: 1 })).next_cursor;
      const rows = (await pool().query("delete from scope_stewards where scope_id = $1 returning scope_id, person_id", [w().scopes.fin])).rows;
      try {
        expect((await list(w().carol, { cursor })).structured).toEqual({ items: [] });
      } finally {
        for (const r of rows) await pool().query("insert into scope_stewards (scope_id, person_id) values ($1, $2)", [r.scope_id, r.person_id]);
      }
    });

    it("a version whose sealed data is damaged is left out, and the page is still full", async () => {
      const made = [await a.proposal(), await a.proposal(), await a.proposal()];
      for (const [i, id] of made.entries()) await at(id, i);
      await pool().query("update item_versions set body = set_byte(body, 40, get_byte(body, 40) # 255) where id = $1", [made[0]]);
      const p = await list(w().carol, { limit: 2 });
      expect(ids(p).map(([id]) => id)).toEqual(made.slice(1));
      expect(read(p)).not.toHaveProperty("next_cursor");
    });
  });

  it("a call opens at most two pages of versions, however many it cannot show; the cursor goes on from there", async () => {
    const made: string[] = [];
    for (let i = 0; i < 5; i++) made.push(await a.proposal());
    for (const [i, id] of made.entries()) await at(id, i);
    const org = await a.proposal({ writer: w().carol, target: w().scopes.org, kind: "org" });
    await at(org, 10);
    const good = (await pool().query<{ sealed_name: Buffer }>("select sealed_name from scopes where id = $1", [w().scopes.fin])).rows[0]?.sealed_name;
    await pool().query("update scopes set sealed_name = set_byte(sealed_name, 30, get_byte(sealed_name, 30) # 255) where id = $1", [w().scopes.fin]);
    try {
      const keys = vi.spyOn(a.e.ring, "getDataKey");
      const first = read(await list(w().carol, { limit: 1 }));
      expect(first.items).toEqual([]);
      expect(first.next_cursor).toBeTypeOf("string");
      expect(new Set(keys.mock.calls.map(([id]) => JSON.stringify(id))).size).toBe(2);
      const seen: string[] = [];
      let cursor = first.next_cursor;
      for (let calls = 0; cursor !== undefined && calls < 5; calls++) {
        const p = read(await list(w().carol, { limit: 1, cursor }));
        seen.push(...p.items.map((i) => i.item.id));
        cursor = p.next_cursor;
      }
      expect(cursor).toBeUndefined();
      expect(seen).toEqual([org]);
      expect((await readsOf(w().carol)).map((r) => r.version_id)).toEqual([org]);
    } finally {
      await pool().query("update scopes set sealed_name = $2 where id = $1", [w().scopes.fin, good]);
    }
  });

  it("access decisions that fail hide the versions and tell the operator, as in a search", async () => {
    const id = await a.proposal();
    a.e.alarms.length = 0;
    const r = await list(w().carol, {}, "ag-all", (p) => ({ ...p, evaluations: () => Promise.reject(new Error("down")) }));
    expect(r.structured).toEqual({ items: [] });
    expect(a.e.alarms).toEqual([{ kind: "denied_after_filter", versionId: id }]);
  });

  it("refuses unknown arguments, and returns nothing when the key service, the read log or the decision point fails", async () => {
    for (const args of [{ limit: 0 }, { limit: 51 }, { relation: "both" }, { scope_id: "" }, { cursor: "" }, { reason: "x" }, null]) expect(await a.e.call("brain_list_pending", args, { person: w().carol })).toBe(INVALID_INPUT);
    await a.proposal();
    expect(await list(w().carol, {}, "ag-all", (p) => ({ ...p, searchResources: () => Promise.reject(new Error("down")) }))).toBe(UNAVAILABLE);
    const ring = vi.spyOn(a.e.ring, "getDataKey").mockRejectedValue(new KeyServiceUnavailable());
    expect(await list(w().carol)).toBe(UNAVAILABLE);
    ring.mockRestore();
    await pool().query("alter table readlog.entries rename to entries_away");
    try {
      expect(await list(w().carol)).toBe(UNAVAILABLE);
    } finally {
      await pool().query("alter table readlog.entries_away rename to entries");
    }
  });
});
