// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { SearchQueue } from "../../src/search/queue.js";
import { brainDelete } from "../../src/tools/delete.js";
import { INVALID_INPUT, NOT_FOUND, UNAVAILABLE } from "../../src/tools/result.js";
import { validOutput } from "../../src/tools/schemas.js";
import { addAgent, addGrant } from "../helpers/authz.js";
import { formFields, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";

// What `brain_delete` answers, and to whom (REQ-TOOL-901, 007 to 009, 012, REQ-AUTHZ-042). The change itself is in `test/items/erase.test.ts`.
describe("brain_delete", () => {
  let a: ApprovalEnv;
  beforeAll(async () => {
    a = await startApprovalEnv();
    const { pool } = a.e.k.db;
    await addAgent(pool, a.e.w.orgId, "ag-brand-new", "new");
    // Everything but `delete`; and `delete` without `read`.
    await addAgent(pool, a.e.w.orgId, "ag-nodelete", "approved", { defaults: false });
    await addGrant(pool, "ag-nodelete", { selector: "private", actions: ["read", "write_private"], effect: "allow" });
    await addAgent(pool, a.e.w.orgId, "ag-delonly", "approved", { defaults: false });
    await addGrant(pool, "ag-delonly", { selector: "private", actions: ["delete"], effect: "allow" });
    await addAgent(pool, a.e.w.orgId, "ag-denied", "new");
    await addGrant(pool, "ag-denied", { selector: "private", actions: ["delete"], effect: "deny" });
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    a.e.audit.current = a.audit.audit;
    await a.e.reset();
  });

  const w = () => a.e.w;
  const del = (args: unknown, person = w().alice, agent = "ag-brand-new") => a.e.call("brain_delete", args, { person, agent });
  const unknown = () => `iv_${randomBytes(13).toString("hex").slice(0, 26)}`;
  const note = (status: "private" | "superseded" = "private") => a.e.put({ scope: w().scopes.priv.alice, kind: "private", status, writer: w().alice, title: "A private note", content: "The secret text" });
  const statusOf = async (id: string) => (await a.stateOf(id)).status;

  it("erases the caller's own private, pending or superseded version; after that it is an unknown ID to every tool", async () => {
    for (const id of [await note(), await a.proposal(), await note("superseded")]) {
      const out = await del({ item_id: id, reason: "Wrote it against the wrong policy." });
      expect(out.structured).toEqual({ item_id: id, outcome: "erased", earlier_drafts_erased: 0 });
      expect([out.isError, validOutput("brain_delete", out.structured)]).toEqual([false, true]);
      expect(await statusOf(id)).toBe("erased");
      for (const again of [await del({ item_id: id }), await a.e.call("brain_get", { item_id: id }, { person: w().alice }), await a.e.call("brain_withdraw", { item_id: id }, { person: w().alice })]) expect(again).toEqual(NOT_FOUND);
    }
    const kept = JSON.stringify([(await a.e.k.db.pool.query("select refs, attrs, detail from audit_records")).rows, a.e.logs]);
    expect(kept).not.toContain("wrong policy");
  });

  it("says how many earlier drafts went with it, and that a shared version is left, never which one or that there is none to see (REQ-TOOL-901)", async () => {
    const put = (o: { shared?: boolean; status?: "superseded"; supersedes?: string }) =>
      a.e.put({ scope: o.shared ? w().scopes.fin : w().scopes.priv.alice, kind: o.shared ? "group" : "private", writer: w().alice, title: "T", content: "c", ...(o.status ? { status: o.status } : {}), ...(o.supersedes ? { supersedes: o.supersedes } : {}) });
    const d1 = await put({ status: "superseded" });
    const d2 = await put({ status: "superseded", supersedes: d1 });
    const d3 = await put({ supersedes: d2 });
    const last = await del({ item_id: d3 });
    expect(last.structured).toEqual({ item_id: d3, outcome: "erased", earlier_drafts_erased: 2 });
    for (const id of [d1, d2]) {
      expect(JSON.stringify(last)).not.toContain(id);
      expect(await a.e.call("brain_get", { item_id: id }, { person: w().alice })).toEqual(NOT_FOUND);
    }
    const shared = await put({ shared: true });
    // An agent that may read Finance, and one that may read every group but that one.
    for (const agent of ["ag-fin", "ag-nofin"]) {
      await addAgent(a.e.k.db.pool, w().orgId, agent, "approved");
      await addGrant(a.e.k.db.pool, agent, { selector: "private", actions: ["read", "delete"], effect: "allow" });
      await addGrant(a.e.k.db.pool, agent, { selector: "groups", actions: ["read"], effect: "allow" });
    }
    await addGrant(a.e.k.db.pool, "ag-nofin", { selector: "scope", scopeId: w().scopes.fin, actions: ["read"], effect: "deny" });
    const [seen, unseen] = [await put({ supersedes: shared }), await put({ supersedes: shared })];
    const out = await del({ item_id: seen }, w().alice, "ag-fin");
    expect(out.structured).toEqual({ item_id: seen, outcome: "erased", earlier_drafts_erased: 0, shared_version_remains: true });
    expect(JSON.stringify(out)).not.toContain(shared);
    expect((await del({ item_id: unseen }, w().alice, "ag-nofin")).structured).toEqual({ item_id: unseen, outcome: "erased", earlier_drafts_erased: 0 });
    for (const r of [last, out]) expect(validOutput("brain_delete", r.structured)).toBe(true);
    expect(await statusOf(shared)).toBe("published");
  });

  // REQ-TOOL-111, REQ-WRT-031: an erase reaches only drafts of the writer's own, and a correction of one of those has no condition. Nothing is refused for it.
  it("a note whose earlier draft was deleted can still be proposed and published", async () => {
    const old = await note("superseded");
    const next = await a.e.put({ scope: w().scopes.priv.alice, kind: "private", writer: w().alice, title: "Next", content: "c", supersedes: old });
    expect((await del({ item_id: old })).isError).toBe(false);
    const out = await a.e.call("brain_propose", { item_id: next, target_scope_id: w().scopes.fin }, { person: w().alice });
    expect(out.isError).toBe(false);
    expect(JSON.stringify(out)).not.toContain(old);
    const carol = await a.browserFor(w().carol);
    const page = (await carol.req("GET", `/approvals/${next}`)).body;
    expect(page).not.toContain(old);
    await carol.req("POST", `/approvals/${next}/confirm`, formFields(page, `/approvals/${next}/confirm`));
    expect(await a.stateOf(next)).toMatchObject({ status: "published", version_number: 1 });
  });

  it("a search, a get or a list that a delete overtakes is tried once more, on what is there then", async () => {
    const overtaken = async (tool: "brain_get" | "brain_search" | "brain_list_pending", args: unknown, erase: string) => {
      const dek = (await a.e.k.db.pool.query("select dek_id from item_versions where id = $1", [erase])).rows[0]?.dek_id as string;
      let done = false;
      const wrapRing = (ring: ReturnType<typeof a.e.depsFor>["ring"]) =>
        new Proxy(ring, {
          get(t, k) {
            const member: unknown = Reflect.get(t, k);
            if (typeof member !== "function") return member;
            return async (...x: unknown[]) => {
              const out = await (member as (...y: unknown[]) => unknown).apply(t, x);
              if (!done && String(k).startsWith("getDataKey") && JSON.stringify(x).includes(dek)) {
                done = true; // the read holds the wrap, and has not recorded yet
                expect((await del({ item_id: erase })).isError).toBe(false);
              }
              return out;
            };
          },
        });
      const turns: string[] = [];
      const take = vi.spyOn(SearchQueue.prototype, "turn").mockImplementation(async () => (turns.push("turn"), () => void turns.push("end")));
      const out = await a.e.call(tool, args, { person: w().alice, wrapRing });
      take.mockRestore();
      // The second try has a turn of its own, and waits for it without the first one (#194).
      expect(turns).toEqual(tool === "brain_search" ? ["turn", "end", "turn", "end"] : []);
      expect(done, `${tool} held the key of the deleted note`).toBe(true);
      return out;
    };
    const one = await note();
    expect(await overtaken("brain_get", { item_id: one }, one)).toEqual(NOT_FOUND);
    const [kept, gone] = [await note(), await note()];
    const found = await overtaken("brain_search", { query: "private note" }, gone);
    expect((found.structured as { results?: Array<{ id: string }> }).results?.map((r) => r.id)).toEqual([kept]);
    const [waits, taken] = [await a.proposal(), await a.proposal()];
    const listed = await overtaken("brain_list_pending", {}, taken);
    expect((listed.structured as { items?: Array<{ item: { id: string } }> }).items?.map((i) => i.item.id)).toEqual([waits]);
  });

  it("another person's version, a shared one and an unknown ID get the same answer, from its writer too, and nothing changes", async () => {
    const pending = await a.proposal();
    const own = await note();
    const shared = await a.e.put({ scope: w().scopes.fin, kind: "group", writer: w().alice, title: "Published", content: "x" });
    const none = JSON.stringify(await del({ item_id: unknown() }));
    expect(none).toBe(JSON.stringify(NOT_FOUND));
    for (const person of [w().carol, w().bob, a.admin]) for (const id of [pending, own, shared]) expect(JSON.stringify(await del({ item_id: id }, person, "ag-all"))).toBe(none);
    for (const agent of ["ag-all", "ag-brand-new"]) expect(JSON.stringify(await del({ item_id: shared }, w().alice, agent))).toBe(none);
    expect([await statusOf(pending), await statusOf(own), await statusOf(shared)]).toEqual(["pending", "private", "published"]);
    expect((await a.e.k.db.pool.query("select 1 from delete_links")).rowCount).toBe(0);
  });

  it("a steward of a shared version gets a link through an agent that may delete there, and nothing changes; a member, another steward and any other agent get the answer of an unknown ID", async () => {
    const { pool } = a.e.k.db;
    await addAgent(pool, w().orgId, "ag-steward", "approved");
    await addGrant(pool, "ag-steward", { selector: "groups", actions: ["read", "delete"], effect: "allow" });
    const [v, old, hidden] = await Promise.all((["published", "superseded", "withheld"] as const).map((status) => a.e.put({ scope: w().scopes.fin, kind: "group", status, writer: w().alice, title: "T", content: "c" })));
    const none = JSON.stringify(NOT_FOUND);
    for (const [person, agent] of [[w().alice, "ag-steward"], [a.erin, "ag-steward"], [a.hana, "ag-steward"], [a.admin, "ag-steward"], [w().carol, "ag-all"], [w().carol, "ag-delonly"]] as const) {
      expect(JSON.stringify(await del({ item_id: v }, person, agent)), agent).toBe(none);
    }
    expect(JSON.stringify(await del({ item_id: hidden }, w().carol, "ag-steward"))).toBe(none);
    for (const id of [v, old] as string[]) {
      const out = await del({ item_id: id, reason: "Reason canary." }, w().carol, "ag-steward");
      expect(out.structured).toEqual({
        item_id: id,
        outcome: "confirmation_required",
        confirmation_url: expect.stringMatching(/^https:\/\/brain\.example\.com\/confirm\/c_[0-9a-hjkmnp-tv-z]{26}$/) as string,
        expires_at: new Date(a.e.k.clock.now().getTime() + 3600_000).toISOString(),
        message: "Nothing is deleted yet. The person must open this link and confirm. It works once, for 1 hour, and only for them.",
      });
      expect(validOutput("brain_delete", out.structured)).toBe(true);
      // The server keeps no copy of the link and no reason.
      const url = String((out.structured as { confirmation_url: string }).confirmation_url);
      const kept = JSON.stringify([(await pool.query("select * from delete_links")).rows, (await pool.query("select refs, attrs, detail from audit_records")).rows, a.e.logs]);
      expect(kept).not.toContain(url.split("/confirm/")[1]);
      expect(kept).not.toContain("Reason canary");
    }
    expect([await statusOf(v as string), await statusOf(old as string)]).toEqual(["published", "superseded"]);
    // Over plain http only to the computer itself (REQ-WRT-025).
    const at = (publicOrigin: string) => brainDelete({ ...a.e.depsFor(), publicOrigin }, a.e.token(w().carol, "ag-steward"), { item_id: v });
    for (const origin of ["http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000", "http://localhost"]) {
      const out = await at(origin);
      expect((out.structured as { confirmation_url: string }).confirmation_url.startsWith(`${origin}/confirm/c_`), origin).toBe(true);
      expect(validOutput("brain_delete", out.structured), origin).toBe(true);
    }
    const links = (await pool.query("select 1 from delete_links")).rowCount;
    for (const origin of ["http://brain.example.com", "http://localhost.example.com", "http://127.0.0.1.example.com", "http://192.168.1.10:3000"]) {
      expect(await at(origin), origin).toEqual(UNAVAILABLE);
      const url = `${origin}/confirm/c_x`;
      expect(validOutput("brain_delete", { item_id: v, outcome: "confirmation_required", confirmation_url: url, expires_at: new Date().toISOString(), message: "m" }), url).toBe(false);
    }
    expect((await pool.query("select 1 from delete_links")).rowCount).toBe(links);
    // A steward who is no member of the group any more reads nothing there.
    const member = "group_id = md5('G-fin')::uuid and person_id = (select id from persons where person_handle = $1)";
    await pool.query(`delete from group_members where ${member}`, [w().carol]);
    try {
      expect(JSON.stringify(await del({ item_id: v }, w().carol, "ag-steward"))).toBe(none);
    } finally {
      await pool.query("insert into group_members (group_id, person_id) select md5('G-fin')::uuid, id from persons where person_handle = $1", [w().carol]);
    }
  });

  it("both principals count: an agent without delete, or without read, on private gets not_found", async () => {
    const id = await note();
    for (const agent of ["ag-nodelete", "ag-delonly", "ag-denied", "ag-nopriv"]) expect(await del({ item_id: id }, w().alice, agent), agent).toEqual(NOT_FOUND);
    expect(await statusOf(id)).toBe("private");
  });

  it("wrong arguments are invalid_input, whatever the ID", async () => {
    const id = await note();
    for (const args of [{}, { item_id: 7 }, { item_id: id, extra: 1 }, { item_id: id, reason: 7 }, null]) expect(await del(args)).toEqual(INVALID_INPUT);
    expect(await statusOf(id)).toBe("private");
  });

  it("a note whose content and key wraps are gone or damaged can be deleted", async () => {
    const id = await note();
    await a.e.k.db.pool.query("update item_versions set body = '\\x00' where id = $1", [id]);
    await a.e.kr.query("delete from item_data_keys where dek_id = (select $1)", [(await a.e.k.db.pool.query("select dek_id from item_versions where id = $1", [id])).rows[0]?.dek_id]);
    expect((await del({ item_id: id })).isError).toBe(false);
    expect(await statusOf(id)).toBe("erased");
  });

  it("is unavailable when the audit log is down (nothing changed) and when the key could not be destroyed at once (the note is gone)", async () => {
    const id = await note();
    a.e.audit.current = { ...a.audit.audit, append: () => Promise.reject(new Error("fault before the append")) };
    expect(await del({ item_id: id })).toEqual(UNAVAILABLE);
    a.e.audit.current = undefined;
    expect(await del({ item_id: id })).toEqual(UNAVAILABLE);
    expect(await statusOf(id)).toBe("private");
    a.e.audit.current = a.audit.audit;
    const d = a.e.depsFor(undefined, (ring) => new Proxy(ring, { get: (t, k) => (k === "eraseDataKey" ? () => Promise.reject(new Error("keyring down")) : (Reflect.get(t, k) as unknown)) }));
    expect(await brainDelete(d, a.e.token(w().alice, "ag-brand-new"), { item_id: id })).toEqual(UNAVAILABLE);
    expect(await statusOf(id)).toBe("erased");
    expect(await del({ item_id: id })).toEqual(NOT_FOUND);
  });
});
