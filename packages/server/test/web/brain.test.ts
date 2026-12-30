// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { HUMAN_PAGES } from "../../src/web/pages.js";
import { startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import type { Browser } from "../helpers/factors.js";

// The Brain pages, read only (spec/brain-page.md REQ-BRAIN-001 to 017; TC-LEAK-088 to 093, 095 to 097, 101, 104 to 109, TC-POIS-056, 063). The world of
// `helpers/authz.ts`: alice, carol and erin in Finance, bob and hana in People, carol the steward of Finance, everyone in the org.
describe("the Brain pages", () => {
  let a: ApprovalEnv;
  let alice: Browser;
  beforeAll(async () => {
    a = await startApprovalEnv();
  });
  afterAll(async () => {
    await a.stop();
  });
  beforeEach(async () => {
    await a.e.reset();
    await pool().query("delete from proposals");
    await pool().query("delete from read_audit");
    a.e.k.clock.advanceMinutes(2); // the allowance of REQ-BRAIN-008 is full again
    alice = await a.browserFor(a.e.w.alice);
  });

  const pool = () => a.e.k.db.pool;
  const w = () => a.e.w;
  const own = { "sec-fetch-site": "same-origin" };
  const get = (b: Browser, url: string, headers: Record<string, string> = own) => b.req("GET", url, undefined, headers);
  const text = (body: string) => body.replace(/^[^]*<main[^>]*>/, "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
  const shared = (scope: string, title: string, writer = w().bob, content = `${title} text`) =>
    a.e.put({ scope, kind: scope === w().scopes.org ? "org" : "group", status: "published", writer, title, content });
  const mine = (title: string, writer: "alice" | "bob" | "carol" = "alice") => a.e.put({ scope: w().scopes.priv[writer], kind: "private", status: "private", writer: w()[writer], title, content: `${title} text` });
  /** What the read log holds of this person, as "version scope kind". */
  const logged = async (person = w().alice) =>
    (await pool().query<{ r: string }>("select concat_ws(' ', version_id, recorded_scope_id, kind) as r from readlog.entries where person_handle = $1 order by 1", [person])).rows.map((x) => x.r);
  const audited = async () => (await pool().query("select 1 from read_audit")).rowCount;

  describe("Home (REQ-BRAIN-004)", () => {
    it("shows numbers of what the person may read, and no title or ID; it opens and records nothing", async () => {
      await shared(w().scopes.fin, "Fin one");
      await shared(w().scopes.fin, "Fin two");
      const org = await shared(w().scopes.org, "Org one");
      await shared(w().scopes.other, "People one");
      await mine("Alice one");
      await mine("Bob one", "bob");
      await a.proposal({ title: "Alice asks" });
      const back = await mine("Came back");
      await pool().query("insert into proposals (version_id, writer_handle, target_scope_id, state, decided_at) values ($1, $2, $3, 'rejected', now())", [back, w().alice, w().scopes.fin]);
      expect((await get(alice, "/")).headers["location"]).toBe("/brain");
      const res = await get(alice, "/brain", {});
      expect(res.statusCode).toBe(200);
      expect(res.headers["cache-control"]).toBe("private, no-store");
      expect(res.body).toContain('<a href="/brain" aria-current="page">Brain</a>');
      expect(text(res.body)).toContain("Mine 3 Notes you wrote that are not shared: 1 waiting for approval, 1 returned to you Finance 2 Everyone in Finance can read these Acme 1 Everyone at Acme can read these");
      for (const hidden of ["Fin one", "Org one", "Alice one", "Came back", "People", "Waiting for you", org]) expect(text(res.body), hidden).not.toContain(hidden);
      expect(await logged()).toEqual([]);
      expect(await audited()).toBe(0);
      // Who approves for a place sees how much waits, and still not whose or what.
      const carol = text((await get(await a.browserFor(w().carol), "/brain")).body);
      expect(carol).toContain("Waiting for you 1 Requests that need your decision Mine 0 Notes you wrote that are not shared Finance 2");
      expect(carol).not.toContain("Alice asks");
    });

    it("works while no read can be recorded, and no Brain page is open without a page session", async () => {
      await pool().query("alter table readlog.entries rename to entries_gone");
      try {
        expect((await get(alice, "/brain")).statusCode).toBe(200);
      } finally {
        await pool().query("alter table readlog.entries_gone rename to entries");
      }
      for (const p of [...HUMAN_PAGES.values()].filter((x) => x.path.startsWith("/brain"))) {
        const res = await a.app.inject({ method: p.method, url: p.path.replace(":id", "x"), headers: { ...own, authorization: "Bearer x", ...(p.method === "POST" ? { "content-type": "application/x-www-form-urlencoded" } : {}) }, ...(p.method === "POST" ? { payload: "q=x" } : {}) });
        expect([res.statusCode, res.headers["location"], res.headers["cache-control"]], p.path).toEqual([303, expect.stringMatching(/^\/signin\?return_to=%2Fbrain/), "private, no-store"]);
      }
    });
  });
});
