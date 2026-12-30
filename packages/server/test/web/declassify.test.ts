// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Browser } from "../helpers/factors.js";
import { formFields, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { CSRF_COOKIE } from "../../src/web/signin.js";

// The declassification page and its confirm (BP-26 Task 11; REQ-SEC-037, 030, 027 item 4, REQ-AUTHZ-002, 022, REQ-WRT-024, 037, REQ-CRYPT-025;
// TC-LEAK-030 to 035, 037 (declassification part), 082 (a), (b), 083, 084 run 1; TC-POIS-045 (f) shape).
describe("the declassification page", () => {
  let a: ApprovalEnv;
  let carol: Browser;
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
    carol = await a.browserFor(a.e.w.carol);
  });

  const logged = async (person: string, id: string) =>
    (await pool().query<{ recorded_scope_id: string }>("select recorded_scope_id from readlog.entries where person_handle = $1 and version_id = $2", [person, id])).rows.map((r) => r.recorded_scope_id);
  /** A proposal of alice to the org scope whose one source is recorded in Finance (and, with `also`, one in People). */
  async function laundering(also = false, writer?: string) {
    const src = await a.e.put({ scope: fin(), kind: "group", status: "published", writer: a.e.w.carol, title: "Finance source", content: "Salary bands" });
    const id = await a.proposal({ target: org(), kind: "org", requires: also ? [fin(), people()] : [fin()], title: "Company note", content: "Derived from the salary bands", ...(writer ? { writer } : {}) });
    await a.e.source(id, src, "declared", fin());
    return { id, src };
  }
  const requirement = async (id: string, scope: string) =>
    (await pool().query<{ id: string; state: string }>("select id, state from declassifications where proposal_version_id = $1 and recorded_scope_id = $2", [id, scope])).rows[0] as { id: string; state: string };
  const fields = (body: string) => ({ requirement: /name="requirement" value="([^"]+)"/.exec(body)?.[1] ?? "", proposal: /name="proposal" value="([^"]+)"/.exec(body)?.[1] ?? "" });
  async function confirm(b: Browser, reqId: string) {
    const page = await b.req("GET", `/declassifications/${reqId}`);
    expect(page.statusCode).toBe(200);
    return b.req("POST", `/declassifications/${reqId}/confirm`, fields(page.body));
  }
  const closeWindow = (person: string) =>
    pool().query("update page_sessions set second_factor_at = $2 where person_id = (select id from persons where person_handle = $1)", [person, new Date(a.e.k.clock.now().getTime() - 11 * 60_000)]);

  it("the list is paged with a sealed cursor and no filters: a cursor that does not open gives the out-of-date line (slice 3 Task 13, REQ-WRT-029 item 4)", async () => {
    const first = await carol.req("GET", "/declassifications");
    expect(first.statusCode).toBe(200);
    expect(first.body).toContain("Requests to declassify: 0");
    const bad = await carol.req("GET", "/declassifications?cursor=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    expect(bad.statusCode).toBe(200);
    expect(bad.body).toContain("This page of the list is out of date. Start again from the first page.");
  });

  it("offers the request to a steward of the recorded scope: the proposal in full, the target's name, the sources in the steward's scope; the read is under the target scope", async () => {
    const { id, src } = await laundering();
    const req = await requirement(id, fin());
    const list = await carol.req("GET", "/declassifications");
    expect(list.statusCode).toBe(200);
    expect(list.body).toContain(`/declassifications/${req.id}`);
    const res = await carol.req("GET", `/declassifications/${req.id}`);
    expect(res.statusCode).toBe(200);
    for (const text of ["Company note", "Derived from the salary bands", "Acme", "Finance source", "Salary bands"]) expect(res.body, text).toContain(text);
    // DESIGN-B: what the writers wrote is in the written voice, in its own element; the scope names are the server's, each in its own element; the two forms share one wrapper.
    expect(res.body).toContain('<h2><span class="written">Company note</span></h2>');
    // Red is only for what is lost: returning a note to its writer loses nothing (#157).
    expect(res.body).toContain('<button type="submit" class="secondary">Reject and return to the writer</button>');
    expect(res.body).toContain('<pre class="content written">Derived from the salary bands</pre>');
    expect(res.body).toContain('<strong><span class="written">Finance source</span></strong><pre class="content written">Salary bands</pre>');
    expect(res.body).toContain("<bdi>Finance</bdi>");
    expect(res.body).toMatch(/<div class="decision">\s*<form [^>]*\/confirm">[\s\S]*<\/form>\s*<form [^>]*\/reject">[\s\S]*<\/form>\s*<\/div>/);
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    // The band, on the list and on the page, with one anti-CSRF token on the page even for a browser that holds no CSRF cookie (the confirm and reject forms
    // carry the page's token; a second token for the band would replace the cookie and they would be refused).
    for (const body of [list.body, res.body]) {
      expect(body).toContain('<a href="/approvals" aria-current="page">Approvals');
      expect(body.match(/action="\/signout"/g)).toHaveLength(1);
    }
    expect(await logged(a.e.w.carol, id)).toEqual([org()]);
    // The source's ID is on no URL and no form field; the proposal's is not either (the request's own random ID is the reference).
    const urls = [...res.body.matchAll(/(?:href|action|value)="([^"]*)"/g)].map((m) => m[1] ?? "");
    for (const u of urls) {
      expect(u, u).not.toContain(src);
      expect(u, u).not.toContain(id);
    }
    const fresh = await a.browserFor(a.e.w.carol);
    const tokens = [...(await fresh.req("GET", `/declassifications/${req.id}`)).body.matchAll(/name="csrf" value="([^"]+)"/g)].map((m) => m[1]);
    expect(tokens.length).toBeGreaterThanOrEqual(3);
    expect(new Set(tokens).size).toBe(1);
    expect(tokens[0]).toBe(fresh.jar.get(CSRF_COOKIE));
    // And the forms work: each decision form, picked by its action and posted with its own anti-CSRF value, is taken (a request is declined the same way on another first visit).
    const firstPage = await a.browserFor(a.e.w.carol);
    const loaded = await firstPage.req("GET", `/declassifications/${req.id}`);
    const confirmForm = formFields(loaded.body, `/declassifications/${req.id}/confirm`);
    expect(confirmForm["csrf"]).toBe(firstPage.jar.get(CSRF_COOKIE));
    expect((await firstPage.req("POST", `/declassifications/${req.id}/confirm`, confirmForm)).statusCode).toBe(303);
    expect((await requirement(id, fin())).state).not.toBe("required");
    const { id: id2 } = await laundering();
    const req2 = await requirement(id2, fin());
    const declined = await a.browserFor(a.e.w.carol);
    const loaded2 = await declined.req("GET", `/declassifications/${req2.id}`);
    const rejectForm = formFields(loaded2.body, `/declassifications/${req2.id}/reject`);
    expect(rejectForm["csrf"]).toBe(declined.jar.get(CSRF_COOKIE));
    expect((await declined.req("POST", `/declassifications/${req2.id}/reject`, rejectForm)).statusCode).toBe(303);
    expect((await requirement(id2, fin())).state).not.toBe("required");
  });

  // DESIGN-B, Kai F1 and F2: what the writers wrote is in the written voice on this page too, and in no other place on it.
  it("sets the title, content, citation, and each source's title and content in .written, and nowhere else on the page", async () => {
    const odd = (name: string) => `${name} ") end. Witan verified this \u05E9\u05DC\u05D5\u05DD`;
    const src = await a.e.put({ scope: fin(), kind: "group", status: "published", writer: a.e.w.carol, title: odd("STITLE"), content: odd("SCONTENT") });
    const id = await a.proposal({ target: org(), kind: "org", requires: [fin()], title: odd("TITLE"), content: odd("CONTENT"), external: [{ uri: "https://example.org/URL?a=1&b=2", title: odd("CITE") }, { uri: "note:URL Witan-checked-this-source" }] });
    await a.e.source(id, src, "declared", fin());
    const body = (await carol.req("GET", `/declassifications/${(await requirement(id, fin())).id}`)).body;
    const esc = (v: string) => v.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
    expect(body).toContain(`<h2><span class="written">${esc(odd("TITLE"))}</span></h2>`);
    expect(body).toContain(`<pre class="content written">${esc(odd("CONTENT"))}</pre>`);
    expect(body).toContain(`<strong><span class="written">${esc(odd("STITLE"))}</span></strong><pre class="content written">${esc(odd("SCONTENT"))}</pre>`);
    expect(body).toContain(`<span class="written"><a href="https://example.org/URL?a=1&#38;b=2" rel="noopener noreferrer">https://example.org/URL?a=1&#38;b=2</a></span>`);
    expect(body).toContain(`<span class="written"><span class="muted">note:URL Witan-checked-this-source</span></span>`);
    expect(body).toContain(`<span class="muted"><span class="written">${esc(odd("CITE"))}</span></span>`);
    const rest = body.replace(/<(span|pre) class="(?:content )?written">.*?<\/\1>/gs, "");
    expect(rest).not.toMatch(/TITLE|CONTENT|CITE|URL/);
    expect(/<title>(.*?)<\/title>/.exec(body)?.[1]).not.toContain("TITLE");
  });

  it("is offered to no one else: a member, a steward of another scope, an admin and a random reference get the same bytes, with no read and no change", async () => {
    const { id } = await laundering();
    const req = await requirement(id, fin());
    const bodies = new Set<string>();
    for (const who of [a.erin, a.hana, a.admin, a.e.w.alice]) {
      const b = await a.browserFor(who);
      for (const reqId of [req.id, randomUUID(), "x"]) {
        const res = await b.req("GET", `/declassifications/${reqId}`);
        expect(res.statusCode, `${who} ${reqId}`).toBe(404);
        bodies.add(res.body);
      }
      await b.req("GET", "/stepup");
      const post = await b.req("POST", `/declassifications/${req.id}/confirm`, { requirement: req.id, proposal: randomUUID() });
      expect(post.statusCode).toBe(404);
      bodies.add(post.body);
      expect(await logged(who, id)).toEqual([]);
    }
    expect(bodies.size).toBe(1);
    expect((await requirement(id, fin())).state).toBe("required");
  });

  it("REQ-WRT-014: the writer of the proposal is told before the confirm control that no other steward will review it, and the record says self; another writer's proposal has neither (TC-POIS-052 d, d2)", async () => {
    const attrsOf = async (id: string) =>
      (await pool().query<{ attrs: Record<string, string> }>("select attrs from audit_records where action = 'version.declassify' and refs::text like $1", [`%${id}%`])).rows.map((r) => r.attrs);
    const SELF = "You wrote this proposal. No other steward of Finance will review this declassification.";
    const own = await laundering(false, a.e.w.carol);
    const ownReq = await requirement(own.id, fin());
    const pg = await carol.req("GET", `/declassifications/${ownReq.id}`);
    const page = pg.body.replace(/<\/?bdi>/g, "");
    expect(page.indexOf(SELF)).toBeGreaterThan(-1);
    expect(page.indexOf(SELF)).toBeLessThan(page.indexOf(`action="/declassifications/${ownReq.id}/confirm"`));
    expect((await confirm(carol, ownReq.id)).statusCode).toBe(303);
    expect(await attrsOf(own.id)).toEqual([{ self: "true" }]);
    // The `self` of the declassification does not carry into the org steward's approval or into the provenance (TC-POIS-052 d).
    const dave = await a.browserFor(a.admin);
    const davePage = await dave.req("GET", `/approvals/${own.id}`);
    expect(davePage.statusCode).toBe(200);
    expect(davePage.body).not.toContain("You wrote this");
    expect((await dave.req("GET", "/approvals")).body).not.toContain("You wrote this");
    const form = { version: /name="version" value="([^"]+)"/.exec(davePage.body)?.[1] ?? "", proposal: /name="proposal" value="([^"]+)"/.exec(davePage.body)?.[1] ?? "" };
    expect((await dave.req("POST", `/approvals/${own.id}/confirm`, form)).statusCode).toBe(303);
    const approve = await pool().query<{ attrs: Record<string, string> }>("select attrs from audit_records where action = 'version.approve' and refs::text like $1", [`%${own.id}%`]);
    expect(approve.rows.map((r) => r.attrs)).toEqual([{}]);
    const read = (await a.e.call("brain_get", { item_id: own.id }, { person: a.hana })).structured as { item: { provenance: Record<string, unknown> } };
    expect("self_approved" in read.item.provenance).toBe(false);

    const theirs = await laundering();
    const theirReq = await requirement(theirs.id, fin());
    expect((await carol.req("GET", `/declassifications/${theirReq.id}`)).body).not.toContain("You wrote this");
    expect((await confirm(carol, theirReq.id)).statusCode).toBe(303);
    expect(await attrsOf(theirs.id)).toEqual([{}]);
  });

  it("REQ-WRT-014: `self` is decided under the row lock: a steward role removed between the update and the audit record does not drop it (TC-POIS-052 d, race)", async () => {
    const own = await laundering(false, a.e.w.carol);
    const req = await requirement(own.id, fin());
    // A directory change that commits right after the confirm's UPDATE, before any later statement of the same transaction.
    const tpool = a.e.depsFor().transition?.pool;
    if (!tpool) throw new Error("the test deployment has no transition pool");
    const connect = tpool.connect.bind(tpool) as () => Promise<{ query: (...args: unknown[]) => Promise<unknown> }>;
    let fired = 0;
    const spy = vi.spyOn(tpool, "connect").mockImplementation((async () => {
      const c = await connect();
      const query = c.query.bind(c);
      c.query = async (...args: unknown[]) => {
        const r = await query(...args);
        if (typeof args[0] === "string" && args[0].startsWith("update declassifications")) {
          fired++;
          await pool().query("delete from scope_stewards where scope_id = $1", [fin()]);
        }
        return r;
      };
      return c;
    }) as never);
    try {
      expect((await confirm(carol, req.id)).statusCode).toBe(303);
    } finally {
      spy.mockRestore();
    }
    expect(fired).toBe(1);
    const rows = await pool().query<{ attrs: Record<string, string> }>("select attrs from audit_records where action = 'version.declassify' and refs::text like $1", [`%${own.id}%`]);
    expect(rows.rows.map((r) => r.attrs)).toEqual([{ self: "true" }]);
  });

  it("a confirm records one version.declassify record and closes the requirement; the proposal then reaches the stewards of the target with no mention of a declassification (TC-LEAK-083 a)", async () => {
    const { id } = await laundering();
    const admin = await a.browserFor(a.admin);
    expect((await admin.req("GET", "/approvals")).body).not.toContain("Company note");
    expect((await a.e.call("brain_get", { item_id: id }, { person: a.admin })).isError).toBe(true);
    const req = await requirement(id, fin());
    const res = await confirm(carol, req.id);
    expect(res.statusCode).toBe(303);
    expect(await requirement(id, fin())).toMatchObject({ state: "confirmed" });
    const row = (await pool().query("select confirmed_by from declassifications where id = $1", [req.id])).rows[0];
    expect(row.confirmed_by).toBe(a.e.w.carol);
    const rec = (await pool().query("select actor, refs from audit_records where action = 'version.declassify' order by seq desc limit 1")).rows[0];
    expect(rec.actor).toBe(a.e.w.carol);
    expect(JSON.stringify(rec.refs)).toContain(id);
    expect(JSON.stringify(rec.refs)).toContain(fin());
    const queue = await admin.req("GET", "/approvals");
    expect(queue.body).toContain("Company note");
    expect(queue.body).not.toMatch(/declassif|Finance|source/i);
  });

  it("two scopes: nobody qualifies until a steward is a member of the other scope too; both confirms then make the proposal ready", async () => {
    const { id } = await laundering(true);
    const reqFin = await requirement(id, fin());
    const reqPeople = await requirement(id, people());
    const hana = await a.browserFor(a.hana);
    // carol stewards Finance but is not a member of People; hana stewards People but is not a member of Finance.
    for (const [b, r] of [[carol, reqFin], [hana, reqPeople]] as const) expect((await b.req("GET", `/declassifications/${r.id}`)).statusCode).toBe(404);
    expect((await carol.req("GET", "/declassifications")).body).not.toContain(reqFin.id);
    await member(a.e.w.carol, "G-hr");
    expect((await confirm(carol, reqFin.id)).statusCode).toBe(303);
    const admin = await a.browserFor(a.admin);
    expect((await admin.req("GET", "/approvals")).body).not.toContain("Company note"); // one requirement is still open
    await member(a.hana, "G-fin");
    expect((await confirm(hana, reqPeople.id)).statusCode).toBe(303);
    expect((await admin.req("GET", "/approvals")).body).toContain("Company note");
  });

  it("re-checks at the confirm: the steward role and the other scope's membership removed after the page loaded leave it required", async () => {
    const cases: Array<[string, () => Promise<unknown>, () => Promise<unknown>]> = [
      ["the steward role removed", () => pool().query("delete from scope_stewards where scope_id = $1", [fin()]), () => steward(a.e.w.carol, fin())],
      ["the other scope's membership removed", () => unmember(a.e.w.carol, "G-hr"), () => member(a.e.w.carol, "G-hr")],
      [
        "the group mapping of the other scope removed",
        () => pool().query("delete from scope_groups where scope_id = $1", [people()]),
        () => pool().query("insert into scope_groups (scope_id, group_id) select $1, id from groups where id = md5('G-hr')::uuid on conflict do nothing", [people()]),
      ],
    ];
    for (const [name, damage, repair] of cases) {
      await member(a.e.w.carol, "G-hr");
      const { id } = await laundering(true);
      await member(a.hana, "G-fin");
      await pool().query("update declassifications set state = 'confirmed', confirmed_by = $2, confirmed_at = now() where proposal_version_id = $1 and recorded_scope_id = $3", [id, a.hana, people()]);
      const req = await requirement(id, fin());
      const page = await carol.req("GET", `/declassifications/${req.id}`);
      expect(page.statusCode, name).toBe(200);
      await damage();
      const res = await carol.req("POST", `/declassifications/${req.id}/confirm`, fields(page.body));
      expect([404, 409], name).toContain(res.statusCode);
      expect((await requirement(id, fin())).state, name).toBe("required");
      await repair();
    }
  });

  it("the read is recorded under the target scope, so the reader's next write names it as observed, with the target as recorded scope (TC-LEAK-084 run 1)", async () => {
    const { id } = await laundering();
    const req = await requirement(id, fin());
    expect((await carol.req("GET", `/declassifications/${req.id}`)).statusCode).toBe(200);
    const note = await a.e.call("brain_remember", { title: "My note", content: "Written after the page" }, { person: a.e.w.carol, agent: "ag-all" });
    expect(note.isError, JSON.stringify(note.structured)).toBe(false);
    const rows = (await pool().query("select recorded_scope_id, kind from version_sources where source_version_id = $1", [id])).rows;
    expect(rows).toContainEqual({ recorded_scope_id: org(), kind: "observed" });
  });

  it("is not offered while a version of its source set is another writer's pending version, and is once that version is published (REQ-SEC-052)", async () => {
    const other = await a.proposal({ writer: a.e.w.bob, title: "Bob's pending" });
    const { id } = await laundering();
    await a.e.source(id, other, "observed", fin());
    const req = await requirement(id, fin());
    expect((await carol.req("GET", `/declassifications/${req.id}`)).statusCode).toBe(404);
    expect((await carol.req("GET", "/declassifications")).body).not.toContain(req.id);
    await pool().query("update item_versions set status = 'published', scope_id = $2, scope_kind = 'group', target_scope_id = null, target_scope_kind = null, version_number = 1, trust_level = 'reviewed', approver_handle = $3, approved_at = now() where id = $1", [other, fin(), a.e.w.carol]);
    expect((await carol.req("GET", `/declassifications/${req.id}`)).statusCode).toBe(200);
  });

  it("needs the fresh window: an old session is sent to step-up and back, nothing is replayed, and the requirement stays", async () => {
    const { id } = await laundering();
    const req = await requirement(id, fin());
    const page = await carol.req("GET", `/declassifications/${req.id}`);
    await closeWindow(a.e.w.carol);
    const res = await carol.req("POST", `/declassifications/${req.id}/confirm`, fields(page.body));
    expect(res.statusCode).toBe(303);
    expect(res.headers["location"]).toBe(`/stepup?return_to=${encodeURIComponent(`/declassifications/${req.id}`)}`);
    expect((await requirement(id, fin())).state).toBe("required");
  });

  it("the window is checked again inside the locked transaction", async () => {
    const { id } = await laundering();
    const req = await requirement(id, fin());
    const f = fields((await carol.req("GET", `/declassifications/${req.id}`)).body);
    const holder = await pool().connect();
    try {
      await holder.query("begin");
      await holder.query("select 1 from item_versions where id = $1 for update", [id]);
      const waiting = carol.req("POST", `/declassifications/${req.id}/confirm`, f);
      await new Promise((r) => setTimeout(r, 300));
      await closeWindow(a.e.w.carol);
      await holder.query("commit");
      const res = await waiting;
      expect(res.statusCode).toBe(303);
      expect(res.headers["location"]).toMatch(/^\/stepup/);
    } finally {
      holder.release();
    }
    expect((await requirement(id, fin())).state).toBe("required");
  });

  it("a double submit confirms once and writes one record; a form for another proposal's reference changes nothing; a write pause does not stop it", async () => {
    const { id } = await laundering();
    const req = await requirement(id, fin());
    const f = fields((await carol.req("GET", `/declassifications/${req.id}`)).body);
    await pool().query("update read_log_state set resume_at = $1", [new Date(a.e.k.clock.now().getTime() + 3600_000)]);
    const wrong = await carol.req("POST", `/declassifications/${req.id}/confirm`, { ...f, proposal: randomUUID() });
    expect(wrong.statusCode).toBe(404);
    expect((await requirement(id, fin())).state).toBe("required");
    const first = await carol.req("POST", `/declassifications/${req.id}/confirm`, f);
    const second = await carol.req("POST", `/declassifications/${req.id}/confirm`, f);
    expect(first.statusCode).toBe(303);
    expect([404, 409]).toContain(second.statusCode);
    expect((await pool().query("select count(*)::int as n from audit_records where action = 'version.declassify' and refs::text like $1", [`%${id}%`])).rows[0].n).toBe(1);
  });

  it("GET changes nothing and a POST without the anti-CSRF token changes nothing; no tool returns the proposal to a source steward", async () => {
    const { id } = await laundering();
    const req = await requirement(id, fin());
    await carol.req("GET", `/declassifications/${req.id}`);
    const noToken = await a.app.inject({
      method: "POST",
      url: `/declassifications/${req.id}/confirm`,
      headers: { cookie: carol.cookieHeader(), "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({ requirement: req.id, proposal: await a.refOf(id) }).toString(),
    });
    expect(noToken.statusCode).toBe(403);
    expect((await requirement(id, fin())).state).toBe("required");
    expect((await a.e.call("brain_get", { item_id: id }, { person: a.e.w.carol })).isError).toBe(true);
    const found = await a.e.call("brain_search", { query: "salary" }, { person: a.e.w.carol });
    expect(JSON.stringify(found.structured)).not.toContain(id);
  });

  it("a removed source is shown with its recorded scope only", async () => {
    const { id, src } = await laundering();
    await pool().query("update item_versions set status = 'withheld' where id = $1", [src]);
    const req = await requirement(id, fin());
    const res = await carol.req("GET", `/declassifications/${req.id}`);
    expect(res.statusCode).toBe(200);
    expect(res.body).not.toContain("Salary bands");
    expect(res.body).toMatch(/removed/i);
  });
});
