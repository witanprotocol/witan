// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Witan Authors
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Browser } from "../helpers/factors.js";
import { formFields, overtakeReads, startApprovalEnv, type ApprovalEnv } from "../helpers/approval.js";
import { rewrapForState } from "../../src/items/sealing.js";
import { loadSealedRows } from "../../src/items/store.js";
import { CSRF_COOKIE } from "../../src/web/signin.js";

// The declassification page and its confirm (BP-26 Task 11; REQ-SEC-037, 030, 027 item 4, REQ-AUTHZ-002, 022, REQ-WRT-024, 037, REQ-CRYPT-025;
// TC-LEAK-030 to 035, 037 (declassification part), 082 (a), (b), 083, 084, 102; TC-POIS-045 (f) shape).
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

  it("a page that a change of the proposal overtakes is tried once more, on what is there then: nothing of the first try is shown or recorded", async () => {
    const { id, src } = await laundering();
    const url = `/declassifications/${(await requirement(id, fin())).id}`;
    const reads = async () =>
      (await pool().query<{ r: string }>("select concat_ws(' ', version_id, recorded_scope_id, kind) as r from readlog.entries where person_handle = $1 order by 1", [a.e.w.carol])).rows.map((x) => x.r);
    const overtakenBy = async (change: () => Promise<unknown>, times = 1) => {
      await pool().query("delete from readlog.entries");
      const o = overtakeReads(change, times);
      const res = await carol.req("GET", url);
      o.restore();
      return { res, tries: o.tries(), reads: await reads() };
    };
    await carol.req("GET", url);
    const usual = await reads();
    expect(usual.join()).toContain(src);
    const touch = () => pool().query(`begin; select 1 from item_versions where id = '${id}' for update; update item_versions set status = status where id = '${id}'; commit`);
    // The second try starts when the first has given its connection back.
    const { context } = a.tools;
    const app = a.e.k.db.app;
    const held: number[] = [];
    context.wrapPdp = (pdp) => ({ ...pdp, health: async () => (held.push(app.totalCount - app.idleCount), pdp.health()) });
    const same = await overtakenBy(touch).finally(() => delete context.wrapPdp);
    expect(held).toEqual([1, 1]);
    expect([same.res.statusCode, same.tries, same.res.body.includes("Company note"), same.reads]).toEqual([200, 2, true, usual]);
    const twice = await overtakenBy(touch, 2);
    expect([twice.res.statusCode, twice.tries, twice.res.body.includes("Company note"), twice.reads]).toEqual([503, 2, false, []]);
    const other = await a.browserFor(a.e.w.carol);
    const form = formFields((await other.req("GET", url)).body, `${url}/reject`);
    const gone = await overtakenBy(async () => {
      expect((await other.req("POST", `${url}/reject`, form)).statusCode).toBe(303);
    });
    expect([gone.res.statusCode, gone.tries, gone.res.body, gone.reads]).toEqual([404, 1, (await carol.req("GET", `/declassifications/${randomUUID()}`)).body, []]);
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
    // What the confirm leads to; the wording for a target other than the org scope is in the test of a steward outside the target scope.
    expect(res.body.replace(/<[^>]+>/g, "")).toContain("This note was written with content from Finance. If you confirm, the admins must still approve it. After that, everyone in Acme can read it.");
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

  it("opens for the person alone, as the page of one proposal does: a page the browser or a script asked for shows and records nothing", async () => {
    const { id, src } = await laundering();
    const url = `/declassifications/${(await requirement(id, fin())).id}`;
    for (const headers of [{ "sec-purpose": "prefetch;prerender" }, { purpose: "prefetch" }, { "sec-fetch-dest": "empty" }] as Record<string, string>[]) {
      const res = await carol.req("GET", url, undefined, { "sec-fetch-site": "same-origin", ...headers });
      expect([res.statusCode, res.body.includes("Company note")], JSON.stringify(headers)).toEqual([403, false]);
    }
    expect([...(await logged(a.e.w.carol, id)), ...(await logged(a.e.w.carol, src))]).toEqual([]);
    // A link in a mail still leads here.
    expect((await carol.req("GET", url, undefined, { "sec-fetch-site": "cross-site", "sec-fetch-dest": "document" })).body).toContain("Company note");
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

  it("gives a stored title with no visible character a heading and a source line that can be seen, and keeps its markers (REQ-ITEM-044)", async () => {
    const src = await a.e.put({ scope: fin(), kind: "group", status: "published", writer: a.e.w.carol, title: "\u200B", content: "Salary bands" });
    const id = await a.proposal({ target: org(), kind: "org", requires: [fin()], title: "   ", content: "Derived" });
    await a.e.source(id, src, "declared", fin());
    const body = (await carol.req("GET", `/declassifications/${(await requirement(id, fin())).id}`)).body;
    expect(body).toContain('<h2><span class="muted">No visible title</span> <span class="written">   </span></h2>');
    expect(body).toContain('<strong><span class="muted">No visible title</span> <span class="written"><span class="marker">[U+200B]</span></span></strong>');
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
        if (fired === 0 && typeof args[0] === "string" && args[0].startsWith("update declassifications")) { // the client goes back to the pool with this query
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

  it("a source that was replaced since is shown in full: a steward who is a member may still read it; a removed source is shown with its recorded scope only", async () => {
    const { id, src } = await laundering();
    const req = await requirement(id, fin());
    await pool().query("update item_versions set status = 'superseded', superseded_at = now() where id = $1", [src]);
    expect((await carol.req("GET", `/declassifications/${req.id}`)).body).toContain("Salary bands");
    await pool().query("update item_versions set status = 'withheld' where id = $1", [src]);
    const res = await carol.req("GET", `/declassifications/${req.id}`);
    expect(res.statusCode).toBe(200);
    expect(res.body).not.toContain("Salary bands");
    expect(res.body).toMatch(/removed/i);
  });

  // REQ-SEC-037, 059: the page shows the sources that the confirmation is about, and no other entry of the source chain.
  it("a chain entry that the removed-source walk does not reach gives no line and takes no place on the page", async () => {
    const { id, src } = await laundering();
    const live = await a.e.put({ scope: org(), kind: "org", status: "published", writer: a.e.w.alice, title: "Live source", content: "Read by all" });
    await a.e.source(id, live, "observed", org());
    const url = `/declassifications/${(await requirement(id, fin())).id}`;
    const shown = async () => (await carol.req("GET", url)).body.replace(/name="csrf" value="[^"]+"/g, "");
    const before = await shown();
    expect(before).toContain("Salary bands");
    const further = await a.e.put({ scope: fin(), kind: "group", status: "published", writer: a.e.w.carol, title: "Further source", content: "Further up" });
    await a.e.source(id, further, "chain", fin(), live);
    for (let i = 0; i < 20; i++) await a.e.source(id, `iv_0${i}`, "chain", fin(), live); // as many as one page shows, and before the others in the order of the IDs
    expect(await shown()).toBe(before);
    expect(await logged(a.e.w.carol, further)).toEqual([]);
    expect(await logged(a.e.w.carol, src)).not.toEqual([]);
  });

  it("a source behind a removed one is not shown while it is published, and gives a line without its text once it is hidden", async () => {
    const { id } = await laundering();
    const removed = await a.e.put({ scope: org(), kind: "org", status: "published", writer: a.e.w.alice, title: "Removed source", content: "Gone" });
    await pool().query("update item_versions set status = 'withheld' where id = $1", [removed]);
    await a.e.source(id, removed, "observed", org());
    const behind = await a.e.put({ scope: fin(), kind: "group", status: "published", writer: a.e.w.carol, title: "Source behind", content: "Behind text" });
    await a.e.source(id, behind, "chain", fin(), removed);
    await a.e.source(id, "iv_gone_behind", "chain", fin(), removed);
    // The source behind was approved before the removed one was written (REQ-SEC-059).
    for (const [v, e] of [[behind, "approve"], [removed, "write"]]) await pool().query("insert into version_events (version_id, event) values ($1, $2)", [v, e]);
    const body = (await carol.req("GET", `/declassifications/${(await requirement(id, fin())).id}`)).body;
    expect(body).toContain("Salary bands");
    for (const text of ["Source behind", "Behind text"]) expect(body).not.toContain(text);
    expect(body.match(/is removed or that you cannot read/g)).toHaveLength(1);
    await pool().query("update item_versions set status = 'withheld' where id = $1", [behind]);
    const after = (await carol.req("GET", `/declassifications/${(await requirement(id, fin())).id}`)).body;
    for (const text of ["Source behind", "Behind text"]) expect(after).not.toContain(text);
    expect(after.match(/is removed or that you cannot read/g)).toHaveLength(2);
  });

  it("a proposal with no recorded source at all gives no page and records nothing (REQ-SEC-070 item 5)", async () => {
    const { id } = await laundering();
    await pool().query("delete from version_sources where version_id = $1", [id]);
    const res = await carol.req("GET", `/declassifications/${(await requirement(id, fin())).id}`);
    expect(res.statusCode).toBe(503);
    expect(res.body).not.toContain("Company note");
    expect(await logged(a.e.w.carol, id)).toEqual([]);
  });

  // What the page records (REQ-SEC-070 item 5, 037, 052; REQ-PROV-007; TC-LEAK-084, 102, 103). Everything here goes through the tools and the pages: alice
  // reads with a tool and proposes with a tool, carol opens a request and then writes with a tool.
  describe("what opening a request records", () => {
    const by = (person: string) => ({ person, agent: "ag-all" });
    const published = (scope: string, title: string) => a.e.put({ scope, kind: scope === org() ? "org" : "group", status: "published", writer: a.e.w.alice, title, content: `${title} text` });
    const read = async (person: string, id: string) => expect((await a.e.call("brain_get", { item_id: id }, by(person))).isError, id).toBe(false);
    async function remember(person: string, title: string, target?: string) {
      const r = await a.e.call("brain_remember", { title, content: `${title} text`, ...(target ? { target_scope_id: target } : {}) }, by(person));
      expect(r.isError, JSON.stringify(r.structured)).toBe(false);
      return { id: (r.structured as { item: { id: string } }).item.id, text: JSON.stringify(r.structured) };
    }
    const propose = async (person: string, id: string, target: string) => {
      const r = await a.e.call("brain_propose", { item_id: id, target_scope_id: target }, by(person));
      expect(r.isError, JSON.stringify(r.structured)).toBe(false);
    };
    /** The scopes whose confirmation the proposal waits for. */
    const waitsFor = async (id: string) =>
      (await pool().query<{ s: string }>("select recorded_scope_id as s from declassifications where proposal_version_id = $1 and state = 'required'", [id])).rows.map((r) => r.s).sort();
    const entries = async (person: string) =>
      (await pool().query<{ v: string; s: string; k: string }>("select distinct version_id as v, recorded_scope_id as s, kind as k from readlog.entries where person_handle = $1", [person])).rows.map((r) => `${r.v} ${r.s} ${r.k}`).sort();
    const sourceRows = async (id: string) =>
      (await pool().query<{ v: string; s: string; k: string }>("select source_version_id as v, recorded_scope_id as s, kind as k from version_sources where version_id = $1 and kind <> 'chain'", [id])).rows.map((r) => `${r.v} ${r.s} ${r.k}`).sort();
    const page = async (b: Browser, id: string, scope: string) => b.req("GET", `/declassifications/${(await requirement(id, scope)).id}`);
    const open = async (b: Browser, id: string, scope: string) => {
      const res = await page(b, id, scope);
      expect(res.statusCode).toBe(200);
      return res.body;
    };
    const reject = async (b: Browser, id: string, scope: string) => {
      const body = await open(b, id, scope);
      expect((await b.req("POST", `/declassifications/${(await requirement(id, scope)).id}/reject`, fields(body))).statusCode).toBe(303);
    };
    const approve = async (b: Browser, id: string) => {
      const body = (await b.req("GET", `/approvals/${id}`)).body;
      expect((await b.req("POST", `/approvals/${id}/confirm`, { version: /name="version" value="([^"]+)"/.exec(body)?.[1] ?? "", proposal: fields(body).proposal })).statusCode).toBe(303);
    };
    /** Opens the proposal on the approval page and sends it back to its writer. */
    const sendBack = async (b: Browser, id: string) => {
      const res = await b.req("GET", `/approvals/${id}`);
      expect(res.statusCode).toBe(200);
      expect((await b.req("POST", `/approvals/${id}/reject`, formFields(res.body, `/approvals/${id}/reject`))).statusCode).toBe(303);
      expect((await a.stateOf(id)).status).toBe("private");
    };
    /** The writer takes an open proposal back: no tool does this yet, so the state is set here, and the data key is wrapped for it as a transition does. */
    const takeBack = async (id: string) => {
      const [row] = await loadSealedRows(pool(), [id]);
      if (!row) throw new Error("no such version");
      await rewrapForState(a.e.k.keys, a.e.k.ring, row, { status: "private", scopeKind: "private", scopeId: row.scopeId, writerHandle: row.writerHandle, targetScopeId: null });
      await pool().query("update item_versions set status = 'private', target_scope_id = null, target_scope_kind = null where id = $1", [id]);
      await pool().query("update declassifications set state = 'void' where proposal_version_id = $1", [id]);
      await pool().query("update proposals set state = 'withdrawn' where version_id = $1", [id]);
    };
    /** Alice reads a Finance note and a People note, then proposes a note to the org scope. */
    async function twoScopes() {
      const f = await published(fin(), "Finance source");
      const p = await published(people(), "People source");
      await read(a.e.w.alice, f);
      await read(a.e.w.alice, p);
      return { f, p, z: (await remember(a.e.w.alice, "Alice note", org())).id };
    }

    beforeEach(async () => {
      await member(a.e.w.alice, "G-hr");
      for (const g of ["G-fin", "G-hr"]) await unmember(a.admin, g);
      await unmember(a.erin, "G-hr");
    });

    it("a later note waits for every scope the proposal draws on, also after the proposal was returned and the note is proposed again (TC-LEAK-084 run 2)", async () => {
      await member(a.e.w.carol, "G-hr");
      await member(a.hana, "G-fin");
      const { f, p, z } = await twoScopes();
      await open(carol, z, fin());
      const y = (await remember(a.e.w.carol, "Carol note", org())).id;
      expect(await waitsFor(y)).toEqual([fin(), people()].sort());
      expect(await sourceRows(y)).toEqual([`${z} ${org()} request`, `${f} ${fin()} request`, `${p} ${people()} request`].sort());
      const hana = await a.browserFor(a.hana);
      expect((await page(hana, y, people())).statusCode).toBe(404); // not while alice's note is pending
      await reject(hana, z, people());
      expect((await a.stateOf(z)).status).toBe("private");
      expect((await a.stateOf(y)).status).toBe("private");
      await propose(a.e.w.carol, y, org());
      expect(await waitsFor(y)).toEqual([fin(), people()].sort());
      expect((await confirm(carol, (await requirement(y, fin())).id)).statusCode).toBe(303);
      const dave = await a.browserFor(a.admin);
      expect((await dave.req("GET", "/approvals")).body).not.toContain("Carol note");
      expect((await dave.req("GET", `/approvals/${y}`)).statusCode).toBe(404);
      expect((await a.e.call("brain_get", { item_id: y }, by(a.e.w.bob))).isError).toBe(true);
      expect((await confirm(hana, (await requirement(y, people())).id)).statusCode).toBe(303);
      expect((await dave.req("GET", "/approvals")).body).toContain("Carol note");
    });

    it("a request for titles alone: the page says so, shows no source and keeps no title; who opens it sees no more in it than a title of that scope (REQ-SEC-070 item 5, 084 item 6; TC-LEAK-093)", async () => {
      const f = await published(fin(), "Finance source");
      await pool().query("insert into readlog.entries (person_handle, version_id, recorded_scope_id, kind) values ($1, $2, $3, 'listed')", [a.e.w.alice, f, fin()]);
      const z = (await remember(a.e.w.alice, "Alice note", org())).id;
      expect(await waitsFor(z)).toEqual([fin()]);
      const text = (await open(carol, z, fin())).replace(/<[^>]+>/g, "");
      expect(text).toContain("The writer saw titles of notes in Finance, or of their own notes that draw on Finance, before they wrote this note. Which titles is not kept.");
      for (const absent of ["Finance source", "Sources recorded in", "written with content from", "None are shown"]) expect(text).not.toContain(absent);
      expect(await entries(a.e.w.carol)).toEqual([`${z} ${org()} request`, `${z} ${fin()} listed`].sort());
      expect(await waitsFor((await remember(a.e.w.carol, "For all", org())).id)).toEqual([fin()]);
    });

    it("a steward who is not a member of every listed scope is offered no proposal that draws on a request; one who is reads the fuller sentence (REQ-SEC-037, 084 item 6)", async () => {
      const f = await published(fin(), "Finance source");
      const p = await published(people(), "People source");
      await read(a.e.w.alice, f);
      const z = (await remember(a.e.w.alice, "Alice note", org())).id;
      await member(a.e.w.carol, "G-hr");
      await pool().query("insert into readlog.entries (person_handle, version_id, recorded_scope_id, kind) values ($1, $2, $3, 'listed')", [a.e.w.carol, p, people()]);
      await open(carol, z, fin());
      const y = (await remember(a.e.w.carol, "Carol note", org())).id;
      expect(await waitsFor(y)).toEqual([fin(), people()].sort());
      await reject(carol, z, fin());
      await propose(a.e.w.carol, y, org());
      const hana = await a.browserFor(a.hana);
      expect((await page(hana, y, people())).statusCode).toBe(404);
      await member(a.hana, "G-fin");
      expect((await open(hana, y, people())).replace(/<[^>]+>/g, "")).toContain("The writer saw titles of notes in People, or of their own notes that draw on People, or was shown a request of someone else whose text may carry them, before they wrote this note.");
    });

    it("a steward outside the target scope: her later note still waits for the target scope of the proposal (TC-LEAK-102)", async () => {
      const f = await published(fin(), "Finance source");
      await read(a.e.w.alice, f);
      const z = (await remember(a.e.w.alice, "Alice note", people())).id;
      expect(await waitsFor(z)).toEqual([fin()]);
      expect((await open(carol, z, fin())).replace(/<[^>]+>/g, "")).toContain(
        "This note was written with content from Finance. If you confirm, the stewards of People must still approve it. After that, people who cannot read Finance can read it. Once you confirm, People decides about this text: it can go further, even to everyone, without Finance being asked again.",
      );
      expect(await entries(a.e.w.carol)).toEqual([`${z} ${people()} request`, `${f} ${fin()} request`].sort());
      expect(await waitsFor((await remember(a.e.w.carol, "For all", org())).id)).toEqual([fin(), people()].sort());
      expect(await waitsFor((await remember(a.e.w.carol, "For Finance", fin())).id)).toEqual([people()]);
    });

    for (const [name, removed, alsoReads] of [["", false, false], [", with the source removed before she opens it", true, false], [", when she also reads the source with a tool", false, true]] as const) {
      it(`a steward of the target who is not in the source's scope is offered no later note, before or after the publication${name} (TC-LEAK-102)`, async () => {
        const f = await published(fin(), "Finance source");
        await read(a.e.w.alice, f);
        const z = (await remember(a.e.w.alice, "Alice note", people())).id;
        if (removed) await pool().query("update item_versions set status = 'withheld' where id = $1", [f]);
        await open(carol, z, fin());
        if (alsoReads) await read(a.e.w.carol, f);
        const v1 = (await remember(a.e.w.carol, "For all", org())).id;
        const v2 = (await remember(a.e.w.carol, "For Finance", fin())).id;
        for (const v of [v1, v2]) expect(await sourceRows(v)).toEqual(expect.arrayContaining([`${z} ${people()} request`, `${f} ${fin()} ${alsoReads ? "observed" : "request"}`]));
        const hana = await a.browserFor(a.hana);
        await hana.req("GET", "/stepup"); // an anti-CSRF cookie, so that a refused confirm is refused for what it names
        const offeredNothing = async () => {
          for (const v of [v1, v2]) {
            const id = (await requirement(v, people())).id;
            const pg = await hana.req("GET", `/declassifications/${id}`);
            expect(pg.statusCode).toBe(404);
            expect(pg.body).toBe((await hana.req("GET", `/declassifications/${randomUUID()}`)).body);
            expect((await hana.req("POST", `/declassifications/${id}/confirm`, { requirement: id, proposal: await a.refOf(v) })).statusCode).toBe(404);
            expect((await requirement(v, people())).state).toBe("required");
          }
          expect((await hana.req("GET", "/declassifications")).body).toContain("Requests to declassify: 0");
          expect((await hana.req("GET", "/approvals")).body).not.toContain("Requests to declassify");
        };
        await offeredNothing();
        expect((await confirm(carol, (await requirement(z, fin())).id)).statusCode).toBe(303);
        await approve(hana, z);
        await offeredNothing();
        const dave = await a.browserFor(a.admin);
        expect((await dave.req("GET", "/approvals")).body).not.toContain("For all");
        expect((await carol.req("GET", "/approvals")).body).not.toContain("For Finance");
        // A member of both scopes is offered both; membership is read again at the confirm.
        await member(a.hana, "G-fin");
        for (const v of [v1, v2]) expect((await page(hana, v, people())).statusCode).toBe(200);
        const loaded = fields(await open(hana, v2, people()));
        await unmember(a.hana, "G-fin");
        expect((await hana.req("POST", `/declassifications/${loaded.requirement}/confirm`, loaded)).statusCode).toBe(404);
        expect((await requirement(v2, people())).state).toBe("required");
      });
    }

    it("the sources of a request are in no tool result and on no approval page, also through a private note of hers after the window (REQ-PROV-007)", async () => {
      await member(a.e.w.carol, "G-hr");
      await member(a.hana, "G-fin");
      const { f, p, z } = await twoScopes();
      await open(carol, z, fin());
      const note = await remember(a.e.w.carol, "Private note");
      await pool().query("truncate readlog.entries"); // the window has passed
      await read(a.e.w.carol, note.id);
      const y = await remember(a.e.w.carol, "Carol note", org());
      expect(await sourceRows(y.id)).toEqual(expect.arrayContaining([`${z} ${org()} request`, `${f} ${fin()} request`, `${p} ${people()} request`]));
      expect(await waitsFor(y.id)).toEqual([fin(), people()].sort());
      const none = (text: string) => {
        for (const id of [f, p, z]) expect(text).not.toContain(id);
      };
      none(note.text);
      none(y.text);
      for (const id of [note.id, y.id]) none(JSON.stringify((await a.e.call("brain_get", { item_id: id }, by(a.e.w.carol))).structured));
      // The approval page lists the sources that its steward can read: here dave can read all of them, and none is listed.
      expect((await confirm(carol, (await requirement(z, fin())).id)).statusCode).toBe(303);
      const hana = await a.browserFor(a.hana);
      expect((await confirm(hana, (await requirement(z, people())).id)).statusCode).toBe(303);
      for (const g of ["G-fin", "G-hr"]) await member(a.admin, g);
      const dave = await a.browserFor(a.admin);
      await approve(dave, z);
      // The declassification page does show the steward the source of their scope (REQ-SEC-070 item 5).
      const shown = await open(hana, y.id, people());
      expect(shown).toContain("People source text");
      expect(shown).not.toContain("Finance source");
      expect((await confirm(carol, (await requirement(y.id, fin())).id)).statusCode).toBe(303);
      expect((await confirm(hana, (await requirement(y.id, people())).id)).statusCode).toBe(303);
      const approval = await dave.req("GET", `/approvals/${y.id}`);
      expect(approval.statusCode).toBe(200);
      none(approval.body);
      // A source she does read is an ordinary source again.
      await read(a.e.w.carol, f);
      const later = await remember(a.e.w.carol, "Later note");
      expect(later.text).toContain(f);
      for (const id of [p, z]) expect(later.text).not.toContain(id);
    });

    it("every source is recorded: more than the page shows, a removed one, and one behind an erased version; none recorded in a private scope (TC-LEAK-084 runs 4 to 6)", async () => {
      const { id, src } = await laundering();
      const many = [];
      for (let i = 0; i < 24; i++) {
        const m = await published(fin(), `Many ${i}`);
        await a.e.source(id, m, "observed", fin());
        many.push(m);
      }
      await pool().query("update item_versions set status = 'withheld' where id = $1", [src]);
      const live = await published(org(), "Live source");
      const erased = await a.e.put({ scope: a.e.w.scopes.priv.alice, kind: "private", status: "private", writer: a.e.w.alice, title: "Erased source", content: "Gone" });
      await pool().query("update item_versions set status = 'erased', body = null, dek_id = null, trust_level = null, agent_written = null, agent_client_id = null, agent_level = null, agent_name = null, erased_at = now(), erase_action_id = 'act_x' where id = $1", [erased]);
      const [behind, behindLive, own] = ["iv_behind", "iv_behind_live", "iv_own"] as const;
      await a.e.source(id, erased, "observed", org());
      await a.e.source(id, behind, "chain", people(), erased);
      await a.e.source(id, live, "observed", org());
      await a.e.source(id, behindLive, "chain", people(), live);
      await a.e.source(id, own, "observed", a.e.w.scopes.priv.alice);
      const body = await open(carol, id, fin());
      expect(body.match(/<li>/g)?.length ?? 0).toBeLessThan(25);
      expect(await entries(a.e.w.carol)).toEqual([id, erased, live].map((v) => `${v} ${org()} request`).concat([src, ...many].map((v) => `${v} ${fin()} request`), `${behind} ${people()} request`).sort());
    });

    it("a read log that cannot be written gives a page with no title or content (TC-LEAK-084 run 7)", async () => {
      const { z } = await twoScopes();
      await member(a.e.w.carol, "G-hr");
      await pool().query("revoke insert on readlog.entries from witan_app");
      try {
        const res = await page(carol, z, fin());
        expect(res.statusCode).toBe(503);
        for (const t of ["Alice note", "Finance source", "People source"]) expect(res.body).not.toContain(t);
      } finally {
        await pool().query("grant insert on readlog.entries to witan_app");
      }
      expect(await entries(a.e.w.carol)).toEqual([]);
    });

    it("controls: a list records nothing; the approval page records the proposal alone; a writer's own request records what the page shows, as read", async () => {
      const { id, src } = await laundering();
      expect((await carol.req("GET", "/declassifications")).body).toContain("Requests to declassify: 1");
      // One number everywhere: Home, the band and the top of the page count both kinds, and the page says which is which (BRAIN-4).
      const queue = (await carol.req("GET", "/approvals")).body;
      expect(queue).toContain('<h1>Waiting for you: 1</h1>\n<p>0 to approve, <a href="#declassify">1 to declassify</a>.</p>');
      expect(queue).toContain('<h2 class="section" id="declassify">Requests to declassify</h2>');
      expect(queue).toContain('Approvals <span class="count">1</span>');
      expect(queue).toContain("<p>Nothing to approve.</p>");
      expect(queue).not.toContain("Nothing is waiting for you");
      expect((await carol.req("GET", "/brain")).body).toMatch(/Waiting for you<\/strong> <span class="num strong"><b>1</);
      expect(await entries(a.e.w.carol)).toEqual([]);
      expect((await confirm(carol, (await requirement(id, fin())).id)).statusCode).toBe(303);
      const dave = await a.browserFor(a.admin);
      expect((await dave.req("GET", `/approvals/${id}`)).statusCode).toBe(200);
      expect(await entries(a.admin)).toEqual([`${id} ${org()} read`]);
      await pool().query("truncate readlog.entries");
      const own = await laundering(false, a.e.w.carol);
      await open(carol, own.id, fin());
      expect(await entries(a.e.w.carol)).toEqual([`${own.id} ${a.e.w.scopes.priv.carol} read`, `${own.src} ${fin()} read`].sort());
      expect(src).not.toBe(own.src);
    });

    describe("a version recorded under two scopes counts in both (TC-LEAK-103)", () => {
      /** Alice's note is sent back by Finance and proposed to People; carol opens the Finance request for it and reads the Finance source with a tool. */
      async function sentBackThenAsked() {
        const f = await published(fin(), "Finance source");
        await read(a.e.w.alice, f);
        const z = (await remember(a.e.w.alice, "Alice note", fin())).id;
        await sendBack(carol, z);
        await propose(a.e.w.alice, z, people());
        await open(carol, z, fin());
        await read(a.e.w.carol, f);
        return { f, z };
      }

      for (const throughNote of [false, true]) {
        it(`a proposal sent back by one scope and proposed to another: a later note waits for both${throughNote ? ", also through a private note after the window (run 4)" : " (run 1)"}`, async () => {
          const { f, z } = await sentBackThenAsked();
          if (throughNote) {
            const own = (await remember(a.e.w.carol, "Own note")).id;
            expect((await sourceRows(own)).filter((r) => r.startsWith(z))).toEqual([`${z} ${fin()} observed`, `${z} ${people()} request`].sort());
            await pool().query("truncate readlog.entries");
            await read(a.e.w.carol, own);
          }
          const v1 = await remember(a.e.w.carol, "For all", org());
          const v2 = await remember(a.e.w.carol, "For Finance", fin());
          expect(await waitsFor(v1.id)).toEqual([fin(), people()].sort());
          expect(await waitsFor(v2.id)).toEqual([people()]);
          const rows = [`${z} ${fin()} observed`, `${z} ${people()} request`, `${f} ${fin()} observed`];
          for (const v of [v1, v2]) {
            expect((await sourceRows(v.id)).filter((r) => r.startsWith(z) || r.startsWith(f))).toEqual([...rows].sort());
            const got = JSON.stringify((await a.e.call("brain_get", { item_id: v.id }, by(a.e.w.carol))).structured);
            for (const text of [v.text, got]) {
              expect(text.split(f)).toHaveLength(2); // a source is named once
              expect(text.split(z).length).toBeLessThanOrEqual(2);
              expect(text).not.toContain(people());
            }
          }
          const hana = await a.browserFor(a.hana);
          const offeredToHana = async () => {
            for (const v of [v1, v2]) expect((await page(hana, v.id, people())).statusCode).toBe(404);
            expect((await hana.req("GET", "/declassifications")).body).toContain("Requests to declassify: 0");
          };
          await offeredToHana();
          expect((await confirm(carol, (await requirement(z, fin())).id)).statusCode).toBe(303);
          await approve(hana, z);
          await offeredToHana();
          expect((await page(carol, v1.id, fin())).statusCode).toBe(404); // she is not in People
          await member(a.hana, "G-fin");
          for (const v of [v1, v2]) await open(hana, v.id, people());
        });
      }

      it("a note of the reader's own, published and then drawn on: her copy waits for the scope it is published in (run 2)", async () => {
        const n = (await remember(a.e.w.carol, "Carol note", fin())).id;
        await approve(carol, n);
        await read(a.e.w.alice, n);
        const z = (await remember(a.e.w.alice, "Alice note", org())).id;
        await open(carol, z, fin());
        const v = (await remember(a.e.w.carol, "Copy", org())).id;
        expect(await waitsFor(v)).toEqual([fin()]);
        expect(await sourceRows(v)).toEqual([`${n} ${a.e.w.scopes.priv.carol} observed`, `${n} ${fin()} request`, `${z} ${org()} request`].sort());
        const dave = await a.browserFor(a.admin);
        expect((await dave.req("GET", "/approvals")).body).not.toContain("Copy");
      });

      for (const [pass, reads] of [["first pass: only on the page", "never"], ["second pass: also with a tool before", "before"], ["third pass: also with a tool after", "after"]] as const) {
        it(`a source that has another scope now than in the proposal's snapshot: a copy waits for both (run 3, ${pass})`, async () => {
          await steward(a.erin, people());
          await member(a.erin, "G-hr");
          const hana = await a.browserFor(a.hana);
          const s1 = (await remember(a.e.w.alice, "Moved source", people())).id;
          await sendBack(hana, s1);
          await propose(a.e.w.alice, s1, fin());
          await approve(carol, s1);
          const z = (await remember(a.hana, "Hana note", org())).id;
          expect(await sourceRows(z)).toEqual([`${s1} ${people()} observed`]);
          const erin = await a.browserFor(a.erin);
          if (reads === "before") await read(a.erin, s1);
          expect(await open(erin, z, people())).toContain("Moved source text");
          if (reads === "after") await read(a.erin, s1);
          const v = (await remember(a.erin, "Copy", org())).id;
          expect(await waitsFor(v)).toEqual([fin(), people()].sort());
          expect(await sourceRows(v)).toEqual([`${s1} ${fin()} observed`, `${s1} ${people()} request`, `${z} ${org()} request`].sort());
        });
      }

      it("opened first as a request, taken back, then opened on the approval page of another scope: a copy waits for both (run 5)", async () => {
        const f = await published(fin(), "Finance source");
        await read(a.e.w.alice, f);
        const z = (await remember(a.e.w.alice, "Alice note", people())).id;
        await open(carol, z, fin());
        await takeBack(z);
        await propose(a.e.w.alice, z, fin());
        expect((await carol.req("GET", `/approvals/${z}`)).statusCode).toBe(200);
        const v = (await remember(a.e.w.carol, "Copy", org())).id;
        expect(await waitsFor(v)).toEqual([fin(), people()].sort());
        expect((await sourceRows(v)).filter((r) => r.startsWith(z))).toEqual([`${z} ${fin()} observed`, `${z} ${people()} request`].sort());
        expect((await requirement(v, fin())).state).toBe("required");
        expect((await page(await a.browserFor(a.hana), v, people())).statusCode).toBe(404);
        expect((await page(carol, v, fin())).statusCode).toBe(404);
      });

      // Two private notes of one person hold the same source under different scopes. Neither the newer note nor the older one decides (REQ-SEC-050, 070 item 5).
      for (const [order, first, last] of [["the newer scope read last", 0, 1], ["the older scope read last", 1, 0]] as const) {
        it(`private notes that hold a source under two shared scopes: a copy waits for both (run 6, ${order})`, async () => {
          await member(a.hana, "G-fin");
          const hana = await a.browserFor(a.hana);
          const s2 = (await remember(a.e.w.alice, "Moved source", people())).id;
          expect((await hana.req("GET", `/approvals/${s2}`)).statusCode).toBe(200);
          const m0 = (await remember(a.hana, "Note one")).id;
          await sendBack(hana, s2);
          await propose(a.e.w.alice, s2, fin());
          await approve(carol, s2);
          await pool().query("truncate readlog.entries"); // the window has passed
          await read(a.hana, s2);
          const m = (await remember(a.hana, "Note two")).id;
          const notes = [m0, m] as const;
          await pool().query("truncate readlog.entries");
          await read(a.hana, notes[first]);
          await remember(a.hana, "Note three");
          await read(a.hana, notes[last]);
          const copy = await remember(a.hana, "Copy", org());
          expect(await waitsFor(copy.id)).toEqual([fin(), people()].sort());
          expect((await sourceRows(copy.id)).filter((r) => r.startsWith(s2))).toEqual([`${s2} ${fin()} observed`, `${s2} ${people()} observed`].sort());
          expect(copy.text.split(s2)).toHaveLength(2);
          // The approval page names the source once too.
          await member(a.e.w.carol, "G-hr");
          expect((await confirm(carol, (await requirement(copy.id, fin())).id)).statusCode).toBe(303);
          expect((await confirm(hana, (await requirement(copy.id, people())).id)).statusCode).toBe(303);
          await member(a.admin, "G-fin");
          const approval = await (await a.browserFor(a.admin)).req("GET", `/approvals/${copy.id}`);
          await unmember(a.admin, "G-fin");
          expect(approval.statusCode).toBe(200);
          expect(approval.body.split(s2)).toHaveLength(2);
        });
      }

      for (const [order, first, last] of [["the shared scope read last", 0, 1], ["the private scope read last", 1, 0]] as const) {
        it(`private notes that hold a source under the writer's own scope and a shared one: a copy waits for the shared one (run 7, ${order})`, async () => {
          await member(a.e.w.carol, "G-hr");
          await steward(a.e.w.carol, people());
          const x = (await remember(a.e.w.carol, "First note")).id;
          const p0 = (await remember(a.e.w.carol, "Note zero")).id;
          await propose(a.e.w.carol, x, fin());
          await approve(carol, x);
          await pool().query("truncate readlog.entries"); // the window has passed
          await read(a.e.w.carol, x);
          const p = (await remember(a.e.w.carol, "Note one")).id;
          const notes = [p0, p] as const;
          await pool().query("truncate readlog.entries");
          await read(a.e.w.carol, notes[first]);
          const n = (await remember(a.e.w.carol, "Note two")).id;
          await propose(a.e.w.carol, n, people());
          if (first === 1) expect((await confirm(carol, (await requirement(n, fin())).id)).statusCode).toBe(303);
          await approve(carol, n);
          await read(a.e.w.alice, n);
          const z = (await remember(a.e.w.alice, "Alice note", org())).id;
          await open(carol, z, people());
          await read(a.e.w.carol, notes[last]);
          const v1 = await remember(a.e.w.carol, "For all", org());
          const v2 = await remember(a.e.w.carol, "For People", people());
          expect(await waitsFor(v1.id)).toEqual([fin(), people()].sort());
          expect(await waitsFor(v2.id)).toEqual([fin()]);
          for (const v of [v1, v2]) {
            const rows = await sourceRows(v.id);
            expect(rows).toEqual(expect.arrayContaining([`${x} ${fin()} observed`, `${x} ${a.e.w.scopes.priv.carol} observed`, `${n} ${people()} request`]));
          }
          expect(JSON.stringify((await a.e.call("brain_get", { item_id: v1.id }, by(a.e.w.carol))).structured).split(x)).toHaveLength(2);
        });
      }

      it("one page that reaches a source under two scopes records both, and a later note keeps both", async () => {
        await member(a.e.w.carol, "G-hr");
        const { id, src } = await laundering();
        for (const [removed, scope] of [["iv_gone_a", fin()], ["iv_gone_b", people()]] as const) {
          await a.e.source(id, removed, "observed", org());
          await a.e.source(id, "iv_twice", "chain", scope, removed);
        }
        await open(carol, id, fin());
        const both = [`iv_twice ${fin()} request`, `iv_twice ${people()} request`].sort();
        expect((await entries(a.e.w.carol)).filter((r) => r.startsWith("iv_twice"))).toEqual(both);
        const v = (await remember(a.e.w.carol, "Copy", org())).id;
        expect((await sourceRows(v)).filter((r) => r.startsWith("iv_twice"))).toEqual(both);
        expect(await waitsFor(v)).toEqual([fin(), people()].sort());
        expect(src).toBeTruthy();
      });
    });
  });
});
